# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Installed, caller-bound system-manager operations for one explicit profile.

The installer adds an exact zero-argument sudo command. This helper accepts no
privileged shell, arbitrary privileged executable, unit property or root path.
An original launch intent is durable before dispatch and is never replayed.
"""
from __future__ import annotations
import ctypes
import errno
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import select
import selectors
import stat
import subprocess
import sys
import time

PROFILE = "same-boot-system-manager-installed-gateway-development-v1"
SCHEMA = "hepta.hia.worker-manager-installation.v1"
REQUEST_SCHEMA = "hepta.hia.worker-manager-gateway-request.v1"
STATE_SCHEMA = "hepta.hia.worker-manager-root-owner.v1"
STATE_ROOT = "/var/lib/hepta-worker-manager-gateway"
INPUT_LIMIT = 256 << 10
OUTPUT_LIMIT = 32 << 10
COMMAND_SECONDS = 10.0
MAX_ACTIVE_RECORDS = 256
MAX_RETAINED_RECORDS = 4096
MAX_RETAINED_BYTES = 64 << 20
PARENT_PROPERTIES = ("Id", "LoadState", "ActiveState", "SubState", "ControlGroup", "InvocationID",
    "StopWhenUnneeded", "FragmentPath", "SourcePath", "DropInPaths", "Transient")
SERVICE_PROPERTIES = ("Id", "LoadState", "ActiveState", "SubState", "InvocationID", "Description",
    "ControlGroup", "MainPID", "User", "Group", "Slice", "PrivateUsers", "NoNewPrivileges", "ProtectControlGroups",
    "Delegate", "KillMode", "Restart", "RemainAfterExit", "CapabilityBoundingSet", "AmbientCapabilities")
OPERATIONS = frozenset(("parent-start", "worker-launch", "worker-stop", "parent-stop"))


class Refusal(ValueError):
    pass


class OriginalParentAbsent(FileNotFoundError):
    """Only opening the exact named parent directory may produce this fact."""
    def __init__(self, name):
        super().__init__(errno.ENOENT, "exact original named parent is absent", name)
        self.parent_unit = name


def require(value, message):
    if not value:
        raise Refusal("installed Worker manager: " + message)


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON field")
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: require(False, "non-finite JSON"))


def keys(value, expected, label):
    require(type(value) is dict and set(value) == set(expected), label + " closed fields differ")


def integer(value, low, high, label):
    require(type(value) is int and low <= value <= high, label + " bound differs")
    return value


def hexadecimal(value, length, label):
    require(type(value) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", value), label + " identity differs")
    return value


def absolute(value):
    require(type(value) is str and value.startswith("/") and "\x00" not in value
            and value != "/" and all(part not in ("", ".", "..") for part in value.split("/")[1:]),
            "canonical absolute path required")
    return value


def parent_name(binding):
    return "hiaworker" + sha(canonical({key: binding[key] for key in
        ("job_id", "launch_nonce", "request_digest")}))[:32] + ".slice"


def validate_installation(config):
    keys(config, ("schema", "profile", "installation_id", "operator_uid", "operator_gid",
        "runtime_commit", "runtime_tree", "core_commit", "gateway", "policy", "executables", "limits", "state_root"), "installation")
    require(config["schema"] == SCHEMA and config["profile"] == PROFILE and config["state_root"] == STATE_ROOT,
            "installation schema, profile or fixed state root differs")
    integer(config["operator_uid"], 1, (1 << 31) - 1, "operator UID")
    integer(config["operator_gid"], 1, (1 << 31) - 1, "operator GID")
    for key in ("runtime_commit", "runtime_tree", "core_commit"):
        hexadecimal(config[key], 40, key)
    for name in ("gateway", "policy"):
        keys(config[name], ("bytes", "sha256"), name + " pin")
        integer(config[name]["bytes"], 1, 1 << 20, name + " bytes")
        hexadecimal(config[name]["sha256"], 64, name)
    keys(config["executables"], ("python", "systemctl", "systemd_run"), "executables")
    for name, row in config["executables"].items():
        keys(row, ("path", "bytes", "sha256"), "executable pin")
        absolute(row["path"]); integer(row["bytes"], 1, 32 << 20, "executable bytes")
        hexadecimal(row["sha256"], 64, "executable")
        if name != "python":
            require(row["path"] == {"systemctl": "/usr/bin/systemctl", "systemd_run": "/usr/bin/systemd-run"}[name],
                    "fixed manager executable differs")
    limits = config["limits"]
    keys(limits, ("active_jobs", "cpu_quota_percent", "memory_max_bytes", "minimum_nice"), "installation limits")
    integer(limits["active_jobs"], 1, 16, "active jobs")
    integer(limits["cpu_quota_percent"], 1, 1000, "CPU quota")
    integer(limits["memory_max_bytes"], 16 << 20, 16 << 30, "memory")
    integer(limits["minimum_nice"], 0, 19, "minimum nice")
    # The locator is allocated once by the administrator. Its complete bytes,
    # including the compiled gateway's fixed path, are bound by the config SHA.
    hexadecimal(config["installation_id"], 64, "installation locator")



def validate_keeper(value, command_deadline_ns):
    keys(value, ("pid", "start_ticks", "boot_id", "custody_deadline_monotonic_ns",
        "request_sha256", "custody_sha256"), "original startup keeper")
    integer(value["pid"], 2, (1 << 31) - 1, "keeper PID")
    integer(value["start_ticks"], 1, (1 << 63) - 1, "keeper birth")
    require(type(value["boot_id"]) is str and re.fullmatch(
        "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value["boot_id"]),
        "keeper boot differs")
    for name in ("request_sha256", "custody_sha256"): hexadecimal(value[name], 64, name)
    end = integer(value["custody_deadline_monotonic_ns"], 1, (1 << 63) - 1, "keeper custody deadline")
    require(command_deadline_ns <= end, "operation exceeds original keeper custody")
    return value


def process_birth(pid):
    directory = os.open("/proc/" + str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(directory)
        fd = os.open("stat", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        try:
            raw = os.read(fd, 4097)
            require(0 < len(raw) <= 4096, "original process stat bound differs")
        finally:
            os.close(fd)
        text = raw.decode("ascii")
        require(text.split(" ", 1)[0] == str(pid) and ")" in text, "original process stat PID differs")
        fields = text[text.rindex(")") + 2:].split()
        require(len(fields) >= 20, "original process stat is incomplete")
        return {"pid": pid, "start_ticks": int(fields[19]), "ppid": int(fields[1]),
            "state": fields[0], "uid": info.st_uid, "gid": info.st_gid}
    finally:
        os.close(directory)


def keeper_state(keeper, binding, *, live):
    require(keeper["boot_id"] == boot_id(), "original keeper crossed boot")
    try:
        current = process_birth(keeper["pid"])
    except FileNotFoundError as error:
        require(error.errno == errno.ENOENT and not live, "original startup keeper disappeared")
        return {"state": "gone", "pid": keeper["pid"], "start_ticks": keeper["start_ticks"],
            "boot_id": keeper["boot_id"]}
    require(current["start_ticks"] == keeper["start_ticks"]
        and current["uid"] == binding["uid"] and current["gid"] == binding["gid"],
        "original keeper PID or identity was replaced")
    require(live and current["state"] not in ("Z", "X", "x"), "original keeper is still present or not live")
    return current


def keeper_caller(keeper, binding):
    before = keeper_state(keeper, binding, live=True)
    pid, seen = os.getpid(), set()
    for _ in range(64):
        require(pid > 1 and pid not in seen, "gateway is not descended from the original keeper")
        seen.add(pid)
        if pid == keeper["pid"]:
            after = keeper_state(keeper, binding, live=True)
            require(all(after[key] == before[key] for key in ("pid", "start_ticks", "uid", "gid")),
                "original keeper changed during caller capture")
            return
        pid = process_birth(pid)["ppid"]
    raise Refusal("installed Worker manager: original keeper ancestry exceeded bound")


def validate_request(config, raw, caller_uid, caller_gid, now):
    validate_installation(config)
    require(type(raw) is bytes and 0 < len(raw) <= INPUT_LIMIT, "bounded original request required")
    value = decode(raw)
    require(canonical(value) == raw, "canonical original request required")
    keys(value, ("schema", "installation_sha256", "operation", "bindings", "deadline_monotonic_ns", "payload"), "request")
    require(value["schema"] == REQUEST_SCHEMA and value["installation_sha256"] == sha(canonical(config))
            and value["operation"] in OPERATIONS, "selected installation or operation differs")
    require(caller_uid == config["operator_uid"] and caller_gid == config["operator_gid"], "sudo caller differs")
    binding = value["bindings"]
    keys(binding, ("job_id", "unit", "parent_unit", "launch_nonce", "request_digest", "subject_sha256", "uid", "gid"), "bindings")
    require(type(binding["job_id"]) is str and re.fullmatch("[A-Za-z0-9_-]{1,96}", binding["job_id"])
            and binding["unit"] == "hepta-runtime-job-" + binding["job_id"]
            and binding["uid"] == caller_uid and binding["gid"] == caller_gid
            and type(binding["uid"]) is type(binding["gid"]) is int, "caller or original unit binding differs")
    for key, length in (("launch_nonce", 32), ("request_digest", 64), ("subject_sha256", 64)):
        hexadecimal(binding[key], length, key)
    require(binding["parent_unit"] == parent_name(binding), "original parent binding differs")
    deadline = integer(value["deadline_monotonic_ns"], 1, (1 << 63) - 1, "original deadline") / 1e9
    require(type(now) in (int, float) and math.isfinite(now) and 0 < deadline - now <= 15,
            "original finite command deadline expired or exceeds the installed profile")
    payload = value["payload"]
    if value["operation"] == "parent-start" and payload:
        keys(payload, ("keeper",), "startup payload")
        keeper = validate_keeper(payload["keeper"], value["deadline_monotonic_ns"])
        require(keeper["custody_deadline_monotonic_ns"] <= value["deadline_monotonic_ns"] + 60 * 10**9,
            "startup custody expands the original sixty-second tail")
    elif value["operation"] == "parent-stop" and payload:
        keys(payload, ("startup_recovery",), "startup recovery payload")
        validate_keeper(payload["startup_recovery"], value["deadline_monotonic_ns"])
    elif value["operation"] != "worker-launch":
        keys(payload, (), "control payload")
    else:
        keys(payload, ("runner", "binding", "job_dir", "timeout_seconds", "custody_seconds",
            "allow_job_network", "cpu_quota_percent", "memory_max_bytes", "nice"), "launch payload")
        require(type(payload["runner"]) is str and "\x00" not in payload["runner"]
                and 0 < len(payload["runner"].encode()) + 1 <= 128 * 1024, "original unprivileged runner exceeds its argument bound")
        require(type(payload["binding"]) is str and "\x00" not in payload["binding"]
                and 0 < len(payload["binding"].encode()) <= 16 << 10, "original runner binding differs")
        absolute(payload["job_dir"])
        timeout = integer(payload["timeout_seconds"], 1, 86340, "Worker lifetime")
        require(type(payload["custody_seconds"]) is int and payload["custody_seconds"] == timeout + 60,
                "original supervisor custody tail differs")
        require(type(payload["allow_job_network"]) is bool, "explicit original network policy required")
        integer(payload["cpu_quota_percent"], 1, config["limits"]["cpu_quota_percent"], "original CPU quota")
        integer(payload["memory_max_bytes"], 16 << 20, config["limits"]["memory_max_bytes"], "original memory maximum")
        integer(payload["nice"], config["limits"]["minimum_nice"], 19, "original nice")
    return value


def launch_argv(config, value):
    binding, payload = value["bindings"], value["payload"]
    properties = ["Type=exec", "User=" + str(binding["uid"]), "Group=" + str(binding["gid"]),
        "Slice=" + binding["parent_unit"], "PrivateUsers=yes", "ProtectControlGroups=yes",
        "NoNewPrivileges=yes", "Delegate=no", "KillMode=control-group", "TimeoutStopSec=10s",
        "RemainAfterExit=yes", "Restart=no", "RestrictSUIDSGID=yes", "CapabilityBoundingSet=",
        "AmbientCapabilities=", "UMask=0077", "RuntimeMaxSec=" + str(payload["custody_seconds"]) + "s",
        "Description=Hepta Runtime job " + binding["job_id"] + " " + binding["launch_nonce"],
        "CPUQuota=" + str(payload["cpu_quota_percent"]) + "%",
        "MemoryMax=" + str(payload["memory_max_bytes"]), "Nice=" + str(payload["nice"])]
    if not payload["allow_job_network"]:
        properties += ["PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX AF_NETLINK"]
    argv = ["/usr/bin/systemd-run", "--system", "--no-ask-password", "--quiet", "--collect", "--unit", binding["unit"]]
    for item in properties:
        argv += ["--property", item]
    return argv + ["--", config["executables"]["python"]["path"], "-I", "-S", "-c", payload["runner"],
                   payload["job_dir"], payload["binding"], "systemd"]


def trusted_parents(path):
    absolute(str(path))
    for item in [Path("/"), *list(Path(path).parents)[::-1][1:]]:
        info = os.lstat(item)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022 and os.path.realpath(item) == str(item),
                "installed root-owned parent changed")


def trusted_read(path, limit, *, mode=None):
    path = Path(path); trusted_parents(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
                and before.st_nlink == 1 and not before.st_mode & 0o022
                and (mode is None or stat.S_IMODE(before.st_mode) == mode)
                and 0 <= before.st_size <= limit, "installed root-owned file changed")
        result = bytearray()
        while True:
            part = os.read(fd, min(65536, limit + 1 - len(result)))
            if not part:
                break
            result.extend(part)
            require(len(result) <= limit, "installed file exceeds bound")
        fields = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(len(result) == before.st_size and all(all(getattr(now, key) == getattr(before, key) for key in fields)
                for now in (os.fstat(fd), os.lstat(path))), "installed file changed during capture")
        return bytes(result)
    finally:
        os.close(fd)


def verify_pin(path, pin, *, mode=None):
    raw = trusted_read(path, 32 << 20, mode=mode)
    require(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"], "installed executable bytes differ")
    return raw


def load_installation(script):
    script = Path(script)
    require(script.is_absolute() and script.name == "policy.py" and script == Path(os.path.realpath(script)),
            "canonical installed gateway entry required")
    raw = trusted_read(script.with_name("INSTALLATION.json"), 16384, mode=0o644)
    config = decode(raw); require(canonical(config) == raw, "canonical installation bytes differ")
    validate_installation(config)
    expected = Path("/usr/local/libexec/hepta-worker-manager") / ("u" + str(config["operator_uid"])) / config["installation_id"]
    require(script.parent == expected, "installed gateway locator differs")
    verify_pin(script, config["policy"], mode=0o644)
    verify_pin(script.with_name("gateway"), config["gateway"], mode=0o755)
    for row in config["executables"].values():
        verify_pin(row["path"], row)
    require(os.path.realpath(sys.executable) == config["executables"]["python"]["path"],
            "installed isolated interpreter differs")
    return config, raw


def command(argv, deadline):
    require(argv and argv[0] in ("/usr/bin/systemctl", "/usr/bin/systemd-run"), "fixed management executable required")
    remaining = min(COMMAND_SECONDS, deadline - time.monotonic())
    require(remaining > 0, "original command deadline expired")
    end = time.monotonic() + remaining
    read_end = end - min(0.25, remaining / 4)
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "SYSTEMD_COLORS": "0",
                   "SYSTEMD_PAGER": "", "SYSTEMD_ASK_PASSWORD": "0"}
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=environment, close_fds=True, start_new_session=True)
    pidfd = None
    streams, eof, error = {"stdout": bytearray(), "stderr": bytearray()}, set(), None
    try:
        pidfd = os.pidfd_open(child.pid)
        with selectors.DefaultSelector() as selector:
            for name in streams:
                pipe = getattr(child, name); os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, name)
            while selector.get_map():
                left = read_end - time.monotonic()
                require(left > 0, "management command deadline exhausted; original intent retained")
                for key, _ in selector.select(left):
                    name = key.data
                    limit = 16384 if name == "stdout" else 4096
                    try:
                        raw = os.read(key.fd, min(4096, limit + 1 - len(streams[name])))
                    except BlockingIOError:
                        continue
                    if not raw:
                        eof.add(name); selector.unregister(key.fileobj)
                    else:
                        streams[name].extend(raw)
                        require(len(streams[name]) <= limit, "management output exceeded bound; original intent retained")
        # EOF is not an exit observation. Preserve the original command until
        # its pidfd signals exit, reserving the original remaining cleanup tail.
        require(select.select([pidfd], [], [], max(0, read_end - time.monotonic()))[0],
                "management command did not exit by its original deadline")
    except BaseException as failure:
        error = failure
    finally:
        # The unreaped command leader reserves its PID/PGID until the one stop.
        # This group excludes the transient Worker owned by systemd itself.
        cleanup_errors = []
        try:
            os.killpg(child.pid, 9)
        except ProcessLookupError:
            pass
        except BaseException as failure:
            cleanup_errors.append(repr(failure))
        for stream in (child.stdout, child.stderr):
            try: stream.close()
            except BaseException as failure: cleanup_errors.append(repr(failure))
        try:
            code = child.wait(timeout=max(0.001, end - time.monotonic()))
        except BaseException as failure:
            cleanup_errors.append(repr(failure))
        finally:
            if pidfd is not None:
                try: os.close(pidfd)
                except BaseException as failure: cleanup_errors.append(repr(failure))
        if cleanup_errors:
            if error is not None: error.add_note("original management cleanup: " + repr(cleanup_errors))
            else: error = Refusal("original management cleanup incomplete: " + repr(cleanup_errors))
    if error is not None:
        raise error
    require(eof == {"stdout", "stderr"} and time.monotonic() <= deadline, "original command transport incomplete")
    return {"returncode": code, "stdout_hex": bytes(streams["stdout"]).hex(), "stderr_hex": bytes(streams["stderr"]).hex()}


def show(unit, fields, deadline):
    require(re.fullmatch(r"[A-Za-z0-9_-]{1,128}\.(slice|service)", unit) is not None, "unit name differs")
    result = command(["/usr/bin/systemctl", "--system", "--no-ask-password", "show", unit,
                      "--no-pager", "--property=" + ",".join(fields)], deadline)
    require(result["returncode"] == 0, "original system-manager observation failed")
    pairs = [line.split("=", 1) for line in bytes.fromhex(result["stdout_hex"]).decode("utf-8").splitlines()]
    require(all(len(pair) == 2 for pair in pairs), "malformed system-manager properties")
    value = dict(pairs)
    require(len(value) == len(pairs) and set(value) == set(fields), "ambiguous system-manager properties")
    return value


def parent_properties(value, name, *, active, invocation=None):
    expected = {"Id": name, "LoadState": "loaded", "ActiveState": "active" if active else "inactive",
        "SubState": "active" if active else "dead", "ControlGroup": "/" + name if active else "",
        "StopWhenUnneeded": "no", "FragmentPath": "", "SourcePath": "", "DropInPaths": "", "Transient": "no"}
    require(all(value.get(key) == wanted for key, wanted in expected.items()), "original parent configuration differs")
    current = value["InvocationID"]
    require((type(current) is str and re.fullmatch("[0-9a-f]{32}", current)
             and (invocation is None or current == invocation)) if active else
            current in (("",) if invocation is None else ("", invocation)),
            "original parent invocation differs")
    return current


def service_properties(value, binding, invocation=None):
    expected = {"Id": binding["unit"] + ".service", "LoadState": "loaded",
        "Description": "Hepta Runtime job " + binding["job_id"] + " " + binding["launch_nonce"],
        "User": str(binding["uid"]), "Group": str(binding["gid"]), "Slice": binding["parent_unit"],
        "PrivateUsers": "yes", "NoNewPrivileges": "yes", "ProtectControlGroups": "yes", "Delegate": "no",
        "KillMode": "control-group", "Restart": "no", "RemainAfterExit": "yes",
        "CapabilityBoundingSet": "", "AmbientCapabilities": ""}
    require(all(value.get(key) == wanted for key, wanted in expected.items()), "original service security or caller identity differs")
    current = value["InvocationID"]
    require(type(current) is str and re.fullmatch("[0-9a-f]{32}", current)
            and (invocation is None or current == invocation), "original service invocation differs")
    require(value["ControlGroup"] in ("", "/" + binding["parent_unit"] + "/" + binding["unit"] + ".service"),
            "original service escaped its recorded parent")
    return current


def cgroup_zero(name, expected=None):
    require(re.fullmatch(r"hiaworker[0-9a-f]{32}\.slice", name) is not None, "fixed original parent name required")
    base = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    directory, events = None, None
    try:
        try:
            directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=base)
        except FileNotFoundError as error:
            if error.errno == errno.ENOENT: raise OriginalParentAbsent(name) from error
            raise
        info = (ctypes.c_long * 32)(); libc = ctypes.CDLL(None, use_errno=True)
        libc.fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p); libc.fstatfs.restype = ctypes.c_int
        require(libc.fstatfs(directory, ctypes.byref(info)) == 0 and info[0] == 0x63677270,
                "original parent is not a kernel cgroup v2 object")
        events = os.open("cgroup.events", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory)
        identities = {}
        for key, fd in (("directory", directory), ("events", events)):
            value = os.fstat(fd)
            identities[key] = {"device": value.st_dev, "inode": value.st_ino, "mode": value.st_mode}
        require(expected is None or identities == expected, "original parent kernel object changed")
        raw = os.read(events, 4097); require(len(raw) <= 4096, "original cgroup event read exceeds bound")
        pairs = [line.split() for line in raw.decode("ascii").splitlines()]
        require(all(len(pair) == 2 for pair in pairs), "malformed cgroup events")
        values = dict(pairs)
        require(len(values) == len(pairs) and values.get("populated") == "0", "original parent still contains live work")
        named = os.stat(name, dir_fd=base, follow_symlinks=False)
        require((named.st_dev, named.st_ino, named.st_mode) == tuple(identities["directory"][key]
                for key in ("device", "inode", "mode")), "original parent pathname changed")
        return {"identity": identities, "events_raw": raw.decode("ascii"), "events_sha256": sha(raw),
                "observed_monotonic_ns": time.monotonic_ns()}
    finally:
        if events is not None: os.close(events)
        if directory is not None: os.close(directory)
        os.close(base)


def boot_id():
    raw = Path("/proc/sys/kernel/random/boot_id").read_bytes()
    require(len(raw) == 37 and re.fullmatch(rb"[0-9a-f-]{36}\n", raw), "same-boot identity unavailable")
    return raw.decode().strip()


class RootStore:
    """One root lock fences all installations sharing the service namespace."""
    def __init__(self, config):
        self.root = Path(config["state_root"])
        self.config = config
        self.lock = None

    def __enter__(self):
        for path in (self.root, self.root / "active", self.root / "completed"):
            trusted_parents(path / "placeholder")
            info = os.lstat(path)
            require(stat.S_IMODE(info.st_mode) == 0o700, "private installed registry directory changed")
        path = self.root / ".registry.lock"
        self.lock = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            info = os.fstat(self.lock)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                    and stat.S_IMODE(info.st_mode) == 0o600, "root registry lock changed")
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            os.close(self.lock); self.lock = None; raise
        return self

    def __exit__(self, *unused):
        if self.lock is not None:
            os.close(self.lock); self.lock = None

    def name(self, value):
        return sha(value["bindings"]["unit"].encode()) + ".json"

    def load(self, value):
        record = decode(trusted_read(self.root / "active" / self.name(value), 64 << 10, mode=0o600))
        require(record.get("schema") == STATE_SCHEMA and record.get("bindings") == value["bindings"]
                and record.get("installation_sha256") == value["installation_sha256"]
                and record.get("boot_id") == boot_id(), "original root owner binding changed or crossed boot")
        return record

    def fsync_directory(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try: os.fsync(fd)
        finally: os.close(fd)

    def inventory(self):
        """Root-owned replay tombstones have a finite retained disk budget."""
        require(self.lock is not None, "root registry lock unavailable")
        rows, total = {}, 0
        for state in ("active", "completed"):
            for path in (self.root / state).iterdir():
                require(len(rows) < MAX_RETAINED_RECORDS and re.fullmatch(r"[0-9a-f]{64}\.json", path.name),
                        "root retained inventory exhausted or incomplete publication retained")
                info = os.lstat(path)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                        and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= 64 << 10,
                        "root retained record custody or extent differs")
                total += info.st_size
                require(total <= MAX_RETAINED_BYTES, "root retained byte budget exhausted")
                rows[path] = info.st_size
        return rows, total

    def save(self, value, record):
        require(self.lock is not None, "root registry lock unavailable")
        raw = canonical(record); require(len(raw) <= 64 << 10, "root owner record exceeds bound")
        directory = self.root / "active"
        target = directory / self.name(value)
        inventory, retained_bytes = self.inventory()
        require(target in inventory or len(inventory) < MAX_RETAINED_RECORDS,
                "root retained record capacity exhausted; tombstones are not deleted")
        require(retained_bytes - inventory.get(target, 0) + len(raw) <= MAX_RETAINED_BYTES,
                "root retained byte capacity exhausted; original intent retained")
        temporary = directory / (".pending-" + os.urandom(16).hex())
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            offset = 0
            while offset < len(raw):
                count = os.write(fd, raw[offset:]); require(count > 0, "root record write made no progress")
                offset += count
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, target)
        self.fsync_directory(directory)

    def reserve(self, value):
        name = self.name(value)
        require(not (self.root / "active" / name).exists() and not (self.root / "completed" / name).exists(),
                "original unit already has an installation record; no restart")
        inventory, _ = self.inventory()
        require(len(inventory) < MAX_RETAINED_RECORDS, "root retained record capacity exhausted")
        active = [path for path in inventory if path.parent.name == "active"]
        require(len(active) < MAX_ACTIVE_RECORDS, "root active registry capacity exhausted")
        count = 0
        for path in active:
            require(re.fullmatch(r"[0-9a-f]{64}\.json", path.name), "incomplete root registry publication retained")
            record = decode(trusted_read(path, 64 << 10, mode=0o600))
            require(record.get("schema") == STATE_SCHEMA, "root active owner schema differs")
            count += record["bindings"]["uid"] == value["bindings"]["uid"]
        require(count < self.config["limits"]["active_jobs"], "installed per-operator active-job capacity exhausted")
        record = {"schema": STATE_SCHEMA, "installation_sha256": value["installation_sha256"],
            "bindings": value["bindings"], "boot_id": boot_id(), "parent_state": "not_started",
            "worker_state": "not_launched", "sequence": 0, "events": []}
        if "keeper" in value["payload"]:
            record["keeper"] = value["payload"]["keeper"]
        self.save(value, record)
        return record

    def complete(self, value, record):
        unstarted = (record["parent_state"] == "not_created"
            and record["worker_state"] == "not_launched" and record["sequence"] == 1
            and len(record["events"]) == 1 and record["events"][0].get("no_manager_command") is True
            and record.get("startup_recovery", {}).get("state") == "not_created")
        require(record["parent_state"] == "stopped" or unstarted, "original parent removal is unconfirmed")
        self.save(value, record)
        source = self.root / "active" / self.name(value)
        target = self.root / "completed" / self.name(value)
        require(not target.exists(), "completed original record already exists")
        os.rename(source, target)
        self.fsync_directory(source.parent); self.fsync_directory(target.parent)


def require_service_absent(properties):
    require(properties.get("LoadState") == "not-found" and properties.get("InvocationID") == ""
            and properties.get("ActiveState") == "inactive" and properties.get("ControlGroup") == "",
            "original service name is already occupied or its absence is unconfirmed")


def require_service_stopped(properties, binding, invocation):
    if properties.get("LoadState") == "not-found":
        require_service_absent(properties)
        return
    require(invocation is not None, "unobserved service cannot supply original stop evidence")
    service_properties(properties, binding, invocation)
    require(properties["ActiveState"] == "inactive" and properties["SubState"] == "dead"
            and properties["MainPID"] == "0", "original service is not stopped")


def require_cgroup_absent(name, read_zero):
    try:
        read_zero(name)
    except OriginalParentAbsent as error:
        require(error.errno == errno.ENOENT and error.parent_unit == name,
                "original named parent absence is unconfirmed")
    else:
        raise Refusal("installed Worker manager: original cgroup name is already occupied")



def gateway_result(value, record, result):
    return {"schema": "hepta.hia.worker-manager-gateway-result.v1", "status": "RETURNED",
        "request_sha256": sha(canonical(value)), "installation_sha256": value["installation_sha256"],
        "operation": value["operation"], "sequence": record["sequence"], "result": result,
        "root_owner_sha256": sha(canonical(record)), "worker_execution_qualified": False,
        "lease_release_authorized": False, "full_hia_business_worker_qualified": False}


def startup_recovery_record(value, record, state):
    return {"schema": "hepta.hia.worker-startup-recovery.v1", "state": state,
        "bindings": value["bindings"], "keeper": record["keeper"],
        "parent_created": state != "not_created", "startup_acknowledged": False,
        "workload_launch_acknowledged": False, "lease_release_authorized": False}


def finish_unstarted(value, record, store, observe, read_zero):
    require(store.lock is not None, "original root registry lock is unavailable")
    require(record["parent_state"] == "not_started" and record["worker_state"] == "not_launched"
        and record["sequence"] == 0 and record["events"] == [], "original reservation contains an unresolved event")
    binding = value["bindings"]; parent = binding["parent_unit"]
    deadline = value["deadline_monotonic_ns"] / 1e9
    parent_properties(observe(parent, PARENT_PROPERTIES, deadline), parent, active=False)
    require_service_absent(observe(binding["unit"] + ".service", SERVICE_PROPERTIES, deadline))
    require_cgroup_absent(parent, read_zero)
    parent_properties(observe(parent, PARENT_PROPERTIES, deadline), parent, active=False)
    keeper_state(record["keeper"], binding, live=False)
    require(time.monotonic() < deadline, "original recovery deadline expired")
    proof = startup_recovery_record(value, record, "not_created")
    result = {"returncode": 0, "stdout_hex": canonical(proof).hex(), "stderr_hex": ""}
    record["parent_state"] = "not_created"
    record["sequence"] = 1
    record["startup_recovery"] = proof
    record["events"].append({"operation": "parent-stop", "request_sha256": sha(canonical(value)),
        "argv_sha256": None, "no_manager_command": True, "sequence": 1,
        "intent_monotonic_ns": time.monotonic_ns(), "result": {
            **result, "completed_monotonic_ns": time.monotonic_ns()}})
    store.complete(value, record)
    return gateway_result(value, record, result)


def execute_validated(config, value, store, *, run=command, observe=show, read_zero=cgroup_zero):
    """Execute after caller/config/request validation, under the root store lock."""
    binding, operation = value["bindings"], value["operation"]
    parent, service = binding["parent_unit"], binding["unit"] + ".service"
    deadline = value["deadline_monotonic_ns"] / 1e9
    request_sha = sha(canonical(value))
    startup_recovery = value["payload"].get("startup_recovery")
    if operation == "parent-start":
        if "keeper" in value["payload"]:
            keeper_caller(value["payload"]["keeper"], binding)
        parent_properties(observe(parent, PARENT_PROPERTIES, deadline), parent, active=False)
        require_cgroup_absent(parent, read_zero)
        require_service_absent(observe(service, SERVICE_PROPERTIES, deadline))
        record = store.reserve(value)
    else:
        record = store.load(value)
        if startup_recovery is not None:
            require(operation == "parent-stop" and record.get("keeper") == startup_recovery,
                "recovery does not name the original startup keeper")
            keeper_state(startup_recovery, binding, live=False)
            require(record["worker_state"] == "not_launched", "startup recovery cannot adopt a Worker launch")
            if record["parent_state"] == "not_started":
                return finish_unstarted(value, record, store, observe, read_zero)
            require_service_absent(observe(service, SERVICE_PROPERTIES, deadline))
        require(record["parent_state"] == "active", "original parent is absent or has an unresolved management intent")
        require(record["worker_state"] in ("not_launched", "active", "stopped")
                and all(event["result"] is not None for event in record["events"]),
                "original management intent is unresolved; retain ownership without another mutation")
        parent_properties(observe(parent, PARENT_PROPERTIES, deadline), parent, active=True,
                          invocation=record["parent_invocation"])
    if operation == "worker-launch":
        require(record["worker_state"] == "not_launched", "original Worker launch already attempted; no replay")
        read_zero(parent, record["parent_cgroup"])
        require_service_absent(observe(service, SERVICE_PROPERTIES, deadline))
        argv = launch_argv(config, value)
        state_key, pending = "worker_state", "launch_intent"
    elif operation == "worker-stop":
        require(record["worker_state"] == "active", "original Worker stop is unavailable or already attempted")
        service_properties(observe(service, SERVICE_PROPERTIES, deadline), binding, record["worker_invocation"])
        argv = ["/usr/bin/systemctl", "--system", "--no-ask-password", "stop", service]
        state_key, pending = "worker_state", "stop_intent"
    elif operation == "parent-stop":
        # A retained inactive unit must still be the original invocation.
        # Missing service state grants no lease authority; the original parent
        # additionally needs its fresh actual empty-kernel-object observation.
        require_service_stopped(observe(service, SERVICE_PROPERTIES, deadline), binding,
                                record.get("worker_invocation"))
        zero = read_zero(parent, record["parent_cgroup"])
        parent_properties(observe(parent, PARENT_PROPERTIES, deadline), parent, active=True,
                          invocation=record["parent_invocation"])
        record["before_parent_cleanup"] = zero
        argv = ["/usr/bin/systemctl", "--system", "--no-ask-password", "stop", parent]
        state_key, pending = "parent_state", "stop_intent"
    else:
        argv = ["/usr/bin/systemctl", "--system", "--no-ask-password", "start", parent]
        state_key, pending = "parent_state", "start_intent"
    if operation in ("parent-start", "worker-launch") and "keeper" in record:
        keeper_state(record["keeper"], binding, live=True)
    require(time.monotonic() < deadline, "original command deadline expired before durable intent")
    record[state_key] = pending
    record["sequence"] += 1
    event = {"operation": operation, "request_sha256": request_sha, "argv_sha256": sha(canonical(argv)),
        "sequence": record["sequence"], "intent_monotonic_ns": time.monotonic_ns(), "result": None}
    record["events"].append(event)
    store.save(value, record)
    result = run(argv, deadline)
    # A nonzero or unknown return never resets the durable original intent.
    require(result["returncode"] == 0, "original management operation failed; intent retained")
    if operation == "parent-start":
        record["parent_invocation"] = parent_properties(observe(parent, PARENT_PROPERTIES, deadline), parent, active=True)
        record["parent_cgroup"] = read_zero(parent)["identity"]
        record["parent_state"] = "active"
    elif operation == "worker-launch":
        record["worker_invocation"] = service_properties(observe(service, SERVICE_PROPERTIES, deadline), binding)
        record["worker_state"] = "active"
    elif operation == "worker-stop":
        require_service_stopped(observe(service, SERVICE_PROPERTIES, deadline), binding, record["worker_invocation"])
        record["worker_state"] = "stopped"
    else:
        parent_properties(observe(parent, PARENT_PROPERTIES, deadline), parent, active=False,
                          invocation=record["parent_invocation"])
        require_cgroup_absent(parent, read_zero)
        record["parent_state"] = "stopped"
    require(time.monotonic() < deadline, "original acknowledgement deadline expired; intent retained")
    event["result"] = {**result, "completed_monotonic_ns": time.monotonic_ns()}
    if startup_recovery is not None:
        keeper_state(startup_recovery, binding, live=False)
        proof = startup_recovery_record(value, record, "removed_original_parent")
        record["startup_recovery"] = proof
        result = {"returncode": 0, "stdout_hex": canonical(proof).hex(), "stderr_hex": ""}
    if operation == "parent-stop": store.complete(value, record)
    else: store.save(value, record)
    return gateway_result(value, record, result)


def read_request(fd=0):
    end, raw = time.monotonic() + 3.0, bytearray()
    os.set_blocking(fd, False)
    while True:
        left = end - time.monotonic()
        require(left > 0 and select.select([fd], [], [], left)[0], "bounded request input timed out")
        try: part = os.read(fd, min(65536, INPUT_LIMIT + 1 - len(raw)))
        except BlockingIOError: continue
        if not part: return bytes(raw)
        raw.extend(part)
        require(len(raw) <= INPUT_LIMIT, "request input exceeds fixed bound")


def main():
    try:
        require(len(sys.argv) == 1 and os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0
                and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
                "installed zero-argument isolated root gateway required")
        raw_ids = [os.environ.get(key, "") for key in ("SUDO_UID", "SUDO_GID")]
        require(all(re.fullmatch(r"[1-9][0-9]{0,9}", value) for value in raw_ids), "original sudo caller unavailable")
        uid, gid = map(int, raw_ids)
        config, before = load_installation(__file__)
        value = validate_request(config, read_request(), uid, gid, time.monotonic())
        with RootStore(config) as store:
            locked_config, locked_raw = load_installation(__file__)
            require(before == locked_raw and config == locked_config,
                    "installed authority changed before original dispatch")
            result = execute_validated(config, value, store)
            after_config, after = load_installation(__file__)
            require(before == after and config == after_config, "installed authority changed during original operation")
        raw = canonical(result)
        require(len(raw) <= OUTPUT_LIMIT, "gateway response exceeds fixed bound")
        sys.stdout.buffer.write(raw); sys.stdout.buffer.flush()
        return 0
    except Exception as error:
        result = {"schema": "hepta.hia.worker-manager-gateway-result.v1", "status": "REFUSED",
            "error": (type(error).__name__ + ": " + str(error))[:4096],
            "worker_execution_qualified": False, "lease_release_authorized": False,
            "full_hia_business_worker_qualified": False, "automatic_retry": False}
        sys.stdout.buffer.write(canonical(result)); sys.stdout.buffer.flush()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
