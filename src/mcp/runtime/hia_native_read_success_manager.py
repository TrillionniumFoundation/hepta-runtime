# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit system-manager transport; never installs or extends host authority.

The sudo-n profile uses direct system-bus reads for show, including inside the
unchanged NoNewPrivileges supervisor. Only fixed start/stop/systemd-run commands
use existing sudo authorization. These operation routes never fall back.
"""
from __future__ import annotations
import ctypes
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import time

PROFILE = "same-boot-system-manager-owned-parent-development-v1"
SCOPE = "system-manager-owned-parent-v1"
SUDO_PROFILE='same-boot-native-read-system-manager-owned-parent-success-sudo-n-development-v1'
SUDO_SCOPE='system-manager-owned-parent-success-sudo-n-v1'
INSTALLED_PROFILE = "same-boot-system-manager-installed-gateway-development-v1"
INSTALLED_SCOPE = "system-manager-installed-gateway-v1"
PROFILE_SCOPES={'same-boot-native-read-system-manager-owned-parent-success-sudo-n-development-v1': 'system-manager-owned-parent-success-sudo-n-v1'}
SOURCE_SHA256 = None  # Set only by the compiled-in source loader.
BACKEND = "systemd_system_owned_parent"
START_SHA256='befcd7774b5a8d8fcb6e930f950a617451cf88c6bf8d60507a4426b533ac78e8'
PARENT_PROPERTIES = ("Id", "LoadState", "ActiveState", "SubState", "ControlGroup",
    "InvocationID", "StopWhenUnneeded", "FragmentPath", "SourcePath", "DropInPaths", "Transient")
UNIT_PROPERTIES = ("LoadState", "ActiveState", "SubState", "Result", "MainPID",
    "ExecMainPID", "InvocationID", "Description", "ControlGroup", "RemainAfterExit",
    "Restart", "KillMode", "ProtectControlGroups", "NoNewPrivileges", "Delegate")
STATUS_PROPERTIES = ("LoadState", "ActiveState", "SubState", "Result", "ExecMainPID",
    "ExecMainCode", "ExecMainStatus", "InvocationID", "Description")


class Refusal(ValueError):
    pass


def require(value, message):
    if not value:
        raise Refusal("original system-manager Worker: " + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False,
        separators=(",", ":"), allow_nan=False) + "\n").encode()


def read_bytes(path, maximum=1 << 20):
    with open(path, "rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "original bytes exceed the fixed bound")
    return raw


def remaining(deadline):
    require(type(deadline) in (int, float) and math.isfinite(deadline),
        "finite original deadline required")
    value = deadline - time.monotonic()
    require(value > 0, "original deadline expired")
    return value


def environment():
    return {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
        "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "", "SYSTEMD_ASK_PASSWORD": "0"}


def unit_name(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}\.(?:slice|service)", value),
        "fixed unit name differs")
    return value


def command_stream(raw, limit, complete):
    require(raw is None or type(raw) is bytes, "manager stream is not raw bytes")
    return {"observed": raw is not None, "capture_complete": complete,
        "captured_bytes": None if raw is None else len(raw),
        "captured_sha256": None if raw is None else sha(raw),
        "retained_hex": "" if raw is None else raw[:limit].hex(),
        "retained_complete": raw is not None and complete and len(raw) <= limit}


def source_identity(request):
    sources = request.get("hia_worker_terminal_sources")
    require(type(sources) is dict and set(sources) == {
        "protocol", "native", "capture", "terminal", "directory", "custody", "manager"}
        and all(type(value) is str and 0 < len(value.encode()) <= 1 << 20 for value in sources.values())
        and type(SOURCE_SHA256) is str and re.fullmatch("[0-9a-f]{64}", SOURCE_SHA256)
        and sha(sources["manager"].encode()) == SOURCE_SHA256,
        "fixed manager adapter source closure differs")
    return {"manager_source_sha256": SOURCE_SHA256, "source_closure_sha256": sha(canonical(sources))}


def sudo_identity(deadline):
    """Read the existing executable; never install or change host authority."""
    path = "/usr/bin/sudo"
    for parent in ("/", "/usr", "/usr/bin"):
        info = os.lstat(parent)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and not info.st_mode & 0o022 and os.path.realpath(parent) == parent,
            "existing sudo parent ownership or permissions differ")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
            and stat.S_IMODE(before.st_mode) == 0o4755 and before.st_nlink >= 1
            and 0 < before.st_size <= 16 << 20 and os.path.realpath(path) == path,
            "existing sudo path, ownership or permissions differ")
        digest = hashlib.sha256()
        size = 0
        while True:
            remaining(deadline)
            raw = os.read(fd, 65536)
            if not raw:
                break
            size += len(raw)
            require(size <= before.st_size, "existing sudo bytes grew during capture")
            digest.update(raw)
        fields = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink", "st_size",
            "st_mtime_ns", "st_ctime_ns")
        require(size == before.st_size and all(
            all(getattr(now, field) == getattr(before, field) for field in fields)
            for now in (os.fstat(fd), os.lstat(path))), "existing sudo executable changed")
        remaining(deadline)
        return {"path": path, "device": before.st_dev, "inode": before.st_ino,
            "uid": before.st_uid, "gid": before.st_gid, "mode": stat.S_IMODE(before.st_mode),
            "bytes": size, "sha256": digest.hexdigest(),
            "mtime_ns": before.st_mtime_ns, "ctime_ns": before.st_ctime_ns}
    finally:
        os.close(fd)


def installed_decode(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "duplicate installed authority field")
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=pairs,
        parse_constant=lambda _: require(False, "nonfinite installed authority"))


def installed_file(path, deadline, *, mode=None, maximum=32 << 20):
    require(type(path) is str and path.startswith("/") and path != "/"
        and all(part not in ("", ".", "..") for part in path.split("/")[1:])
        and os.path.realpath(path) == path, "canonical installed authority path required")
    for parent in (Path("/"), *list(Path(path).parents)[::-1][1:]):
        remaining(deadline)
        info = os.lstat(parent)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and not info.st_mode & 0o022, "installed authority ancestry differs")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
            and before.st_nlink == 1 and not before.st_mode & 0o022
            and (mode is None or stat.S_IMODE(before.st_mode) == mode)
            and 0 < before.st_size <= maximum, "installed authority ownership, mode or size differs")
        raw = bytearray()
        while True:
            remaining(deadline)
            part = os.read(fd, min(65536, maximum + 1 - len(raw)))
            if not part: break
            raw.extend(part); require(len(raw) <= maximum, "installed authority input exceeds bound")
        fields = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(len(raw) == before.st_size and all(all(getattr(value, key) == getattr(before, key) for key in fields)
            for value in (os.fstat(fd), os.lstat(path))), "installed authority changed during capture")
        remaining(deadline)
        return bytes(raw), {"path": path, "device": before.st_dev, "inode": before.st_ino,
            "uid": before.st_uid, "gid": before.st_gid, "mode": stat.S_IMODE(before.st_mode),
            "bytes": len(raw), "sha256": sha(raw), "mtime_ns": before.st_mtime_ns, "ctime_ns": before.st_ctime_ns}
    finally:
        os.close(fd)


def installed_configuration(pin, deadline):
    require(type(pin) is dict and set(pin) == {"path", "sha256"}
        and type(pin["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", pin["sha256"]),
        "explicit complete installed configuration pin required")
    raw, identity = installed_file(pin["path"], deadline, mode=0o644, maximum=16384)
    require(sha(raw) == pin["sha256"], "selected installed configuration bytes differ")
    config = installed_decode(raw)
    require(type(config) is dict and set(config) == {"schema", "profile", "installation_id", "operator_uid", "operator_gid",
        "runtime_commit", "runtime_tree", "core_commit", "gateway", "policy", "executables", "limits", "state_root"}
        and canonical(config) == raw and config["schema"] == "hepta.hia.worker-manager-installation.v1"
        and config["profile"] == INSTALLED_PROFILE and config["state_root"] == "/var/lib/hepta-worker-manager-gateway"
        and type(config["installation_id"]) is str and re.fullmatch("[0-9a-f]{64}", config["installation_id"])
        and type(config["operator_uid"]) is int and config["operator_uid"] == os.geteuid() > 0
        and type(config["operator_gid"]) is int and config["operator_gid"] == os.getegid() > 0,
        "installed configuration profile or original operator differs")
    require(all(type(config[key]) is str and re.fullmatch("[0-9a-f]{40}", config[key])
        for key in ("runtime_commit", "runtime_tree", "core_commit")), "installed source identity differs")
    directory = "/usr/local/libexec/hepta-worker-manager/u" + str(config["operator_uid"]) + "/" + config["installation_id"]
    require(pin["path"] == directory + "/INSTALLATION.json", "installed canonical locator differs")
    require(type(config["executables"]) is dict and set(config["executables"]) == {"python", "systemctl", "systemd_run"},
        "installed executable inventory differs")
    members = {}
    rows = [("gateway", directory + "/gateway", config["gateway"], 0o755),
        ("policy", directory + "/policy.py", config["policy"], 0o644)]
    for name, value in config["executables"].items():
        require(type(value) is dict and set(value) == {"path", "bytes", "sha256"}, "installed executable pin differs")
        if name != "python":
            require(value["path"] == {"systemctl": "/usr/bin/systemctl", "systemd_run": "/usr/bin/systemd-run"}[name],
                "fixed installed manager executable differs")
        rows.append((name, value["path"], {k: value[k] for k in ("bytes", "sha256")}, None))
    for name, path, expected, mode in rows:
        require(type(expected) is dict and set(expected) == {"bytes", "sha256"}
            and type(expected["bytes"]) is int and 0 < expected["bytes"] <= 32 << 20
            and type(expected["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", expected["sha256"]),
            "installed complete member pin differs")
        content, member = installed_file(path, deadline, mode=mode)
        require(len(content) == expected["bytes"] and sha(content) == expected["sha256"],
            "installed authority member bytes differ: " + name)
        if name in config["executables"]: require(member["mode"] & 0o111, "installed tool is not executable")
        members[name] = member
    limits = config["limits"]
    require(type(limits) is dict and set(limits) == {"active_jobs", "cpu_quota_percent", "memory_max_bytes", "minimum_nice"},
        "installed resource limits differ")
    for key, low, high in (("active_jobs", 1, 16), ("cpu_quota_percent", 1, 1000),
        ("memory_max_bytes", 16 << 20, 16 << 30), ("minimum_nice", 0, 19)):
        require(type(limits[key]) is int and low <= limits[key] <= high, "installed resource limit bound differs")
    return {"configuration": config, "installation": identity, "members": members}


def installed_identity(request, deadline):
    terminal = request["hia_worker_terminal"]["terminal"]
    require(type(terminal) is dict and set(terminal) == {"selection", "manifest_json"},
        "original installed terminal capture differs")
    raw = terminal["manifest_json"].encode()
    require(len(raw) <= 65536 and sha(raw) == terminal["selection"]["manifest_sha256"],
        "original installed terminal manifest bytes differ")
    manifest = installed_decode(raw)
    require(canonical(manifest) == raw and manifest.get("profile") == INSTALLED_PROFILE,
        "original installed terminal profile differs")
    return {"schema": "hepta.hia.worker-installed-manager-authority.v1", **source_identity(request),
        "sudo": sudo_identity(deadline), **installed_configuration(manifest.get("manager_installation"), deadline)}


def startup_deadline_ns(owner, deadline):
    """Keep an identical frozen point exact; an earlier caller stays earlier."""
    frozen = owner["launch_deadline_monotonic_ns"]
    require(type(frozen) is int and 0 < frozen < (1 << 63)
        and type(deadline) in (int, float) and math.isfinite(deadline) and deadline > 0,
        "original startup deadline identity differs")
    projected = int(deadline * 1e9)
    if deadline == frozen / 1e9 or projected == frozen:
        return frozen
    require(deadline < frozen / 1e9 and 0 < projected < frozen,
        "startup caller exceeds the original frozen deadline")
    return projected


def bounded_deadline_seconds(deadline_ns):
    """A seconds-only observer cannot run beyond its exact integer bound."""
    require(type(deadline_ns) is int and 0 < deadline_ns < (1 << 63),
        "original recovery deadline is invalid")
    seconds = deadline_ns / 1e9
    numerator, denominator = seconds.as_integer_ratio()
    if numerator * 10**9 > deadline_ns * denominator or int(seconds * 1e9) > deadline_ns:
        seconds = math.nextafter(seconds, 0.0)
    numerator, denominator = seconds.as_integer_ratio()
    require(seconds > 0 and numerator * 10**9 <= deadline_ns * denominator
        and int(seconds * 1e9) <= deadline_ns, "recovery seconds exceed the integer bound")
    return seconds


def installed_gateway_request(argv, request, owner, deadline):
    require(argv[1:3] == ["--system", "--no-ask-password"], "fixed installed management route differs")
    authority = owner["authority"]
    config = authority["configuration"]
    payload = {}
    if argv[0] == "/usr/bin/systemctl":
        require(len(argv) == 5, "installed lifecycle argv differs")
        choices = {("start", owner["parent_unit"]): "parent-start", ("stop", owner["parent_unit"]): "parent-stop",
            ("stop", request["unit"] + ".service"): "worker-stop"}
        require(tuple(argv[3:]) in choices, "installed lifecycle target differs")
        operation = choices[tuple(argv[3:])]
    else:
        require(argv[0] == "/usr/bin/systemd-run", "fixed installed launcher differs")
        split = argv.index("--") if "--" in argv else -1
        require(split > 0 and len(argv) == split + 9 and argv[split + 2:split + 5] == ["-I", "-S", "-c"]
            and argv == launch_command(request, argv[split + 5], argv[split + 7], argv[split + 1])
            and os.path.realpath(argv[split + 1]) == config["executables"]["python"]["path"],
            "installed original runner, resource or interpreter differs")
        operation = "worker-launch"
        limits = config["limits"]
        for key, low, high in (("cpu_quota_percent", 1, limits["cpu_quota_percent"]),
            ("memory_max_bytes", 16 << 20, limits["memory_max_bytes"]), ("nice", limits["minimum_nice"], 19)):
            require(type(request.get(key)) is int and low <= request[key] <= high,
                "original request exceeds explicit installed resource authority")
        payload = {"runner": argv[split + 5], "binding": argv[split + 7], "job_dir": request["job_dir"],
            "timeout_seconds": request["timeout_seconds"], "custody_seconds": request["hia_worker_terminal"]["custody_seconds"],
            **{key: request[key] for key in ("allow_job_network", "cpu_quota_percent", "memory_max_bytes", "nice")}}
    remaining(deadline)
    if operation == "worker-launch":
        # Preserve the frozen integer bound across the seconds-only timeout API.
        deadline_ns = owner["launch_deadline_monotonic_ns"]
        require(deadline == deadline_ns / 1e9 or int(deadline * 1e9) == deadline_ns,
            "original frozen launch deadline differs")
    else:
        deadline_ns = int(deadline * 1e9)
    return {"schema": "hepta.hia.worker-manager-gateway-request.v1", "operation": operation,
        "installation_sha256": authority["installation"]["sha256"], "deadline_monotonic_ns": deadline_ns,
        "bindings": {**{key: request[key] for key in ("job_id", "unit", "launch_nonce", "request_digest")},
            "parent_unit": owner["parent_unit"], "uid": owner["uid"], "gid": owner["gid"],
            "subject_sha256": request["hia_worker_release"]["subject_sha256"]}, "payload": payload}


def installed_command(argv, deadline, *, text, request, startup=None, recovery=False):
    owner = validate_request(request, deadline)
    require(owner["scope"] == INSTALLED_SCOPE, "explicit installed gateway scope required")
    envelope = installed_gateway_request(argv, request, owner, deadline)
    require(type(recovery) is bool and (startup is not None or not recovery),
        "explicit original startup recovery selection required")
    if startup is not None:
        require(type(startup) is dict and set(startup) == {"pid", "start_ticks", "boot_id",
            "custody_deadline_monotonic_ns", "request_sha256", "custody_sha256"},
            "complete original startup keeper required")
        for name in ("pid", "start_ticks", "custody_deadline_monotonic_ns"):
            require(type(startup[name]) is int and 0 < startup[name] < (1 << 63),
                "original startup integer identity differs")
        require(startup["pid"] > 1 and type(startup["boot_id"]) is str
            and re.fullmatch("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", startup["boot_id"])
            and all(type(startup[key]) is str and re.fullmatch("[0-9a-f]{64}", startup[key])
                for key in ("request_sha256", "custody_sha256")),
            "original startup process identity differs")
        require(envelope["operation"] == ("parent-stop" if recovery else "parent-start"),
            "startup operation differs")
        if not recovery:
            envelope["deadline_monotonic_ns"] = startup_deadline_ns(owner, deadline)
        require(envelope["deadline_monotonic_ns"] <= startup["custody_deadline_monotonic_ns"],
            "original startup custody deadline differs")
        if not recovery:
            require(startup["custody_deadline_monotonic_ns"] <= envelope["deadline_monotonic_ns"] + 60 * 10**9,
                "original startup recovery tail expanded")
        envelope["payload"] = {"startup_recovery" if recovery else "keeper": startup}
    raw = canonical(envelope)
    require(len(raw) <= 256 << 10, "installed gateway request exceeds bound")
    invocation = ["/usr/bin/sudo", "-n", "-u", "root", "-g", "root", "--", owner["authority"]["members"]["gateway"]["path"]]
    observation = {"schema": "hepta.hia.worker-manager-command.v1", "executable": invocation[0],
        "argv_sha256": sha(canonical(invocation)), "manager_executable": argv[0], "manager_scope": INSTALLED_SCOPE,
        "argument_count": len(invocation), "deadline_monotonic_ns": envelope["deadline_monotonic_ns"],
        "gateway_request_sha256": sha(raw), "state": "awaiting_result", "returncode": None,
        "stdout": command_stream(None, 16384, False), "stderr": command_stream(None, 4096, False)}
    try:
        done = subprocess.run(invocation, input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=environment(), timeout=min(10.0, remaining(deadline)), check=False)
        observation["gateway_transport"] = {"returncode": done.returncode,
            "stdout": command_stream(done.stdout, 32768, True), "stderr": command_stream(done.stderr, 4096, True)}
        require(len(done.stdout) <= 32768 and len(done.stderr) <= 4096 and done.returncode == 0,
            "original installed gateway refused or transport failed; no retry")
        reply = installed_decode(done.stdout)
        require(canonical(reply) == done.stdout and type(reply) is dict and set(reply) == {
            "schema", "status", "request_sha256", "installation_sha256", "operation", "sequence", "result",
            "root_owner_sha256", "worker_execution_qualified", "lease_release_authorized", "full_hia_business_worker_qualified"}
            and reply["schema"] == "hepta.hia.worker-manager-gateway-result.v1" and reply["status"] == "RETURNED"
            and reply["request_sha256"] == sha(raw) and reply["installation_sha256"] == envelope["installation_sha256"]
            and reply["operation"] == envelope["operation"] and type(reply["sequence"]) is int and reply["sequence"] > 0
            and type(reply["root_owner_sha256"]) is str and re.fullmatch("[0-9a-f]{64}", reply["root_owner_sha256"])
            and all(reply[key] is False for key in ("worker_execution_qualified", "lease_release_authorized",
                "full_hia_business_worker_qualified")), "original installed gateway acknowledgement binding differs")
        result = reply["result"]
        require(type(result) is dict and set(result) == {"returncode", "stdout_hex", "stderr_hex"}
            and type(result["returncode"]) is int and result["returncode"] == 0,
            "original installed management result differs")
        out, err = bytes.fromhex(result["stdout_hex"]), bytes.fromhex(result["stderr_hex"])
        require(len(out) <= 16384 and len(err) <= 4096, "original installed management output exceeds bound")
        validate_request(request, deadline)
        observation.update(state="returned", returncode=0, gateway_root_owner_sha256=reply["root_owner_sha256"],
            gateway_sequence=reply["sequence"], stdout=command_stream(out, 16384, True), stderr=command_stream(err, 4096, True))
        result = subprocess.CompletedProcess(invocation, 0, out.decode("utf-8") if text else out, err.decode("utf-8") if text else err)
        result.manager_command = observation
        return result
    except BaseException as error:
        if isinstance(error, subprocess.TimeoutExpired):
            observation.update(state="timed_out", gateway_transport={"stdout": command_stream(error.output, 32768, False),
                "stderr": command_stream(error.stderr, 4096, False)})
        elif isinstance(error, OSError) and "gateway_transport" not in observation:
            observation.update(state="spawn_failed", errno=error.errno)
        else: observation["state"] = "refused"
        error.manager_command = observation
        raise


def authorized_argv(argv, request, deadline):
    if request is None:
        return argv, SCOPE
    owner = validate_request(request, deadline)
    scope = owner["scope"]
    if scope == SCOPE:
        return argv, scope
    require(scope in (SUDO_SCOPE, INSTALLED_SCOPE) and argv[1:3] == ["--system", "--no-ask-password"],
        "fixed existing sudo manager command differs")
    parent, service = owner["parent_unit"], request["unit"] + ".service"
    if argv[0] == "/usr/bin/systemctl":
        require(len(argv) >= 5 and argv[4] in (parent, service),
            "manager command is outside the original parent and service")
        if argv[3] == "show":
            require(len(argv) == 7 and argv[5] == "--no-pager"
                and argv[6] in ("--property=" + ",".join(fields)
                    for fields in (PARENT_PROPERTIES, UNIT_PROPERTIES, STATUS_PROPERTIES)),
                "fixed existing sudo observation fields differ")
            # The original supervisor retains NoNewPrivileges=yes. Read-only
            # system-bus observations never attempt a privilege transition;
            # their frozen adapter/source/executable identity was checked above.
            return argv, scope
        else:
            require(len(argv) == 5 and (argv[3] == "stop"
                or argv[3] == "start" and argv[4] == parent),
                "fixed existing sudo lifecycle command differs")
    else:
        require(argv[0] == "/usr/bin/systemd-run", "fixed existing sudo launcher differs")
        split = argv.index("--") if "--" in argv else -1
        require(split > 0 and len(argv) == split + 9 and argv[split + 2:split + 5] == ["-I", "-S", "-c"]
            and argv[split + 6] == request["job_dir"] and argv[-1] == "systemd"
            and argv == launch_command(request, argv[split + 5], argv[split + 7], argv[split + 1]),
            "fixed existing sudo launch arguments differ")
    require(scope == SUDO_SCOPE, "installed management requires its exact gateway; no legacy fallback")
    return ["/usr/bin/sudo", "-n", "--"] + argv, scope


def command(argv, deadline, *, text=False, request=None):
    remaining(deadline)
    require(type(argv) is list and argv and argv[0] in
        ("/usr/bin/systemctl", "/usr/bin/systemd-run"), "fixed manager executable required")
    require(all(type(value) is str and "\x00" not in value for value in argv),
        "fixed manager argument bytes differ")
    if request is not None and request.get("manager_scope") == INSTALLED_SCOPE and not (
            argv[0] == "/usr/bin/systemctl" and len(argv) > 3 and argv[3] == "show"):
        return installed_command(argv, deadline, text=text, request=request)
    manager_executable = argv[0]
    argv, scope = authorized_argv(argv, request, deadline)
    observation = {"schema": "hepta.hia.worker-manager-command.v1",
        "executable": argv[0], "argv_sha256": sha(canonical(argv)),
        "manager_executable": manager_executable, "manager_scope": scope,
        "argument_count": len(argv), "deadline_monotonic_ns": int(deadline * 1e9),
        "state": "awaiting_result", "returncode": None,
        "stdout": command_stream(None, 16384, False),
        "stderr": command_stream(None, 4096, False)}
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=environment(),
            timeout=min(10.0, remaining(deadline)), check=False)
        observation.update(state="returned", returncode=result.returncode,
            stdout=command_stream(result.stdout, 16384, True),
            stderr=command_stream(result.stderr, 4096, True))
        remaining(deadline)
        require(len(result.stdout) <= 16384 and len(result.stderr) <= 4096,
            "manager result exceeds its fixed bound")
        if scope == INSTALLED_SCOPE:
            try:
                validate_request(request, deadline)
                observation["installed_authority_after"] = "unchanged"
            except BaseException:
                observation["installed_authority_after"] = "refused"
                raise
        if text:
            result = subprocess.CompletedProcess(argv, result.returncode,
                result.stdout.decode("utf-8"), result.stderr.decode("utf-8"))
        result.manager_command = observation
        return result
    except BaseException as error:
        if isinstance(error, subprocess.TimeoutExpired):
            observation.update(state="timed_out",
                stdout=command_stream(error.output, 16384, False),
                stderr=command_stream(error.stderr, 4096, False))
        elif isinstance(error, OSError) and observation["state"] == "awaiting_result":
            observation.update(state="spawn_failed", errno=error.errno)
        error.manager_command = observation
        raise


def show(unit, properties, deadline, *, request=None):
    unit_name(unit)
    require(type(properties) in (tuple, list) and properties
        and len(set(properties)) == len(properties)
        and all(type(x) is str and re.fullmatch("[A-Za-z]+", x) for x in properties),
        "fixed property selection differs")
    result = command(["/usr/bin/systemctl", "--system", "--no-ask-password",
        "show", unit, "--no-pager", "--property=" + ",".join(properties)], deadline, request=request)
    try:
        require(result.returncode == 0, "existing manager observation authority is unavailable")
        values = {}
        for line in result.stdout.decode("utf-8").splitlines():
            pair = line.split("=", 1)
            require(len(pair) == 2 and pair[0] not in values, "ambiguous manager property")
            values[pair[0]] = pair[1]
        require(set(values) == set(properties), "manager property inventory differs")
        return values
    except BaseException as error:
        error.manager_command = result.manager_command
        raise


def control(action, unit, deadline, *, request=None):
    require(action in ("start", "stop"), "unsupported manager control")
    result = command(["/usr/bin/systemctl", "--system", "--no-ask-password",
        action, unit_name(unit)], deadline, request=request)
    try:
        require(result.returncode == 0,
            "existing system-manager control authority is unavailable; no fallback")
    except BaseException as error:
        error.manager_command = result.manager_command
        raise


def selection(request):
    require(type(request) is dict and request.get("manager_scope") in PROFILE_SCOPES.values()
        and request.get("execution_mode") == "operator" and request.get("platform") == "linux"
        and type(request.get("hia_worker_cgroup_protocol")) is int
        and request["hia_worker_cgroup_protocol"] == 1,
        "explicit original Linux operator scope required")
    q = request.get("hia_worker_terminal")
    require(type(q) is dict and type(q.get("terminal")) is dict
        and PROFILE_SCOPES.get(q["terminal"].get("selection", {}).get("profile")) == request["manager_scope"],
        "owned-parent scope requires its frozen terminal profile")
    require(type(request.get("hia_worker_release")) is dict
        and request["hia_worker_release"].get("subject_sha256") == q.get("bindings", {}).get("subject_sha256")
        and all(request.get(k) == q.get("bindings", {}).get(k)
            for k in ("job_id", "job_dir", "unit", "request_digest")),
        "complete request and original Worker binding differ")
    require(type(request.get("request_digest")) is str
        and re.fullmatch("[0-9a-f]{64}", request["request_digest"])
        and type(request["hia_worker_release"].get("subject_sha256")) is str
        and re.fullmatch("[0-9a-f]{64}", request["hia_worker_release"]["subject_sha256"])
        and type(request.get("job_dir")) is str and request["job_dir"].startswith("/")
        and all(part not in ("", ".", "..") for part in request["job_dir"].split("/")[1:])
        and type(q.get("timeout_seconds")) is int and 0 < q["timeout_seconds"] <= 15,
        "full original digest, private locator or finite observation budget differs")
    require(type(request.get("timeout_seconds")) is int and 0 < request["timeout_seconds"] <= 86340,
        "original Worker lifetime must remain finite")
    require(type(q.get("custody_seconds")) is int
        and q["custody_seconds"] == request["timeout_seconds"] + 60
        and q["custody_seconds"] <= 86400,
        "original supervisor custody lifetime differs")
    job, nonce = request.get("job_id"), request.get("launch_nonce")
    require(type(job) is str and re.fullmatch("[A-Za-z0-9_-]{1,96}", job)
        and request.get("unit") == "hepta-runtime-job-" + job
        and type(nonce) is str and re.fullmatch("[0-9a-f]{32}", nonce),
        "original job/unit/nonce differs")
    return q


def parent_name(request):
    selection(request)
    token = sha(canonical({k: request[k] for k in ("job_id", "launch_nonce", "request_digest")}))[:32]
    return "hiaworker" + token + ".slice"


def freeze_request(request, deadline):
    selection(request)
    remaining(deadline)
    require(os.getuid() == os.geteuid() and os.getgid() == os.getegid()
        and os.geteuid() > 0 and os.getegid() > 0,
        "original non-root operator UID/GID required")
    require("system_manager_owner" not in request, "manager owner cannot be supplied or replaced")
    request["system_manager_owner"] = {
        "schema": "hepta.hia.worker-system-manager-owner.v1", "scope": request["manager_scope"],
        "uid": os.geteuid(), "gid": os.getegid(), "parent_unit": parent_name(request),
        "launch_deadline_monotonic_ns": int(deadline * 1e9)}
    if request["manager_scope"] == SUDO_SCOPE:
        request["system_manager_owner"]["authority"] = {
            "schema": "hepta.hia.worker-existing-sudo-authority.v1",
            **source_identity(request), "sudo": sudo_identity(deadline)}
    elif request["manager_scope"] == INSTALLED_SCOPE:
        request["system_manager_owner"]["authority"] = installed_identity(request, deadline)
    return request["system_manager_owner"]


def validate_request(request, deadline=None):
    selection(request)
    owner = request.get("system_manager_owner")
    expected = {"schema": "hepta.hia.worker-system-manager-owner.v1", "scope": request["manager_scope"],
        "uid": os.geteuid(), "gid": os.getegid(), "parent_unit": parent_name(request)}
    fields = set(expected) | {"launch_deadline_monotonic_ns"}
    if request["manager_scope"] in (SUDO_SCOPE, INSTALLED_SCOPE):
        fields.add("authority")
    require(type(owner) is dict and set(owner) == fields
        and all(type(owner[k]) is type(v) and owner[k] == v for k, v in expected.items())
        and os.geteuid() > 0 and os.getegid() > 0
        and type(owner["launch_deadline_monotonic_ns"]) is int and owner["launch_deadline_monotonic_ns"] > 0,
        "original manager UID/GID, scope, parent or deadline differs")
    if request["manager_scope"] == SUDO_SCOPE:
        expected_authority = {"schema": "hepta.hia.worker-existing-sudo-authority.v1",
            **source_identity(request), "sudo": sudo_identity(
                time.monotonic() + 3 if deadline is None else deadline)}
        require(type(owner["authority"]) is dict and canonical(owner["authority"]) == canonical(expected_authority),
            "original existing sudo executable or adapter source identity differs")
    elif request["manager_scope"] == INSTALLED_SCOPE:
        expected_authority = installed_identity(request, time.monotonic() + 3 if deadline is None else deadline)
        require(type(owner["authority"]) is dict and canonical(owner["authority"]) == canonical(expected_authority),
            "original installed gateway, policy, tools or source authority differs")
    return owner


def validate_observation(query, request):
    validate_request(request)
    require(type(query) is dict and query.get("manager_scope") == request["manager_scope"]
        and all(query.get(k) == request.get(k)
            for k in ("job_id", "job_dir", "unit", "request_digest")),
        "observation cannot replace the original manager route")


def launch_command(request, runner, binding, interpreter):
    owner = validate_request(request)
    remaining(owner["launch_deadline_monotonic_ns"] / 1e9)
    require(type(runner) is str and 0 < len(runner.encode()) + 1 <= 128 * 1024
        and type(binding) is str and type(interpreter) is str
        and interpreter.startswith("/") and "\x00" not in interpreter,
        "trusted original runner/interpreter/binding differs")
    properties = ["Type=exec", "User=" + str(owner["uid"]), "Group=" + str(owner["gid"]),
        "Slice=" + owner["parent_unit"], "PrivateUsers=yes", "ProtectControlGroups=yes",
        "NoNewPrivileges=yes", "Delegate=no", "KillMode=control-group", "TimeoutStopSec=10s",
        "RemainAfterExit=yes", "Restart=no", "RestrictSUIDSGID=yes",
        "CapabilityBoundingSet=", "AmbientCapabilities=", "UMask=0077",
        # The original Worker deadline remains inside the unchanged supervisor.
        # Its existing custody tail also covers stop/reap and proof publication.
        "RuntimeMaxSec=" + str(request["hia_worker_terminal"]["custody_seconds"]) + "s",
        "Description=Hepta Runtime job " + request["job_id"] + " " + request["launch_nonce"]]
    for key, prop, low, high in (("cpu_quota_percent", "CPUQuota", 1, 1000),
        ("memory_max_bytes", "MemoryMax", 16 * 1024 * 1024, (1 << 64) - 1),
        ("nice", "Nice", 0, 19)):
        value = request.get(key)
        if value is not None:
            require(type(value) is int and low <= value <= high, "original resource bound differs: " + key)
            properties.append(prop + "=" + str(value) + ("%" if key == "cpu_quota_percent" else ""))
    require(type(request.get("allow_job_network")) is bool, "explicit original network policy required")
    if not request["allow_job_network"]:
        properties += ["PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX AF_NETLINK"]
    argv = ["/usr/bin/systemd-run", "--system", "--no-ask-password", "--quiet",
        "--collect", "--unit", request["unit"]]
    for prop in properties:
        argv += ["--property", prop]
    return argv + ["--", interpreter, "-I", "-S", "-c", runner, request["job_dir"], binding, "systemd"]


def launch(request, runner, binding, interpreter):
    return command(launch_command(request, runner, binding, interpreter),
        request["system_manager_owner"]["launch_deadline_monotonic_ns"] / 1e9, text=True, request=request)

def open_cgroup(path):
    fd = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in path[1:].split("/"):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            os.close(fd)
            fd = child
        info = (ctypes.c_long * 32)()
        libc = ctypes.CDLL(None, use_errno=True)
        libc.fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
        libc.fstatfs.restype = ctypes.c_int
        require(libc.fstatfs(fd, ctypes.byref(info)) == 0 and info[0] == 0x63677270,
                "original parent is not a kernel cgroup v2 object")
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_events(stream):
    # Always restart the seq_file read; an old cached tail is not a new observation.
    os.lseek(stream, 0, os.SEEK_SET)
    raw = os.read(stream, 4097)
    require(len(raw) <= 4096, "complete cgroup events exceed bound")
    pairs = [line.split() for line in raw.decode("ascii").splitlines()]
    require(all(len(pair) == 2 for pair in pairs), "malformed cgroup events")
    value = dict(pairs)
    require(len(value) == len(pairs) and value.get("populated") in ("0", "1"),
            "ambiguous cgroup population")
    return {"raw": raw.decode("ascii"), "sha256": sha(raw), **value}


def events(fd):
    stream = os.open("cgroup.events", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        return read_events(stream)
    finally:
        os.close(stream)


def fd_identity(fd):
    info = os.fstat(fd)
    rows = read_bytes(f"/proc/self/fdinfo/{fd}", 4096).decode("ascii").splitlines()
    mounts = [row.split(":", 1)[1].strip() for row in rows if row.startswith("mnt_id:")]
    require(len(mounts) == 1, "original descriptor mount identity unavailable")
    return {"device": info.st_dev, "inode": info.st_ino, "mode": info.st_mode,
            "mount_id": int(mounts[0]), "link": os.readlink(f"/proc/self/fd/{fd}")}


class OriginalCgroup:
    """Pin one live cgroup and its events object before allowing native execution."""

    def __init__(self, ready, expected_populated="1"):
        self.directory = self.stream = None
        self.path = ready["context"]["cgroup_path"]
        self.origin = ready["cgroup_boundary"]
        self.initial = {}
        try:
            self.directory = open_cgroup(self.path)
            self.stream = os.open("cgroup.events", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=self.directory)
            directory = fd_identity(self.directory)
            stream = fd_identity(self.stream)
            require((directory["device"], directory["inode"]) ==
                    (self.origin["device"], self.origin["inode"]),
                    "live original cgroup physical identity changed")
            require(stat.S_ISDIR(directory["mode"]) and stat.S_ISREG(stream["mode"])
                    and directory["device"] == stream["device"]
                    and directory["mount_id"] == stream["mount_id"]
                    and directory["link"] == "/sys/fs/cgroup" + self.path
                    and stream["link"] == directory["link"] + "/cgroup.events",
                    "live original cgroup descriptors differ")
            first = read_events(self.stream)
            require(expected_populated in ("0", "1") and first["populated"] == expected_populated,
                    "original cgroup population differs at first custody")
            self.initial = {"directory": directory, "events_fd": stream, "events": first}
        except BaseException as error:
            try:
                self.close()
            except BaseException as cleanup:
                error.add_note("original cgroup cleanup also failed: " + repr(cleanup))
            raise

    def close(self):
        failures = []
        for name in ("stream", "directory"):
            fd = getattr(self, name)
            if fd is not None:
                setattr(self, name, None)
                try:
                    os.close(fd)
                except BaseException as error:
                    failures.append(name + ": " + repr(error))
        require(not failures, "original cgroup descriptor cleanup failed: " + repr(failures))

    def observe_terminal(self, record=None):
        # Observe each operation once and persist those exact values before
        # evaluating any success condition. Refusal must not erase evidence.
        errors = {}
        snapshot = {"schema": "hia.system-manager.terminal-observation.v1",
                    "cgroup_path": self.path, "started_monotonic": time.monotonic()}

        def failed(error):
            return {"type": type(error).__name__, "message": str(error),
                    "errno": getattr(error, "errno", None)}

        def observe(name, action):
            try:
                snapshot[name] = action()
            except BaseException as error:
                errors[name] = error
                snapshot[name] = {"error": failed(error)}

        observe("directory", lambda: fd_identity(self.directory))
        observe("events_fd", lambda: fd_identity(self.stream))
        observe("events_read", lambda: read_events(self.stream))
        snapshot["path_reopen"] = {"opened": False}
        reopened = None
        try:
            reopened = open_cgroup(self.path)
            snapshot["path_reopen"]["opened"] = True
            info = os.fstat(reopened)
            snapshot["path_reopen"].update(device=info.st_dev, inode=info.st_ino)
        except BaseException as error:
            errors["path_reopen"] = error
            snapshot["path_reopen"]["error"] = failed(error)
        finally:
            if reopened is not None:
                try:
                    os.close(reopened)
                except BaseException as error:
                    errors["path_close"] = error
                    snapshot["path_reopen"]["close_error"] = failed(error)
        snapshot["finished_monotonic"] = time.monotonic()
        if record is not None:
            record(snapshot)

        for name in ("directory", "events_fd"):
            if name in errors:
                raise errors[name]
        directory, stream = snapshot["directory"], snapshot["events_fd"]
        for current, original in ((directory, self.initial["directory"]),
                                  (stream, self.initial["events_fd"])):
            require(all(current[key] == original[key] for key in
                        ("device", "inode", "mode", "mount_id")),
                    "bound original cgroup descriptor identity changed")
        result = {"directory": directory, "events_fd": stream}
        if "events_read" in errors:
            error = errors["events_read"]
            if not isinstance(error, OSError):
                raise error
            # kernfs may retain the held file dentry's original path after its
            # parent directory was removed. Both descriptors must still have
            # their bound identities; ENODEV alone is not removal evidence.
            require(error.errno == errno.ENODEV, "original events unavailable without kernel removal")
            require(directory["link"] == self.initial["directory"]["link"] + " (deleted)"
                    and stream["link"] in (self.initial["events_fd"]["link"],
                                           self.initial["events_fd"]["link"] + " (deleted)"),
                    "original cgroup removal is not bound to both live-opened descriptors")
            if snapshot["path_reopen"]["opened"]:
                if "path_close" in errors:
                    raise errors["path_close"]
                raise Refusal("original cgroup path was reused or still exists after kernel removal")
            missing = errors["path_reopen"]
            if not isinstance(missing, FileNotFoundError):
                raise missing
            require(missing.errno == errno.ENOENT, "original cgroup path observation differs")
            result.update(state="removed_original_kernel_object", events_read_errno=errno.ENODEV,
                          original_path_errno=errno.ENOENT)
        else:
            current_events = snapshot["events_read"]
            require(directory["link"] == self.initial["directory"]["link"]
                    and stream["link"] == self.initial["events_fd"]["link"],
                    "retained original cgroup descriptor path changed")
            if "path_reopen" in errors:
                raise errors["path_reopen"]
            retained = snapshot["path_reopen"]
            require((retained["device"], retained["inode"]) == (directory["device"], directory["inode"]),
                    "original cgroup path now names a replacement")
            if "path_close" in errors:
                raise errors["path_close"]
            require(current_events["populated"] == "0", "original unit still contains live work")
            result.update(state="retained_empty_original", events=current_events)
        return result


def parent_properties(props, name, *, active, invocation=None):
    expected = {"Id": name, "LoadState": "loaded", "ActiveState": "active" if active else "inactive",
        "SubState": "active" if active else "dead", "ControlGroup": "/" + name if active else "",
        "StopWhenUnneeded": "no", "FragmentPath": "", "SourcePath": "", "DropInPaths": "", "Transient": "no"}
    require(set(props) == set(PARENT_PROPERTIES)
        and all(props.get(k) == v for k, v in expected.items()),
        "original parent is configured, replaced or in another lifecycle")
    current = props["InvocationID"]
    if active:
        require(type(current) is str and re.fullmatch("[0-9a-f]{32}", current)
            and (invocation is None or current == invocation), "original parent invocation differs")
    else:
        require(current in (("",) if invocation is None else ("", invocation)),
            "inactive parent has another invocation")
    return current


def recover_parent_start(request, startup, deadline):
    """A failed first ACK may close only its root-bound, unlaunched parent."""
    owner = validate_request(request, deadline)
    require(owner["scope"] == INSTALLED_SCOPE, "startup recovery requires the explicit installed gateway")
    argv = ["/usr/bin/systemctl", "--system", "--no-ask-password", "stop", owner["parent_unit"]]
    result = installed_command(argv, deadline, text=False, request=request, startup=startup, recovery=True)
    proof = installed_decode(result.stdout)
    expected = {**{key: request[key] for key in ("job_id", "unit", "launch_nonce", "request_digest")},
        "parent_unit": owner["parent_unit"], "subject_sha256": request["hia_worker_release"]["subject_sha256"],
        "uid": owner["uid"], "gid": owner["gid"]}
    require(type(proof) is dict and set(proof) == {"schema", "state", "bindings", "keeper",
        "parent_created", "startup_acknowledged", "workload_launch_acknowledged", "lease_release_authorized"}
        and canonical(proof) == result.stdout and not result.stderr
        and proof["schema"] == "hepta.hia.worker-startup-recovery.v1"
        and proof["state"] in ("not_created", "removed_original_parent")
        and proof["bindings"] == expected and proof["keeper"] == startup
        and proof["parent_created"] is (proof["state"] == "removed_original_parent")
        and all(proof[key] is False for key in
            ("startup_acknowledged", "workload_launch_acknowledged", "lease_release_authorized")),
        "original startup recovery acknowledgement differs")
    remaining(deadline)
    return {"proof": proof, "manager_command": result.manager_command}

class OwnedParent:
    """A first keeper holds the original parent before the supervisor is allowed."""
    def __init__(self, request, deadline, record, *, startup=None):
        self.request = request
        self.owner = validate_request(request, deadline)
        self.name = self.owner["parent_unit"]
        self.path = "/" + self.name
        self.original = None
        self.invocation = None
        self.record = record
        self.zero_reads = []
        self.removal = None
        self.creator = os.getpid()
        self.creation_stage = "before_parent_observation"
        self.start_attempted = False
        self.start_acknowledged = False
        deadline = min(deadline, self.owner["launch_deadline_monotonic_ns"] / 1e9)
        require(startup is None or self.owner["scope"] == INSTALLED_SCOPE,
            "startup keeper selection cannot change the original manager scope")
        try:
            before = show(self.name, PARENT_PROPERTIES, deadline, request=self.request)
            parent_properties(before, self.name, active=False)
            try:
                fd = open_cgroup(self.path)
            except FileNotFoundError as error:
                require(error.errno == errno.ENOENT, "original parent absence is unconfirmed")
            else:
                os.close(fd)
                raise Refusal("parent already has a kernel object")
            record("preflight", {"manager": before, "path": self.path, "path_errno": errno.ENOENT})
            # Fixed creation is the actual pre-existing capability check. It
            # starts no workload and never installs manager authorization.
            self.creation_stage = "before_parent_start"
            record("start_intent", {"parent_unit": self.name,
                "launch_deadline_monotonic_ns": self.owner["launch_deadline_monotonic_ns"]})
            self.start_attempted = True
            self.creation_stage = "awaiting_start_ack"
            if startup is None:
                control("start", self.name, deadline, request=self.request)
            else:
                installed_command(["/usr/bin/systemctl", "--system", "--no-ask-password", "start", self.name],
                    deadline, text=True, request=self.request, startup=startup)
            self.start_acknowledged = True
            self.creation_stage = "after_start_before_invocation"
            active = show(self.name, PARENT_PROPERTIES, deadline, request=self.request)
            self.invocation = parent_properties(active, self.name, active=True)
            self.creation_stage = "after_invocation_before_original_fd"
            fd = open_cgroup(self.path)
            try:
                origin = fd_identity(fd)
            finally:
                os.close(fd)
            self.original = OriginalCgroup({"context": {"cgroup_path": self.path},
                "cgroup_boundary": origin}, expected_populated="0")
            self.creation_stage = "after_original_fd_before_ready"
            record("created", {"manager": active, "initial": self.original.initial})
            remaining(deadline)
        except BaseException as error:
            failure = self.incomplete_creation(error, deadline)
            try:
                self.close()
            except BaseException as cleanup:
                failure["descriptor_close_errors"].append(repr(cleanup))
                failure["cleanup_status"] = "incomplete"
                error.add_note("original parent descriptor cleanup: " + repr(cleanup))
            # FD close never proves a manager stop or kernel removal.
            try:
                record("creation_incomplete", failure)
            except BaseException as persistence:
                failure["observation_persistence_error"] = repr(persistence)
                error.add_note("creation evidence append failed: " + repr(persistence))
            error.manager_creation_failure = failure
            raise


    def incomplete_creation(self, error, deadline):
        failure = {"schema": "hepta.hia.worker-parent-creation-incomplete.v1",
            "parent_unit": self.name, "stage": self.creation_stage,
            "start_attempted": self.start_attempted,
            "start_acknowledged": self.start_acknowledged, "original_invocation": self.invocation,
            "original_descriptor_custody": self.original is not None,
            "failure": {"type": type(error).__name__, "errno": getattr(error, "errno", None),
                "message": str(error)}, "manager_command": getattr(error, "manager_command", None),
            "cleanup_status": "not_attempted",
            "cleanup_attempted": False, "cleanup_observations": [], "descriptor_close_errors": [],
            "workload_launch_acknowledged": False, "lease_release_authorized": False}
        # The first supervisor still waits for the keeper's ready byte. Never
        # stop a guessed parent after a failed invocation or FD capture.
        if self.start_acknowledged and self.invocation is not None and self.original is not None:
            try:
                self.check()
                props = show(self.name, PARENT_PROPERTIES, deadline, request=self.request)
                failure["cleanup_manager"] = props
                parent_properties(props, self.name, active=True, invocation=self.invocation)
                zero = self.original.observe_terminal(record=failure["cleanup_observations"].append)
                require(zero["state"] == "retained_empty_original"
                    and zero["events"]["populated"] == "0", "incomplete creation contains live work")
                failure["cleanup_attempted"] = True
                control("stop", self.name, deadline, request=self.request)
                stopped = show(self.name, PARENT_PROPERTIES, deadline, request=self.request)
                failure["cleanup_stopped_manager"] = stopped
                parent_properties(stopped, self.name, active=False, invocation=self.invocation)
                removed = self.original.observe_terminal(record=failure["cleanup_observations"].append)
                require(removed["state"] == "removed_original_kernel_object",
                    "incomplete original parent was not removed")
                failure["cleanup_status"] = "removed_original_parent"
            except BaseException as cleanup:
                failure["cleanup_status"] = "incomplete"
                failure["cleanup_error"] = {"type": type(cleanup).__name__,
                    "errno": getattr(cleanup, "errno", None), "message": str(cleanup),
                    "manager_command": getattr(cleanup, "manager_command", None)}
        return failure

    def check(self):
        require(self.creator == os.getpid() and self.original is not None,
            "original parent keeper was lost")
        original = self.original
        require(original.directory is not None and original.stream is not None,
            "original parent descriptors were lost")
        for now, old in ((fd_identity(original.directory), original.initial["directory"]),
            (fd_identity(original.stream), original.initial["events_fd"])):
            require(all(now[k] == old[k] for k in ("device", "inode", "mode", "mount_id")),
                "original parent descriptors changed")

    def live(self, origin, deadline):
        self.check()
        remaining(deadline)
        require(origin["cgroup_path"] == self.path + "/" + self.request["unit"] + ".service",
            "original service is outside its owned parent")
        manager = show(self.name, PARENT_PROPERTIES, deadline, request=self.request)
        parent_properties(manager, self.name, active=True, invocation=self.invocation)
        d, e = fd_identity(self.original.directory), fd_identity(self.original.stream)
        events = read_events(self.original.stream)
        observed = {"manager": manager, "directory": d, "events_fd": e, "events": events}
        self.record("before_exec", observed)
        require(events["populated"] == "1"
            and d["link"] == self.original.initial["directory"]["link"]
            and e["link"] == self.original.initial["events_fd"]["link"],
            "original live parent differs before exec")
        self.check()
        remaining(deadline)
        return observed

    def zero(self, label, deadline):
        self.check()
        manager = show(self.name, PARENT_PROPERTIES, deadline, request=self.request)
        parent_properties(manager, self.name, active=True, invocation=self.invocation)
        observed = self.original.observe_terminal(record=lambda raw: self.record(label, raw))
        require(observed["state"] == "retained_empty_original"
            and observed["events"]["populated"] == "0",
            "original parent requires an actual zero population read")
        remaining(deadline)
        result = {"manager": manager, "kernel": observed}
        self.zero_reads.append(result)
        return result

    def verify_removed(self, deadline):
        self.check()
        manager = show(self.name, PARENT_PROPERTIES, deadline, request=self.request)
        parent_properties(manager, self.name, active=False, invocation=self.invocation)
        observed = self.original.observe_terminal(record=lambda raw: self.record("after_stop", raw))
        require(observed["state"] == "removed_original_kernel_object",
            "stopped original parent kernel object was not removed")
        remaining(deadline)
        return {"manager": manager, "kernel": observed,
            "manager_representation": "synthesized_inactive" if manager["InvocationID"] == ""
                else "inactive_original_invocation"}

    def cleanup(self, origin, deadline):
        require(self.removal is None and len(self.zero_reads) == 2,
            "cleanup requires both original terminal zero observations exactly once")
        self.zero("before_cleanup", deadline)
        props = show(self.request["unit"] + ".service", UNIT_PROPERTIES, deadline, request=self.request)
        expected = {"LoadState": "loaded", "ActiveState": "active", "SubState": "exited",
            "Result": "success", "MainPID": "0", "ExecMainPID": str(origin["supervisor_pid"]),
            "InvocationID": origin["invocation_id"], "RemainAfterExit": "yes",
            "Restart": "no", "KillMode": "control-group", "ProtectControlGroups": "yes",
            "NoNewPrivileges": "yes", "Delegate": "no",
            "Description": "Hepta Runtime job " + self.request["job_id"] + " " + self.request["launch_nonce"]}
        require(all(props[k] == v for k, v in expected.items())
            and props["ControlGroup"] in ("", origin["cgroup_path"]),
            "cleanup does not own the original completed service")
        control("stop", self.request["unit"] + ".service", deadline, request=self.request)
        control("stop", self.name, deadline, request=self.request)
        self.removal = self.verify_removed(deadline)
        return {"schema": "hepta.hia.worker-owned-parent-cleanup.v1", "manager_scope": self.request["manager_scope"],
            "parent_unit": self.name, "parent_invocation": self.invocation,
            "unit_invocation": origin["invocation_id"], "initial": self.original.initial,
            "terminal_zero": self.zero_reads[:2], "before_cleanup_zero": self.zero_reads[2],
            "removed": self.removal, "cleanup_complete": True, "cleanup_errors": []}

    def close(self):
        if self.original is not None:
            old, self.original = self.original, None
            old.close()

OBSERVATION_SHA256 = {
    "status": "76e8798cecf81f8dec4f5cc7258fb995e74844e2f6de62dc59172b36cdb79247",
    "read": "d53014a5f8a9578ee519d0ff3e2b541d6ce60bd9fe6b3d2bc096f849ea5c6ace",
    "cancel": "2adbc14814abad39bfc2fbc9da14cef081c5a2af3a30719233e3abe3a21efc27",
}


def replace_once(source, original, replacement):
    require(source.count(original) == 1, "canonical helper expansion anchor changed")
    return source.replace(original, replacement, 1)


def launch_source(source):
    """Expand one fixed original helper; default and historical bytes stay intact."""
    require(type(source) is str and sha(source.encode()) == START_SHA256,
        "canonical first-launch source identity differs")
    source = replace_once(source, 'req = json.load(sys.stdin)\n',
        'req = json.load(sys.stdin)\n'
        'if req.get("manager_scope") not in _hia_system_manager.PROFILE_SCOPES.values():\n'
        '    raise SystemExit("explicit original system-manager scope missing")\n')
    source = replace_once(source, 'if existing is not None:\n',
        'if existing is not None:\n'
        '    _hia_system_manager.validate_observation(req, existing)\n')
    source = replace_once(source, '    req["launch_nonce"] = os.urandom(16).hex()\n',
        '    req["launch_nonce"] = os.urandom(16).hex()\n'
        '    _hia_system_manager.freeze_request(req,\n'
        '        time.monotonic() + req["hia_worker_terminal"]["timeout_seconds"])\n')
    source = replace_once(source,
        '        time.monotonic() + req["hia_worker_terminal"]["timeout_seconds"])\nrunner =',
        '        req["system_manager_owner"]["launch_deadline_monotonic_ns"] / 1e9)\nrunner =')
    start = source.find('uid = os.getuid()\nenv = os.environ.copy()\nenv.setdefault("XDG_RUNTIME_DIR"')
    require(start >= 0, "canonical manager launch boundary missing")
    end = source.find('if result.returncode == 0:\n', start)
    require(end > start and source[start:end].count('"systemd-run", "--user"') == 1,
        "canonical manager command boundary differs")
    source = source[:start] + (
        'result = _hia_system_manager.launch(req, runner_argument, binding, sys.executable)\n') + source[end:]
    source = replace_once(source,
        'launch = {"backend": "systemd", "unit": req["unit"], "launcher_pid": None}',
        'launch = {"backend": _hia_system_manager.BACKEND, "unit": req["unit"], '
        '"launcher_pid": None, "manager_scope": req["manager_scope"]}')
    # All selected-Worker refusal, fsync, Popen/FD, reap and terminal behavior
    # comes from the same canonical helper. No new fallback is constructed.
    return source


def status_result(request):
    deadline = time.monotonic() + 3
    validate_request(request, deadline)
    props = STATUS_PROPERTIES
    values = show(request["unit"] + ".service", props, deadline, request=request)
    return subprocess.CompletedProcess([], 0,
        "".join(key + "=" + values[key] + "\n" for key in props), "")


def observation_source(source, kind):
    require(kind in OBSERVATION_SHA256 and type(source) is str
        and sha(source.encode()) == OBSERVATION_SHA256[kind],
        "canonical original observation source differs")
    if kind == "status":
        start = source.find('        uid = os.getuid()\n')
        end = source.find('        props = {}\n', start)
        require(start >= 0 and end > start and source[start:end].count('"--user"') == 1,
            "canonical status manager boundary differs")
        source = source[:start] + '        p = _hia_system_manager.status_result(request)\n' + source[end:]
    if kind in ("status", "cancel"):
        old = 'launch.get("backend") == "systemd"'
        expected = 1 if kind == "status" else 2
        require(source.count(old) == expected, "canonical systemd owner checks differ")
        source = source.replace(old, 'launch.get("backend") == _hia_system_manager.BACKEND')
    return source

