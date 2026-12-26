#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Separate Mac Runtime binary/configuration/catalog upgrade protocol.

Source candidate. No production admission is generated here. A prepared bundle
does not authorize an effect. Unknown original effects cannot be replayed.
The configuration-transition helper is not imported; its mutex and owner fence
are joined through fixed paths derived from the same live configuration.
"""
import argparse
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import time
import types

PINS = {
    "mac_private_config_observer": "880796bbe566b94201af9347614ce3370ee39d599bdf1ddf70944880276e5414",
    "mcp_tool_contract": "b94224b8f5d0b922a534a98d9234c6ba5ba7cc030b01a284813f468f512fa560",
    "mac_default_hia_policy": "fef65eea9363d78adbf959e1ee0382639399fd6d5eaf3b524ff0968122a5c03c",
    "mac_default_hia_source_observer": "6bbabbfd2f1fd8bb5ee5734dcda6e3996105192726a556703d3faa62f85cb738",
    "mac_default_hia_probe": "d92a15894836a1e6cc9aa9741869b3f3ba451dc4ce55eb9dbc8e7b5dd065c168",
    "mac_runtime_upgrade_policy": "84d12ecb4e687f204739dadf33ed501d630b2ede6eb54fbe0d74eeded73f17ce",
}
HERE = Path(__file__).resolve().parent
SCHEMA = "hepta.mac.runtime-upgrade.plan.v1"
OPERATION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}")
ACTIONS = ("f_stop", "f_config", "f_pointer", "f_plist", "f_start",
           "r_stop", "r_plist", "r_pointer", "r_config", "r_start")
MAX_EVENTS = 32  # Two fixed slots/action, claim, direction, release; no polling events.

def require(value, message):
    if not value:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()

def module(name, injected=None):
    path = HERE / (name + ".py")
    require(path.resolve(strict=True) == path, "helper source path is aliased")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.geteuid() and not (info.st_mode & 0o022),
                "helper source must be trusted and single-link")
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024 and sha(raw) == PINS[name], "helper source pin differs")
    result = types.ModuleType(name)
    result.__file__ = str(path)
    result.__dict__.update(injected or {})
    exec(compile(raw, str(path), "exec"), result.__dict__)
    return result

P = module("mac_private_config_observer")
C = module("mcp_tool_contract")
D = module("mac_default_hia_policy", {"P": P, "C": C})
DEFAULT_SOURCE_OBSERVER = module("mac_default_hia_source_observer")
DEFAULT_PROBE = module("mac_default_hia_probe")
Q = module("mac_runtime_upgrade_policy", {"P": P, "C": C, "D": D})
D.Q = Q

def identity():
    return {"mac_runtime_upgrade.py": P.snapshot(HERE / "mac_runtime_upgrade.py", 1024 * 1024)[1]["sha256"],
            **{name + ".py": digest for name, digest in PINS.items()}}

def stable(meta):
    # rename updates ctime. inode, contents, size, mtime, owner/mode/link count bind it.
    return {key: meta[key] for key in
            ("device", "inode", "bytes", "mtime_ns", "uid", "mode", "links", "sha256")}

@contextlib.contextmanager
def parent(path):
    """No symlink ancestors; every directory must be root/own and not other-writable."""
    path = P.absolute(path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:-1]:
            following = os.open(part, flags, dir_fd=fd)
            info = os.fstat(following)
            require(info.st_uid in (0, os.geteuid()) and not (info.st_mode & 0o022),
                    "deployment ancestor is writable by another principal")
            os.close(fd)
            fd = following
        yield fd, path.name
    finally:
        os.close(fd)

def guard(path, kind="file", retain=False):
    with parent(path):
        pass
    if kind == "file":
        raw, metadata = P.snapshot(path, 512 * 1024 * 1024, retain_bytes=retain)
        return raw, stable(metadata)
    require(kind == "pointer", "unsupported resource kind")
    with parent(path) as (fd, name):
        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
        require(stat.S_ISLNK(before.st_mode) and before.st_uid == os.geteuid()
                and before.st_nlink == 1, "owned single-link release pointer required")
        target = os.readlink(name, dir_fd=fd)
        require(target and not any(c in target for c in "\0\n\r"), "invalid release pointer")
        after = os.stat(name, dir_fd=fd, follow_symlinks=False)
        require(P.metadata(before) == P.metadata(after), "release pointer changed")
        metadata = P.metadata(after)
        metadata["sha256"] = sha(os.fsencode(target))
        metadata["target"] = target
        return target, {**stable(metadata), "target": target}

def existing(path, kind="file"):
    try:
        return guard(path, kind)[1]
    except FileNotFoundError:
        return None

def publish(directory, name, raw=None, target=None, mode=0o600):
    directory = P.absolute(directory)
    P.private_directory(directory)
    path = directory / name
    require(path.parent == directory and "/" not in name, "invalid private artifact name")
    with parent(path) as (fd, leaf):
        if target is not None:
            os.symlink(target, leaf, dir_fd=fd)
        else:
            item = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                           os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=fd)
            with os.fdopen(item, "wb") as stream:
                os.fchmod(stream.fileno(), mode)
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        os.fsync(fd)
    return guard(path, "pointer" if target is not None else "file")[1]

class Lease:
    def __init__(self, path):
        self.path, self.fd = path, None

    def __enter__(self):
        with parent(self.path) as (fd, name):
            self.fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                              0o600, dir_fd=fd)
            try:
                info = os.fstat(self.fd)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                        and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                        "deployment lease is not private")
                require(P.metadata(info) == P.metadata(os.stat(name, dir_fd=fd, follow_symlinks=False)),
                        "deployment lease path changed")
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BaseException:
                os.close(self.fd)
                self.fd = None
                raise
        return self

    def check(self):
        with parent(self.path) as (fd, name):
            require(P.metadata(os.fstat(self.fd)) ==
                    P.metadata(os.stat(name, dir_fd=fd, follow_symlinks=False)),
                    "deployment lease was rebound")

    def __exit__(self, *unused):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

class DeploymentLease:
    """Join both deployment mutexes and preserve the other protocol's owner."""

    def __init__(self, plan):
        config = P.absolute(plan["resources"]["config"]["path"])
        self.paths = (str(config.with_name(".hepta-mac-hia-deployment.lock")),
                      str(config) + ".runtime-upgrade.lock")
        Q.same(plan["lease_path"], self.paths[1], "shared deployment lease")
        Q.same(plan["owner_path"], str(config) + ".runtime-upgrade.active.json",
               "runtime upgrade owner path")
        self.other_owner = str(config.with_name(".hepta-mac-hia-active.json"))
        self.stack, self.leases = None, []

    def __enter__(self):
        if self.stack is not None:
            raise ValueError("deployment lease context is already entered")
        self.stack = contextlib.ExitStack()
        try:
            # Both protocols use this order, including the retained legacy mutex.
            for path in self.paths:
                lease = Lease(path)
                # Register cleanup even if a legacy pre-enter parent check fails.
                self.stack.push(lease)
                self.leases.append(lease.__enter__())
            self.check()
            return self
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    def check(self):
        if self.stack is None or len(self.leases) != 2:
            raise ValueError("both deployment leases must be held")
        for lease in self.leases:
            lease.check()
        with parent(self.other_owner) as (fd, name):
            try:
                os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            raise ValueError("other deployment protocol has an unresolved active owner")

    def __exit__(self, *exception):
        stack, self.stack = self.stack, None
        self.leases = []
        if stack is not None:
            return stack.__exit__(*exception)


class Journal:
    def __init__(self, bundle):
        self.bundle = Path(bundle)
        self.rows = []
        self.reload()

    def reload(self):
        P.private_directory(self.bundle)
        paths = sorted(self.bundle.glob("event-*.json"))
        require(len(paths) <= MAX_EVENTS, "journal exceeds its finite event budget")
        previous, unique = "0" * 64, set()
        self.rows = []
        allowed = {"claim.intent", "claim.done", "rollback.selected", "release.intent", "release.done"}
        allowed |= {action + "." + suffix for action in ACTIONS for suffix in ("intent", "done")}
        for index, path in enumerate(paths):
            require(path.name == f"event-{index:02d}.json", "partial or noncontiguous journal")
            raw, _ = P.snapshot(path, 256 * 1024, private=True)
            row = P.decode(raw)
            require(set(row) == {"sequence", "previous", "name", "data"}
                    and type(row["sequence"]) is int and row["sequence"] == index
                    and row["previous"] == previous
                    and row["name"] in allowed and row["name"] not in unique,
                    "corrupt or duplicate journal event")
            unique.add(row["name"])
            if row["name"].endswith(".done"):
                require(row["name"][:-5] + ".intent" in unique,
                        "effect receipt lacks its original intent")
            previous = sha(raw)
            self.rows.append(row)
        self.previous = previous

    def get(self, name):
        return next((r["data"] for r in self.rows if r["name"] == name), None)

    def add(self, name, data):
        require(self.get(name) is None and len(self.rows) < MAX_EVENTS, "journal slot unavailable")
        # Fixed event universe is 25 entries, leaving seven reserved failure margins.
        row = {"sequence": len(self.rows), "previous": self.previous, "name": name, "data": data}
        publish(self.bundle, f"event-{len(self.rows):02d}.json", encode(row))
        self.reload()
        return data

def run_fixed(argv, timeout=30):
    """Bound output during reads, retain original status; stop only this command group."""
    require(1 < timeout <= 30, "OS command deadline differs")
    deadline = time.monotonic() + timeout
    read_deadline = deadline - 1
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, close_fds=True, start_new_session=True,
        env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})
    selector = selectors.DefaultSelector()
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    problem = None
    try:
        for pipe, name in ((process.stdout, "stdout"), (process.stderr, "stderr")):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
        while selector.get_map():
            remaining = read_deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("fixed OS command deadline exhausted")
            for key, _ in selector.select(remaining):
                raw = os.read(key.fileobj.fileno(), 65536)
                if not raw:
                    selector.unregister(key.fileobj)
                    continue
                require(len(buffers[key.data]) + len(raw) <= 65536, "OS command output exceeds bound")
                buffers[key.data].extend(raw)
        process.wait(timeout=max(0, read_deadline - time.monotonic()))
    except BaseException as error:
        problem = type(error).__name__ + ": " + str(error)
    finally:
        selector.close()
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            try:
                process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                problem = "original OS command retirement remains unconfirmed"
        process.stdout.close()
        process.stderr.close()
    return {"argv": argv, "pid": process.pid, "returncode": process.returncode,
            "error": problem, "retired": process.returncode is not None,
            **{name: bytes(raw).decode("utf-8", "strict") for name, raw in buffers.items()}}

class MacGUI:
    """Actual GUI domain, microsecond process birth and measured loaded image."""
    def __init__(self, label, plist):
        require(sys.platform == "darwin" and os.getuid() == os.geteuid() != 0,
                "existing non-root Mac login required")
        require(LABEL.fullmatch(label), "invalid exact LaunchAgent label")
        self.label, self.plist = label, str(P.absolute(plist))
        self.domain = "gui/" + str(os.getuid())
        self.target = self.domain + "/" + label
        self.native = P.DarwinProcess()

    def observe(self):
        result = run_fixed(["/bin/launchctl", "print", self.target], timeout=10)
        require(result["retired"] and result["error"] is None, "service observation is unknown")
        if result["returncode"]:
            require(result["returncode"] == 113 and
                    "Could not find service" in result["stderr"] and
                    self.label in result["stderr"], "service absence is not established")
            return {"target": self.target, "state": "absent"}
        fields = {}
        for line in result["stdout"].splitlines():
            if line.startswith("\t") and not line.startswith("\t\t") and " = " in line:
                key, value = line.strip().split(" = ", 1)
                if key in ("path", "program", "pid", "state"):
                    require(key not in fields, "ambiguous launchd observation")
                    fields[key] = value
        require(fields.get("path") == self.plist, "service selects another LaunchAgent")
        raw, _ = P.snapshot(self.plist, 1024 * 1024, private=True)
        plist = plistlib.loads(raw)
        argv = plist.get("ProgramArguments")
        require(plist.get("Label") == self.label and type(argv) is list
                and argv and fields.get("program") == argv[0], "loaded service selection differs")
        if fields.get("state") != "running":
            require(fields.get("state") in {"not running", "waiting"} and "pid" not in fields,
                    "registered service state is unknown")
            return {"target": self.target, "state": "registered_inactive",
                    "registration": {"path": self.plist, "program": argv[0],
                                     "launchd_state": fields["state"]}}
        require(fields.get("pid", "").isdecimal(), "running service PID is unavailable")
        pid = int(fields["pid"])
        before = self.native.process(pid)
        actual = run_fixed(["/bin/ps", "-p", str(pid), "-o", "args="], timeout=10)
        require(actual["retired"] and actual["returncode"] == 0 and actual["error"] is None,
                "actual process arguments unavailable")
        Q.same(shlex.split(actual["stdout"]), argv, "actual LaunchAgent arguments")
        _, image = P.snapshot(before["loaded_path"], 512 * 1024 * 1024,
                              executable=True, retain_bytes=False)
        rows = P.parse_lsof(self.native.files(pid, [before["loaded_path"]]), pid)
        require(sum(row["fd"] == "txt" and row["path"] == before["loaded_path"]
                    and row["device"] == image["device"] and row["inode"] == image["inode"]
                    for row in rows) == 1, "loaded image inode differs")
        Q.same(self.native.process(pid), before, "observed process birth")
        return {"target": self.target, "state": "running", "process": before,
                "loaded_image": {"path": before["loaded_path"], **stable(image)}}

    def original_gone(self, service):
        original = service["process"]
        info = P.BsdInfo()
        ctypes.set_errno(0)
        size = self.native.lib.proc_pidinfo(original["pid"], 3, 0,
                                            ctypes.byref(info), ctypes.sizeof(info))
        if size == 0:
            require(ctypes.get_errno() == errno.ESRCH, "original process absence is unknown")
            return True
        require(size == ctypes.sizeof(info), "original process birth is unavailable")
        current = {"kind": "darwin_proc_bsdinfo", "seconds": info.start_seconds,
                   "microseconds": info.start_microseconds}
        return Q.canonical(current) != Q.canonical(original["start_identity"])

    def dispatch(self, action):
        if action.endswith("_stop"):
            return run_fixed(["/bin/launchctl", "bootout", self.target])
        if action.endswith("_start"):
            return run_fixed(["/bin/launchctl", "bootstrap", self.domain, self.plist])
        raise ValueError("unsupported fixed service action")

def plist_delta(before, after, label, pointer, config):
    old, new = plistlib.loads(before), plistlib.loads(after)
    a, b = old.pop("ProgramArguments"), new.pop("ProgramArguments")
    Q.same(old, new, "non-argument LaunchAgent properties")
    require(old.get("Label") == label and type(a) is list and type(b) is list
            and a and a[0] == str(Path(pointer) / "hepta-runtime")
            and a.count("--runtime-config") == 1 and "mcp" in a,
            "explicit existing Runtime LaunchAgent required")
    index = a.index("--runtime-config")
    require(index + 1 < len(a) and a[index + 1] == config, "LaunchAgent config path differs")
    expected = a if "--runtime-private-config-receipt" in a else [*a, "--runtime-private-config-receipt"]
    Q.same(b, expected, "candidate LaunchAgent arguments")
    require(b.count("--runtime-private-config-receipt") == 1, "private loaded-config receipt required")

def prepare(request, bundle, backend=None, qualifier=None):
    require(request.get("schema") == "hepta.mac.runtime-upgrade.request.v1"
            and type(request.get("operation_id")) is str and OPERATION.fullmatch(request["operation_id"]),
            "explicit new-protocol request required")
    bundle = P.absolute(bundle)
    label, paths = request["label"], request["live_paths"]
    require(LABEL.fullmatch(label) and set(paths) == {"config", "pointer", "plist"},
            "exact three-resource transition required")
    for path in paths.values():
        P.absolute(path)
    require(len(set(paths.values())) == 3, "deployment resources alias")
    raw_config, before_config = guard(paths["config"], retain=True)
    raw_plist, before_plist = guard(paths["plist"], retain=True)
    old_target, before_pointer = guard(paths["pointer"], "pointer")
    require(before_config["mode"] == before_plist["mode"] == 0o600, "private live inputs required")
    next_config, _ = Q.reference(request["candidate_config"])
    next_plist, _ = Q.reference(request["candidate_plist"])
    old_image_raw, old_image = Q.reference(request["baseline_binary"], 512 * 1024 * 1024)
    next_image_raw, next_image = Q.reference(request["candidate_binary"], 512 * 1024 * 1024)
    del old_image_raw, next_image_raw
    for image in (old_image, next_image):
        require(image["mode"] & 0o100 and Path(image["path"]).resolve(strict=True) == Path(image["path"]),
                "canonical qualified executable required")
    require(Path(paths["pointer"]).resolve(strict=True) == Path(old_image["path"]).parent,
            "current pointer does not select the measured baseline release")
    require(Path(old_image["path"]).name == Path(next_image["path"]).name == "hepta-runtime",
            "fixed Runtime executable name required")
    require(old_image["path"] != next_image["path"] and old_image["sha256"] != next_image["sha256"],
            "binary upgrade requires a distinct immutable release")
    plist_delta(raw_plist, next_plist, label, paths["pointer"], paths["config"])
    qualification = (qualifier or Q.qualify)(request, raw_config, next_config, next_image)
    backend = backend or MacGUI(label, paths["plist"])
    service = backend.observe()
    require(service.get("state") == "running", "exact baseline service required")
    Q.same(service["loaded_image"], {"path": old_image["path"], **stable(old_image)},
           "baseline loaded image")
    for path, kind, expected in ((paths["config"], "file", before_config),
        (paths["plist"], "file", before_plist), (paths["pointer"], "pointer", before_pointer)):
        Q.same(guard(path, kind)[1], expected, "baseline input after qualification")
    Q.same(backend.observe(), service, "baseline process after qualification")
    with parent(bundle) as (fd, leaf):
        os.mkdir(leaf, 0o700, dir_fd=fd)
        os.fsync(fd)
    bundle_meta = P.private_directory(bundle)
    require(all(item["device"] == bundle_meta["device"]
                for item in (before_config, before_pointer, before_plist)),
            "all stages and live resources must share one filesystem")
    resources = {}
    for key, kind, before, raw_before, raw_after in (
        ("config", "file", before_config, raw_config, next_config),
        ("pointer", "pointer", before_pointer, old_target, str(Path(next_image["path"]).parent)),
        ("plist", "file", before_plist, raw_plist, next_plist),
    ):
        stages = {}
        for side, raw in (("before", raw_before), ("after", raw_after)):
            name = "stage-" + key + "-" + side
            stages[side] = publish(bundle, name, target=raw) if kind == "pointer" else publish(bundle, name, raw)
        resources[key] = {"path": paths[key], "kind": kind, "before": before,
                          "after": stages["after"], "stages": stages}
    config = P.decode(raw_config)
    plan = {"schema": SCHEMA, "operation_id": request["operation_id"], "label": label,
            "bundle": str(bundle), "bundle_device": bundle_meta["device"],
            "bundle_inode": bundle_meta["inode"], "helper_identity": identity(),
            "lease_path": paths["config"] + ".runtime-upgrade.lock",
            "owner_path": paths["config"] + ".runtime-upgrade.active.json",
            "controller_state": config["state_dir"], "resources": resources,
            "baseline_service": service, "images": {"before": old_image, "after": next_image},
            "qualification": qualification, "production_changed": False}
    publish(bundle, "plan.json", encode(plan))
    return {"bundle": str(bundle), "plan_sha256": sha(encode(plan)),
            "status": "prepared_only", "production_changed": False}

def load(bundle, expected):
    bundle = P.absolute(bundle)
    raw, _ = P.snapshot(bundle / "plan.json", 16 * 1024 * 1024, private=True)
    require(sha(raw) == expected, "whole plan digest differs")
    plan = P.decode(raw)
    require(plan.get("schema") == SCHEMA and plan.get("bundle") == str(bundle),
            "unsupported or moved operation bundle")
    Q.same(plan.get("helper_identity"), identity(), "operation helper identity")
    current = P.private_directory(bundle)
    require((current["device"], current["inode"]) == (plan["bundle_device"], plan["bundle_inode"]),
            "operation bundle inode differs")
    return plan

def invariants(plan):
    for image in plan["images"].values():
        _, current = P.snapshot(image["path"], 512 * 1024 * 1024, executable=True, retain_bytes=False)
        Q.same(stable(current), stable(image), "qualified immutable Runtime image")
    for retained in plan["qualification"]["retained_inputs"].values():
        Q.reference({"path": retained["path"], "sha256": retained["sha256"]}, 64 * 1024 * 1024)

def owner_raw(plan, expected):
    return encode({"schema": "hepta.mac.runtime-upgrade.owner.v1", "operation_id": plan["operation_id"],
                   "plan_sha256": expected, "bundle": plan["bundle"],
                   "helper_identity": plan["helper_identity"]})

def owner_check(plan, expected):
    raw, metadata = P.snapshot(plan["owner_path"], 65536, private=True)
    require(raw == owner_raw(plan, expected), "another operation owns the deployment lane")
    acknowledged = Journal(plan["bundle"]).get("claim.done")
    if acknowledged is not None:
        Q.same(stable(metadata), acknowledged["owner"], "original acknowledged owner inode")

def claim(plan, expected, journal):
    raw = owner_raw(plan, expected)
    current = existing(plan["owner_path"])
    if current is not None:
        owner_check(plan, expected)
        require(journal.get("claim.intent") is not None, "unowned active-operation record")
    elif journal.get("claim.intent") is not None:
        raise ValueError("original owner creation is uncertain; no automatic reclaim")
    else:
        journal.add("claim.intent", {"owner_sha256": sha(raw)})
        path = Path(plan["owner_path"])
        with parent(path) as (fd, name):
            item = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                           os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
            with os.fdopen(item, "wb") as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            os.fsync(fd)
    if journal.get("claim.done") is None:
        owner_check(plan, expected)
        journal.add("claim.done", {"owner": guard(plan["owner_path"])[1]})

def pending(journal):
    return next((a for a in ACTIONS if journal.get(a + ".intent") is not None
                 and journal.get(a + ".done") is None), None)

def completed(journal, action):
    return journal.get(action + ".done") is not None

def expected_resources(plan, journal):
    result = {key: resource["before"] for key, resource in plan["resources"].items()}
    for direction, side in (("f", "after"), ("r", "before")):
        for key, resource in plan["resources"].items():
            record = journal.get(direction + "_" + key + ".done")
            if record is not None and not record.get("skipped"):
                result[key] = resource["stages"][side]
    return result

def check_resources(plan, journal):
    for key, expected in expected_resources(plan, journal).items():
        resource = plan["resources"][key]
        Q.same(guard(resource["path"], resource["kind"])[1], expected, "owned resource " + key)

def next_action(journal, direction):
    prefix = "f" if direction == "forward" else "r"
    return next((action for action in ACTIONS if action.startswith(prefix + "_")
                 and not completed(journal, action)), None)

def phase_service(plan, journal, backend, action):
    current = backend.observe()
    if action == "f_stop":
        Q.same(current, plan["baseline_service"], "predecessor service")
    elif action == "r_stop" and completed(journal, "f_start"):
        predecessor = journal.get("f_start.done")["service"]
        if current.get("state") in {"absent", "registered_inactive"}:
            require(backend.original_gone(predecessor),
                    "inactive candidate predecessor retirement is unknown")
            if current["state"] == "registered_inactive":
                registration = current.get("registration", {})
                require(registration.get("path") == plan["resources"]["plist"]["path"]
                        and registration.get("program") ==
                        str(Path(plan["resources"]["pointer"]["path"]) / "hepta-runtime"),
                        "inactive registration differs from this candidate")
        else:
            Q.same(current, predecessor, "candidate predecessor")
    else:
        require(current.get("state") == "absent", "service must be physically absent before replacement/start")
        require(backend.original_gone(plan["baseline_service"]), "original predecessor still exists")
        candidate = journal.get("f_start.done")
        if candidate is not None and action.startswith("r_"):
            require(backend.original_gone(candidate["service"]), "candidate predecessor still exists")
    return current

def rename_stage(plan, resource, side, before):
    stage = Path(plan["bundle"]) / ("stage-" + resource + "-" + side)
    row = plan["resources"][resource]
    Q.same(guard(stage, row["kind"])[1], row["stages"][side], "original staged inode")
    Q.same(guard(row["path"], row["kind"])[1], before, "immediate live file guard")
    with parent(stage) as (source, name), parent(row["path"]) as (destination, target):
        os.rename(name, target, src_dir_fd=source, dst_dir_fd=destination)
        os.fsync(destination)
        os.fsync(source)

def observe_pending(plan, journal, backend):
    action = pending(journal)
    if action is None:
        return {"status": "no_pending_effect", "production_changed": bool(journal.rows)}
    intent = journal.get(action + ".intent")
    if action.endswith(("_stop", "_start")):
        current = backend.observe()
        if action.endswith("_stop"):
            if current.get("state") == "absent" and backend.original_gone(intent["predecessor"]):
                journal.add(action + ".done", {"observed": True, "service": current})
                return {"status": "original_effect_observed", "action": action}
        elif current.get("state") == "running":
            side = "after" if action.startswith("f_") else "before"
            image = plan["images"][side]
            Q.same(current["loaded_image"], {"path": image["path"], **stable(image)}, "started image")
            require(current["process"] != plan["baseline_service"]["process"],
                    "start observation is still the original predecessor")
            previous = journal.get("f_start.done")
            if action == "r_start" and previous is not None:
                require(current["process"] != previous["service"]["process"],
                        "rollback is still the candidate predecessor")
            check_resources(plan, journal)
            journal.add(action + ".done", {"observed": True, "service": current})
            return {"status": "original_effect_observed", "action": action}
    else:
        resource = plan["resources"][action[2:]]
        actual = guard(resource["path"], resource["kind"])[1]
        if Q.canonical(actual) == Q.canonical(intent["after"]):
            require(existing(intent["stage"], resource["kind"]) is None,
                    "staged name still exists after purported rename")
            require(backend.observe().get("state") == "absent",
                    "unexpected service appeared during the file transition")
            journal.add(action + ".done", {"observed": True, "resource": actual})
            return {"status": "original_effect_observed", "action": action}
    return {"status": "original_effect_unknown", "action": action, "retry_authorized": False}

def step(bundle, expected, admission_ref, direction, backend=None):
    plan = load(bundle, expected)
    require(direction in ("forward", "rollback"), "invalid operation direction")
    backend = backend or MacGUI(plan["label"], plan["resources"]["plist"]["path"])
    with DeploymentLease(plan) as lease:
        journal = Journal(bundle)
        require(journal.get("release.intent") is None, "operation has entered final release")
        admitted, admitted_meta = Q.admit(admission_ref, plan, expected, int(time.time()), direction)
        invariants(plan)
        if journal.get("claim.done") is None:
            require(not journal.rows or len(journal.rows) == 1, "claim recovery after effects refused")
            check_resources(plan, journal)
            Q.same(backend.observe(), plan["baseline_service"], "claim baseline service")
            claim(plan, expected, journal)
        owner_check(plan, expected)
        if pending(journal):
            return {"status": "observation_required", "action": pending(journal), "retry_authorized": False}
        if direction == "forward":
            require(journal.get("rollback.selected") is None, "rollback selection is irreversible")
        elif journal.get("rollback.selected") is None:
            require(completed(journal, "f_stop"), "rollback requires original stop to be established")
            check_resources(plan, journal)
            journal.add("rollback.selected", {"admission_sha256": admitted_meta["sha256"]})
        action = next_action(journal, direction)
        if action is None:
            return {"status": "completion_evidence_required", "direction": direction}
        check_resources(plan, journal)
        current = phase_service(plan, journal, backend, action)
        skipped = (action == "r_stop" and current.get("state") == "absent") or (
            action.startswith("r_") and action[2:] in plan["resources"]
            and not completed(journal, "f_" + action[2:]))
        if skipped:
            journal.add(action + ".intent", {"skipped": True, "reason": "owned resource unchanged or candidate absence and retirement confirmed"})
            journal.add(action + ".done", {"skipped": True})
            return {"status": "unchanged_resource_observed", "action": action}
        intent = {"admission_sha256": admitted_meta["sha256"]}
        if action.endswith("_stop"):
            intent["predecessor"] = (journal.get("f_start.done")["service"]
                                     if action == "r_stop" else current)
            intent["service_before_dispatch"] = current
        if action[2:] in plan["resources"]:
            key, side = action[2:], "after" if direction == "forward" else "before"
            intent.update({"before": expected_resources(plan, journal)[key],
                           "after": plan["resources"][key]["stages"][side],
                           "stage": str(Path(bundle) / ("stage-" + key + "-" + side))})
        Q.window(admitted, int(time.time()))
        lease.check()
        owner_check(plan, expected)
        journal.add(action + ".intent", intent)
        # Revalidate after durable intent; any refusal retains that original intent.
        check_resources(plan, journal)
        phase_service(plan, journal, backend, action)
        lease.check()
        owner_check(plan, expected)
        Q.window(admitted, int(time.time()))
        if action[2:] in plan["resources"]:
            rename_stage(plan, action[2:], "after" if direction == "forward" else "before", intent["before"])
        else:
            receipt = backend.dispatch(action)
            publish(Path(bundle), "command-" + action + ".json", encode(receipt))
            # A successful OS return is not process/configuration readiness.
        return observe_pending(plan, journal, backend)

def observe(bundle, expected, backend=None):
    plan = load(bundle, expected)
    backend = backend or MacGUI(plan["label"], plan["resources"]["plist"]["path"])
    with DeploymentLease(plan) as lease:
        journal = Journal(bundle)
        if journal.get("release.done") is not None:
            return {"status": "completed", "receipt": journal.get("release.done")}
        if journal.get("release.intent") is not None:
            require(existing(plan["owner_path"]) is None, "owner release has not been established")
            release = journal.get("release.intent")
            service = backend.observe()
            Q.same(service, release["service"], "service after uncertain owner release")
            check_resources(plan, journal)
            journal.add("release.done", release)
            return {"status": "completed", "reconciled_original_release": True}
        owner_check(plan, expected)
        invariants(plan)
        lease.check()
        return observe_pending(plan, journal, backend)

def finish(bundle, expected, completion_ref, backend=None):
    plan = load(bundle, expected)
    backend = backend or MacGUI(plan["label"], plan["resources"]["plist"]["path"])
    with DeploymentLease(plan) as lease:
        journal = Journal(bundle)
        require(pending(journal) is None and journal.get("release.intent") is None,
                "uncertain effect/release requires observation")
        direction = "rollback" if journal.get("rollback.selected") is not None else "forward"
        action = "r_start" if direction == "rollback" else "f_start"
        require(completed(journal, action), "final original start is not established")
        invariants(plan)
        owner_check(plan, expected)
        check_resources(plan, journal)
        service = backend.observe()
        Q.same(service, journal.get(action + ".done")["service"], "final process")
        completion = Q.complete(completion_ref, plan, expected, direction, service)
        release = {"direction": direction, "completion_sha256": completion["sha256"],
                   "service": service, "plan_sha256": expected}
        journal.add("release.intent", release)
        check_resources(plan, journal)
        Q.same(backend.observe(), service, "final service at owner release")
        lease.check()
        owner_check(plan, expected)
        with parent(plan["owner_path"]) as (fd, name):
            expected_owner = journal.get("claim.done")["owner"]
            metadata = P.metadata(os.stat(name, dir_fd=fd, follow_symlinks=False))
            Q.same({key: metadata[key] for key in expected_owner if key != "sha256"},
                   {key: val for key, val in expected_owner.items() if key != "sha256"},
                   "original owner inode immediately before release")
            os.unlink(name, dir_fd=fd)
            os.fsync(fd)
        journal.add("release.done", release)
        return {"status": "completed", "direction": direction, "plan_sha256": expected}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("helper-identity")
    prepare_parser = sub.add_parser("prepare")
    prepare_parser.add_argument("--request", required=True)
    prepare_parser.add_argument("--request-sha256", required=True)
    prepare_parser.add_argument("--bundle", required=True)
    for command in ("step", "observe", "finish"):
        p = sub.add_parser(command)
        p.add_argument("--bundle", required=True)
        p.add_argument("--plan-sha256", required=True)
        if command == "step":
            p.add_argument("--direction", choices=("forward", "rollback"), required=True)
            p.add_argument("--admission", required=True)
            p.add_argument("--admission-sha256", required=True)
        elif command == "finish":
            p.add_argument("--completion", required=True)
            p.add_argument("--completion-sha256", required=True)
    args = parser.parse_args(argv)
    if args.command == "helper-identity":
        result = identity()
    elif args.command == "prepare":
        request, _ = Q.value({"path": args.request, "sha256": args.request_sha256})
        result = prepare(request, args.bundle)
    elif args.command == "step":
        result = step(args.bundle, args.plan_sha256,
                      {"path": args.admission, "sha256": args.admission_sha256}, args.direction)
    elif args.command == "observe":
        result = observe(args.bundle, args.plan_sha256)
    else:
        result = finish(args.bundle, args.plan_sha256,
                        {"path": args.completion, "sha256": args.completion_sha256})
    print(json.dumps(result, sort_keys=True))
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "refused", "error": str(error)[:4096],
                          "automatic_retry": False, "original_evidence_retained": True}), file=sys.stderr)
        raise SystemExit(2)
