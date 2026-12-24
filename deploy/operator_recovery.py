# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe an independent recovery path around a user-controller upgrade.

The default requires the existing Desktop Commander user service. The explicit
OpenSSH profile observes the system daemon and authenticates a fresh controller
to peer to controller round trip through existing aliases. No configuration,
service, key, or host-trust record is changed by this module.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import time

DC_PROFILE = "desktop-commander-user-v1"
SSH_PROFILE = "system-openssh-roundtrip-v1"
DC_SERVICE = "desktop-commander-remote.service"
SSH_UNITS = ("ssh.service", "sshd.service")
SCHEMA = "hepta.operator.independent-recovery.v1"
_PROPERTIES = ("Id", "Names", "LoadState", "ActiveState", "SubState", "MainPID",
               "ControlGroup", "FragmentPath", "DropInPaths", "ExecStart", "User")
_SSH = ("/usr/bin/ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ForwardAgent=no", "-o", "ConnectTimeout=8", "-o", "ControlMaster=no",
        "-o", "ControlPath=none", "-o", "ControlPersist=no")


def _require(condition, message):
    if not condition:
        raise RuntimeError("independent recovery: " + message)


def add_recovery_arguments(parser):
    parser.add_argument("--recovery-profile", choices=(DC_PROFILE, SSH_PROFILE), default=DC_PROFILE)
    parser.add_argument("--recovery-system-unit", choices=SSH_UNITS)
    parser.add_argument("--recovery-peer-ssh-alias")
    parser.add_argument("--recovery-return-ssh-alias")


def _alias(value):
    _require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value)
             and not value.startswith("-"), "an existing simple SSH alias is required")
    return value


def _selection(args):
    profile = args.recovery_profile
    _require(profile in (DC_PROFILE, SSH_PROFILE), "unknown recovery profile")
    if profile == DC_PROFILE:
        _require(args.recovery_system_unit is None and args.recovery_peer_ssh_alias is None
                 and args.recovery_return_ssh_alias is None,
                 "OpenSSH options require the explicit OpenSSH profile")
        return {"profile": profile}
    _require(sys.platform == "linux", "the system OpenSSH profile requires Linux")
    _require(args.recovery_system_unit in SSH_UNITS, "an explicit system SSH unit is required")
    return {"profile": profile, "system_unit": args.recovery_system_unit,
            "peer_ssh_alias": _alias(args.recovery_peer_ssh_alias),
            "return_ssh_alias": _alias(args.recovery_return_ssh_alias)}


def _run(argv, timeout):
    """Bound time and output; own the complete local observation process group."""
    _require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
             "process ownership requires the default SIGCHLD disposition")
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, start_new_session=True, bufsize=0)
    captured = {"stdout": bytearray(), "stderr": bytearray()}
    deadline = time.monotonic() + timeout
    primary_error = None

    def cleanup_note(primary, operation, failure):
        detail = (operation, type(failure).__name__, str(failure))
        primary.recovery_cleanup_errors = (
            *getattr(primary, "recovery_cleanup_errors", ()), detail)
        add_note = getattr(primary, "add_note", None)
        if add_note is not None:
            add_note("independent recovery cleanup " + operation + ": "
                     + detail[1] + ": " + detail[2])

    try:
        with selectors.DefaultSelector() as selector:
            for name, stream in (("stdout", child.stdout), ("stderr", child.stderr)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                for key, _ in selector.select(min(remaining, .25)):
                    block = os.read(key.fileobj.fileno(), 4096)
                    if not block:
                        selector.unregister(key.fileobj)
                        continue
                    captured[key.data].extend(block)
                    _require(len(captured[key.data]) <= 65536,
                             "observation exceeds its 64 KiB stream limit")
        child.wait(timeout=max(.001, deadline - time.monotonic()))
    except BaseException as primary:
        primary_error = primary
        # Popen.wait records returncode when it reaps the child. A reaped PID
        # no longer identifies an owned process group and must not be signalled.
        if child.returncode is None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except BaseException as failure:
                cleanup_note(primary, "killpg", failure)
            try:
                child.wait(timeout=3)
            except BaseException as failure:
                cleanup_note(primary, "wait", failure)
        raise
    finally:
        close_error = None
        for name, stream in (("stdout", child.stdout), ("stderr", child.stderr)):
            try:
                stream.close()
            except BaseException as failure:
                pending = primary_error if primary_error is not None else close_error
                if pending is None:
                    close_error = failure
                else:
                    cleanup_note(pending, name + ".close", failure)
        if primary_error is None and close_error is not None:
            raise close_error
    output, error = (captured[name].decode("utf-8") for name in ("stdout", "stderr"))
    _require(child.returncode == 0,
             f"{Path(argv[0]).name} exited {child.returncode}: {error.strip()[:2048]}")
    return output

def _properties(raw):
    rows = {}
    for line in raw.splitlines():
        key, separator, value = line.partition("=")
        _require(separator and key in _PROPERTIES and key not in rows,
                 "unexpected or duplicate service property")
        rows[key] = value
    _require(set(rows) == set(_PROPERTIES), "incomplete service observation")
    return rows


def _stamp(info):
    return {"device": info.st_dev, "inode": info.st_ino, "mode": info.st_mode,
            "uid": info.st_uid, "gid": info.st_gid, "links": info.st_nlink,
            "size": info.st_size, "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}


def _system_file(value, limit):
    """Bind the configured file; this does not attest loaded process memory."""
    path = Path(value)
    _require(path.is_absolute(), "system file path must be absolute")
    resolved = path.resolve(strict=True)
    for parent in resolved.parents:
        info = parent.stat()
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                 and not info.st_mode & 0o022, "system file has an untrusted parent")
    fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        _require(stat.S_ISREG(before.st_mode) and before.st_uid == 0
                 and not before.st_mode & 0o022 and 0 < before.st_size <= limit,
                 "configured system file is not a bounded root-owned regular file")
        digest = hashlib.sha256()
        count = 0
        while count <= limit:
            block = os.read(fd, min(65536, limit + 1 - count))
            if not block:
                break
            digest.update(block)
            count += len(block)
        _require(count == before.st_size and count <= limit
                 and _stamp(before) == _stamp(os.fstat(fd)) == _stamp(resolved.stat())
                 and path.resolve(strict=True) == resolved,
                 "configured system file changed during observation")
        return {"path": str(path), "resolved_path": str(resolved),
                "sha256": digest.hexdigest(), "physical": _stamp(before)}
    finally:
        os.close(fd)


def _proc_text(path, limit=65536):
    with Path(path).open("rb") as stream:
        raw = stream.read(limit + 1)
    _require(len(raw) <= limit, "process observation exceeds its byte limit")
    return raw.decode("utf-8")


def _process_identity(pid, group):
    folder = Path("/proc") / str(pid)
    first_stat = _proc_text(folder / "stat")
    status = {}
    for line in _proc_text(folder / "status").splitlines():
        key, separator, value = line.partition(":")
        if separator and key in ("Name", "Pid", "Uid"):
            _require(key not in status, "duplicate process identity field")
            status[key] = value.strip()
    _require(status.get("Name") == "sshd" and status.get("Pid") == str(pid)
             and status.get("Uid", "").split() == ["0"] * 4,
             "system recovery PID is not the observed root SSH daemon")
    prefix, separator, remainder = first_stat.rpartition(") ")
    fields = remainder.split()
    _require(separator and prefix == f"{pid} (sshd" and len(fields) > 19
             and fields[0] not in ("Z", "X", "x") and fields[19].isdigit(),
             "invalid or non-live daemon process identity")
    memberships = _proc_text(folder / "cgroup").splitlines()
    _require(any(len(row.split(":", 2)) == 3 and row.split(":", 2)[2] == group
                 for row in memberships), "daemon is outside its system-service control group")
    second_prefix, second_separator, second_rest = _proc_text(folder / "stat").rpartition(") ")
    second_fields = second_rest.split()
    _require(second_separator and second_prefix == prefix and len(second_fields) > 19
             and second_fields[19] == fields[19] and second_fields[1] == fields[1]
             and second_fields[0] not in ("Z", "X", "x"),
             "daemon changed during its process observation")
    return {"pid": pid, "parent_pid": int(fields[1]), "start_ticks": int(fields[19]), "uid": 0,
            "name": "sshd", "control_group": group}


def _controller_identity():
    boot = _proc_text("/proc/sys/kernel/random/boot_id", 128).strip()
    _require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot),
             "controller boot identity is unavailable")
    return {"uid": os.getuid(), "home": str(Path.home().resolve(strict=True)),
            "hostname": platform.node(), "boot_id": boot}


def _system_service(unit, controller_pid):
    props = _properties(_run(["systemctl", "show", unit, "--no-pager",
                             *("--property=" + key for key in _PROPERTIES)], 10))
    _require(props["Id"] in SSH_UNITS and unit in props["Names"].split()
             and props["LoadState"] == "loaded" and props["ActiveState"] == "active"
             and props["SubState"] == "running" and props["User"] in ("", "root"),
             "the selected system SSH service is not active")
    _require(re.fullmatch(r"[1-9][0-9]*", props["MainPID"]), "system SSH service has no live PID")
    pid = int(props["MainPID"])
    _require(pid != controller_pid, "the recovery daemon is the controller being upgraded")
    group = "/system.slice/" + props["Id"]
    _require(props["ControlGroup"] == group, "SSH recovery must use its independent system slice")
    paths = re.findall(r"\{\s*path=([^ ;]+)\s*;", props["ExecStart"])
    _require(len(paths) == 1 and Path(paths[0]).name == "sshd", "unexpected system SSH command")
    dropins = props["DropInPaths"].split()
    _require(all(path.startswith("/") and "\\" not in path for path in dropins),
             "unsupported escaped system service drop-in path")
    files = {"unit": _system_file(props["FragmentPath"], 65536),
             "configured_executable": _system_file(paths[0], 64 * 1024 * 1024),
             "dropins": [_system_file(path, 65536) for path in dropins]}
    return {"manager": "system", "requested_unit": unit, "unit": props["Id"],
            "process": _process_identity(pid, group), "files": files,
            "configured_executable_is_loaded_memory_attestation": False}


def _returned_daemon(observed, service):
    ancestry, leaf = observed.get("ancestry"), observed.get("leaf_pid")
    _require(type(leaf) is int and leaf > 0 and type(ancestry) is list
             and leaf != service["process"]["pid"] and 1 < len(ancestry) <= 64,
             "missing bounded return-session ancestry")
    seen, expected_pid = set(), leaf
    for row in ancestry:
        _require(type(row) is dict and set(row) == {"pid", "ppid", "start_ticks", "name", "uid"}
                 and all(type(row[key]) is int and row[key] >= 0
                         for key in ("pid", "ppid", "start_ticks", "uid"))
                 and type(row["name"]) is str and 0 < len(row["name"]) <= 256
                 and row["pid"] == expected_pid and row["pid"] > 0 and row["pid"] not in seen,
                 "return-session ancestry is malformed, cyclic, or disconnected")
        seen.add(row["pid"])
        expected_pid = row["ppid"]
    daemon = service["process"]
    _require(ancestry[-1] == {"pid": daemon["pid"], "ppid": daemon["parent_pid"],
                             "start_ticks": daemon["start_ticks"], "name": "sshd", "uid": 0},
             "return-session ancestry does not reach the observed system SSH daemon")
    return ancestry[-1]


def _roundtrip(selection, controller, service):
    nonce = secrets.token_hex(24)
    leaf = "nonce=" + repr(nonce) + "\nstop_pid=" + repr(service["process"]["pid"]) + "\n" + r'''
import json, os, platform
from pathlib import Path
def read(path):
    with path.open('rb') as stream:
        raw=stream.read(65537)
    if len(raw)>65536: raise RuntimeError('oversized process observation')
    return raw.decode('utf-8')
def process(pid):
    folder=Path('/proc')/str(pid)
    prefix,separator,tail=read(folder/'stat').rpartition(') ')
    fields=tail.split()
    if not separator or not prefix.startswith(str(pid)+' (') or len(fields)<=19:
        raise RuntimeError('invalid process identity')
    if fields[0] in ('Z','X','x'): raise RuntimeError('non-live ancestor')
    users=[line.split()[1:] for line in read(folder/'status').splitlines() if line.startswith('Uid:')]
    if len(users)!=1 or len(users[0])!=4: raise RuntimeError('invalid process user')
    return {'pid':pid,'ppid':int(fields[1]),'start_ticks':int(fields[19]),
            'name':prefix[len(str(pid))+2:],'uid':int(users[0][1])}
leaf_pid=os.getpid()
pid=leaf_pid
seen=set()
ancestry=[]
for _ in range(64):
    if pid<=0 or pid in seen: break
    before=process(pid)
    if process(pid)!=before: raise RuntimeError('ancestor changed during observation')
    ancestry.append(before)
    seen.add(pid)
    if pid==stop_pid: break
    pid=before['ppid']
print(json.dumps({'nonce':nonce,'uid':os.getuid(),'home':str(Path.home().resolve(strict=True)),
                  'hostname':platform.node(),'boot_id':read(Path('/proc/sys/kernel/random/boot_id')).strip(),
                  'leaf_pid':leaf_pid,'ancestry':ancestry}))
'''
    returned = shlex.join([*_SSH, selection["return_ssh_alias"],
                          "/usr/bin/python3 -c " + shlex.quote(leaf)])
    start = time.monotonic()
    raw = _run([*_SSH, selection["peer_ssh_alias"], returned], 25)

    def unique(pairs):
        result = {}
        for key, value in pairs:
            _require(key not in result, "duplicate round-trip response field")
            result[key] = value
        return result

    observed = json.loads(raw, object_pairs_hook=unique)
    expected = {"nonce": nonce, **controller}
    _require(type(observed) is dict and set(observed) == set(expected) | {"leaf_pid", "ancestry"}
             and all(type(observed[key]) is type(value) and observed[key] == value
                     for key, value in expected.items()),
             "authenticated return path did not reach the exact controller login and boot")
    daemon = _returned_daemon(observed, service)
    return {"completed": True, "seconds": time.monotonic() - start,
            "response_sha256": hashlib.sha256(raw.encode()).hexdigest(),
            "controller": controller, "daemon_ancestor": daemon,
            "session_ancestry": observed["ancestry"]}


def _observe(selection, controller_pid):
    _require(type(controller_pid) is int and controller_pid >= 0, "invalid controller PID")
    if selection["profile"] == DC_PROFILE:
        raw = _run(["systemctl", "--user", "show", DC_SERVICE,
                    "-p", "MainPID", "--value"], 10).strip()
        _require(re.fullmatch(r"[1-9][0-9]*", raw) and int(raw) != controller_pid,
                 "DC rescue service is not active and independent")
        return {"schema": SCHEMA, "selection": selection,
                "service": {"manager": "user", "unit": DC_SERVICE, "pid": int(raw)},
                "roundtrip": None}
    controller = _controller_identity()
    before = _system_service(selection["system_unit"], controller_pid)
    roundtrip = _roundtrip(selection, controller, before)
    after = _system_service(selection["system_unit"], controller_pid)
    _require(before == after and _controller_identity() == controller,
             "system recovery service or controller changed during the round trip")
    return {"schema": SCHEMA, "selection": selection, "service": after,
            "controller": controller, "roundtrip": roundtrip}


def capture_recovery(args, *, controller_pid):
    return _observe(_selection(args), controller_pid)


def recheck_recovery(previous, *, controller_pid):
    """Reobserve the live path; a retained report never substitutes for a check."""
    _require(type(previous) is dict and previous.get("schema") == SCHEMA,
             "original recovery observation is required")
    selection = previous.get("selection")
    _require(type(selection) is dict and selection.get("profile") in (DC_PROFILE, SSH_PROFILE),
             "original recovery selection is invalid")
    args = argparse.Namespace(recovery_profile=selection["profile"],
                             recovery_system_unit=selection.get("system_unit"),
                             recovery_peer_ssh_alias=selection.get("peer_ssh_alias"),
                             recovery_return_ssh_alias=selection.get("return_ssh_alias"))
    _require(_selection(args) == selection, "recovery selection contains unknown fields")
    current = _observe(selection, controller_pid)
    _require(current["service"] == previous.get("service")
             and current.get("controller") == previous.get("controller"),
             "original independent recovery service or controller identity changed")
    return current


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_recovery_arguments(parser)
    parser.add_argument("--controller-pid", type=int, required=True)
    args = parser.parse_args()
    first = capture_recovery(args, controller_pid=args.controller_pid)
    second = recheck_recovery(first, controller_pid=args.controller_pid)
    print(json.dumps({"before": first, "after": second, "complete": True}, sort_keys=True))


if __name__ == "__main__":
    main()
