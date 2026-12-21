# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One hosted system-manager component experiment; never Worker qualification.

Only ``driver`` creates a transient unit, and only on a GitHub-hosted Ubuntu
24.04 runner. The unit keeps the original non-root UID/GID. No host policy,
installed service, production launch route, or original qualification changes.
"""
from __future__ import annotations

import argparse
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import traceback
import types
import uuid


HERE = "hia/authoring/worker_system_manager_probe_v1/diagnose.py"
BASE_RUNTIME = "20d53862ccc10effe84612f248a9514c752c30e2"
ENTRY = "src/mcp/runtime/hia_worker_entry.py"
ENTRY_SHA256 = "b38d9333aec7185ba6f9d75fb69db948873cacdd2530aed891e62ddf1f83f8c1"
UNCHANGED = {
    ENTRY: ENTRY_SHA256,
    "src/mcp/runtime/hia_worker_terminal.py":
        "a86957f5c0e77ffd80cd461bd5f134d7e817a4a8262b20dbb58e7042728f4444",
    "src/mcp/runtime/jobs.rs":
        "47f8ea422f4ce2c1a1e0eddb4805b69178add310b1acf6188ee45ef06037284f",
    ".github/workflows/hia-worker-terminal-native.yml":
        "13a8740261e33ec840c8a466f03d33cfd4e8f32850edc60c8f30fe964c814a17",
}
FRAME = b"HRSMPV1\n"
END = b"HRSMEND\n"
ERR = b"HRSMERR\n"
ACK = b"K"
NATIVE_EXIT = 37
SUPERVISOR_SECONDS = 8.0
UNIT_SECONDS = 20
MAX_LOG = 4 << 20
UNIT_PROPERTIES = (
    "Description", "LoadState", "ActiveState", "SubState", "Result",
    "MainPID", "ExecMainPID", "ExecMainCode", "ExecMainStatus", "InvocationID",
    "ControlGroup", "User", "Group", "PrivateUsers", "ProtectControlGroups",
    "NoNewPrivileges", "Delegate", "KillMode", "TimeoutStopUSec",
    "RemainAfterExit", "Restart", "PrivateNetwork", "RestrictAddressFamilies",
    "CapabilityBoundingSet", "AmbientCapabilities", "RuntimeMaxUSec",
)
SLICE_PROPERTIES = (
    "Id", "LoadState", "ActiveState", "SubState", "ControlGroup",
    "InvocationID", "StopWhenUnneeded", "FragmentPath", "SourcePath", "DropInPaths", "Transient",
)


class Refusal(RuntimeError):
    pass


def require(value, message):
    if not value:
        raise Refusal(message)


def flags():
    return {name: False for name in (
        "worker_qualified", "original_user_manager_route_qualified",
        "original_owner_protocol_exercised", "installed_lane_qualified",
        "cold_qualified", "default_route_enabled", "whole_stack_qualified",
        "host_security_policy_changed", "persistent_service_installed")}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_bytes(path, maximum=1 << 20):
    with open(path, "rb", buffering=0) as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "complete read exceeds fixed bound: " + str(path))
    return raw


def save(path, value):
    raw = json.dumps(value, sort_keys=True, indent=2).encode() + b"\n"
    temporary = path.with_name(path.name + ".tmp")
    with open(temporary, "xb", buffering=0) as stream:
        require(stream.write(raw) == len(raw), "incomplete evidence write")
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save_raw(path, raw):
    with open(path, "xb", buffering=0) as stream:
        require(stream.write(raw) == len(raw), "incomplete raw evidence write")
        os.fsync(stream.fileno())
    return {"file": path.name, "bytes": len(raw), "sha256": sha(raw), "complete": True}


def remaining(deadline):
    result = deadline - time.monotonic()
    require(result > 0, "original component deadline expired")
    return result


def native_fixture():
    """Fixed x86-64 ELF: report native PID/IDs, wait for ACK, write end, exit 37.

    It makes no forks, filesystem writes, network calls, or privileged calls.
    The RX load segment and non-executable stack match the retained tiny ELF
    mechanism. Keeping it alive until ACK permits actual /proc/PID/exe reads.
    """
    body = bytearray(b"\x48\x83\xec\x60")  # reserve 96 writable stack bytes
    jumps = []

    def mov(reg, value):
        body.extend(bytes([reg]) + struct.pack("<I", value))

    def store(offset):
        body.extend(b"\x48\x89\x44\x24" + bytes([offset]))

    def fail_unless_equal():
        body.extend(b"\x0f\x85\x00\x00\x00\x00")
        jumps.append(len(body) - 4)

    def write(fd, offset, count):
        mov(0xB8, 1)
        mov(0xBF, fd)
        body.extend(b"\x48\x8d\x74\x24" + bytes([offset]))
        mov(0xBA, count)
        body.extend(b"\x0f\x05\x48\x83\xf8" + bytes([count]))
        fail_unless_equal()

    for offset, text in ((0, FRAME), (56, ERR), (64, END)):
        body.extend(b"\x48\xb8" + text)
        store(offset)
    for offset, number in enumerate((39, 110, 102, 107, 104, 108), 1):
        mov(0xB8, number)
        body.extend(b"\x0f\x05")
        store(offset * 8)
    write(1, 0, 56)
    write(2, 56, 8)
    mov(0xB8, 0)
    mov(0xBF, 0)
    body.extend(b"\x48\x8d\x74\x24\x50")
    mov(0xBA, 1)
    body.extend(b"\x0f\x05\x48\x83\xf8\x01")
    fail_unless_equal()
    body.extend(b"\x80\x7c\x24\x50" + ACK)
    fail_unless_equal()
    write(1, 64, 8)
    mov(0xB8, 60)
    mov(0xBF, NATIVE_EXIT)
    body.extend(b"\x0f\x05\x0f\x0b")
    failure = len(body)
    mov(0xB8, 60)
    mov(0xBF, 88)
    body.extend(b"\x0f\x05\x0f\x0b")
    for position in jumps:
        body[position:position + 4] = struct.pack("<i", failure - position - 4)
    size = 176 + len(body)
    return (b"\x7fELF\x02\x01\x01\x00" + bytes(8)
            + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x4000B0, 64, 0, 0,
                          64, 56, 2, 0, 0, 0)
            + struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000,
                          size, size, 4096)
            + struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 16)
            + body)


def mapping(raw):
    rows = [tuple(int(part) for part in row.split()) for row in raw.splitlines()]
    require(rows and all(len(row) == 3 and row[2] > 0 for row in rows),
            "invalid complete namespace identity mapping")
    require(len(set(rows)) == len(rows), "duplicate namespace mapping")
    return sorted(rows)


def cgroup_path(raw):
    rows = [line[3:] for line in raw.splitlines() if line.startswith("0::")]
    require(len(rows) == 1, "one original cgroup-v2 membership required")
    path = rows[0]
    require(path.startswith("/") and path != "/" and
            all(part not in ("", ".", "..") for part in path[1:].split("/")),
            "noncanonical original cgroup path")
    return path


def context(pid):
    root = Path("/proc") / str(pid)
    wanted = {"Uid", "Gid", "Groups", "NoNewPrivs", "Seccomp", "CapEff",
              "CapPrm", "CapInh", "CapBnd", "CapAmb"}
    status = {}
    for row in read_bytes(root / "status").decode("ascii").splitlines():
        key, _, value = row.partition(":")
        if key in wanted:
            require(key not in status, "duplicate kernel status field")
            status[key] = value.strip()
    require(set(status) == wanted, "incomplete kernel status")
    return {
        "pid": pid,
        "start_ticks": read_bytes(root / "stat").rsplit(b")", 1)[1].split()[19].decode(),
        "status": status,
        "namespaces": {name: os.readlink(root / "ns" / name)
                       for name in ("user", "mnt", "net", "pid", "cgroup")},
        "uid_map": read_bytes(root / "uid_map", 4096).decode("ascii"),
        "gid_map": read_bytes(root / "gid_map", 4096).decode("ascii"),
        "apparmor_label": read_bytes(root / "attr/current", 4096).decode().strip(),
        "cgroup_path": cgroup_path(read_bytes(root / "cgroup", 4096).decode("ascii")),
    }


def expected_process_identity(record):
    return {"pid": record["pid"], "start_ticks": record["start_ticks"],
            "uid_fields": record["status"]["Uid"].split(),
            "gid_fields": record["status"]["Gid"].split(),
            "cgroup_path": record["cgroup_path"]}


def process_identity(pid):
    """Observe owner/birth/membership without cross-userns ptrace permissions."""
    require(type(pid) is int and pid > 0, "original process PID must be positive")
    root = Path("/proc") / str(pid)

    def start():
        raw = read_bytes(root / "stat", 16384)
        require(raw.split(b" ", 1)[0] == str(pid).encode(), "original proc PID differs")
        value = raw.rsplit(b")", 1)[1].split()[19].decode("ascii")
        require(value.isdigit(), "original process start time is unavailable")
        return value

    before = start()
    identities = {}
    for line in read_bytes(root / "status", 65536).decode("ascii").splitlines():
        key, _, value = line.partition(":")
        if key in ("Uid", "Gid"):
            require(key not in identities, "duplicate actual process owner field")
            identities[key] = value.split()
    require(set(identities) == {"Uid", "Gid"}
            and all(len(values) == 4 and all(value.isdigit() for value in values)
                    for values in identities.values()), "incomplete actual process owner identity")
    path = cgroup_path(read_bytes(root / "cgroup", 4096).decode("ascii"))
    require(start() == before, "original process PID was reused during identity observation")
    return {"pid": pid, "start_ticks": before, "uid_fields": identities["Uid"],
            "gid_fields": identities["Gid"], "cgroup_path": path}


def host_policy():
    paths = {
        "apparmor_enabled": "/sys/module/apparmor/parameters/enabled",
        "restrict_unprivileged_userns": "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
        "unprivileged_userns_clone": "/proc/sys/kernel/unprivileged_userns_clone",
        "memfd_noexec": "/proc/sys/vm/memfd_noexec",
    }
    result = {}
    for name, path in paths.items():
        try:
            result[name] = read_bytes(path, 4096).decode("ascii").strip()
        except FileNotFoundError:
            result[name] = None
    return result


def verify_context(record, original, uid, gid, unit):
    status = record["status"]
    require(status["Uid"].split() == [str(uid)] * 4
            and status["Gid"].split() == [str(gid)] * 4, "original UID/GID changed")
    require(status["NoNewPrivs"] == "1" and status["Seccomp"] == "2",
            "actual no-new-privileges or address-family filtering absent")
    require(all(int(status[name], 16) == 0
                for name in ("CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb")),
            "executed component retains capabilities")
    require(mapping(record["uid_map"]) == sorted([(0, 0, 1), (uid, uid, 1)])
            and mapping(record["gid_map"]) == sorted([(0, 0, 1), (gid, gid, 1)]),
            "PrivateUsers minimal identity mapping differs")
    for name in ("user", "mnt", "net"):
        require(record["namespaces"][name] != original["namespaces"][name],
                "actual private namespace absent: " + name)
    require(record["namespaces"]["cgroup"] == original["namespaces"]["cgroup"],
            "original external cgroup namespace changed")
    require(record["cgroup_path"].endswith("/" + unit), "component escaped its original unit")
    require(bool(record["apparmor_label"]), "AppArmor label unavailable")


def open_cgroup(path):
    fd = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in path[1:].split("/"):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            os.close(fd)
            fd = child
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

    def __init__(self, ready):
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
            require(first["populated"] == "1", "live original cgroup is already empty")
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


def parent_slice_path(config):
    name = config.get("owned_parent_slice")
    match = re.fullmatch(r"hianative([0-9a-f]{32})\.slice", name) if type(name) is str else None
    require(match is not None and config["unit"] ==
            "hia-system-manager-component-" + match.group(1) + ".service",
            "owned parent slice must bind the original random service identity")
    return "/" + name


def verify_parent_slice(props, config, invocation=None, *, allow_initial=False):
    path = parent_slice_path(config)
    require(props.get("Id") == config["owned_parent_slice"]
            and props.get("LoadState") == "loaded"
            and props.get("ActiveState") == "active"
            and props.get("SubState") == "active"
            and props.get("ControlGroup") == path
            and props.get("StopWhenUnneeded") == "no"
            and props.get("FragmentPath") == "" and props.get("SourcePath") == ""
            and props.get("DropInPaths") == "" and props.get("Transient") == "no",
            "original owned parent slice identity or retention differs")
    observed = props.get("InvocationID")
    require(type(observed) is str and re.fullmatch("[0-9a-f]{32}", observed) is not None,
            "original owned parent invocation unavailable")
    if invocation is None:
        require(allow_initial, "owned parent needs an original bound invocation")
    else:
        require(observed == invocation, "original owned parent invocation changed")
    return observed


def verify_unstarted_parent(props, config):
    # systemd synthesizes valid slice units on read-only show, even without
    # a unit file. Admission requires no configuration, invocation or cgroup.
    path = parent_slice_path(config)
    expected = {"Id": config["owned_parent_slice"], "LoadState": "loaded",
        "ActiveState": "inactive", "SubState": "dead", "ControlGroup": "",
        "InvocationID": "", "StopWhenUnneeded": "no", "FragmentPath": "",
        "SourcePath": "", "DropInPaths": "", "Transient": "no"}
    require(all(props.get(key) == value for key, value in expected.items()),
            "parent slice already has configuration, activation or retained state")
    try:
        fd = open_cgroup(path)
    except FileNotFoundError as error:
        require(error.errno == errno.ENOENT, "original parent absence is unavailable")
        return {"manager": props, "path": path, "path_open_errno": error.errno}
    else:
        os.close(fd)
        raise Refusal("parent slice already has an original kernel cgroup")


def bind_parent_scope(ready, config, props):
    path = parent_slice_path(config)
    parent = ready.get("owned_parent")
    require(type(parent) is dict and set(parent) == {"schema", "name", "path", "boundary"}
            and parent["schema"] == "hia.system-manager.owned-parent.v1"
            and parent["name"] == config["owned_parent_slice"] and parent["path"] == path
            and ready["context"]["cgroup_path"] == path + "/" + config["unit"],
            "live service is not inside its exact owned parent")
    require(parent["boundary"].get("path") == path,
            "supervisor parent boundary names another cgroup")
    verify_boundary(parent["boundary"])
    invocation = verify_parent_slice(props, config, allow_initial=True)
    pinned = OriginalCgroup({"context": {"cgroup_path": path},
                             "cgroup_boundary": parent["boundary"]})
    pinned.parent_invocation = invocation
    return pinned


def observe_parent_zero(pinned, props, config, record):
    verify_parent_slice(props, config, pinned.parent_invocation)
    observed = pinned.observe_terminal(record=record)
    require(observed["state"] == "retained_empty_original"
            and observed["events"]["populated"] == "0",
            "owned parent needs an actual zero-population read, not removal")
    return observed


def observe_parent_removed(pinned, props, config, record):
    # A read-only show can synthesize the inactive slice after the original
    # activation was collected. It cannot replace the still-held kernel object.
    expected = {"Id": config["owned_parent_slice"], "LoadState": "loaded",
        "ActiveState": "inactive", "SubState": "dead", "ControlGroup": "",
        "StopWhenUnneeded": "no", "FragmentPath": "", "SourcePath": "",
        "DropInPaths": "", "Transient": "no"}
    parent_slice_path(config)
    require(all(props.get(key) == value for key, value in expected.items())
            and props.get("InvocationID") in ("", pinned.parent_invocation),
            "stopped parent manager state is active, configured or replaced")
    observed = pinned.observe_terminal(record=record)
    require(observed["state"] == "removed_original_kernel_object",
            "stopped original parent kernel object was not removed")
    return {"original_cgroup": observed,
            "manager_representation": ("synthesized_inactive" if props["InvocationID"] == ""
                                       else "inactive_original_invocation")}


def record_parent_terminal_observation(output, report, snapshot):
    raw = json.dumps(snapshot, sort_keys=True, indent=2).encode() + b"\n"
    require(len(raw) <= 32768, "complete parent observation exceeds fixed bound")
    records = report.setdefault("parent_terminal_observations", [])
    require(len(records) < 2, "unexpected extra parent terminal observation")
    filename = "parent-cgroup-terminal-" + str(len(records) + 1) + ".json"
    save(output / filename, snapshot)
    records.append({"file": filename, "bytes": len(raw), "sha256": sha(raw),
                    "observation": snapshot})


def record_parent_cleanup_observation(output, report, snapshot):
    require("parent_cleanup_observation" not in report, "unexpected extra parent cleanup observation")
    raw = json.dumps(snapshot, sort_keys=True, indent=2).encode() + b"\n"
    require(len(raw) <= 32768, "complete parent cleanup observation exceeds fixed bound")
    filename = "parent-cgroup-cleanup.json"
    save(output / filename, snapshot)
    report["parent_cleanup_observation"] = {"file": filename, "bytes": len(raw),
        "sha256": sha(raw), "observation": snapshot}


def record_parent_removal_observation(output, report, snapshot):
    require("parent_removal_observation" not in report, "unexpected extra parent removal observation")
    raw = json.dumps(snapshot, sort_keys=True, indent=2).encode() + b"\n"
    require(len(raw) <= 32768, "complete parent removal observation exceeds fixed bound")
    filename = "parent-cgroup-after-stop.json"
    save(output / filename, snapshot)
    report["parent_removal_observation"] = {"file": filename, "bytes": len(raw),
        "sha256": sha(raw), "observation": snapshot}


def record_terminal_observation(output, report, snapshot):
    raw = json.dumps(snapshot, sort_keys=True, indent=2).encode() + b"\n"
    require(len(raw) <= 32768, "complete terminal observation exceeds fixed bound")
    records = report.setdefault("terminal_observations", [])
    require(len(records) < 2, "unexpected extra terminal observation")
    filename = "cgroup-terminal-" + str(len(records) + 1) + ".json"
    save(output / filename, snapshot)
    records.append({"file": filename, "bytes": len(raw), "sha256": sha(raw),
                    "observation": snapshot})


def binding_ack(ready, ready_sha256):
    return {"schema": "hia.system-manager.component-bound.v1", "ready_sha256": ready_sha256,
            "invocation_id": ready["invocation_id"], "pid": ready["pid"],
            "start_ticks": ready["context"]["start_ticks"],
            "cgroup_path": ready["context"]["cgroup_path"],
            "cgroup_device": ready["cgroup_boundary"]["device"],
            "cgroup_inode": ready["cgroup_boundary"]["inode"]}


def wait_for_binding(output, ready, deadline):
    save(output / "SUPERVISOR_READY.json", ready)
    expected = binding_ack(ready, sha(read_bytes(output / "SUPERVISOR_READY.json")))
    while True:
        remaining(deadline)
        try:
            raw = read_bytes(output / "ORIGINAL_BOUND.json", 16384)
        except FileNotFoundError:
            time.sleep(min(0.01, remaining(deadline)))
            continue
        require(json.loads(raw) == expected, "outer live-identity acknowledgement differs")
        remaining(deadline)
        return expected


def cgroup_boundary(path):
    fd = open_cgroup(path)
    try:
        info = os.fstat(fd)
        fdinfo = read_bytes(f"/proc/self/fdinfo/{fd}", 4096).decode("ascii")
        ids = [row.split(":", 1)[1].strip() for row in fdinfo.splitlines()
               if row.startswith("mnt_id:")]
        require(len(ids) == 1, "cgroup descriptor mount identity unavailable")
        mountinfo = read_bytes("/proc/self/mountinfo", 2 << 20).decode("ascii")
        rows = [row for row in mountinfo.splitlines() if row.split()[0] == ids[0]]
        require(len(rows) == 1, "cgroup mount record unavailable")
        left, right = rows[0].split(" - ", 1)
        fields = left.split()
        record = {"path": path, "device": info.st_dev, "inode": info.st_ino,
                  "mount_id": int(ids[0]), "mountinfo": rows[0],
                  "filesystem": right.split()[0], "mount_options": fields[5].split(","),
                  "statvfs_flags": os.fstatvfs(fd).f_flag, "events": events(fd)}
        try:
            writer = os.open("cgroup.procs", os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                             dir_fd=fd)
        except OSError as error:
            record["write_open_errno"] = error.errno
        else:
            os.close(writer)  # Never write a PID or alter membership, even on failure.
            record["write_open_errno"] = None
        return record
    finally:
        os.close(fd)


def verify_boundary(record):
    require(record["filesystem"] == "cgroup2", "actual hierarchy is not cgroup v2")
    require("ro" in record["mount_options"] and "rw" not in record["mount_options"]
            and record["statvfs_flags"] & os.ST_RDONLY,
            "actual cgroup mount is writable despite requested unit property")
    require(record["write_open_errno"] in (errno.EROFS, errno.EACCES, errno.EPERM),
            "actual cgroup write-open was not refused")
    require(record["events"]["populated"] == "1", "original supervisor cgroup is empty")


def frame_values(raw, child_pid, parent_pid, uid, gid):
    require(len(raw) == 56 and raw[:8] == FRAME, "native birth frame differs")
    values = struct.unpack("<6Q", raw[8:])
    require(values == (child_pid, parent_pid, uid, uid, gid, gid),
            "actual native PID/UID/GID differs from the original owner")
    return dict(zip(("pid", "parent_pid", "uid", "euid", "gid", "egid"), values))


def parse_show(raw, allow_absent=False):
    values = {}
    for row in raw.decode("utf-8").splitlines():
        key, separator, value = row.partition("=")
        require(separator and key not in values, "ambiguous complete systemd properties")
        values[key] = value
    if not (allow_absent and values.get("LoadState") == "not-found"):
        require(set(values) == set(UNIT_PROPERTIES), "incomplete systemd property set")
    return values


def unit_command(config, runtime, output):
    uid, gid = config["uid"], config["gid"]
    require(type(uid) is int and type(gid) is int and uid > 0 and gid > 0,
            "component owner must be an original non-root identity")
    properties = [
        "Type=exec", "Description=" + config["description"],
        "User=" + str(uid), "Group=" + str(gid), "PrivateUsers=yes",
        "ProtectControlGroups=yes", "NoNewPrivileges=yes", "Delegate=no",
        "KillMode=control-group", "TimeoutStopSec=10s", "RemainAfterExit=yes", "Restart=no",
        "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
        "CapabilityBoundingSet=", "AmbientCapabilities=", "RestrictSUIDSGID=yes",
        "RuntimeMaxSec=" + str(UNIT_SECONDS) + "s", "UMask=0077",
        "WorkingDirectory=" + str(output), "StandardOutput=journal", "StandardError=journal",
    ]
    command = ["/usr/bin/sudo", "-n", "/usr/bin/systemd-run", "--system", "--quiet",
               "--unit", config["unit"], "--setenv=GITHUB_ACTIONS=true",
               "--setenv=RUNNER_ENVIRONMENT=github-hosted", "--setenv=ImageOS=ubuntu24"]
    if "owned_parent_slice" in config:
        parent_slice_path(config)
        command += ["--slice", config["owned_parent_slice"]]
    for prop in properties:
        command += ["--property", prop]
    return command + ["--", "/usr/bin/python3", "-I", "-S", "-B", str(runtime / HERE),
                      "supervisor", "--config", str(output / "CONFIG.json")]


def verify_unit(props, config, supervisor, *, running=False, cgroup_observation=None):
    control_group = supervisor["context"]["cgroup_path"]
    if cgroup_observation is not None:
        require(not running, "terminal cgroup observation cannot bind a running unit")
        state = cgroup_observation["state"]
        require(state in ("retained_empty_original", "removed_original_kernel_object"),
                "unknown original cgroup terminal observation")
        if state == "removed_original_kernel_object":
            control_group = ""
    expected = {
        "Description": config["description"], "LoadState": "loaded", "ActiveState": "active",
        "SubState": "running" if running else "exited", "Result": "success",
        "MainPID": str(supervisor["pid"]) if running else "0",
        "ExecMainPID": str(supervisor["pid"]), "ExecMainCode": "0" if running else "1",
        "ExecMainStatus": "0",
        "User": str(config["uid"]), "Group": str(config["gid"]), "PrivateUsers": "yes",
        "ProtectControlGroups": "yes", "NoNewPrivileges": "yes", "Delegate": "no",
        "KillMode": "control-group", "TimeoutStopUSec": "10s", "RemainAfterExit": "yes",
        "Restart": "no", "PrivateNetwork": "yes", "RuntimeMaxUSec": str(UNIT_SECONDS) + "s",
        "CapabilityBoundingSet": "", "AmbientCapabilities": "",
        "ControlGroup": control_group,
        "InvocationID": supervisor["invocation_id"],
    }
    require(all(props.get(key) == value for key, value in expected.items()),
            "original system-manager unit identity or loaded boundary differs")
    require(set(props["RestrictAddressFamilies"].split()) == {"AF_UNIX", "AF_NETLINK"},
            "loaded address-family boundary differs")
    require(re.fullmatch("[0-9a-f]{32}", props["InvocationID"]) is not None,
            "original system-manager invocation identity unavailable")


def bind_live_supervisor(ready, ready_sha256, props, config, config_sha256, invocation):
    require(ready["schema"] == "hia.system-manager.component-ready.v1"
            and ready["config_sha256"] == config_sha256
            and ready["invocation_id"] == invocation
            and ready["pid"] == ready["context"]["pid"],
            "original supervisor readiness identity differs")
    bind_invocation(props, config, invocation)
    verify_unit(props, config, ready, running=True)
    identity = process_identity(ready["pid"])
    require(identity == expected_process_identity(ready["context"]),
            "live supervisor PID/start, owner or actual cgroup changed")
    verify_context(ready["context"], config["original_context"],
                   config["uid"], config["gid"], config["unit"])
    verify_boundary(ready["cgroup_boundary"])
    pinned = OriginalCgroup(ready)
    try:
        require(process_identity(ready["pid"]) == identity,
                "live supervisor identity changed while binding its cgroup")
        pinned.process_identity = identity
        return pinned, binding_ack(ready, ready_sha256)
    except BaseException as error:
        try:
            pinned.close()
        except BaseException as cleanup:
            error.add_note("original cgroup cleanup also failed: " + repr(cleanup))
        raise


def bind_invocation(props, config, original=None, *, allow_initial=False):
    """Bind once; later observations and cleanup may never adopt a replacement."""
    require(props.get("LoadState") == "loaded"
            and props.get("Description") == config["description"]
            and props.get("User") == str(config["uid"])
            and props.get("Group") == str(config["gid"]),
            "original experiment unit owner is unavailable")
    observed = props.get("InvocationID")
    require(type(observed) is str and re.fullmatch("[0-9a-f]{32}", observed) is not None,
            "original experiment invocation identity is unavailable")
    if original is None:
        require(allow_initial, "refuse cleanup without an original bound invocation")
        return observed
    require(observed == original, "original system-manager invocation changed")
    return original


def load_entry(runtime):
    raw = read_bytes(runtime / ENTRY)
    require(sha(raw) == ENTRY_SHA256, "original sealed-image helper bytes changed")
    module = types.ModuleType("_original_worker_entry_component")
    exec(compile(raw, str(runtime / ENTRY), "exec", dont_inherit=True), module.__dict__)
    return module


def supervisor(config_path):
    hosted_admission()
    config = json.loads(read_bytes(config_path))
    output = config_path.parent
    runtime = Path(config["runtime"])
    report = {"schema": "hia.system-manager.component-supervisor.v1", **flags(),
              "status": "FAILED", "pid": os.getpid(),
              "invocation_id": os.environ.get("INVOCATION_ID"), "cleanup_errors": []}
    deadline = time.monotonic() + SUPERVISOR_SECONDS
    image = native_fixture()
    report["image"] = {"bytes": len(image), "sha256": sha(image)}
    selected = None
    child = None
    communication_complete = False
    stdout = bytearray()
    stderr = bytearray()
    try:
        report["context"] = context(os.getpid())
        verify_context(report["context"], config["original_context"],
                       config["uid"], config["gid"], config["unit"])
        report["cgroup_boundary"] = cgroup_boundary(report["context"]["cgroup_path"])
        verify_boundary(report["cgroup_boundary"])
        try:
            network = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        except OSError as error:
            report["inet_socket_errno"] = error.errno
        else:
            network.close()
            report["inet_socket_errno"] = None
        require(report["inet_socket_errno"] in (errno.EAFNOSUPPORT, errno.EPERM, errno.EACCES),
                "actual address-family restriction did not refuse AF_INET")
        ready = {"schema": "hia.system-manager.component-ready.v1", "pid": report["pid"],
                 "invocation_id": report["invocation_id"], "context": report["context"],
                 "cgroup_boundary": report["cgroup_boundary"],
                 "config_sha256": sha(read_bytes(config_path)), "deadline_monotonic": deadline}
        if "owned_parent_slice" in config:
            parent_path = parent_slice_path(config)
            require(report["context"]["cgroup_path"] == parent_path + "/" + config["unit"],
                    "supervisor escaped the configured owned parent")
            boundary = cgroup_boundary(parent_path)
            verify_boundary(boundary)
            report["owned_parent"] = {"schema": "hia.system-manager.owned-parent.v1",
                "name": config["owned_parent_slice"], "path": parent_path, "boundary": boundary}
            ready["owned_parent"] = report["owned_parent"]
        report["early_binding"] = wait_for_binding(output, ready, deadline)
        entry = load_entry(runtime)
        image_fd = entry._hr_seal(image)
        try:
            anchor = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except BaseException:
            os.close(image_fd)
            raise
        selected = entry.HiaCapturedWorkerEntry(image_fd, anchor, None, sha(image),
                                                sha(image), None, deadline)
        info = os.fstat(image_fd)
        report["sealed_capture"] = {"device": info.st_dev, "inode": info.st_ino,
            "uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
            "seals": fcntl.fcntl(image_fd, fcntl.F_GET_SEALS),
            "bytes": info.st_size, "sha256": sha(os.pread(image_fd, len(image) + 1, 0)),
            "anchor_device": os.fstat(anchor).st_dev, "anchor_inode": os.fstat(anchor).st_ino}
        require(report["sealed_capture"]["uid"] == config["uid"]
                and report["sealed_capture"]["gid"] == config["gid"]
                and report["sealed_capture"]["mode"] == 0o500
                and report["sealed_capture"]["seals"] == 15, "original sealed image differs")
        selected.prepare_launch_diagnostic()

        def before_exec():
            fcntl.fcntl(selected.image, fcntl.F_SETFD, fcntl.FD_CLOEXEC)
            selected.capture_child_launch_diagnostic()
            remaining(deadline)

        remaining(deadline)
        try:
            child = subprocess.Popen([selected.executable], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
                pass_fds=selected.inherited, preexec_fn=before_exec,
                start_new_session=True, env={"LC_ALL": "C"})
        except BaseException as error:
            report["original_launch_diagnostic"] = selected.launch_diagnostic(error)
            raise
        remaining(deadline)
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ, stdout)
            selector.register(child.stderr, selectors.EVENT_READ, stderr)
            while len(stdout) < 56:
                ready = selector.select(remaining(deadline))
                require(ready, "native birth frame deadline expired")
                for key, _ in ready:
                    raw = os.read(key.fd, 4096)
                    require(raw, "native stream closed before complete birth frame")
                    key.data.extend(raw)
                    require(len(stdout) <= 56 and len(stderr) <= 8, "unexpected native prefix bytes")
        report["native_frame"] = frame_values(bytes(stdout), child.pid, os.getpid(),
                                               config["uid"], config["gid"])
        report["native_context"] = context(child.pid)
        verify_context(report["native_context"], config["original_context"],
                       config["uid"], config["gid"], config["unit"])
        require(report["native_context"]["namespaces"] == report["context"]["namespaces"]
                and report["native_context"]["cgroup_path"] == report["context"]["cgroup_path"],
                "native process left the observed supervisor isolation")
        exe = os.open(f"/proc/{child.pid}/exe", os.O_RDONLY | os.O_CLOEXEC)
        try:
            executed = os.fstat(exe)
            actual = os.pread(exe, len(image) + 1, 0)
            report["executed_image"] = {"device": executed.st_dev, "inode": executed.st_ino,
                "uid": executed.st_uid, "gid": executed.st_gid, "bytes": len(actual),
                "sha256": sha(actual), "seals": fcntl.fcntl(exe, fcntl.F_GET_SEALS),
                "link": os.readlink(f"/proc/{child.pid}/exe")}
            require((executed.st_dev, executed.st_ino) == (info.st_dev, info.st_ino)
                    and actual == image and fcntl.fcntl(exe, fcntl.F_GET_SEALS) == 15,
                    "actual native executable is not the original sealed inode and full bytes")
        finally:
            os.close(exe)
        require(not os.path.exists(f"/proc/{child.pid}/fd/{image_fd}"),
                "image descriptor survived the original close-on-exec boundary")
        tail, errors = child.communicate(input=ACK, timeout=remaining(deadline))
        stdout.extend(tail)
        stderr.extend(errors)
        communication_complete = True
        report["native_exit"] = child.returncode
        report["original_wait_complete"] = True
        remaining(deadline)
        require(bytes(stdout) == FRAME + struct.pack("<6Q", child.pid, os.getpid(),
                    config["uid"], config["uid"], config["gid"], config["gid"]) + END
                and bytes(stderr) == ERR and child.returncode == NATIVE_EXIT,
                "complete actual native output or original exit differs")
        report["status"] = "COMPONENT_EXECUTED"
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error),
                           "errno": getattr(error, "errno", None)}
        if isinstance(error, subprocess.TimeoutExpired):
            report["timed_out"] = True
        (output / "supervisor-traceback.txt").write_text(traceback.format_exc())
    finally:
        if child is not None and not communication_complete:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except BaseException as error:
                    report["cleanup_errors"].append("kill original child: " + repr(error))
            try:
                tail, errors = child.communicate(timeout=2.0)
                stdout.extend(tail)
                stderr.extend(errors)
                communication_complete = True
                report["original_wait_complete"] = True
                report["native_exit"] = child.returncode
            except BaseException as error:
                report["cleanup_errors"].append("reap/drain original child: " + repr(error))
                if isinstance(error, subprocess.TimeoutExpired):
                    stdout.extend(error.output or b"")
                    stderr.extend(error.stderr or b"")
        if selected is not None:
            try:
                selected.close()
            except BaseException as error:
                report["cleanup_errors"].append("close original capture: " + repr(error))
        if report["cleanup_errors"]:
            report["status"] = "FAILED"
        report["stdout"] = save_raw(output / "native.stdout.bin", bytes(stdout))
        report["stderr"] = save_raw(output / "native.stderr.bin", bytes(stderr))
        report["stdout"]["complete"] = communication_complete
        report["stderr"]["complete"] = communication_complete
        report["finished_monotonic"] = time.monotonic()
        report["deadline_monotonic"] = deadline
        save(output / "SUPERVISOR.json", report)
    return 0 if report["status"] == "COMPONENT_EXECUTED" else 1


def command(argv, output, report, name, timeout=5):
    started = time.monotonic()
    process = None
    stdout = stderr = b""
    complete = False
    row = {"name": name, "argv": argv, "timeout_seconds": timeout, "timed_out": False,
           "cleanup_errors": []}
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True)
        stdout, stderr = process.communicate(timeout=timeout)
        complete = True
    except BaseException as error:
        row["error"] = {"type": type(error).__name__, "message": str(error)}
        row["timed_out"] = isinstance(error, subprocess.TimeoutExpired)
        if process is not None:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except BaseException as cleanup:
                    row["cleanup_errors"].append("kill: " + repr(cleanup))
            try:
                stdout, stderr = process.communicate(timeout=2)
                complete = True
            except BaseException as cleanup:
                row["cleanup_errors"].append("reap/drain: " + repr(cleanup))
                if isinstance(cleanup, subprocess.TimeoutExpired):
                    stdout, stderr = cleanup.output or b"", cleanup.stderr or b""
    finally:
        row.update(exit=process.returncode if process is not None else None,
                   elapsed_seconds=time.monotonic() - started,
                   stdout=save_raw(output / (name + ".stdout.bin"), stdout),
                   stderr=save_raw(output / (name + ".stderr.bin"), stderr))
        row["stdout"]["complete"] = row["stderr"]["complete"] = complete
        report.setdefault("commands", []).append(row)
    require(complete and not row["cleanup_errors"] and "error" not in row,
            "original command failed or timed out: " + name)
    require(len(stdout) <= MAX_LOG and len(stderr) <= MAX_LOG, "complete command output exceeds bound")
    return row, stdout


def show(unit, output, report, name, timeout=5):
    row, raw = command(["/usr/bin/systemctl", "--system", "show", unit, "--no-pager",
                        "--property=" + ",".join(UNIT_PROPERTIES)], output, report, name, timeout=timeout)
    props = parse_show(raw, allow_absent=True)
    require(not row["timed_out"] and (row["exit"] == 0 or props["LoadState"] == "not-found"),
            "original system-manager observation unavailable")
    return props


def show_parent(config, output, report, name, timeout=5):
    parent_slice_path(config)
    row, raw = command(["/usr/bin/systemctl", "--system", "show",
                        config["owned_parent_slice"], "--no-pager",
                        "--property=" + ",".join(SLICE_PROPERTIES)],
                       output, report, name, timeout=timeout)
    props = {}
    for line in raw.decode("utf-8").splitlines():
        key, separator, value = line.partition("=")
        require(separator and key not in props, "ambiguous complete parent properties")
        props[key] = value
    require(not row["timed_out"] and (row["exit"] == 0 or props.get("LoadState") == "not-found"),
            "original owned parent observation unavailable")
    if props.get("LoadState") != "not-found":
        require(set(props) == set(SLICE_PROPERTIES), "incomplete original parent properties")
    return props


def bind_sources(runtime, expected):
    require(re.fullmatch("[0-9a-f]{40}", expected) is not None, "complete source commit required")
    actual = subprocess.check_output(["git", "-C", str(runtime), "rev-parse", "HEAD"], timeout=5).decode().strip()
    require(actual == expected, "exact experiment source checkout differs")
    result = {}
    for relative in (*UNCHANGED, HERE):
        raw = read_bytes(runtime / relative)
        original = subprocess.check_output(["git", "-C", str(runtime), "show", expected + ":" + relative], timeout=5)
        require(raw == original and (relative not in UNCHANGED or sha(raw) == UNCHANGED[relative]),
                "original source or unchanged gate differs: " + relative)
        result[relative] = {"bytes": len(raw), "sha256": sha(raw)}
    return result


def hosted_admission():
    require(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 required")
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("ImageOS") == "ubuntu24", "only the explicit ephemeral hosted runner is admitted")
    release = dict(line.split("=", 1) for line in read_bytes("/etc/os-release", 16384).decode().splitlines()
                   if "=" in line)
    require(release.get("ID", "").strip('"') == "ubuntu"
            and release.get("VERSION_ID", "").strip('"') == "24.04", "Ubuntu 24.04 required")
    require(os.getuid() == os.geteuid() > 0 and os.getgid() == os.getegid() > 0,
            "driver must keep its original unprivileged UID/GID")


def driver(runtime, expected, output, *, owned_parent=False):
    require(type(owned_parent) is bool, "explicit owned-parent selection must be boolean")
    hosted_admission()
    runtime = runtime.resolve(strict=True)
    output = output.absolute()
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    require(output.parent.resolve(strict=True) == runner_temp, "new output must be directly in the ephemeral runner temp")
    output.mkdir(mode=0o700, exist_ok=False)
    report = {"schema": "hia.system-manager.component-driver.v1", "status": "FAILED", **flags(),
              "base_runtime": BASE_RUNTIME, "expected_runtime": expected, "kernel": os.uname().release,
              "image_os": os.environ["ImageOS"], "image_version": os.environ.get("ImageVersion"),
              "github_run_id": os.environ.get("GITHUB_RUN_ID"), "cleanup_errors": []}
    config = None
    launched = False
    invocation = None
    pinned = None
    parent_pinned = None
    ready = None
    acknowledgement = None
    started_wall = time.time()
    try:
        report["sources_before"] = bind_sources(runtime, expected)
        report["host_policy_before"] = host_policy()
        require(report["host_policy_before"]["apparmor_enabled"] == "Y"
                and report["host_policy_before"]["restrict_unprivileged_userns"] == "1",
                "original Ubuntu AppArmor userns restrictions must remain enabled")
        token = uuid.uuid4().hex
        unit = "hia-system-manager-component-" + token + ".service"
        config = {"schema": "hia.system-manager.component-config.v1", "uid": os.getuid(),
                  "gid": os.getgid(), "unit": unit, "description": "Hepta component experiment " + token,
                  "runtime": str(runtime), "original_context": context(os.getpid())}
        if owned_parent:
            config["owned_parent_slice"] = "hianative" + token + ".slice"
            parent_slice_path(config)
        report["config"] = config
        save(output / "CONFIG.json", config)
        config_sha256 = sha(read_bytes(output / "CONFIG.json"))
        initial = show(unit, output, report, "unit-before")
        require(initial["LoadState"] == "not-found", "random experiment unit already exists")
        if owned_parent:
            initial_parent = show_parent(config, output, report, "parent-before")
            report["parent_before_launch"] = verify_unstarted_parent(initial_parent, config)
        launch = unit_command(config, runtime, output)
        # A timeout is an uncertain launch; the unique owned unit still needs cleanup.
        launched = True
        row, _ = command(launch, output, report, "launch", timeout=8)
        require(row["exit"] == 0 and not row["timed_out"], "component transient-unit launch failed")
        deadline = time.monotonic() + 25
        count = 0
        while True:
            remaining(deadline)
            props = show(unit, output, report, "unit-observation-" + str(count),
                         timeout=min(5, remaining(deadline)))
            remaining(deadline)
            count += 1
            if invocation is None:
                invocation = bind_invocation(props, config, allow_initial=True)
                report["bound_invocation_id"] = invocation
            else:
                bind_invocation(props, config, invocation)
            if pinned is None:
                require(props["SubState"] != "exited" and props["ActiveState"] not in ("failed", "inactive"),
                        "original supervisor exited before live identity binding")
                try:
                    ready_raw = read_bytes(output / "SUPERVISOR_READY.json", 65536)
                except FileNotFoundError:
                    pass
                else:
                    ready = json.loads(ready_raw)
                    pinned, acknowledgement = bind_live_supervisor(
                        ready, sha(ready_raw), props, config, config_sha256, invocation)
                    bound_props = show(unit, output, report, "unit-live-bound",
                                       timeout=min(5, remaining(deadline)))
                    bind_invocation(bound_props, config, invocation)
                    verify_unit(bound_props, config, ready, running=True)
                    if owned_parent:
                        parent_props = show_parent(config, output, report, "parent-live",
                                                   timeout=min(5, remaining(deadline)))
                        parent_pinned = bind_parent_scope(ready, config, parent_props)
                        bound_parent = show_parent(config, output, report, "parent-live-bound",
                                                   timeout=min(5, remaining(deadline)))
                        verify_parent_slice(bound_parent, config, parent_pinned.parent_invocation)
                        report["original_parent_live_binding"] = {
                            "manager": bound_parent, "cgroup_descriptors": parent_pinned.initial,
                            "supervisor_parent": ready["owned_parent"]}
                    require(process_identity(ready["pid"]) == pinned.process_identity,
                            "live supervisor identity changed before acknowledgement")
                    remaining(deadline)
                    report["original_live_binding"] = {"ready_sha256": sha(ready_raw),
                        "acknowledgement": acknowledgement, "supervisor_context": ready["context"],
                        "outer_process_identity": pinned.process_identity,
                        "manager": bound_props, "cgroup_descriptors": pinned.initial}
                    save(output / "ORIGINAL_BOUND.json", acknowledgement)
            if props["SubState"] == "exited" or props["ActiveState"] in ("failed", "inactive"):
                break
            time.sleep(min(0.05, remaining(deadline)))
        report["unit_after_execution"] = props
        observed = json.loads(read_bytes(output / "SUPERVISOR.json"))
        report["supervisor"] = observed
        require(observed["status"] == "COMPONENT_EXECUTED" and observed["original_wait_complete"] is True
                and not observed["cleanup_errors"], "component supervisor did not complete actual execution")
        require(pinned is not None and observed["early_binding"] == acknowledgement
                and observed["context"] == ready["context"]
                and observed["cgroup_boundary"] == ready["cgroup_boundary"]
                and observed["pid"] == ready["pid"]
                and observed["invocation_id"] == invocation,
                "completed supervisor differs from original live binding")
        record_terminal = lambda value: record_terminal_observation(output, report, value)
        first = pinned.observe_terminal(record=record_terminal)
        verify_unit(props, config, observed, cgroup_observation=first)
        last_props = show(unit, output, report, "unit-retained",
                          timeout=min(5, remaining(deadline)))
        bind_invocation(last_props, config, invocation)
        second = pinned.observe_terminal(record=record_terminal)
        verify_unit(last_props, config, observed, cgroup_observation=second)
        require(first["state"] == second["state"], "original cgroup terminal observation changed")
        report["original_cgroup_after_exit"] = {"first": first, "second": second,
            "device": pinned.initial["directory"]["device"],
            "inode": pinned.initial["directory"]["inode"]}
        if owned_parent:
            require(parent_pinned is not None and observed.get("owned_parent") == ready.get("owned_parent"),
                    "completed supervisor parent differs from the live binding")
            parent_record = lambda value: record_parent_terminal_observation(output, report, value)
            parent_first_props = show_parent(config, output, report, "parent-after-execution",
                                             timeout=min(5, remaining(deadline)))
            parent_first = observe_parent_zero(parent_pinned, parent_first_props, config, parent_record)
            parent_last_props = show_parent(config, output, report, "parent-retained",
                                            timeout=min(5, remaining(deadline)))
            parent_second = observe_parent_zero(parent_pinned, parent_last_props, config, parent_record)
            report["original_parent_after_exit"] = {"first": parent_first, "second": parent_second,
                "manager_first": parent_first_props, "manager_second": parent_last_props,
                "invocation_id": parent_pinned.parent_invocation}
            report["actual_owned_parent_zero_population_observed"] = True
        remaining(deadline)
        report["sources_after"] = bind_sources(runtime, expected)
        require(report["sources_after"] == report["sources_before"], "experiment source bytes changed")
        report["host_policy_after"] = host_policy()
        require(report["host_policy_after"] == report["host_policy_before"], "host policy changed during component execution")
        remaining(deadline)
        report["status"] = "COMPONENT_PASSED"
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error),
                           "errno": getattr(error, "errno", None)}
        (output / "driver-traceback.txt").write_text(traceback.format_exc())
    finally:
        if launched:
            try:
                props = show(config["unit"], output, report, "unit-before-cleanup")
                if props["LoadState"] != "not-found":
                    bind_invocation(props, config, invocation)
                    row, _ = command(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "--system",
                                      "stop", config["unit"]], output, report, "stop-owned-unit", timeout=12)
                    require(row["exit"] == 0 and not row["timed_out"], "original unit stop failed")
                    after = show(config["unit"], output, report, "unit-after-stop")
                    if after["LoadState"] != "not-found":
                        bind_invocation(after, config, invocation)
                        row, _ = command(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "--system",
                                          "reset-failed", config["unit"]], output, report, "reset-owned-unit")
                        require(row["exit"] == 0 and not row["timed_out"], "original unit reset failed")
                        after = show(config["unit"], output, report, "unit-after-reset")
                        if after["LoadState"] != "not-found":
                            bind_invocation(after, config, invocation)
                    require(after["LoadState"] == "not-found" or
                            (after["ActiveState"] == "inactive" and after["MainPID"] == "0"),
                            "original component unit remains active")
                    report["unit_after_cleanup"] = after
                report["original_unit_cleanup_complete"] = True
            except BaseException as error:
                report["cleanup_errors"].append(repr(error))
            if owned_parent:
                try:
                    require(report.get("original_unit_cleanup_complete", False)
                            and parent_pinned is not None,
                            "refuse parent cleanup without the original scope and child cleanup")
                    before_parent = show_parent(config, output, report, "parent-before-cleanup")
                    verify_parent_slice(before_parent, config, parent_pinned.parent_invocation)
                    cleanup_record = lambda value: record_parent_cleanup_observation(output, report, value)
                    report["original_parent_before_cleanup"] = observe_parent_zero(
                        parent_pinned, before_parent, config, cleanup_record)
                    final_parent = show_parent(config, output, report, "parent-empty-before-stop")
                    verify_parent_slice(final_parent, config, parent_pinned.parent_invocation)
                    row, _ = command(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "--system",
                                      "stop", config["owned_parent_slice"]],
                                     output, report, "stop-owned-parent", timeout=12)
                    require(row["exit"] == 0 and not row["timed_out"], "original parent stop failed")
                    after_parent = show_parent(config, output, report, "parent-after-stop")
                    report["parent_after_cleanup"] = after_parent
                    removal_record = lambda value: record_parent_removal_observation(output, report, value)
                    report["original_parent_after_cleanup"] = observe_parent_removed(
                        parent_pinned, after_parent, config, removal_record)
                    report["original_parent_cleanup_complete"] = True
                except BaseException as error:
                    report["cleanup_errors"].append("owned parent cleanup: " + repr(error))
            for name, selection in (("unit-journal", ["--unit", config["unit"]]),
                                    ("kernel-journal", ["--dmesg"])):
                try:
                    row, _ = command(["/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--boot",
                        "--no-pager", "--output=short-monotonic", "--since=@" + str(int(started_wall)),
                        "--until=@" + str(int(time.time()) + 1), *selection], output, report, name)
                    require(row["exit"] == 0 and not row["timed_out"], "bounded journal observation failed")
                except BaseException as error:
                    report["cleanup_errors"].append(name + ": " + repr(error))
        if "host_policy_before" in report:
            try:
                report["host_policy_after"] = host_policy()
                require(report["host_policy_after"] == report["host_policy_before"],
                        "host policy changed during component execution or cleanup")
            except BaseException as error:
                report["cleanup_errors"].append("host policy observation: " + repr(error))
        if pinned is not None:
            try:
                pinned.close()
            except BaseException as error:
                report["cleanup_errors"].append("original cgroup descriptor cleanup: " + repr(error))
        if parent_pinned is not None:
            try:
                parent_pinned.close()
            except BaseException as error:
                report["cleanup_errors"].append("owned parent descriptor cleanup: " + repr(error))
        if (report["cleanup_errors"] or not report.get("original_unit_cleanup_complete", False)
                or (owned_parent and not report.get("original_parent_cleanup_complete", False))):
            report["status"] = "FAILED"
        save(output / "REPORT.json", report)
        print(json.dumps({"status": report["status"], "report": str(output / "REPORT.json"), **flags()}))
    return 0 if report["status"] == "COMPONENT_PASSED" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    outer = sub.add_parser("driver")
    outer.add_argument("--runtime", type=Path, required=True)
    outer.add_argument("--expected-runtime", required=True)
    outer.add_argument("--output", type=Path, required=True)
    outer.add_argument("--owned-parent", action="store_true")
    inner = sub.add_parser("supervisor")
    inner.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    if args.mode == "supervisor":
        return supervisor(args.config)
    return driver(args.runtime, args.expected_runtime, args.output, owned_parent=args.owned_parent)


if __name__ == "__main__":
    raise SystemExit(main())
