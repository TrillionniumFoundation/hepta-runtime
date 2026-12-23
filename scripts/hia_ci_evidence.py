#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Preserve closed seventh-profile CI evidence without archiving live writers.

This is evidence retention, not a worker, source, or execution admission.
Only the fresh run process owns descendants and may signal them. A later
finalizer never treats a serialized PID or receipt as permission to signal.
The original command, its per-operation limits, and the CI deadline are unchanged.
"""
from __future__ import annotations

import argparse
import ctypes
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tarfile
import time
import uuid
import gzip

SCHEMA = "hepta.runtime.closed-ci-evidence.v1"
MCP_NAME = "object-json-core-mcp"
MCP_MEMBERS = (MCP_NAME, MCP_NAME + ".private", MCP_NAME + ".log")
CLEANUP_SECONDS = 3
MAX_CHILDREN = 4096


class EvidenceError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid,
            st.st_gid, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def root_identity(st):
    # Child files legitimately change directory size/times/link count. They do
    # not authorize replacing its inode, owner or private directory mode.
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid)


def check_root(root, expected):
    _, current = ordinary_directory(root)
    require(root_identity(current) == expected, "original evidence root changed")


def ordinary_directory(path):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "ordinary evidence directory required")
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid(),
            "evidence directory must belong to this CI identity")
    return path, st


def create(path, data, mode=0o400):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(fd)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def stable_file(path):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                "ordinary single-link evidence file required")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read()
        require(len(raw) == before.st_size and identity(os.fstat(fd)) == identity(before)
                and identity(path.lstat()) == identity(before), "evidence file changed while read")
        return raw
    finally:
        os.close(fd)


def tree_entries(root, members=None):
    root, original = ordinary_directory(root)
    result = []
    def visit(path, relative):
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode) or stat.S_ISDIR(before.st_mode),
                "non-ordinary evidence member: " + relative)
        require(not stat.S_ISREG(before.st_mode) or before.st_nlink == 1,
                "linked evidence member: " + relative)
        result.append((relative, identity(before)))
        if stat.S_ISDIR(before.st_mode):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                require(identity(os.fstat(fd)) == identity(before), "evidence directory rebound")
                names = sorted(os.listdir(fd))
                for name in names:
                    require(name not in (".", "..") and "/" not in name and "\0" not in name,
                            "invalid evidence member name")
                    visit(path / name, relative + "/" + name if relative else name)
                require(identity(os.fstat(fd)) == identity(before)
                        and identity(path.lstat()) == identity(before), "evidence directory changed")
            finally:
                os.close(fd)
    if members is None:
        visit(root, "")
    else:
        require(type(members) in (tuple, list) and members and len(set(members)) == len(members)
                and all(type(n) is str and n and "/" not in n and n not in (".", "..")
                        for n in members), "explicit top-level evidence members required")
        for name in sorted(members):
            visit(root / name, name)
        require(identity(root.lstat()) == identity(original), "evidence root changed")
    return result


def publication_directory(frozen, label):
    frozen, _ = ordinary_directory(frozen)
    require(type(label) is str and label and all(c.isalnum() or c in "-_" for c in label),
            "invalid publication label")
    work, published = frozen / ".work", frozen / "published"
    for path in (work, published):
        if not path.exists():
            path.mkdir(mode=0o700)
        ordinary_directory(path)
    require(not (published / label).exists(), "evidence publication already exists")
    stage = work / (label + "-" + uuid.uuid4().hex)
    stage.mkdir(mode=0o700)
    return stage, published / label


def publish(stage, destination):
    # Nothing under published/ is visible until every file has closed and
    # fsynced. File bytes and names never change after this point. Linux needs
    # write permission on a moved directory while updating its parent link.
    for item in stage.iterdir():
        require(item.is_file() and not item.is_symlink(), "closed publication members required")
        require(stat.S_IMODE(item.stat().st_mode) == 0o400, "publication member is not read-only")
    fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(stage, destination)
    destination.chmod(0o500)
    fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish_record(frozen, label, value):
    stage, destination = publication_directory(frozen, label)
    create(stage / "report.json", wire(value))
    publish(stage, destination)
    return destination / "report.json"


class HashingReader:
    def __init__(self, stream):
        self.stream = stream
        self.hash = sha256()
        self.bytes = 0

    def read(self, size=-1):
        raw = self.stream.read(size)
        self.hash.update(raw)
        self.bytes += len(raw)
        return raw


def archive_closed(root, frozen, label, *, members=None, closure, expected_root=None):
    """Copy stable original bytes into one closed, atomically published archive."""
    root, root_stat = ordinary_directory(root)
    custody = root_identity(root_stat) if expected_root is None else expected_root
    check_root(root, custody)
    frozen, _ = ordinary_directory(frozen)
    require(not frozen.is_relative_to(root) and not root.is_relative_to(frozen),
            "snapshot destination must be outside the original evidence")
    entries = tree_entries(root, members)
    stage, destination = publication_directory(frozen, label)
    archive = stage / "original-evidence.tar.gz"
    inventory = []
    fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as output:
            with gzip.GzipFile(filename="", mode="wb", fileobj=output, compresslevel=1, mtime=0) as zipped:
                with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                    for relative, expected in entries:
                        path = root / relative
                        require(identity(path.lstat()) == expected, "member changed before copy")
                        mode = expected[2]
                        row = {"path": relative, "physical_identity": list(expected)}
                        info = tarfile.TarInfo("raw" + ("/" + relative if relative else ""))
                        info.mode, info.uid, info.gid = stat.S_IMODE(mode), expected[4], expected[5]
                        info.mtime = expected[7] / 1_000_000_000
                        if stat.S_ISDIR(mode):
                            info.type = tarfile.DIRTYPE
                            row["kind"] = "directory"
                            tar.addfile(info)
                        else:
                            source_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                            try:
                                require(identity(os.fstat(source_fd)) == expected,
                                        "member rebound before open")
                                with os.fdopen(source_fd, "rb", closefd=False) as source:
                                    reader = HashingReader(source)
                                    info.size = expected[6]
                                    tar.addfile(info, reader)
                                    require(reader.bytes == info.size and source.read(1) == b"",
                                            "member length changed")
                                    row.update(kind="file", bytes=reader.bytes,
                                               sha256=reader.hash.hexdigest())
                                require(identity(os.fstat(source_fd)) == expected
                                        and identity(path.lstat()) == expected,
                                        "member changed during copy")
                            finally:
                                os.close(source_fd)
                        inventory.append(row)
                    require(tree_entries(root, members) == entries, "evidence tree changed during copy")
                    check_root(root, custody)
            output.flush()
            os.fsync(fd)
        os.fchmod(fd, 0o400)
    finally:
        os.close(fd)
    raw = stable_file(archive)
    manifest = {"schema": SCHEMA, "status": "CLOSED_EVIDENCE_PRESERVED",
        "native_or_production_authority": False, "qualification_pass_claimed": False,
        "original_evidence_modified": False, "original_root": str(root),
        "original_root_device": root_stat.st_dev, "original_root_inode": root_stat.st_ino,
        "members": list(members) if members is not None else None,
        "closure": closure, "inventory": inventory,
        "archive": {"name": archive.name, "bytes": len(raw), "sha256": sha256(raw).hexdigest()}}
    create(stage / "manifest.json", wire(manifest))
    check_root(root, custody)
    publish(stage, destination)
    return manifest


def original_pre_mcp_stages():
    path = Path(__file__).with_name("hia_current_object_json_core_ci.py")
    spec = importlib.util.spec_from_file_location("ci_evidence_seventh_stages", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    require(module.STAGES.count("json_core_mcp") == 1, "original MCP stage differs")
    return tuple(name for name in module.STAGES if name != "json_core_mcp")


def checkpoint(root, frozen, steps):
    required = original_pre_mcp_stages()
    require(type(steps) is dict and all(type(steps.get(name)) is dict
            and steps[name].get("outcome") == "success"
            and steps[name].get("conclusion") == "success" for name in required),
            "all original pre-MCP stages must have succeeded")
    require(not any((root / name).exists() for name in MCP_MEMBERS),
            "MCP evidence already exists before its closed-stage checkpoint")
    return archive_closed(root, frozen, "before-mcp", closure={
        "kind": "all_original_pre_mcp_stage_outcomes", "required_stages": list(required),
        "outcomes": {name: {"outcome": steps[name]["outcome"],
                          "conclusion": steps[name]["conclusion"]} for name in required}})


def process_identity(pid):
    raw = Path("/proc/%d/stat" % pid).read_bytes()
    end = raw.rfind(b")")
    fields = raw[end + 2:].split()
    require(raw.startswith((str(pid) + " (").encode()) and end >= 0 and len(fields) >= 20,
            "invalid kernel process identity")
    return {"pid": pid, "ppid": int(fields[1]), "start_ticks": int(fields[19])}


def children():
    tasks = list(Path("/proc/self/task").iterdir())
    require(len(tasks) == 1 and tasks[0].name == str(os.getpid()),
            "evidence owner must remain a fresh single-threaded process")
    raw = (tasks[0] / "children").read_bytes()
    tokens = raw.split()
    require(len(tokens) <= MAX_CHILDREN and all(x.isdigit() for x in tokens),
            "owned child listing exceeded its bound")
    pids = [int(x) for x in tokens]
    require(len(set(pids)) == len(pids) and all(0 < n < 2**31 for n in pids),
            "invalid kernel child listing")
    return pids


def owned_identity(pid):
    item = process_identity(pid)
    require(item["ppid"] == os.getpid(), "refusing to signal a process not owned by this supervisor")
    return item


def configure_owner(parent):
    require(sys.platform == "linux" and hasattr(os, "waitid") and hasattr(os, "WNOWAIT"),
            "Linux waitid ownership is required; no PID-file fallback")
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL and not children(),
            "fresh child ownership required")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.restype = ctypes.c_int
    require(libc.prctl(36, 1, 0, 0, 0) == 0, "subreaper unavailable")
    observed = ctypes.c_int()
    require(libc.prctl(37, ctypes.byref(observed), 0, 0, 0) == 0 and observed.value == 1,
            "subreaper readback failed")
    require(libc.prctl(1, signal.SIGTERM, 0, 0, 0) == 0 and os.getppid() == parent,
            "owner parent changed")


def mcp_cleanup_complete(path):
    value = json.loads(stable_file(path))
    require(type(value) is dict and value.get("schema") == "hepta.runtime.current-v9-module-mcp.v1",
            "original MCP report required before full evidence preservation")
    require(value.get("environment_profile") == "github-disposable-ssh-v1",
            "this CI preservation path requires the original disposable environment")
    require(value.get("cleanup_errors") == [], "original MCP cleanup remains unconfirmed")
    sessions = value.get("transport_sessions")
    jobs = value.get("final_owned_jobs")
    require(type(sessions) is list and sessions
            and all(type(s) is dict and type(s.get("returncode")) is int for s in sessions),
            "original controller terminal observations missing")
    require(type(jobs) is list and all(type(j) is dict and type(j.get("job_id")) is str
            and j["job_id"] and j.get("terminal_publication_confirmed") is True for j in jobs)
            and len({j["job_id"] for j in jobs}) == len(jobs),
            "original remote owner terminal observations missing")
    return {"original_report_status": value.get("status"),
            "controller_returncodes": [s["returncode"] for s in sessions],
            "remote_owned_job_ids": [j["job_id"] for j in jobs],
            "remote_termination_observed_by": "original MCP finally path, not serialized PIDs",
            "cleanup_errors": []}


def run(root, frozen, command):
    require(type(command) is list and command and all(type(v) is str and v and "\0" not in v for v in command),
            "explicit original argv required")
    root, root_stat = ordinary_directory(root)
    ordinary_directory(frozen)
    before = json.loads(stable_file(frozen / "published/before-mcp/manifest.json"))
    require(before.get("status") == "CLOSED_EVIDENCE_PRESERVED"
            and before.get("original_root") == str(root)
            and before.get("original_root_device") == root_stat.st_dev
            and before.get("original_root_inode") == root_stat.st_ino,
            "original closed-stage checkpoint or root changed")
    require(not any((root / name).exists() for name in MCP_MEMBERS),
            "fresh MCP output and log required")
    interrupted = []
    def notice(number, _frame):
        if len(interrupted) < 16:
            interrupted.append(number)
    signal.signal(signal.SIGINT, notice)
    signal.signal(signal.SIGTERM, notice)
    report = {"schema": SCHEMA, "status": "HOLD", "native_or_production_authority": False,
        "qualification_pass_claimed": False, "command": list(command),
        "original_operation_limits_changed": False, "parent_deadline_extended": False,
        "interrupted_signals": interrupted, "cleanup_seconds": CLEANUP_SECONDS,
        "supervisor_pid": os.getpid(), "direct_and_adopted_children": [],
        "historical_descendant_inventory_complete": False, "cleanup": {"complete": False},
        "full_mcp_raw_preserved": False}
    process = None
    cancellation_cleanup_deadline = None
    configured = False
    observed = {}
    started = time.monotonic_ns()
    parent = os.getppid()
    def remember(pid):
        item = owned_identity(pid)
        key = (pid, item["start_ticks"])
        if key not in observed:
            observed[key] = item
            report["direct_and_adopted_children"].append(item)
        return key
    try:
        configure_owner(parent)
        configured = True
        require(not interrupted, "interrupted before original MCP launch")
        fd = os.open(root / (MCP_NAME + ".log"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb", buffering=0) as log:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log,
                stderr=subprocess.STDOUT, close_fds=True, start_new_session=True)
        report["leader_pid"] = process.pid
        remember(process.pid)
        while not interrupted:
            info = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if info is not None:
                break
            # Long-lived commands can leave exited, adopted grandchildren.
            # Reap those actual terminal children while the leader is running,
            # before they accumulate beyond the unchanged kernel-list bound.
            for pid in children():
                if pid == process.pid:
                    continue
                terminal = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if terminal is None:
                    continue
                remember(pid)
                reaped, _ = os.waitpid(pid, os.WNOHANG)
                require(reaped == pid, "owned terminal child was not reaped")
            time.sleep(0.05)
        if interrupted:
            cancellation_cleanup_deadline = time.monotonic() + CLEANUP_SECONDS
            # Let the original observer reconcile its own MCP job IDs first.
            # No signal is sent to a PID taken from a file or a foreign process.
            if os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                remember(process.pid)
                os.kill(process.pid, signal.SIGINT)
            graceful = cancellation_cleanup_deadline - CLEANUP_SECONDS / 3
            while time.monotonic() < graceful:
                if os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                    break
                time.sleep(0.01)
    except BaseException as exc:
        report["error"] = type(exc).__name__ + ": " + str(exc)
    finally:
        cleanup = report["cleanup"]
        cleanup.update(observed_echild=False, errors=[], remaining_children=None,
                       unexpected_live_descendants=False)
        deadline = cancellation_cleanup_deadline or (time.monotonic() + CLEANUP_SECONDS)
        while configured and time.monotonic() < deadline:
            try:
                for pid in children():
                    remember(pid)
                    terminal = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if terminal is None:
                        if not interrupted and process is not None and pid != process.pid:
                            cleanup["unexpected_live_descendants"] = True
                        # An unreaped, actual direct child cannot be replaced by
                        # a reused PID. Orphaned setsid descendants are adopted.
                        os.kill(pid, signal.SIGKILL)
                while True:
                    try:
                        info = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    except ChildProcessError:
                        cleanup["observed_echild"] = True
                        break
                    if info is None:
                        break
                    remember(info.si_pid)
                    pid, status = os.waitpid(info.si_pid, os.WNOHANG)
                    require(pid == info.si_pid, "owned terminal child was not reaped")
                    if process is not None and pid == process.pid:
                        process.returncode = os.waitstatus_to_exitcode(status)
                        report["returncode"] = process.returncode
                if cleanup["observed_echild"]:
                    cleanup["remaining_children"] = children()
                    cleanup["complete"] = not cleanup["remaining_children"]
                    break
            except BaseException as exc:
                cleanup["errors"].append(type(exc).__name__ + ": " + str(exc))
                break
            time.sleep(0.01)
        report["elapsed_ns"] = time.monotonic_ns() - started
        try:
            require(configured and cleanup["complete"] and not cleanup["errors"],
                    "owned writer termination was not confirmed")
            check_root(root, root_identity(root_stat))
            mcp = mcp_cleanup_complete(root / MCP_NAME / "report.json")
            check_root(root, root_identity(root_stat))
            archive_closed(root, frozen, "mcp", members=MCP_MEMBERS,
                expected_root=root_identity(root_stat),
                closure={"kind": "live_supervisor_then_original_MCP_terminal_observations",
                    "kernel_echild": True, "cleanup": cleanup, **mcp})
            check_root(root, root_identity(root_stat))
            report["full_mcp_raw_preserved"] = True
        except BaseException as exc:
            report["preservation_error"] = type(exc).__name__ + ": " + str(exc)
        if (not interrupted and "error" not in report and report.get("returncode") == 0
                and cleanup["complete"] and not cleanup["unexpected_live_descendants"]
                and report["full_mcp_raw_preserved"] and mcp["original_report_status"] == "PASS"):
            report["status"] = "ORIGINAL_COMMAND_COMPLETED_AND_EVIDENCE_CLOSED"
        publish_record(frozen, "mcp-owner", report)
    print(json.dumps({"status": report["status"], "full_mcp_raw_preserved": report["full_mcp_raw_preserved"]}))
    return 0 if report["status"] == "ORIGINAL_COMMAND_COMPLETED_AND_EVIDENCE_CLOSED" else 1


def verify_archive_publication(path, root):
    ordinary_directory(path)
    manifest = json.loads(stable_file(path / "manifest.json"))
    root, physical = ordinary_directory(root)
    require(type(manifest) is dict and manifest.get("schema") == SCHEMA
            and manifest.get("status") == "CLOSED_EVIDENCE_PRESERVED"
            and manifest.get("original_root") == str(root)
            and manifest.get("original_root_device") == physical.st_dev
            and manifest.get("original_root_inode") == physical.st_ino,
            "closed archive belongs to a different original root")
    expected = manifest.get("archive")
    require(type(expected) is dict and set(expected) == {"name", "bytes", "sha256"}
            and expected["name"] == "original-evidence.tar.gz"
            and type(expected["bytes"]) is int and expected["bytes"] >= 0,
            "closed archive binding missing")
    raw = stable_file(path / expected["name"])
    require(len(raw) == expected["bytes"] and sha256(raw).hexdigest() == expected["sha256"],
            "closed archive bytes differ from their manifest")
    return manifest


def finalize(root, frozen):
    # Even after SIGKILL, only completed atomic publications are uploaded.
    # This function never kills, resumes or replays a process from a receipt.
    root, _ = ordinary_directory(root)
    ordinary_directory(frozen)
    value = {"schema": SCHEMA, "status": "HOLD", "native_or_production_authority": False,
        "qualification_pass_claimed": False, "original_evidence_modified": False,
        "signals_sent": 0, "unknown_original_processes_replayed": False,
        "full_mcp_raw_preserved": False, "original_stage_records": {}, "publications": {}}
    for name in ("steps.json", "stage-outcomes.json"):
        path = root / name
        if path.exists():
            raw = stable_file(path)
            value["original_stage_records"][name] = {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                "value": json.loads(raw)}
    for label in ("before-mcp", "mcp", "mcp-owner"):
        path = frozen / "published" / label
        if not path.exists():
            continue
        ordinary_directory(path)
        items = {}
        for member in sorted(path.iterdir()):
            raw = stable_file(member)
            items[member.name] = {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
        value["publications"][label] = items
    try:
        owner = json.loads(stable_file(frozen / "published/mcp-owner/report.json"))
        require(type(owner) is dict and owner.get("schema") == SCHEMA
                and owner.get("full_mcp_raw_preserved") is True
                and owner.get("cleanup", {}).get("complete") is True
                and owner.get("cleanup", {}).get("observed_echild") is True
                and owner.get("cleanup", {}).get("errors") == [],
                "MCP owner did not confirm closed raw evidence")
        verify_archive_publication(frozen / "published/before-mcp", root)
        verify_archive_publication(frozen / "published/mcp", root)
        value["full_mcp_raw_preserved"] = True
        value["status"] = "CLOSED_PHASE_EVIDENCE_RETAINED"
    except (OSError, ValueError, EvidenceError) as exc:
        value["reason"] = type(exc).__name__ + ": " + str(exc)
    publish_record(frozen, "finalization", value)
    return 0 if value["full_mcp_raw_preserved"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("checkpoint", "run", "finalize"):
        p = sub.add_parser(name)
        p.add_argument("--root", type=Path, required=True)
        p.add_argument("--frozen", type=Path, required=True)
        if name == "run":
            p.add_argument("original_command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.action == "checkpoint":
        checkpoint(args.root, args.frozen, json.loads(os.environ["HIA_CI_STEPS_JSON"]))
        return 0
    if args.action == "run":
        command = args.original_command
        require(command and command[0] == "--", "original command must follow --")
        return run(args.root, args.frozen, command[1:])
    return finalize(args.root, args.frozen)


if __name__ == "__main__":
    raise SystemExit(main())
