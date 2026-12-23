#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Direct-exec CI observer ownership and quiescent, byte-preserving evidence.

This is a CI process/retention boundary, not a new HIA producer or timeout.
The observer keeps its entire original argv and owns its ordinary cleanup.
A snapshot never grants qualification; the existing outcome consumers do that.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import sys
import time

SCHEMA = "hepta.runtime.module-mcp-controller-exec.v1"
CAPTURE_SCHEMA = "hepta.runtime.module-mcp-stable-capture.v1"
OBSERVER = "experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py"
PROFILES = {
    "module": "module-built-classic-v9-object-development-v1",
    "core": "module-built-classic-v9-native-core-object-development-v1",
    "generation": "module-built-classic-v9-generational-object-development-v1",
    "generation_core": "module-built-classic-v9-generational-native-core-object-development-v1",
}
OPTIONS = frozenset({"runtime", "runtime-source", "expected-runtime-source", "hepta",
    "expected-hepta-source", "manifest", "expected-manifest-sha256",
    "expected-word-object-sha256", "expected-word-object-bytes",
    "expected-complete-object-sha256", "expected-complete-object-bytes", "worker-profile",
    "environment-profile", "output"})
MAX_FILES = 32768
MAX_FILE_BYTES = 1 << 30
MAX_TOTAL_BYTES = 8 << 30
# The exact owner labels emitted by the selected public observer's two
# emit_subject/replay_subjects calls and its original refusal controls.
COMPLETE_OWNER_LABELS = frozenset(
    subject + "-" + phase for subject in ("word", "complete") for phase in (
        "source-capture", "import", "core-admission", "emission-original", "encoding",
        "emission-controller-restart", "emission-fresh-worker")) | frozenset({
    "shared-refusal", "unissued-backend-refusal", "stale-backend-refusal",
    "object-execution-refusal", "hia_slot_status-object-only-refusal",
    "hia_rollback-object-only-refusal", "hia_adopt-object-only-refusal",
    "complete-borrowed-export-source-capture", "complete-borrowed-export-refusal"})


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, "repeated JSON member")
        value[key] = item
    return value


def document(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def identity(info):
    return {"dev": info.st_dev, "ino": info.st_ino, "uid": info.st_uid, "gid": info.st_gid,
            "mode": info.st_mode, "bytes": info.st_size,
            "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}


def canonical_directory(path):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "canonical existing directory required")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    if not (info.st_uid == os.geteuid() and not info.st_mode & 0o022):
        os.close(fd)
        raise ValueError("task-owned directory must not be group/other writable")
    return path, fd


def read(path, maximum=64 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= maximum,
                "bounded regular evidence file required")
        data = bytearray()
        while True:
            chunk = os.read(fd, min(1 << 20, maximum + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            require(len(data) <= maximum, "evidence file grew beyond its bound")
        require(len(data) == before.st_size and identity(os.fstat(fd)) == identity(before),
                "evidence file changed during read")
        return bytes(data)
    finally:
        os.close(fd)


def create_at(fd, name, raw):
    require(Path(name).name == name and name not in {".", ".."}, "one basename required")
    out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                  0o400, dir_fd=fd)
    try:
        with os.fdopen(out, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(out)


def proc_identity(pid):
    require(type(pid) is int and 1 < pid < 1 << 31, "bounded original PID required")
    raw = Path(f"/proc/{pid}/stat").read_text()
    tail = raw[raw.rindex(")") + 2:].split()
    return {"pid": pid, "start_ticks": int(tail[19]),
            "uid": Path(f"/proc/{pid}").stat().st_uid}


def boot_id():
    value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(re.fullmatch(r"[0-9a-f-]{36}", value) is not None, "kernel boot identity required")
    return value


def original_command(observer, arguments, *, require_new_output=True):
    values = {}
    pos = 0
    allowed = False
    while pos < len(arguments):
        item = arguments[pos]
        if item == "--allow-disposable-sshd":
            require(not allowed, "repeated disposable SSH admission")
            allowed = True
            pos += 1
            continue
        require(item.startswith("--") and item[2:] in OPTIONS and item[2:] not in values
                and pos + 1 < len(arguments), "closed original observer argument required")
        values[item[2:]] = arguments[pos + 1]
        pos += 2
    require(set(values) == OPTIONS and allowed
            and values["environment-profile"] == "github-disposable-ssh-v1",
            "entire original GitHub observer invocation required")
    kinds = [kind for kind, profile in PROFILES.items() if values["worker-profile"] == profile]
    require(len(kinds) == 1, "one original module profile required")
    kind = kinds[0]
    hepta = Path(values["hepta"]).resolve(strict=True)
    observer = Path(observer).resolve(strict=True)
    require(observer == hepta / OBSERVER, "observer must be the selected exact Hepta entry")
    output = Path(values["output"]).absolute()
    require(output.name == kind + "-mcp" and output.parent.resolve(strict=True) == output.parent
            and not output.is_symlink()
            and (not require_new_output or not output.exists()), "new original profile output required")
    for name in ("expected-runtime-source", "expected-hepta-source"):
        require(re.fullmatch(r"[0-9a-f]{40}", values[name]) is not None, "exact source commit required")
    for name in ("expected-manifest-sha256", "expected-word-object-sha256", "expected-complete-object-sha256"):
        require(re.fullmatch(r"[0-9a-f]{64}", values[name]) is not None, "exact original artifact pin required")
    for name in ("expected-word-object-bytes", "expected-complete-object-bytes"):
        require(values[name].isdigit() and 0 < int(values[name]) <= 1 << 20,
                "original bounded object size required")
    return kind, output, values, [sys.executable, "-I", "-B", str(observer), *arguments]


def direct_exec(observer, arguments):
    require(sys.platform == "linux" and sys.flags.isolated == 1 and sys.dont_write_bytecode
            and not sys.flags.optimize and os.geteuid() != 0, "original isolated nonroot Linux Python required")
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "real GitHub runner required")
    kind, output, values, command = original_command(observer, arguments)
    _, fd = canonical_directory(output.parent)
    try:
        executable = Path(sys.executable).resolve(strict=True)
        record = {"schema": SCHEMA, "profile": kind, "phase": "prepared_for_same_pid_exec",
            "process": proc_identity(os.getpid()), "boot_id": boot_id(),
            "created_monotonic_ns": time.monotonic_ns(), "command": command,
            "command_sha256": sha(wire(command)), "output": str(output),
            "source_commits": {name: values["expected-" + name + "-source"] for name in ("runtime", "hepta")},
            "observer_sha256": sha(read(Path(command[3]))),
            "python": {"path": str(executable), "sha256": sha(read(executable))},
            "scope": "direct exec identity only; no product success or descendant-cleanup claim"}
        create_at(fd, kind + "-mcp-controller.json", wire(record))
        log = os.open(kind + "-mcp.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                      0o600, dir_fd=fd)
        try:
            os.dup2(log, 1, inheritable=True)
            os.dup2(log, 2, inheritable=True)
        finally:
            os.close(log)
    finally:
        os.close(fd)
    # Same PID and original interpreter/argv. No tee or background writer sits
    # between the runner's cancellation target and the original observer.
    os.execve(sys.executable, command, dict(os.environ))
    raise AssertionError("execve returned")


def writer_exit(record):
    require(record.get("schema") == SCHEMA and record.get("boot_id") == boot_id(),
            "controller receipt belongs to another boot or schema")
    original = record["process"]
    require(type(original) is dict and set(original) == {"pid", "start_ticks", "uid"}
            and type(original["uid"]) is int and original["uid"] == os.geteuid()
            and type(original["start_ticks"]) is int and original["start_ticks"] > 0,
            "exact task-owned original controller identity required")
    try:
        current = proc_identity(original["pid"])
    except FileNotFoundError:
        return {"confirmed_exited": True, "observation": "original_proc_absent"}
    if current != original:
        return {"confirmed_exited": True, "observation": "pid_reused_after_original_exit", "current": current}
    try:
        fd = os.pidfd_open(original["pid"])
    except ProcessLookupError:
        return {"confirmed_exited": True, "observation": "original_pidfd_esrch"}
    try:
        exited = bool(select.select([fd], [], [], 0)[0])
    finally:
        os.close(fd)
    require(exited, "original controller is still alive; refuse live artifact publication")
    return {"confirmed_exited": True, "observation": "original_pidfd_exited"}


def scan(source_fd, destination_fd=None, prefix="", rows=None, budget=None):
    rows = {} if rows is None else rows
    budget = {"entries": 0, "files": 0, "bytes": 0} if budget is None else budget
    before = identity(os.fstat(source_fd))
    names = sorted(os.listdir(source_fd))
    for name in names:
        budget["entries"] += 1
        require(budget["entries"] <= MAX_FILES, "capture entry count exceeds its fixed bound")
        require(name not in {".", ".."} and "/" not in name, "ordinary archive basename required")
        observed = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
        require(observed.st_uid == os.geteuid(), "captured entry belongs to another user")
        relative = prefix + name
        if stat.S_ISDIR(observed.st_mode):
            require(not observed.st_mode & 0o7022, "protected nonspecial capture directory required")
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=source_fd)
            target = None
            try:
                require(identity(os.fstat(child)) == identity(observed), "capture directory was replaced")
                if destination_fd is not None:
                    os.mkdir(name, 0o700, dir_fd=destination_fd)
                    target = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=destination_fd)
                scan(child, target, relative + "/", rows, budget)
            finally:
                os.close(child)
                if target is not None:
                    os.close(target)
            continue
        require(stat.S_ISREG(observed.st_mode) and not observed.st_mode & 0o7000
                and 0 <= observed.st_size <= MAX_FILE_BYTES, "bounded regular nonspecial capture required")
        budget["files"] += 1
        budget["bytes"] += observed.st_size
        require(budget["files"] <= MAX_FILES and budget["bytes"] <= MAX_TOTAL_BYTES,
                "capture inventory exceeds its fixed bound")
        child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=source_fd)
        target = None
        try:
            require(identity(os.fstat(child)) == identity(observed), "capture file was replaced")
            if destination_fd is not None:
                target = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 0o400, dir_fd=destination_fd)
            digest = hashlib.sha256()
            total = 0
            while True:
                part = os.read(child, 1 << 20)
                if not part:
                    break
                total += len(part)
                require(total <= observed.st_size, "capture file grew")
                digest.update(part)
                if target is not None:
                    view = memoryview(part)
                    while view:
                        count = os.write(target, view)
                        require(count > 0, "capture write did not advance")
                        view = view[count:]
            require(total == observed.st_size and identity(os.fstat(child)) == identity(observed),
                    "capture file changed during copy")
            if target is not None:
                os.fsync(target)
            rows[relative] = {"identity": identity(observed), "bytes": total, "sha256": digest.hexdigest()}
        finally:
            os.close(child)
            if target is not None:
                os.close(target)
    require(identity(os.fstat(source_fd)) == before and sorted(os.listdir(source_fd)) == names,
            "capture directory changed during enumeration")
    return rows


def references(root, report):
    require(type(report) is dict and type(report.get("owner_observations")) is dict,
            "object report and original owner map required")
    if report.get("status") == "PASS":
        require(set(report["owner_observations"]) == COMPLETE_OWNER_LABELS,
                "PASS requires every original subject, replay and refusal owner")
    count = 0
    for label, row in report.get("owner_observations", {}).items():
        require(re.fullmatch(r"[A-Za-z0-9_-]{1,160}", label) is not None, "bounded owner label required")
        capture = row["capture"]
        ident = row["owner"]["id"]
        require(re.fullmatch(r"[A-Za-z0-9_-]{1,160}", ident) is not None
                and capture["job_id"] == ident, "exact original owner required")
        directory = root / ("owner-" + label)
        require(wire(document(read(directory / (ident + ".json")))) == wire(capture),
                "report capture index does not join the frozen original")
        for stream in ("stdout", "stderr"):
            pin = capture["streams"][stream]
            require(pin["path"] == ident + "." + stream, "original stream basename changed")
            require(type(pin["retained_bytes"]) is int and 0 <= pin["retained_bytes"] <= 64 << 20,
                    "bounded integer original stream byte count required")
            raw = read(directory / pin["path"])
            require(len(raw) == pin["retained_bytes"] and sha(raw) == pin["sha256"],
                    "report stream does not join the frozen original")
            if stream == "stdout":
                require(wire(document(raw)) == wire(row["worker"]), "frozen Worker report differs")
        count += 1
    return count


def retained_log(root, kind, target_fd):
    path = root / (kind + "-mcp.log")
    before = path.stat(follow_symlinks=False)
    require(before.st_uid == os.geteuid() and not before.st_mode & 0o7000,
            "task-owned nonspecial controller log required")
    raw = read(path)
    require(read(path) == raw and identity(path.stat(follow_symlinks=False)) == identity(before),
            "original controller log changed during capture")
    create_at(target_fd, path.name, raw)
    return {"path": path.name, "bytes": len(raw), "sha256": sha(raw), "identity": identity(before)}


def capture_profile(root, fd, kind, budget):
    owner_path = root / (kind + "-mcp-controller.json")
    output = root / (kind + "-mcp")
    if not owner_path.exists():
        require(not output.exists(), "original output exists without direct-exec ownership")
        return {"status": "NOT_STARTED"}
    owner_raw = read(owner_path, 1 << 20)
    record = document(owner_raw)
    command = record["command"]
    require(type(command) is list and len(command) > 4
            and command[1:3] == ["-I", "-B"], "original isolated observer command required")
    selected, selected_output, values, _ = original_command(
        command[3], command[4:], require_new_output=False)
    require(record["profile"] == kind == selected and record["output"] == str(output)
            and selected_output == output and record["phase"] == "prepared_for_same_pid_exec"
            and record["source_commits"] == {
                name: values["expected-" + name + "-source"] for name in ("runtime", "hepta")}
            and record["command_sha256"] == sha(wire(command)), "controller receipt binding differs")
    terminal = writer_exit(record)
    entry = {"controller": {"path": str(owner_path), "sha256": sha(owner_raw)},
             "controller_exit": terminal, "status": "CONTROLLER_EXITED_WITHOUT_OUTPUT"}
    if not output.exists():
        return entry
    destination = root / "mcp-capture-work" / output.name
    destination.mkdir(mode=0o700)
    _, source_fd = canonical_directory(output)
    _, target_fd = canonical_directory(destination)
    try:
        source_identity = identity(os.fstat(source_fd))
        rows = scan(source_fd, target_fd, budget=budget)
        require(scan(source_fd) == rows, "original files changed after controller exit/copy")
        require(identity(output.stat(follow_symlinks=False)) == source_identity,
                "original output directory was replaced")
    finally:
        os.close(source_fd)
        os.close(target_fd)
    require(read(owner_path, 1 << 20) == owner_raw, "original controller identity changed")
    report_path = destination / "report.json"
    entry["files"] = rows
    complete = True
    if report_path.exists():
        raw = read(report_path)
        entry["report"] = {"bytes": len(raw), "sha256": sha(raw)}
        try:
            report = document(raw)
            count = references(destination, report)
            entry["report"]["status"] = report.get("status")
            entry["original_owner_observations_joined"] = count
        except (ValueError, TypeError, KeyError, OSError) as exc:
            complete = False
            entry["reference_error"] = {"type": type(exc).__name__, "message": str(exc)}
    # A stable but incomplete failure snapshot is retained under a separate
    # path. Original outcome consumers never receive this incomplete report.
    area = "mcp-capture" if complete else "mcp-incomplete"
    _, published_fd = canonical_directory(destination)
    try:
        entry["controller_log"] = retained_log(root, kind, published_fd)
        create_at(published_fd, owner_path.name, owner_raw)
        os.rename(destination, root / area / output.name)
    finally:
        os.close(published_fd)
    entry.update(status="CAPTURED" if complete else "INCOMPLETE_REFERENCES", area=area)
    return entry


def capture(root):
    root, fd = canonical_directory(root)
    started = time.monotonic()
    result = {"schema": CAPTURE_SCHEMA, "status": "STARTED", "profiles": {},
              "product_qualification_granted": False, "processes_signalled": 0,
              "scope": "original controller exit then stable evidence copies; no descendant-cleanup claim"}
    try:
        os.mkdir("mcp-capture", 0o700, dir_fd=fd)
        os.mkdir("mcp-capture-work", 0o700, dir_fd=fd)
        os.mkdir("mcp-incomplete", 0o700, dir_fd=fd)
        budget = {"entries": 0, "files": 0, "bytes": 0}
        for kind in PROFILES:
            try:
                result["profiles"][kind] = capture_profile(root, fd, kind, budget)
            except Exception as exc:
                result["profiles"][kind] = {"status": "HOLD", "error": {
                    "type": type(exc).__name__, "message": str(exc)}}
        result["status"] = ("CAPTURED" if all(row["status"] in {
            "CAPTURED", "NOT_STARTED", "CONTROLLER_EXITED_WITHOUT_OUTPUT"}
            for row in result["profiles"].values()) else "HOLD")
    except BaseException as exc:
        result["status"] = "HOLD"
        result["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        result["elapsed_seconds"] = time.monotonic() - started
        create_at(fd, "mcp-capture-result.json", wire(result))
        os.close(fd)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("run")
    run.add_argument("observer", type=Path)
    run.add_argument("arguments", nargs=argparse.REMAINDER)
    retain = sub.add_parser("capture")
    retain.add_argument("root", type=Path)
    args = parser.parse_args(argv)
    if args.action == "run":
        direct_exec(args.observer, args.arguments)
        return 1
    result = capture(args.root)
    print(json.dumps({key: result[key] for key in ("schema", "status", "product_qualification_granted")}))
    return 0 if result["status"] == "CAPTURED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
