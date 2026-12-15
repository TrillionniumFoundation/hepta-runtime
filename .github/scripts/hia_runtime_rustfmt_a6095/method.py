"""Disabled fixed-source official Rust 1.95.0 formatting capture.

This produces a reviewable formatting candidate. It does not type-check, test,
project the catalog/REA ledger, execute the Runtime, or qualify a deployment.
The original source tree and every changed Rust before/after body are retained.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import time

POLICY_ENABLED = True
STREAM_CAP = 4 << 20
CLEANUP_SECONDS = 3.0
POST_RESERVE = 30.0
SOURCE_FILE_CAP = 16 << 20
POLICY = json.loads(r'''{"schema":"hia.audit.runtime-rustfmt-plan.v1","source":{"repository":"TrillionniumFoundation/hepta-runtime","commit":"8cad176519fa1a9ba9cfac8d799f6999fd985025","parents":["70ff5927b1605cef632ea5c15c2bd6847a2d4886","80a404c0f6d35d37f384e5125c7423ab13de7923"],"tree":"bf63331d2aaa32e05cd2f8ea48e6e6757b73dcf8","files":9758,"bytes":408476708,"map":{"bytes":2077756,"sha256":"b90dd4199eeb3ac0ea0fb793c83fae5647901097fa8c122a3cd75f576231cb74","git_blob":"454c53378ab53e3177b098515a77dda63a73621b"}},"carrier":{"repository":"TrillionniumFoundation/hepta-runtime","parent":"b0d6dbb7154b8476ef89ae1336210e495889c31e","branch":"audit/hia-runtime-rustfmt-a6095","event":"push","attempt":1},"python":"3.14.10","rust":{"toolchain":"1.95.0","target":"x86_64-unknown-linux-gnu","profile":"minimal","components":["rustfmt"],"format_argv":["cargo","+1.95.0","fmt","--all"],"check_argv":["cargo","+1.95.0","fmt","--all","--","--check"],"edition":"2021"},"fixed_inputs":{"Cargo.toml":{"path":"Cargo.toml","mode":"100644","git_blob":"af0960b6ad360f26589de66e26cdcabe2fb3266f","bytes":4259,"sha256":"bf00111f6ec88df9df4d0d1d14c125a64ce4f6bdc6724ba20e70498f56dcae7f"},"Cargo.lock":{"path":"Cargo.lock","mode":"100644","git_blob":"23768e4ae7b4ba44d568134e91476b1c82069887","bytes":90188,"sha256":"1509860cac0e7f26e6a845edfec1c87ae3bd92380ecaa357457e5263e861d631"},"rustfmt.toml":{"path":"rustfmt.toml","mode":"100644","git_blob":"218e203215e949dd53a7fef74c0bc306914d9e39","bytes":17,"sha256":"bce79651b2e2ff42e1c54b9a26c5e17af5222f9f65ab51d9563a48fd159dae84"}},"change_policy":{"only_existing_paths_ending_rs":true,"member_set_unchanged":true,"mode_unchanged":true,"non_rust_bytes_unchanged":true,"rust_paths":645,"before_rust_bytes":11269423,"before_one_rust_max":369987,"changed_body_review_required":true,"catalog_family_and_ledger_still_stale":true},"bounds":{"whole_seconds":300,"post_seconds":30,"cleanup_seconds":3,"install_seconds":120,"format_seconds":60,"check_seconds":60,"other_seconds":30,"per_stream_bytes":4194304,"per_source_file_bytes":16777216,"per_rust_file_bytes":1048576,"all_rust_bytes":16777216,"changed_before_plus_after_bytes":33554432,"map_bytes":4194304,"evidence_bytes":67108864},"scope":{"typecheck":false,"clippy":false,"tests":false,"native":false,"mcp":false,"formal":false,"source_projection":false,"publish":false,"raw_reference_authenticity":"NOT_REVERIFIED","common_pairing":"HOLD","rustfmt_candidate_not_semantic_diff_approval":true}}''')

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def wire(value):
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                      allow_nan=False).encode("utf-8") + b"\n"

def save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        if stream.write(raw) != len(raw):
            raise OSError("incomplete evidence write")
        stream.flush()
        os.fsync(stream.fileno())
    return pin(raw)

def platform_precheck():
    if (sys.platform != "linux" or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
            or any(not hasattr(os, name) for name in (
                "waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT", "getpgid", "getsid", "killpg"))):
        raise RuntimeError("default SIGCHLD and unreaped Linux waitid/PG/SID observation are required")

def observe_leader(process):
    value = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    if value is not None and value.si_pid != process.pid:
        raise RuntimeError("waitid returned a different leader")
    return value

def signal_original_group(process, which, events):
    # No wait()/poll()/waitpid() has reaped this original leader.
    pgid, sid = os.getpgid(process.pid), os.getsid(process.pid)
    if pgid != process.pid or sid != process.pid:
        raise RuntimeError("original unreaped leader no longer has its exact PGID/SID")
    os.killpg(process.pid, which)
    events.append({"signal": int(which), "pgid": pgid, "sid": sid,
                   "leader_not_reaped": True})

def cleanup_original_group(process):
    """At most TERM/KILL then reap in one three-second cleanup window.

    This covers the original leader/process group, not subreaper ECHILD or
    escaped descendants. Every destructive signal precedes leader reaping.
    """
    began = time.monotonic()
    until = began + CLEANUP_SECONDS
    record = {"scope": "original process group and leader only", "signals": [],
              "leader_reaped": False, "ECHILD_claimed": False,
              "escaped_descendants_excluded": False, "status": "FAILED"}
    try:
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            raise RuntimeError("SIGCHLD disposition changed before cleanup")
        observe_leader(process)
        signal_original_group(process, signal.SIGTERM, record["signals"])
        remaining = until - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Source group cleanup deadline before final signal")
        time.sleep(min(0.05, remaining))
        observe_leader(process)
        signal_original_group(process, signal.SIGKILL, record["signals"])
        remaining = until - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Source group cleanup deadline before leader reap")
        record["exit_code"] = process.wait(timeout=remaining)
        record["leader_reaped"] = True
        if time.monotonic() >= until:
            raise TimeoutError("Source group cleanup completed late")
        record["status"] = "GROUP_SIGNALED_AND_LEADER_REAPED"
    except BaseException as error:
        record["failure"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        record["seconds"] = time.monotonic() - began
        process._hia_source_cleanup_record = record
    return record

def stream_observation(path):
    """An original stream prefix is never called complete or assigned its full pin."""
    if not path.exists():
        return {"available": False, "complete": False, "pin": None}
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("original stream must remain an ordinary single-link file")
        raw = stream.read(STREAM_CAP + 1)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
              "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    stable = (tuple(getattr(before, k) for k in fields) ==
              tuple(getattr(after, k) for k in fields) ==
              tuple(getattr(path.stat(follow_symlinks=False), k) for k in fields))
    complete = stable and before.st_size == len(raw) and len(raw) <= STREAM_CAP
    return {"available": True, "complete": complete, "observed_size": before.st_size,
            "stable": stable, "over_acceptance_cap": before.st_size > STREAM_CAP,
            "pin": pin(raw) if complete else None,
            "observed_prefix": None if complete else pin(raw[:STREAM_CAP])}

def run_phase(label, argv, budget, *, source, env, evidence, deadline):
    if re.fullmatch("[a-z0-9-]+", label) is None or budget not in (30.0, 60.0, 120.0):
        raise ValueError("fixed Source phase label/budget required")
    began = time.monotonic()
    if began + budget + CLEANUP_SECONDS >= deadline - POST_RESERVE:
        raise TimeoutError("insufficient original remaining Source window for a new phase")
    end = began + budget
    stdout, stderr = evidence / (label + ".stdout"), evidence / (label + ".stderr")
    process = leader = cleanup = original_error = cleanup_error = None
    timed_out = exceeded = False
    item = {"label": label, "argv": [str(x) for x in argv], "per_command_seconds": budget,
            "cleanup_seconds": CLEANUP_SECONDS, "status": "FAILED", "exit_code": None,
            "stdout": None, "stderr": None}
    try:
        platform_precheck()
        with stdout.open("xb") as out, stderr.open("xb") as err:
            stdout.chmod(0o600)
            stderr.chmod(0o600)
            process = subprocess.Popen(argv, cwd=source, env=env, stdin=subprocess.DEVNULL,
                                       stdout=out, stderr=err, start_new_session=True)
            while True:
                leader = observe_leader(process)
                exceeded = stdout.stat().st_size > STREAM_CAP or stderr.stat().st_size > STREAM_CAP
                timed_out = time.monotonic() >= end
                if leader is not None or exceeded or timed_out:
                    break
                time.sleep(min(0.01, max(0.0, end - time.monotonic())))
    except BaseException as error:
        original_error = error
        raise
    finally:
        # Exceptional waitid/stat/control-signal paths use the same cleanup.
        if process is not None:
            try:
                cleanup = cleanup_original_group(process)
            except BaseException as error:
                cleanup_error = error
                cleanup = getattr(process, "_hia_source_cleanup_record", None)
        try:
            item["stdout"] = stream_observation(stdout)
            item["stderr"] = stream_observation(stderr)
            exceeded = exceeded or any(row.get("over_acceptance_cap", False)
                                       for row in (item["stdout"], item["stderr"]))
            item.update({
                "seconds": time.monotonic() - began, "timed_out": timed_out,
                "capture_cap_exceeded": exceeded, "leader_observed_without_reaping": leader is not None,
                "cleanup": cleanup, "exit_code": cleanup.get("exit_code") if cleanup else None,
                "original_failure": ({"type": type(original_error).__name__, "message": str(original_error)}
                                     if original_error is not None else None),
                "cleanup_failure": ({"type": type(cleanup_error).__name__, "message": str(cleanup_error)}
                                    if cleanup_error is not None else None),
            })
            if (original_error is None and cleanup_error is None and leader is not None
                    and not timed_out and not exceeded and cleanup is not None
                    and cleanup["status"] == "GROUP_SIGNALED_AND_LEADER_REAPED"
                    and cleanup["exit_code"] == 0
                    and all(row.get("complete") is True for row in (item["stdout"], item["stderr"]))
                    and time.monotonic() < deadline - POST_RESERVE):
                item["status"] = "EXIT_ZERO"
            save(evidence / (label + ".command.json"), wire(item))
        except BaseException as evidence_error:
            if original_error is None or not isinstance(evidence_error, Exception):
                raise
        if cleanup_error is not None and (original_error is None or not isinstance(cleanup_error, Exception)):
            raise cleanup_error
    if item["status"] != "EXIT_ZERO":
        raise RuntimeError("Source phase did not complete within its original boundary: " + label)
    return item

def read_stable(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_mode & 0o022
                or not 0 <= before.st_size <= limit):
            raise ValueError("fixed input must remain bounded/regular/single-link/non-writable")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
              "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    if (len(raw) != before.st_size
            or tuple(getattr(before, k) for k in fields) !=
               tuple(getattr(after, k) for k in fields)
            or tuple(getattr(before, k) for k in fields) !=
               tuple(getattr(path.stat(follow_symlinks=False), k) for k in fields)):
        raise ValueError("fixed input changed during complete read")
    return raw, before

def read_pinned(path, expected, limit):
    raw, _ = read_stable(path, limit)
    if pin(raw) != expected:
        raise ValueError("fixed method input bytes differ: " + path.name)
    return raw

def check_deadline(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("original Source projection deadline exhausted")


def exact(value, expected, label):
    if wire(value) != wire(expected):
        raise ValueError(label)


def safe_relative(value):
    if (not isinstance(value, str) or not value or "\\" in value or ":" in value
            or PurePosixPath(value).is_absolute() or ".." in PurePosixPath(value).parts
            or PurePosixPath(value).as_posix() != value):
        raise ValueError("exact ordinary source path required")
    return value


def git_tree(rows):
    root = {}
    for row in rows:
        parts = safe_relative(row["path"]).split("/")
        target = root
        for name in parts[:-1]:
            target = target.setdefault(name, {})
            if not isinstance(target, dict):
                raise ValueError("Git source file/directory collision")
        if parts[-1] in target:
            raise ValueError("duplicate Git source leaf")
        target[parts[-1]] = (row["mode"], row["git_blob"])
    def finish(node):
        items = []
        for name, value in node.items():
            if isinstance(value, dict):
                mode, sha, key = "40000", finish(value), name + "/"
            else:
                mode, sha = value
                key = name
            items.append((key.encode("utf-8"), mode.encode() + b" " +
                          name.encode("utf-8") + b"\0" + bytes.fromhex(sha)))
        payload = b"".join(value for _, value in sorted(items))
        return hashlib.sha1(b"tree " + str(len(payload)).encode() + b"\0" + payload).hexdigest()
    return finish(root)



def require(condition, message):
    if not condition:
        raise ValueError(message)


def write_record(evidence, name, value, deadline):
    check_deadline(deadline)
    safe_relative(name)
    raw = wire(value)
    require(len(raw) <= POLICY["bounds"]["map_bytes"], "one record byte bound")
    result = save(evidence / name, raw)
    check_deadline(deadline)
    return result


def stream_tool(path, deadline):
    """Observe an explicitly selected tool, including its ordinary proxy link."""
    original = Path(path)
    require(original.is_absolute(), "absolute tool path required")
    link = original.lstat()
    require(stat.S_ISREG(link.st_mode) or stat.S_ISLNK(link.st_mode),
            "tool path must be a regular file or an explicit ordinary proxy")
    resolved = original.resolve(strict=True)
    fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and not before.st_mode & 0o022
                and 0 < before.st_size <= 64 << 20, "tool file bound or mode")
        digest = hashlib.sha256()
        blob = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
        length = 0
        while True:
            check_deadline(deadline)
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            length += len(chunk)
            require(length <= 64 << 20, "tool grew beyond its byte bound")
            digest.update(chunk)
            blob.update(chunk)
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
                  "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(length == before.st_size and
                tuple(getattr(before, k) for k in fields) ==
                tuple(getattr(os.fstat(fd), k) for k in fields) ==
                tuple(getattr(resolved.stat(follow_symlinks=False), k) for k in fields),
                "tool changed during observation")
        link_after = original.lstat()
        require(tuple(getattr(link, k) for k in fields) ==
                tuple(getattr(link_after, k) for k in fields)
                and original.resolve(strict=True) == resolved,
                "tool proxy changed during observation")
        return {
            "path": str(original), "resolved": str(resolved),
            "proxy_target": os.readlink(original) if stat.S_ISLNK(link.st_mode) else None,
            "mode": stat.S_IMODE(before.st_mode),
            "file": {"bytes": length, "sha256": digest.hexdigest(),
                     "git_blob": blob.hexdigest()},
        }
    finally:
        os.close(fd)


def tool_snapshot(paths, deadline):
    return {name: stream_tool(path, deadline) for name, path in sorted(paths.items())}


def read_map(path):
    raw = read_pinned(path, POLICY["source"]["map"], POLICY["bounds"]["map_bytes"])
    value = json.loads(raw)
    require(value["candidate_tree"] == POLICY["source"]["tree"]
            and value["file_count"] == POLICY["source"]["files"]
            and value["source_total_bytes"] == POLICY["source"]["bytes"],
            "fixed author map header differs")
    rows = value["files"]
    names = [safe_relative(row["path"]) for row in rows]
    require(len(rows) == len(set(names)) == POLICY["source"]["files"],
            "complete unique author source map required")
    require(all(row["mode"] in ("100644", "100755")
                and type(row["bytes"]) is int
                and 0 <= row["bytes"] <= SOURCE_FILE_CAP
                and re.fullmatch("[0-9a-f]{40}", row["git_blob"])
                for row in rows), "unsupported source map entry")
    require(sum(row["bytes"] for row in rows) == POLICY["source"]["bytes"]
            and git_tree(rows) == POLICY["source"]["tree"], "author true tree differs")
    rust = [row for row in rows if row["path"].endswith(".rs")]
    require(len(rust) == POLICY["change_policy"]["rust_paths"]
            and sum(row["bytes"] for row in rust) ==
                POLICY["change_policy"]["before_rust_bytes"]
            and max(row["bytes"] for row in rust) ==
                POLICY["change_policy"]["before_one_rust_max"],
            "fixed Rust inventory differs")
    return raw, value


def source_snapshot(source, expected, deadline, *, keep_rust):
    files = expected["files"]
    wanted = {safe_relative(row["path"]) for row in files}
    require(len(wanted) == len(files), "duplicate source path")
    directories = {""}
    for name in wanted:
        parts = name.split("/")
        directories.update("/".join(parts[:i]) for i in range(1, len(parts)))
    seen, visited, pending = set(), set(), [("", source)]
    while pending:
        prefix, folder = pending.pop()
        check_deadline(deadline)
        require(prefix not in visited and prefix in directories,
                "unexpected source directory")
        visited.add(prefix)
        with os.scandir(folder) as entries:
            for entry in entries:
                check_deadline(deadline)
                name = prefix + "/" + entry.name if prefix else entry.name
                if not prefix and entry.name == ".git":
                    require(entry.is_dir(follow_symlinks=False) and not entry.is_symlink(),
                            "ordinary checkout .git directory required")
                    continue
                require(not entry.is_symlink(), "source symlink refused")
                if entry.is_dir(follow_symlinks=False):
                    require(name in directories, "untracked source directory")
                    pending.append((name, Path(entry.path)))
                elif entry.is_file(follow_symlinks=False):
                    require(name in wanted and name not in seen, "untracked source file")
                    seen.add(name)
                else:
                    raise ValueError("nonregular source member")
                require(len(seen) + len(visited) + len(pending) <=
                        len(wanted) + len(directories), "source enumeration bound")
    require(seen == wanted and visited == directories, "source membership differs")
    rows, rust, rust_bytes = [], {}, 0
    for original in files:
        check_deadline(deadline)
        path = source / original["path"]
        require(path.resolve(strict=True) == path, "source path alias refused")
        raw, info = read_stable(path, SOURCE_FILE_CAP)
        row = {"path": original["path"],
               "mode": "100755" if info.st_mode & 0o111 else "100644", **pin(raw)}
        rows.append(row)
        if original["path"].endswith(".rs"):
            require(len(raw) <= POLICY["bounds"]["per_rust_file_bytes"],
                    "one Rust input byte bound")
            rust_bytes += len(raw)
            require(rust_bytes <= POLICY["bounds"]["all_rust_bytes"],
                    "complete Rust input byte bound")
            if keep_rust:
                raw.decode("utf-8", errors="strict")
                rust[original["path"]] = raw
    check_deadline(deadline)
    snapshot = {
        "schema": "hia.audit.runtime-rustfmt-source-map.v1",
        "files": rows, "file_count": len(rows),
        "total_bytes": sum(row["bytes"] for row in rows), "tree": git_tree(rows),
    }
    return snapshot, rust


def initial_matches(observed, expected):
    require(observed["file_count"] == POLICY["source"]["files"]
            and observed["total_bytes"] == POLICY["source"]["bytes"]
            and observed["tree"] == POLICY["source"]["tree"],
            "complete initial source identity differs")
    actual = {row["path"]: row for row in observed["files"]}
    for row in expected["files"]:
        require(all(actual[row["path"]][key] == row[key]
                    for key in ("path", "mode", "bytes", "git_blob")),
                "initial tracked source bytes differ")
    for name, row in POLICY["fixed_inputs"].items():
        require(all(actual[name][key] == row[key]
                    for key in ("path", "mode", "bytes", "git_blob", "sha256")),
                "manifest/lock/rustfmt config differs")


def rust_only_changes(before, after):
    old = {row["path"]: row for row in before["files"]}
    new = {row["path"]: row for row in after["files"]}
    require(len(old) == len(new) == POLICY["source"]["files"]
            and set(old) == set(new), "formatting changed source membership")
    changed = []
    for path in old:
        require(old[path]["mode"] == new[path]["mode"], "formatting changed source mode")
        if old[path] != new[path]:
            require(path.endswith(".rs"), "formatter changed a non-Rust source")
            changed.append(path)
    return sorted(changed)


def preserve_changes(evidence, names, before_rust, after_rust, deadline, *, stem="", retained_bytes=0):
    require(stem in ("", "failed-final-"), "fixed changed-source evidence prefix required")
    before_root = evidence / (stem + "changed-before")
    after_root = evidence / (stem + "changed-after")
    before_root.mkdir(mode=0o700)
    after_root.mkdir(mode=0o700)
    rows, total = [], 0
    for name in names:
        check_deadline(deadline)
        before, after = before_rust[name], after_rust[name]
        total += len(before) + len(after)
        require(total <= POLICY["bounds"]["changed_before_plus_after_bytes"]
                and retained_bytes + total <= POLICY["bounds"]["evidence_bytes"],
                "all changed Rust originals exceed their declared byte bound")
        paths = []
        for root, raw in ((before_root, before), (after_root, after)):
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            saved = save(target, raw)
            require(pin(read_stable(target, POLICY["bounds"]["per_rust_file_bytes"])[0]) == saved,
                    "saved changed source differs")
            paths.append(str(target.relative_to(evidence)))
        rows.append({"path": name, "before": pin(before), "after": pin(after),
                     "before_record": paths[0], "after_record": paths[1]})
    write_record(evidence, stem + "changed-sources.json", {
        "changes": rows, "files": len(rows), "raw_bytes": total,
        "produced_by": POLICY["rust"]["format_argv"],
        "semantic_diff_review": "PENDING",
        "qualification": False,
    }, deadline)
    return rows


def source_controls():
    """Closed data checks only; they neither format nor run a target."""
    count = POLICY["source"]["files"]
    rows = [{"path": "src/test" + str(i) + ".rs", "mode": "100644",
             "bytes": 1, "sha256": "a" * 64, "git_blob": "a" * 40}
            for i in range(count)]
    rows[-1] = {**rows[-1], "path": "Cargo.toml"}
    before = {"files": rows}
    changed = [dict(row) for row in rows]
    changed[0]["sha256"] = "b" * 64
    require(rust_only_changes(before, {"files": changed}) == ["src/test0.rs"],
            "controlled Rust change was not retained")
    for kind in ("non-rust", "mode", "membership"):
        current = [dict(row) for row in rows]
        if kind == "non-rust":
            current[-1]["sha256"] = "b" * 64
        elif kind == "mode":
            current[0]["mode"] = "100755"
        else:
            current.pop()
        try:
            rust_only_changes(before, {"files": current})
        except ValueError:
            pass
        else:
            raise ValueError("controlled forbidden formatter change was accepted")
    return {"passed": 4, "scope": "pure inventory controls only",
            "checks": ["existing-rust-change-retained", "non-rust-refused",
                       "mode-refused", "membership-refused"]}


def inventory(evidence, deadline):
    result, total, directories = [], 0, 0
    for directory, names, files in os.walk(evidence, followlinks=False):
        check_deadline(deadline)
        directories += 1
        require(directories <= 4096 and not any((Path(directory) / name).is_symlink()
                                               for name in names),
                "evidence directory bound or symlink")
        for name in sorted(files):
            check_deadline(deadline)
            path = Path(directory) / name
            require(path.resolve(strict=True) == path, "evidence path alias")
            raw, _ = read_stable(path, POLICY["bounds"]["map_bytes"])
            total += len(raw)
            require(total <= POLICY["bounds"]["evidence_bytes"]
                    and len(result) < 2048, "evidence whole byte/file bound")
            result.append({"name": str(path.relative_to(evidence)), **pin(raw)})
    return {"files": result, "count": len(result), "bytes": total,
            "excludes": ["inventory.json", "completion.json"]}


def run(args):
    started = time.monotonic()
    deadline = started + POLICY["bounds"]["whole_seconds"]
    task, evidence = args.task_root, args.task_root / "evidence"
    require(task.is_absolute() and task.parent.resolve(strict=True) == task.parent
            and not os.path.lexists(task), "fresh canonical task directory required")
    task.mkdir(mode=0o700)
    evidence.mkdir(mode=0o700)
    result = {"schema": "hia.audit.runtime-rustfmt-result.v1", "ok": False,
              "status": "HOLD", "source": POLICY["source"], "commands": [],
              "scope": POLICY["scope"], "limits": POLICY["bounds"],
              "actual_format_invocations": 0, "actual_format_checks": 0,
              "semantic_diff_review": "PENDING"}
    source = expected = before = after_format = after_check = paths = tools = None
    before_rust = None
    code = 1
    try:
        require(POLICY_ENABLED, "Rustfmt audit method remains disabled")
        require(sys.flags.isolated == 1 and sys.dont_write_bytecode
                and sys.version_info[:3] == (3, 14, 10)
                and os.uname().machine == "x86_64",
                "ordinary isolated hosted Python3.14.10/x86_64 required")
        platform_precheck()
        require(args.event_name == POLICY["carrier"]["event"]
                and args.event_ref == "refs/heads/" + POLICY["carrier"]["branch"]
                and args.run_attempt == "1"
                and re.fullmatch("[1-9][0-9]*", args.run_id)
                and re.fullmatch("[0-9a-f]{40}", args.controller_sha),
                "fixed first-attempt audit push context required")
        result["run"] = {"event": args.event_name, "ref": args.event_ref,
                         "attempt": args.run_attempt, "run_id": args.run_id,
                         "controller_sha": args.controller_sha}
        method_path = Path(__file__).resolve(strict=True)
        method_raw = read_stable(method_path, 128 << 10)[0]
        plan_raw = read_stable(args.plan, 64 << 10)[0]
        require(pin(plan_raw)["sha256"] == args.plan_sha256, "external plan hash differs")
        exact(json.loads(plan_raw), {**POLICY, "enabled": True,
                                     "method": pin(method_raw)}, "closed active plan differs")
        map_raw, expected = read_map(args.source_map)
        source = args.source.resolve(strict=True)
        require(source.is_dir() and not task.is_relative_to(source)
                and not source.is_relative_to(task)
                and not method_path.is_relative_to(source)
                and not args.plan.resolve(strict=True).is_relative_to(source)
                and not args.source_map.resolve(strict=True).is_relative_to(source),
                "source and transport controls must be separate")
        controls = {"method": pin(method_raw), "plan": pin(plan_raw), "map": pin(map_raw)}
        write_record(evidence, "control-pins.json", controls, deadline)
        before, before_rust = source_snapshot(source, expected, deadline, keep_rust=True)
        initial_matches(before, expected)
        write_record(evidence, "source-before.json", before, deadline)
        write_record(evidence, "source-controls.json", source_controls(), deadline)

        cargo, rustup = args.cargo_proxy, args.rustup
        require(cargo.name == "cargo" and cargo.is_absolute() and rustup.is_absolute(),
                "explicit ordinary cargo proxy and rustup required")
        paths = {"python": Path(sys.executable).resolve(strict=True),
                 "git": Path("/usr/bin/git"), "cargo_proxy": cargo, "rustup": rustup}
        proxy_before = tool_snapshot(paths, deadline)
        require(proxy_before["cargo_proxy"]["file"] == proxy_before["rustup"]["file"],
                "cargo must be the observed standard rustup proxy")
        write_record(evidence, "bootstrap-tools-before.json", proxy_before, deadline)
        rustup_home, cargo_home = task / "rustup-home", task / "cargo-home"
        rustup_home.mkdir(mode=0o700)
        cargo_home.mkdir(mode=0o700)
        env = {
            "PATH": str(cargo.parent) + ":/usr/bin:/bin",
            "HOME": os.environ["HOME"], "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "RUSTUP_HOME": str(rustup_home), "CARGO_HOME": str(cargo_home),
            "RUSTUP_TOOLCHAIN": POLICY["rust"]["toolchain"], "RUSTUP_AUTO_INSTALL": "0",
            "CARGO_NET_OFFLINE": "true", "CARGO_TERM_COLOR": "never",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
        }

        def phase(label, argv, seconds=30.0, cwd=source):
            observation = run_phase(label, argv, seconds, source=cwd, env=env,
                                    evidence=evidence, deadline=deadline)
            result["commands"].append(observation)
            return observation

        git_prefix = ["/usr/bin/git", "--no-pager", "--no-replace-objects",
                      "--no-optional-locks", "-c", "color.ui=false"]
        git_expected = "\n".join([POLICY["source"]["commit"], POLICY["source"]["tree"],
                                  " ".join(POLICY["source"]["parents"])]) + "\n"
        phase("git-source-before", git_prefix + ["show", "-s", "--format=%H%n%T%n%P", "HEAD"])
        require(read_stable(evidence / "git-source-before.stdout", STREAM_CAP)[0]
                == git_expected.encode("ascii"), "actual source commit/tree/parents differ")
        phase("install-rust", [str(rustup), "toolchain", "install", "1.95.0",
                              "--profile", "minimal", "--component", "rustfmt", "--no-self-update"], 120.0, task)
        toolchain = rustup_home / "toolchains" / "1.95.0-x86_64-unknown-linux-gnu" / "bin"
        paths.update({name: toolchain / name for name in ("cargo", "rustc", "cargo-fmt", "rustfmt")})
        tools = tool_snapshot(paths, deadline)
        require(all(tools[name] == proxy_before[name] for name in proxy_before),
                "bootstrap tool changed during fixed installation")
        write_record(evidence, "tools-before.json", tools, deadline)
        for label, argv in (
            ("cargo-version", [str(cargo), "+1.95.0", "--version"]),
            ("rustc-version", [str(toolchain / "rustc"), "--version", "--verbose"]),
            ("rustfmt-version", [str(toolchain / "rustfmt"), "--version"]),
        ):
            phase(label, argv, 30.0, task)
        cargo_version = read_stable(evidence / "cargo-version.stdout", STREAM_CAP)[0].decode("utf-8")
        rustc_version = read_stable(evidence / "rustc-version.stdout", STREAM_CAP)[0].decode("utf-8")
        rustfmt_version = read_stable(evidence / "rustfmt-version.stdout", STREAM_CAP)[0].decode("utf-8")
        require(re.fullmatch(r"cargo 1\.95\.0 \([^\n]+\)\n", cargo_version)
                and rustc_version.startswith("rustc 1.95.0 ")
                and "host: x86_64-unknown-linux-gnu\n" in rustc_version
                and re.fullmatch(r"rustfmt [^\n]+\n", rustfmt_version),
                "fixed Rust toolchain version observation differs")
        result["tool_versions"] = {"cargo": cargo_version, "rustc": rustc_version,
                                   "rustfmt": rustfmt_version}
        ready, _ = source_snapshot(source, expected, deadline, keep_rust=False)
        exact(ready, before, "source changed during tool preparation")
        result["actual_format_invocations"] += 1
        phase("cargo-fmt", [str(cargo), "+1.95.0", "fmt", "--all"], 60.0)
        after_format, after_rust = source_snapshot(source, expected, deadline, keep_rust=True)
        names = rust_only_changes(before, after_format)
        write_record(evidence, "source-after-format.json", after_format, deadline)
        result["changed"] = preserve_changes(evidence, names, before_rust, after_rust, deadline)
        result["actual_format_checks"] += 1
        phase("cargo-fmt-check", [str(cargo), "+1.95.0", "fmt", "--all", "--", "--check"], 60.0)
        after_check, _ = source_snapshot(source, expected, deadline, keep_rust=False)
        exact(after_check, after_format, "format check mutated the formatted source")
        write_record(evidence, "source-after-check.json", after_check, deadline)
        phase("git-format-patch", git_prefix + [
            "diff", "--no-ext-diff", "--no-textconv", "--full-index",
            "--no-renames", "--binary", "HEAD", "--"])
        result["patch"] = pin(read_stable(evidence / "git-format-patch.stdout", STREAM_CAP)[0])
        phase("git-source-after", git_prefix + ["show", "-s", "--format=%H%n%T%n%P", "HEAD"])
        require(read_stable(evidence / "git-source-after.stdout", STREAM_CAP)[0]
                == git_expected.encode("ascii"), "original Git commit moved during formatting")
        final, _ = source_snapshot(source, expected, deadline, keep_rust=False)
        exact(final, after_check, "source changed after format/check capture")
        write_record(evidence, "source-final.json", final, deadline)
        tools_after = tool_snapshot(paths, deadline)
        exact(tools_after, tools, "tool bytes or proxy identities changed")
        write_record(evidence, "tools-after.json", tools_after, deadline)
        exact(pin(read_stable(method_path, 128 << 10)[0]), controls["method"], "method changed")
        exact(pin(read_stable(args.plan, 64 << 10)[0]), controls["plan"], "plan changed")
        exact(pin(read_stable(args.source_map, POLICY["bounds"]["map_bytes"])[0]),
              controls["map"], "map changed")
        check_deadline(deadline - POST_RESERVE)
        result.update(ok=True, status="FORMAT_CHECK_PASS_SOURCE_CAPTURED_REVIEW_PENDING",
                      final_source=pin(wire(final)), final_tree=final["tree"],
                      changed_files=len(names))
        code = 0
    except BaseException as error:
        result.update(ok=False, status="HOLD",
                      original_failure={"type": type(error).__name__, "message": str(error)})
    finally:
        current, current_rust = None, {}
        if source is not None and expected is not None:
            try:
                current, current_rust = source_snapshot(
                    source, expected, deadline,
                    keep_rust=(code != 0 and result["actual_format_invocations"] > 0))
                write_record(evidence, "source-final-observed.json", current, deadline)
                if code == 0 and current != after_check:
                    result.update(ok=False, status="HOLD", final_source_drift=True)
                    code = 1
            except Exception as error:
                result["final_source_observation_failure"] = {
                    "type": type(error).__name__, "message": str(error)}
                if code == 0:
                    result.update(ok=False, status="HOLD")
                    code = 1
        # A nonzero/timeout formatter may already have changed tracked Rust.
        # Retain complete failure-final originals under the SAME deadline.
        # This diagnostic capture cannot convert the original HOLD to success.
        if code != 0 and source is not None and expected is not None and before_rust is not None:
            if result["actual_format_invocations"] > 0:
                try:
                    if current is not None and current_rust:
                        failure_map, failure_rust = current, current_rust
                    else:
                        failure_map, failure_rust = source_snapshot(
                            source, expected, deadline, keep_rust=True)
                    write_record(evidence, "failed-final-map.json", failure_map, deadline)
                    if after_format is not None and failure_map == after_format and "changed" in result:
                        result["failed_final_reused_capture"] = "changed-sources.json"
                    else:
                        old = {row["path"]: row for row in before["files"]}
                        new = {row["path"]: row for row in failure_map["files"]}
                        # Record all changed existing Rust bytes, even if an
                        # unexpected non-Rust/mode change caused the original HOLD.
                        names = sorted(name for name in before_rust
                                       if any(old[name][key] != new[name][key]
                                              for key in ("bytes", "sha256", "git_blob")))
                        retained = inventory(evidence, deadline)["bytes"]
                        result["failed_final_changed"] = preserve_changes(
                            evidence, names, before_rust, failure_rust, deadline,
                            stem="failed-final-", retained_bytes=retained)
                    result["failed_final_map"] = pin(wire(failure_map))
                except Exception as capture_error:
                    result["failed_final_preservation_failure"] = {
                        "type": type(capture_error).__name__, "message": str(capture_error)}
        try:
            check_deadline(deadline)
            result["seconds_before_finalization"] = time.monotonic() - started
            result_pin = write_record(evidence, "result.json", result, deadline)
            inventory_pin = write_record(evidence, "inventory.json",
                                         inventory(evidence, deadline), deadline)
            completion = {
                "schema": "hia.audit.runtime-rustfmt-completion.v1",
                "returncode": code, "ok": result["ok"], "status": result["status"],
                "result": result_pin, "inventory": inventory_pin,
                "wall_seconds": time.monotonic() - started,
                "semantic_diff_review": "PENDING", "projection_performed": False,
                "product_qualification": False,
            }
            write_record(evidence, "completion.json", completion, deadline)
            check_deadline(deadline)
            print(json.dumps(completion, sort_keys=True), flush=True)
            check_deadline(deadline)
        except BaseException as error:
            code = 1
            try:
                write_record(evidence, "finalization-failure.json", {
                    "status": "HOLD", "type": type(error).__name__,
                    "message": str(error), "original_returncode_preserved_in_result": True,
                }, deadline)
            except BaseException:
                pass
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--source-map", required=True, type=Path)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--task-root", required=True, type=Path)
    parser.add_argument("--cargo-proxy", required=True, type=Path)
    parser.add_argument("--rustup", required=True, type=Path)
    parser.add_argument("--controller-sha", required=True)
    parser.add_argument("--event-name", required=True)
    parser.add_argument("--event-ref", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
