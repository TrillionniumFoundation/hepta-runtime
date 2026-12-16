# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read-only exact failed-fetch observation; no signal or retry of old processes."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import selectors
import shlex
import stat
import subprocess
import sys
import time

TASK = Path("/Users/qianqi/wsp_f64_mac_fetch_observation_20261215_5177_v2")
OLD = Path("/Users/qianqi/wsp_f64_native_chain_bridge_20261215_5177_mac_v2")
COMMIT = "6ca0a2a6dd7404901e49e725b57209ddfa1a4964"
BASE = str(OLD / "base_repo")
PYTHON_SHA = "4922e7e2cd78a2e2d1637b24f22e72f6ce9611fa41f2b37d09e73f51427f4e3a"
runs = []

def need(ok, name):
    if not ok: raise ValueError(name)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"

def metadata(path, cap):
    path = Path(path)
    try:
        before = path.lstat()
    except FileNotFoundError:
        return {"path": str(path), "status": "ABSENT_CURRENT_OBSERVATION"}
    result = {"path": str(path), "mode": stat.S_IMODE(before.st_mode),
              "uid": before.st_uid, "gid": before.st_gid, "link_count": before.st_nlink,
              "device": str(before.st_dev), "inode": str(before.st_ino),
              "mtime_ns": str(before.st_mtime_ns), "ctime_ns": str(before.st_ctime_ns)}
    if not stat.S_ISREG(before.st_mode) or path.resolve() != path or before.st_size > cap:
        return {**result, "status": "NOT_READ_TYPE_PATH_OR_CAP", "bytes": before.st_size}
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        first = os.fstat(fd)
        need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
             (first.st_dev, first.st_ino, first.st_size, first.st_mtime_ns, first.st_ctime_ns), "PATH_FD_CHANGED")
        h = hashlib.sha256(); count = 0
        while True:
            block = os.read(fd, min(65536, cap + 1 - count))
            if not block: break
            count += len(block); need(count <= cap, "READ_CAP"); h.update(block)
        last = os.fstat(fd)
        stable = (first.st_dev, first.st_ino, first.st_size, first.st_mtime_ns, first.st_ctime_ns) == \
                 (last.st_dev, last.st_ino, last.st_size, last.st_mtime_ns, last.st_ctime_ns)
        need(stable and count == first.st_size, "READ_CHANGED")
    finally:
        os.close(fd)
    return {**result, "status": "READ_STABLE", "bytes": count, "sha256": h.hexdigest()}

def save(name, raw):
    need(len(raw) <= 1048576 and "/" not in name, "OUTPUT_CAP")
    p = TASK / name
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            n = os.write(fd, view); need(n > 0, "WRITE"); view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    directory = os.open(TASK, os.O_RDONLY)
    try: os.fsync(directory)
    finally: os.close(directory)
    return {"path": str(p), **pin(raw)}

def ps_read(label, argv, cap):
    started = time.monotonic()
    child = None
    selector = selectors.DefaultSelector()
    values = [bytearray(), bytearray()]
    errors = []
    rc = None
    try:
        env = {"LC_ALL": "C", "COMMAND_MODE": "unix2003"}
        def ps_limits():
            resource.setrlimit(resource.RLIMIT_CPU, (1, 2))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, env=env, close_fds=True,
                                 preexec_fn=ps_limits)
        selector.register(child.stdout, selectors.EVENT_READ, 0)
        selector.register(child.stderr, selectors.EVENT_READ, 1)
        while selector.get_map():
            need(time.monotonic() - started < 2.0, "PS_DEADLINE")
            for key, _ in selector.select(0.05):
                block = os.read(key.fileobj.fileno(), 65536)
                if not block:
                    selector.unregister(key.fileobj)
                    continue
                i = key.data
                need(len(values[i]) + len(block) <= (cap if i == 0 else 4096), "PS_CAP")
                values[i].extend(block)
        rc = child.wait(timeout=0.5)
    except BaseException as exc:
        errors.append({"phase": "observation", "type": type(exc).__name__,
                       "message": str(exc)[:1000]})
    finally:
        selector.close()
        if child is not None:
            for stream in (child.stdout, child.stderr):
                try:
                    if stream is not None: stream.close()
                except BaseException as exc:
                    errors.append({"phase": "ps_pipe_close", "type": type(exc).__name__})
            try:
                rc = child.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                errors.append({"phase": "own_ps_wait", "status": "UNREAPED_NO_SIGNAL_SENT"})
        # No kill/terminate/killpg/signal0. If this new ps did not exit, stop the
        # whole observation and leave its actual PID for the original H owner.
    runs.append({"label": label, "returncode": rc, "errors": errors,
                 "observation_child_pid": None if child is None else child.pid,
                 "stdout_bytes": len(values[0]), "stderr_bytes": len(values[1]),
                 "direct_ps_reaped": rc is not None,
                 "wall_seconds": time.monotonic() - started})
    need(not errors and rc == 0 and not values[1], "PS_READ_NOT_CONFIRMED")
    return bytes(values[0]).decode("utf-8", "strict")

def main():
    need(sys.platform == "darwin" and sys.version_info[:3] == (3, 9, 6) and
         os.getuid() == os.geteuid() == 501 and sys.dont_write_bytecode,
         "ACTUAL_MAC_PROFILE")
    actual = metadata(Path(sys.executable).resolve(), 1048576)
    need(actual.get("bytes") == 102352 and actual.get("sha256") == PYTHON_SHA, "PYTHON_IMAGE")
    inherited_as = [str(x) for x in resource.getrlimit(resource.RLIMIT_AS)]
    soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
    cpu_hard = min(hard, 10) if hard != resource.RLIM_INFINITY else 10
    need(cpu_hard >= 2, "INHERITED_CPU_ADMISSION")
    resource.setrlimit(resource.RLIMIT_CPU, (min(5, cpu_hard), cpu_hard))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    fsoft, fhard = resource.getrlimit(resource.RLIMIT_FSIZE)
    fmax = min(fhard, 2097152) if fhard != resource.RLIM_INFINITY else 2097152
    resource.setrlimit(resource.RLIMIT_FSIZE, (fmax, fmax))
    need(TASK.parent.resolve() == TASK.parent and not TASK.exists() and
         not TASK.is_symlink(), "NEW_OBSERVATION_CLAIM")
    os.umask(0o077); TASK.mkdir(mode=0o700)
    result = {"schema": "wsp-f64-mac-original-fetch-readonly-observation.v1",
              "status": "FAILED_OR_PARTIAL", "original_root": str(OLD),
              "original_job": "1a27ed8e412-10ced-2124b",
              "original_fetch_cleanup": "UNKNOWN_NOT_RETROACTIVELY_PROVEN",
              "original_git_fetch_replayed": False, "signals_sent": 0,
              "Rust_builds": 0, "tests": 0, "native": 0, "model": 0, "network": 0,
              "config_reads": 0, "credential_files_or_environment_read": False, "credential_values_output": False,
              "raw_unrelated_argv_retained": False, "inherited_AS": inherited_as,
              "current_pid_matches_are_not_kill_authority": True}
    began = time.monotonic()
    matches = []
    try:
        ps_image = metadata("/bin/ps", 16777216)
        need(ps_image["status"] == "READ_STABLE", "PS_IMAGE")
        result["ps_image"] = ps_image
        paths = [("STAGE_RESULT.json", 1048576), ("stage_logs/GIT_FETCH.stdout", 1048576),
                 ("stage_logs/GIT_FETCH.stderr", 1048576), ("base_repo/.git/FETCH_HEAD", 65536),
                 ("base_repo/.git/shallow", 65536)]
        result["exact_original_paths"] = [metadata(OLD / rel, cap) for rel, cap in paths]
        text = ps_read("SAME_REAL_UID_METADATA", ["/bin/ps", "-ww", "-U", "501",
                       "-o", "pid=,ppid=,pgid=,uid=,state=,comm="], 2097152)
        rows = []
        excluded_effective_uid_rows = 0
        for line in text.splitlines():
            if not line.strip(): continue
            m = re.fullmatch(r"\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(.*)", line)
            need(m is not None, "PS_ROW_SCHEMA")
            pid, ppid, pgid, uid = [int(m.group(i)) for i in range(1, 5)]
            # -U selects real UID; uid= reports effective UID.
            # Exclude differing effective UIDs before any argv query.
            if uid != 501:
                excluded_effective_uid_rows += 1
                continue
            rows.append({"pid": pid, "ppid": ppid, "pgid": pgid, "uid": uid,
                         "state": m.group(5), "comm": m.group(6)})
        need(len(rows) + excluded_effective_uid_rows <= 4096, "PS_PROCESS_COUNT")
        candidates = [r for r in rows if Path(r["comm"]).name == "git"]
        need(len(candidates) <= 16, "BOUNDED_GIT_CANDIDATES")
        unparsed_candidates = 0
        for index, row in enumerate(candidates):
            need(time.monotonic() - began < 35, "TOTAL_OBSERVATION_DEADLINE")
            command = ps_read("GIT_ARGS_%02d" % index,
                              ["/bin/ps", "-ww", "-p", str(row["pid"]), "-o", "args="], 262144).strip()
            if not command:
                unparsed_candidates += 1
                continue
            try:
                args = shlex.split(command)
            except ValueError:
                unparsed_candidates += 1
                continue
            if COMMIT not in args or BASE not in args or "fetch" not in args:
                continue
            valid_c = any(args[i] == "-C" and args[i + 1] == BASE for i in range(len(args)-1))
            if not valid_c: continue
            current_group = None
            group_error = None
            try: current_group = os.getpgid(row["pid"])
            except OSError as exc: group_error = {"errno": exc.errno, "type": type(exc).__name__}
            matches.append({"pid": row["pid"], "ppid": row["ppid"], "pgid": row["pgid"],
                            "uid": row["uid"], "state": row["state"],
                            "argv_projection": {"operation": "fetch", "C": BASE, "commit": COMMIT},
                            "current_pgid": current_group, "current_group_error": group_error,
                            "same_group_observed": current_group == row["pgid"],
                            "signal_permission": "NOT_PROBED_OR_INFERRED"})
        result.update(status="CURRENT_BOUNDED_OBSERVATION_COMPLETE" if unparsed_candidates == 0 else
                             "CURRENT_ARGV_PARSE_INCOMPLETE",
                      same_uid_rows=len(rows),
                      excluded_effective_uid_rows=excluded_effective_uid_rows,
                      only_effective_uid_501_argv_eligible=True,
                      git_candidates=len(candidates),
                      exact_fetch_matches=matches, match_count=len(matches),
                      bounded_inventory_complete=True, unparsed_git_candidates=unparsed_candidates,
                      argv_candidate_scan_complete=(unparsed_candidates == 0),
                      current_no_match_does_not_prove_historical_no_launch_or_cleanup=True)
        need(metadata("/bin/ps", 16777216).get("sha256") == ps_image["sha256"],
             "PS_IMAGE_CHANGED")
        need([str(x) for x in resource.getrlimit(resource.RLIMIT_AS)] == inherited_as,
             "INHERITED_AS_CHANGED")
    except BaseException as exc:
        result["status"] = "FAILED_OR_PARTIAL"
        result["failure"] = {"type": type(exc).__name__, "message": str(exc)[:2000]}
    result["runs"] = runs
    result["wall_seconds"] = time.monotonic() - began
    result["only_observation_children_reaped"] = all(r["direct_ps_reaped"] for r in runs)
    role = save("RESULTS.json", canonical(result))
    print(canonical({"status": result["status"], "RESULTS": role,
                     "signals_sent": 0, "Rust": 0, "native": 0}).decode(), end="")
    return 0 if result["status"] == "CURRENT_BOUNDED_OBSERVATION_COMPLETE" else 1

if __name__ == "__main__":
    raise SystemExit(main())
