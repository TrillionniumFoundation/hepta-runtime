#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Claim once, enforce scoped limits, retain failures and full wait4 accounting."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--protocol-sha256", required=True)
    parser.add_argument("--review-sha256", required=True)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    frozen = root / "frozen"
    raw = (frozen / "PROTOCOL_FROZEN.json").read_bytes()
    assert sha(raw) == args.protocol_sha256
    protocol = json.loads(raw)
    assert str(root) == protocol["remote_root"]
    review_raw = (frozen / "INDEPENDENT_REVIEW.json").read_bytes()
    assert sha(review_raw) == args.review_sha256
    review = json.loads(review_raw)
    assert review["status"] == "PASS" and review["protocol_sha256"] == args.protocol_sha256
    assert review["execution_key"] == protocol["execution_key"]
    for item in protocol["files"]:
        path = frozen / item["path"]
        assert path.resolve() == path and path.stat().st_nlink == 1
        content = path.read_bytes()
        assert len(content) == item["bytes"] and sha(content) == item["sha256"]
    assert set(protocol["cpu_affinity"]) <= os.sched_getaffinity(0)
    output = root / "execution"
    os.umask(0o077)
    # Exclusive directory is the persistent no-retry claim before any native/model work.
    output.mkdir(mode=0o700, exist_ok=False)
    write(output / "ONCE_CLAIM.json", {"execution_key": protocol["execution_key"],
        "protocol_sha256": args.protocol_sha256, "review_sha256": args.review_sha256,
        "unix_time_ns": time.time_ns(), "native_work_before_claim": 0})
    directory = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
    os.fsync(directory)
    os.close(directory)
    start = time.monotonic()
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            os.sched_setaffinity(0, set(protocol["cpu_affinity"]))
            os.nice(protocol["nice"])
            resource.setrlimit(resource.RLIMIT_CPU, (protocol["per_process_cpu_seconds"],)*2)
            resource.setrlimit(resource.RLIMIT_AS, (protocol["per_process_address_space_bytes"],)*2)
            resource.setrlimit(resource.RLIMIT_FSIZE, (256*1024*1024,)*2)
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            for fd, name in [(1, "worker.stdout"), (2, "worker.stderr")]:
                opened = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.dup2(opened, fd)
                os.close(opened)
            os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
            os.execv(sys.executable, [sys.executable, str(frozen / "bridge_worker.py"), str(output / "worker")])
        except BaseException:
            os._exit(125)
    killed = False
    while True:
        ended, status, usage = os.wait4(pid, os.WNOHANG)
        if ended:
            break
        if time.monotonic()-start >= protocol["process_group_wall_seconds"]:
            os.killpg(pid, signal.SIGKILL)
            ended, status, usage = os.wait4(pid, 0)
            killed = True
            break
        time.sleep(.1)
    code = os.waitstatus_to_exitcode(status)
    leaked_group = False
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        pass
    else:
        leaked_group = True
        os.killpg(pid, signal.SIGKILL)
    result_path = output / "worker/RESULT.json"
    worker = json.loads(result_path.read_bytes()) if result_path.is_file() else None
    result = {"schema": "hepta.weight.synthetic-bridge-launch.v1", "execution_key": protocol["execution_key"],
        "protocol_sha256": args.protocol_sha256, "review_sha256": args.review_sha256,
        "pid": pid, "worker_exit_code": code, "group_wall_timeout_kill": killed,
        "remaining_group_at_worker_exit": leaked_group,
        "wall_seconds": time.monotonic()-start, "wait4_user_seconds": usage.ru_utime,
        "wait4_system_seconds": usage.ru_stime, "wait4_cpu_seconds": usage.ru_utime+usage.ru_stime,
        "wait4_max_rss_kib": usage.ru_maxrss, "worker_result_sha256": sha(result_path.read_bytes()) if worker else None,
        "worker_status": worker.get("status") if worker else None,
        "fork_count": 1, "retry_count": 0,
        "limits_scope": "per-process rlimits and process-group wall watchdog; no aggregate CPU/cgroup-memory guarantee",
        "passed": code == 0 and not killed and not leaked_group and worker is not None and worker.get("status") == "PASS"}
    write(output / "LAUNCH_RESULT.json", result)
    print(json.dumps(result), flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
