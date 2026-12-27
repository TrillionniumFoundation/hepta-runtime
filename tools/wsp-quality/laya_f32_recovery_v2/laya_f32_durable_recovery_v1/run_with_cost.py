"""Full subprocess cost for the fixed seven-leaf recovery HIA durable lifecycle qualification."""
import argparse
import hashlib
import json
import os
import resource
import signal
import subprocess
import sys
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    for name in ("inputs", "out", "receipt"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists() or args.receipt.exists():
        raise RuntimeError("fresh output and receipt required")
    log = args.receipt.with_suffix(".stdout.private.log")
    err = args.receipt.with_suffix(".stderr.private.log")
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start, forced = time.monotonic(), False
    command = [sys.executable, str(Path(__file__).with_name("qualify_durable_cycle.py")),
               "--inputs", str(args.inputs), "--out", str(args.out)]
    with log.open("xb") as stdout, err.open("xb") as stderr:
        child = subprocess.Popen(command, stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            code = child.wait(timeout=45)
        except subprocess.TimeoutExpired:
            forced = True
            os.killpg(child.pid, signal.SIGKILL)
            code = child.wait(timeout=5)
    end = resource.getrusage(resource.RUSAGE_CHILDREN)
    row = {
        "schema": "hepta.wsp.hia-laya-f32-recovery-durable-cycle-process-cost.v1", "exit_code": code,
        "forced_owned_group_kill": forced,
        "CPU_user_seconds": end.ru_utime - before.ru_utime,
        "CPU_system_seconds": end.ru_stime - before.ru_stime,
        "CPU_total_seconds": end.ru_utime + end.ru_stime - before.ru_utime - before.ru_stime,
        "wall_seconds": time.monotonic() - start, "max_RSS_KiB": end.ru_maxrss,
        "scope": "complete fresh qualification Python child including imports and waited crash/recovery workers; excludes wrapper, original kernel builds and all previous qualifications",
        "stdout": {"bytes": log.stat().st_size, "sha256": hashlib.sha256(log.read_bytes()).hexdigest()},
        "stderr": {"bytes": err.stat().st_size, "sha256": hashlib.sha256(err.read_bytes()).hexdigest()},
    }
    data = (json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    with args.receipt.open("xb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    directory = os.open(args.receipt.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    print(json.dumps(row, sort_keys=True), flush=True)
    if code != 0:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
