#!/usr/bin/env python3
"""Run the finite selector fixture once and retain its actual subprocess result."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
import time


def pin(path):
    raw = path.read_bytes()
    info = path.stat()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "physical": [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                         info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    source = Path(args.source)
    test = source.with_name("test_hia_common_candidate_current_scope.py")
    output = Path(args.output)
    for suffix in (".json", ".stdout", ".stderr"):
        if Path(str(output) + suffix).exists():
            raise FileExistsError(str(output) + suffix)
    before = {str(path): pin(path) for path in (source, test)}
    command = [sys.executable, "-I", "-B", str(test)]
    environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    started = time.monotonic_ns()
    process = subprocess.Popen(command, env=environment, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=120)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate(timeout=3)
    ended = time.monotonic_ns()
    try:
        unexpected_child = os.waitpid(-1, os.WNOHANG)
        observed_echild = False
    except ChildProcessError:
        unexpected_child = None
        observed_echild = True
    after = {str(path): pin(path) for path in (source, test)}
    result = {"schema": "hepta.current-selector-finite-controls.v1",
              "scope": "synthetic Git objects and finite read-only Git commands; no product qualification",
              "command": command, "returncode": process.returncode, "timed_out": timed_out,
              "wall_ns": ended - started, "budget_seconds": 120,
              "leader_reaped": process.poll() is not None,
              "observed_echild": observed_echild, "unexpected_child": unexpected_child,
              "source_before": before, "source_after": after, "sources_unchanged": before == after,
              "stdout": {"bytes": len(stdout), "sha256": hashlib.sha256(stdout).hexdigest()},
              "stderr": {"bytes": len(stderr), "sha256": hashlib.sha256(stderr).hexdigest()},
              "campaign_executed": False}
    for suffix, raw in ((".stdout", stdout), (".stderr", stderr),
                        (".json", (json.dumps(result, sort_keys=True, indent=2) + "\n").encode())):
        with Path(str(output) + suffix).open("xb") as stream:
            stream.write(raw)
    print(json.dumps({key: value for key, value in result.items()
                      if key not in ("source_before", "source_after")}, sort_keys=True))
    return 0 if process.returncode == 0 and not timed_out and observed_echild and before == after else 1


if __name__ == "__main__":
    raise SystemExit(main())
