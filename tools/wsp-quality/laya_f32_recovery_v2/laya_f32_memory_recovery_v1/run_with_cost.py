"""Run the fixed Laya native qualification and retain full child-process cost."""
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


def pin(path):
    raw = path.read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def create(path, value):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return pin(path)


def main():
    parser = argparse.ArgumentParser()
    for name in ("native", "fixtures", "out", "receipt"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    if args.out.exists() or args.receipt.exists():
        raise RuntimeError("fresh output and receipt required")
    here = Path(__file__).resolve().parent
    if pin(args.native)["sha256"] != args.sha256:
        raise ValueError("ELF identity")
    frozen = args.receipt.with_suffix(".freeze.private.json")
    sources = ["generate.py", "build.py", "PARAMETER_TRANSACTION.core.json", "CONTRACT.json",
               "COMPILER_SOURCE_PINS.json", "native_parameter_transaction.py", "qualify_laya_f32.py",
               "PROTOCOL.public.json", "run_with_cost.py"]
    freeze = {"schema": "hepta.wsp.laya-f32-native-qualification-freeze.v1",
              "time_ns": time.time_ns(), "native": pin(args.native),
              "source_pins": {name: pin(here / name) for name in sources},
              "fixture_pins": {p.name: pin(p) for p in sorted(args.fixtures.iterdir()) if p.is_file()},
              "planned_native_calls": 7379, "planned_successes": 135,
              "timeout_seconds": 45, "quality_or_model_forward_evaluation": False}
    frozen_pin = create(frozen, freeze)
    log = args.receipt.with_suffix(".stdout.private.log")
    err = args.receipt.with_suffix(".stderr.private.log")
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start, forced = time.monotonic(), False
    command = [sys.executable, str(here / "qualify_laya_f32.py"), "--native", str(args.native),
               "--sha256", args.sha256, "--fixtures", str(args.fixtures), "--output-dir", str(args.out)]
    with log.open("xb") as stdout, err.open("xb") as stderr:
        child = subprocess.Popen(command, stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            code = child.wait(timeout=45)
        except subprocess.TimeoutExpired:
            forced = True
            os.killpg(child.pid, signal.SIGKILL)
            code = child.wait(timeout=5)
    end = resource.getrusage(resource.RUSAGE_CHILDREN)
    row = {"schema": "hepta.wsp.laya-f32-native-full-process-cost.v1", "exit_code": code,
           "forced_owned_group_kill": forced, "freeze": frozen_pin,
           "CPU_user_seconds": end.ru_utime - before.ru_utime,
           "CPU_system_seconds": end.ru_stime - before.ru_stime,
           "CPU_total_seconds": end.ru_utime + end.ru_stime - before.ru_utime - before.ru_stime,
           "wall_seconds": time.monotonic() - start, "max_RSS_KiB": end.ru_maxrss,
           "scope": "complete fresh qualification Python process including imports and fixture validation; excludes wrapper, previous compile, archive/review work",
           "stdout": pin(log), "stderr": pin(err)}
    create(args.receipt, row)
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
