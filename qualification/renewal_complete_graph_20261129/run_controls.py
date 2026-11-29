#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-bound public controls only; no model-data transport or scientific run."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
PROTOCOL = Path(__file__).with_name("PROTOCOL.json")
OUTPUT = Path(os.environ["RUNNER_TEMP"]) / "renewal-complete-graph"
OUTPUT.mkdir(mode=0o700, exist_ok=True)


def save(name, value):
    path = OUTPUT / name
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")


def bind():
    protocol = json.loads(PROTOCOL.read_bytes())
    for name, expected in protocol["source_sha256"].items():
        raw = (ROOT / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError("source mismatch: " + name)
    record = dict(source=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip(),
        protocol_sha256=hashlib.sha256(PROTOCOL.read_bytes()).hexdigest(),
        source_sha256=protocol["source_sha256"], source_verified=True,
        real_checkpoint_calls=0, scientific_optimizer_calls=0)
    save("BUILD.json", record)
    print("GRAPH_BUILD " + json.dumps(record, sort_keys=True))


def run():
    build = json.loads((OUTPUT / "BUILD.json").read_bytes())
    protocol = json.loads(PROTOCOL.read_bytes())
    for name, expected in protocol["source_sha256"].items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != expected:
            raise ValueError("source changed after build: " + name)
    start = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    command = ["cargo", "test", "--locked", "--release", "--manifest-path",
        "qualification/weight_trace_runtime_20261128/Cargo.toml", "--test",
        "complete_graph", "--", "--nocapture", "--test-threads=1"]
    child = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, start_new_session=True)
    timed_out = False
    try:
        raw, _ = child.communicate(timeout=120)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(child.pid, signal.SIGKILL)
        raw, _ = child.communicate()
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    text = raw.decode()
    (OUTPUT / "TEST_LOG.txt").write_bytes(raw)
    controls = [json.loads(line.split("COMPLETE_GRAPH_CONTROL ", 1)[1])
        for line in text.splitlines() if "COMPLETE_GRAPH_CONTROL " in line]
    record = dict(source=build["source"], exit_code=child.returncode,
        all_pass=not timed_out and child.returncode == 0 and "11 passed; 0 failed" in text,
        synthetic_successful_graphs=controls,
        declared_partial_graph_control="one first-node readout followed by state-cap refusal",
        complete_work_counts_unknown_on_failure=timed_out or child.returncode != 0,
        timed_out=timed_out, owned_test_process_reaped=True,
        real_checkpoint_calls=0, scientific_optimizer_calls=0, weight_writes=0,
        wall_seconds=time.monotonic()-start,
        waited_child_cpu_seconds=(after.ru_utime+after.ru_stime)-(before.ru_utime+before.ru_stime),
        cost_scope="Already-built Cargo and descendants actually waited before exit; forced-group-kill descendant CPU remains UNKNOWN; build/lint separate",
        production_adoption=False)
    save("RESULT.json", record)
    print(text)
    print("GRAPH_RESULT " + json.dumps(record, sort_keys=True))
    if not record["all_pass"]:
        raise SystemExit(1)


if sys.argv[1:] == ["bind"]:
    bind()
elif sys.argv[1:] == ["run"]:
    run()
else:
    raise SystemExit("usage: run_controls.py bind|run")
