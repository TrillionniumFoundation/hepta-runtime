#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded public native source-graph and exact-value qualification."""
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
OUTPUT = Path(os.environ["RUNNER_TEMP"]) / "renewal-exact-envelope"
OUTPUT.mkdir(mode=0o700, exist_ok=True)


def save(name, value):
    with (OUTPUT/name).open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")


def verify():
    protocol = json.loads(PROTOCOL.read_bytes())
    for name, digest in protocol["source_sha256"].items():
        if hashlib.sha256((ROOT/name).read_bytes()).hexdigest() != digest:
            raise ValueError("source mismatch: "+name)
    return protocol


def bind():
    protocol = verify()
    value = dict(source=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT).decode().strip(),
        protocol_sha256=hashlib.sha256(PROTOCOL.read_bytes()).hexdigest(),
        source_sha256=protocol["source_sha256"], source_verified=True)
    save("BUILD.json",value)
    print("EXACT_BUILD "+json.dumps(value,sort_keys=True))


def run():
    verify()
    build=json.loads((OUTPUT/"BUILD.json").read_bytes())
    command=["cargo","test","--locked","--release","--manifest-path",
        "qualification/renewal_exact_envelope_20261129/Cargo.toml","--lib",
        "--","--nocapture","--test-threads=1"]
    start=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    child=subprocess.Popen(command,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
        start_new_session=True)
    timed_out=False
    try:raw,_=child.communicate(timeout=120)
    except subprocess.TimeoutExpired:
        timed_out=True
        try:os.killpg(child.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        raw,_=child.communicate()
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    (OUTPUT/"TEST_LOG.txt").write_bytes(raw)
    text=raw.decode()
    def rows(prefix):
        return [json.loads(line.split(prefix+" ",1)[1])
            for line in text.splitlines() if prefix+" {" in line]
    result=dict(source=build["source"],exit_code=child.returncode,timed_out=timed_out,
        all_pass=not timed_out and child.returncode==0 and "21 passed; 0 failed" in text,
        existing_source_controls=rows("COMPLETE_GRAPH_CONTROL"),
        new_exact_source_graphs=rows("EXACT_GRAPH_SOURCE"),
        exact_value_controls=rows("EXACT_ENVELOPE_CONTROL"),
        independent_exhaustive_reference=rows("EXACT_EXHAUSTIVE_REFERENCE"),
        declared_existing_partial_cap_control="one synthetic hidden/head readout before refusal",
        real_checkpoint_calls=0,neural_gradients=0,numerical_optimizer_calls=0,weight_writes=0,
        wall_seconds=time.monotonic()-start,
        waited_child_cpu_seconds=(after.ru_utime+after.ru_stime)-(before.ru_utime+before.ru_stime),
        process_reaped=True,complete_cost_unknown=timed_out or child.returncode!=0,
        cost_scope="Already-built Cargo and descendants actually waited; forced-group-kill descendants remain unknown; build/lint separate",
        promotion=False)
    save("RESULT.json",result)
    print(text)
    print("EXACT_RESULT "+json.dumps(result,sort_keys=True))
    if not result["all_pass"]:raise SystemExit(1)


if sys.argv[1:]==["bind"]:bind()
elif sys.argv[1:]==["run"]:run()
else:raise SystemExit("usage: run_controls.py bind|run")
