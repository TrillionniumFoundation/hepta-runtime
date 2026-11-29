#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded pure portable-wire qualification; no source graph or model execution."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
OUT = Path(os.environ["RUNNER_TEMP"])/"renewal-bias-portable-wire"
OUT.mkdir(mode=0o700, exist_ok=True)


def save(name, value):
    with (OUT/name).open("xb") as stream:
        raw = json.dumps(value, sort_keys=True, indent=2, allow_nan=False).encode()+b"\n"
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def verify():
    raw = (HERE/"PROTOCOL.json").read_bytes()
    protocol = json.loads(raw)
    for name, digest in protocol["source_sha256"].items():
        if hashlib.sha256((REPO/name).read_bytes()).hexdigest() != digest:
            raise ValueError("source identity: "+name)
    return protocol, hashlib.sha256(raw).hexdigest()


if sys.argv[1:] == ["bind"]:
    protocol, digest = verify()
    result = dict(source=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO).decode().strip(),
        protocol_sha256=digest, source_sha256=protocol["source_sha256"],
        rustc=subprocess.check_output(["rustc", "--version"]).decode().strip())
    save("SOURCE.json", result)
    print("WIRE_SOURCE "+json.dumps(result, sort_keys=True))
elif sys.argv[1:] == ["run"]:
    protocol, digest = verify()
    build = json.loads((OUT/"SOURCE.json").read_bytes())
    if build["protocol_sha256"] != digest:
        raise ValueError("protocol changed")
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    child = subprocess.Popen(["cargo", "test", "--locked", "--release", "--manifest-path",
        str(HERE/"Cargo.toml"), "--lib", "--", "--nocapture", "--test-threads=1"],
        cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    raw, error, timed_out, reaped = b"", None, False, False
    try:
        raw, _ = child.communicate(timeout=30); reaped = True
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as exc:
            error = repr(exc)
        try:
            raw, _ = child.communicate(timeout=5); reaped = True
        except BaseException as exc:
            error = repr(exc)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    prefix = after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    complete = reaped and not timed_out and error is None
    (OUT/"TEST_LOG.txt").write_bytes(raw)
    passed = complete and child.returncode == 0 and b"3 passed; 0 failed" in raw
    result = dict(source=build["source"], protocol_sha256=digest, all_pass=passed, controls=3,
        process_reaped=reaped, timed_out=timed_out, error=error, exit_code=child.returncode,
        waited_child_cpu_seconds_prefix=prefix, complete_child_cpu_seconds=prefix if complete else None,
        complete_cost_unknown=not complete, wall_seconds=time.monotonic()-started,
        source_graph_calls=0, model_forwards=0, solver_calls=0, neural_gradients=0,
        original_bias_control_suite_rerun=False, external_parameter_writes=0,
        scope="Pure private converter controls plus compilation of public opaque VerifiedPlan API; no positive real/model-derived run",
        cost_scope="Already-built Cargo test and reaped descendants; build/lint separate")
    save("RESULT.json", result)
    print(raw.decode(errors="replace"))
    print("WIRE_RESULT "+json.dumps(result, sort_keys=True))
    if not passed:
        raise SystemExit(1)
else:
    raise SystemExit("usage: run_controls.py bind|run")
