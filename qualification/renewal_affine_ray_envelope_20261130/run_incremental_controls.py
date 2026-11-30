#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-bound public arithmetic controls; no original inputs or model calls."""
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
OUTPUT = Path(os.environ["RUNNER_TEMP"]) / "renewal-incremental-dp"
OUTPUT.mkdir(mode=0o700, exist_ok=True)


def save(name, value):
    raw = json.dumps(value, sort_keys=True, indent=2, allow_nan=False).encode() + b"\n"
    with (OUTPUT / name).open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def source():
    raw = (HERE / "INCREMENTAL_PROTOCOL.json").read_bytes()
    protocol = json.loads(raw)
    for name, digest in protocol["source_sha256"].items():
        if hashlib.sha256((REPO / name).read_bytes()).hexdigest() != digest:
            raise ValueError("frozen source mismatch: " + name)
    return protocol, hashlib.sha256(raw).hexdigest()


def bind():
    protocol, digest = source()
    record = dict(source_commit=subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip(),
        protocol_sha256=digest, source_sha256=protocol["source_sha256"],
        rustc=subprocess.check_output(["rustc", "--version"]).decode().strip(),
        cargo=subprocess.check_output(["cargo", "--version"]).decode().strip(),
        controls_executed=False)
    save("SOURCE.json", record)
    print("INCREMENTAL_DP_SOURCE " + json.dumps(record, sort_keys=True))


def run():
    protocol, digest = source()
    identity = json.loads((OUTPUT / "SOURCE.json").read_bytes())
    if identity["protocol_sha256"] != digest:
        raise ValueError("protocol changed after source binding")
    build = [json.loads(line) for line in (OUTPUT / "BUILD.jsonl").read_text().splitlines()]
    executables = [Path(item["executable"]) for item in build
        if item.get("reason") == "compiler-artifact" and item.get("executable")
        and item.get("profile", {}).get("test")
        and item.get("target", {}).get("name") == "hepta_renewal_affine_ray_envelope_research"]
    if len(executables) != 1:
        raise ValueError("one source-bound native test binary")
    binary = executables[0]
    binary_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    before = resource.getrusage(resource.RUSAGE_CHILDREN); started = time.monotonic()
    child = None; reaped = False; timeout = False; errors = []
    stdout = (OUTPUT / "TEST.stdout").open("xb")
    stderr = (OUTPUT / "TEST.stderr").open("xb")
    try:
        child = subprocess.Popen([str(binary), "incremental::tests::", "--nocapture", "--test-threads=1"],
            stdout=stdout, stderr=stderr, start_new_session=True)
        child.wait(timeout=120); reaped = True
    except BaseException as error:
        timeout = isinstance(error, subprocess.TimeoutExpired)
        errors.append(type(error).__name__ + ": " + str(error))
        if child is not None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except BaseException as cleanup:
                errors.append("kill: " + repr(cleanup))
            try:
                child.wait(timeout=10); reaped = True
            except BaseException as cleanup:
                errors.append("reap: " + repr(cleanup))
    finally:
        for stream in (stdout, stderr):
            try:
                stream.flush(); os.fsync(stream.fileno()); stream.close()
            except BaseException as error:
                errors.append("log ACK: " + repr(error))
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    waited = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    raw = (OUTPUT / "TEST.stdout").read_bytes() if reaped else b""
    text = raw.decode(errors="replace")
    controls = []
    for line in text.splitlines():
        if "INCREMENTAL_DP_CONTROL {" in line:
            controls.append(json.loads(line.split("INCREMENTAL_DP_CONTROL ", 1)[1]))
    names = [item["name"] for item in controls]
    passed = (reaped and not timeout and not errors and child.returncode == 0
        and sorted(names) == sorted(protocol["controls"]) and len(set(names)) == len(names)
        and "4 passed; 0 failed" in text)
    record = dict(source_commit=identity["source_commit"], protocol_sha256=digest,
        binary_sha256=binary_sha, all_pass=passed, controls=controls,
        reaped=reaped, timed_out=timeout, errors=errors,
        exit_code=child.returncode if child else None, wall_seconds=time.monotonic() - started,
        waited_child_cpu_seconds_prefix=waited,
        complete_child_cpu_seconds=waited if reaped else None,
        stdout_sha256=hashlib.sha256(raw).hexdigest() if reaped else None,
        unobserved_failed_control_work_unknown=len(controls) != 4,
        model_calls=0, checkpoint_reads=0, original_graph_or_dp_calls=0, new_candidates=0,
        production_or_source_authority=False, previous_rust_scalar_joint_and_event_controls_reexecuted=False,
        cost_scope="Already-built test executable; build/lint/driver and fixture generation separate.")
    save("RESULT.json", record)
    print(text)
    print("INCREMENTAL_DP_RESULT " + json.dumps(record, sort_keys=True))
    if not passed: raise SystemExit(1)


if sys.argv[1:] == ["bind"]:
    bind()
elif sys.argv[1:] == ["run"]:
    run()
else:
    raise SystemExit("usage: run_incremental_controls.py bind|run")
