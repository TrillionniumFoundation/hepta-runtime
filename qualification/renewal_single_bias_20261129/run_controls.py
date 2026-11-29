#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen source binding and bounded synthetic native bias controls."""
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
OUTPUT = Path(os.environ["RUNNER_TEMP"]) / "renewal-native-single-bias"
OUTPUT.mkdir(mode=0o700, exist_ok=True)


def save(name, value):
    raw = json.dumps(value, indent=2, sort_keys=True, allow_nan=False).encode() + b"\n"
    with (OUTPUT / name).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def verify_sources():
    protocol_raw = (HERE / "PROTOCOL.json").read_bytes()
    protocol = json.loads(protocol_raw)
    for name, digest in protocol["source_sha256"].items():
        if hashlib.sha256((REPO / name).read_bytes()).hexdigest() != digest:
            raise ValueError("frozen source mismatch: " + name)
    return protocol, hashlib.sha256(protocol_raw).hexdigest()


def bind():
    protocol, digest = verify_sources()
    record = dict(
        source=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO).decode().strip(),
        protocol_sha256=digest,
        source_sha256=protocol["source_sha256"],
        rustc=subprocess.check_output(["rustc", "--version"]).decode().strip(),
        source_verified=True,
        actual_controls_executed=False,
    )
    save("SOURCE.json", record)
    print("NATIVE_BIAS_BUILD " + json.dumps(record, sort_keys=True))


def run():
    protocol, digest = verify_sources()
    build = json.loads((OUTPUT / "SOURCE.json").read_bytes())
    if digest != build["protocol_sha256"]:
        raise ValueError("protocol changed after binding")
    command = ["cargo", "test", "--locked", "--release", "--manifest-path",
               str(HERE / "Cargo.toml"), "--lib", "--", "--nocapture", "--test-threads=1"]
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    child = subprocess.Popen(command, cwd=REPO, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, start_new_session=True)
    raw = b""
    timed_out = False
    wait_error = None
    reaped = False
    try:
        raw, _ = child.communicate(timeout=120)
        reaped = True
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as error:
            wait_error = repr(error)
        try:
            raw, _ = child.communicate(timeout=10)
            reaped = True
        except BaseException as error:
            wait_error = repr(error)
    except BaseException as error:
        wait_error = repr(error)
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as cleanup:
            wait_error += "; " + repr(cleanup)
        try:
            raw, _ = child.communicate(timeout=10)
            reaped = True
        except BaseException as cleanup:
            wait_error += "; " + repr(cleanup)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    wall = time.monotonic() - started
    waited_prefix = (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)
    with (OUTPUT / "TEST_LOG.txt").open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    text = raw.decode(errors="replace")
    parse_error = None
    def rows(marker):
        return [json.loads(line.split(marker + " ", 1)[1])
                for line in text.splitlines() if marker + " {" in line]
    try:
        sources = rows("NATIVE_BIAS_SOURCE")
        plans = rows("NATIVE_BIAS_PLAN")
        works = rows("NATIVE_BIAS_WORK")
        failures = rows("NATIVE_BIAS_FAILURE_WORK")
    except (ValueError, KeyError, TypeError) as error:
        parse_error = repr(error)
        sources, plans, works, failures = [], [], [], []
    complete = reaped and not timed_out and wait_error is None
    passed = (complete and child.returncode == 0 and parse_error is None
              and "8 passed; 0 failed" in text
              and len(sources) == 5 and len(plans) == 4 and len(works) == 8
              and len(failures) == 1)
    counters = {}
    for item in works:
        for work in item["work"]:
            for key, value in work["counts"].items():
                counters[key] = counters.get(key, 0) + value
    source_counts = {}
    for item in sources:
        for key, value in item["work"].items():
            source_counts[key] = source_counts.get(key, 0) + value
    result = dict(
        source=build["source"], protocol_sha256=digest, all_pass=passed,
        controls_expected=protocol["controls"], controls_completed=len(works),
        child_exit_code=child.returncode, timed_out=timed_out, process_reaped=reaped,
        wait_error=wait_error, parse_error=parse_error,
        wall_seconds=wall, waited_child_cpu_seconds_prefix=waited_prefix,
        complete_child_cpu_seconds=waited_prefix if complete else None,
        complete_cost_unknown=not complete,
        cost_scope="Already-built Cargo test process and reaped descendants; build/lint separate. A failed/timeout cleanup is UNKNOWN, never zero total cost.",
        source_graphs=sources, source_graph_work_total=source_counts,
        plan_controls=plans, work_by_control=works, observed_work_count_total=counters,
        work_vectors_complete=len(works) == protocol["controls"],
        unobserved_failed_control_work_unknown=len(works) != protocol["controls"],
        bounded_failure_work=failures, real_checkpoint_calls=0,
        neural_gradients=0, training_steps=0, external_parameter_writes=0,
        numerical_optimization="Actual bounded exact one-coordinate event optimization on public manufactured source models",
        original_numpy_parity_authenticated=False,
        production_adoption_eligible=False,
    )
    save("RESULT.json", result)
    print(text)
    print("NATIVE_BIAS_RESULT " + json.dumps(result, sort_keys=True))
    if not passed:
        raise SystemExit(1)


if sys.argv[1:] == ["bind"]:
    bind()
elif sys.argv[1:] == ["run"]:
    run()
else:
    raise SystemExit("usage: run_controls.py bind|run")
