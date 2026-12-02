# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run only new initial-attainment controls and preserve command and fixture work."""
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

root = Path(__file__).resolve().parent
output = Path(sys.argv[1]).resolve()
output.mkdir(mode=0o700)
record = dict(schema="hepta.initial-attainment.public-commands.v1",
    source=os.environ["EXPECTED_SOURCE"], complete=False, commands=[],
    original_checkpoint_calls=0, optimizer_calls=0, weight_writes=0,
    previous_stored_controls_rerun=False, previous_proposal_controls_rerun=False,
    previous_original_study_rerun=False, production_adoption=False)
environment = dict(os.environ, ATTAINMENT_CONTROL_OUT=str(output / "ATTAINMENT_CONTROL.json"))
commands = [
    ("format", ["cargo", "+1.95.0", "fmt", "--all", "--", "--check"]),
    ("check", ["cargo", "+1.95.0", "check", "--locked", "--all-targets"]),
    ("clippy", ["cargo", "+1.95.0", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"]),
    ("two-attainment-controls", ["cargo", "+1.95.0", "test", "--locked", "--release", "--lib",
        "stored::attainment::attainment_tests", "--", "--test-threads=1", "--nocapture"]),
]
try:
    protocol = json.loads((root / "ATTAINMENT_PROTOCOL.json").read_bytes())
    assert protocol["status"] == "FROZEN_FOR_TWO_PUBLIC_CONTROLS"
    for name, pin in protocol["source_pins"].items():
        raw = (root / name).read_bytes()
        assert dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()) == pin, name
    for name, command in commands:
        started = time.monotonic()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        with (output / (name + ".stdout")).open("xb") as stdout, (output / (name + ".stderr")).open("xb") as stderr:
            child = subprocess.run(command, cwd=root, env=environment, stdout=stdout, stderr=stderr, check=False)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        row = dict(name=name, command=command, exit_code=child.returncode,
            complete_waited_child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            wall_seconds=time.monotonic()-started)
        record["commands"].append(row)
        print("ATTAINMENT_COMMAND " + json.dumps(row, sort_keys=True), flush=True)
        for suffix in ("stdout", "stderr"):
            print((output / (name + "." + suffix)).read_text(errors="replace"), end="", flush=True)
        if child.returncode:
            raise RuntimeError("required command failed: " + name)
    text = (output / "two-attainment-controls.stdout").read_text()
    assert "2 passed" in text and "0 failed" in text
    evidence = json.loads((output / "ATTAINMENT_CONTROL.json").read_bytes())
    assert evidence["fixture_graphs"] == evidence["fixture_envelope_DPs"] == 2
    assert evidence["original_checkpoint_calls"] == 0
    assert evidence["certificate_hidden_or_head_forwards"] == evidence["certificate_value_DPs"] == 0
    assert evidence["certificate_work"]["counts"]["initial_attainment_completed"] == 1
    record["fixture_work"] = {k:evidence[k] for k in (
        "fixture_graphs", "fixture_envelope_DPs", "fixture_hidden_contexts",
        "fixture_original_head_contexts", "fixture_stored_q_readout_contexts")}
    record["certificate_work"] = evidence["certificate_work"]
    record["complete"] = True
except BaseException as error:
    record["error"] = dict(type=type(error).__name__, message_sha256=hashlib.sha256(str(error).encode()).hexdigest())
finally:
    record["artifacts"] = {}
    for path in sorted(output.iterdir()):
        if path.is_file():
            raw = path.read_bytes()
            record["artifacts"][path.name] = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    with (output / "COMMAND_RESULT.json").open("x") as stream:
        json.dump(record, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print("ATTAINMENT_PUBLIC_COMMAND_RESULT " + json.dumps(record, sort_keys=True), flush=True)
raise SystemExit(0 if record["complete"] else 1)
