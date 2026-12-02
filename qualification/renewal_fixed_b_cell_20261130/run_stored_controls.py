# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run only new stored-candidate controls and preserve actual command costs."""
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
record = dict(schema="hepta.public-stored-fixed-b.commands.v1", source=os.environ["EXPECTED_SOURCE"],
    commands=[], complete=False, original_checkpoints=0, neural_derivatives=0, optimizer_calls=0,
    previous_eight_controls_rerun=False, previous_fraction_replay_rerun=False,
    actual_private_or_owner_qualification=False)
environment = dict(os.environ, STORED_CONTROL_OUT=str(output / "STORED_CONTROL.json"))
commands = [
    ("check", ["cargo", "+1.95.0", "check", "--locked", "--all-targets"]),
    ("clippy", ["cargo", "+1.95.0", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"]),
    ("six-stored-controls", ["cargo", "+1.95.0", "test", "--locked", "--release", "--lib", "stored::tests", "--", "--test-threads=1", "--nocapture"]),
]
try:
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
        print("STORED_COMMAND " + json.dumps(row, sort_keys=True), flush=True)
        for suffix in ("stdout", "stderr"):
            print((output / (name + "." + suffix)).read_text(errors="replace"), end="", flush=True)
        if child.returncode:
            raise RuntimeError("required command failed: " + name)
    text = (output / "six-stored-controls.stdout").read_text()
    if "6 passed" not in text or "0 failed" not in text:
        raise ValueError("six actual stored controls required")
    evidence = json.loads((output / "STORED_CONTROL.json").read_bytes())
    assert evidence["candidate_three_q_readout_contexts"] == 3
    assert evidence["original_checkpoints"] == 0
    assert evidence["accepted_work"]["counts"]["stored_verification_completed"] == 1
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
    print("STORED_PUBLIC_COMMAND_RESULT " + json.dumps(record, sort_keys=True), flush=True)
raise SystemExit(0 if record["complete"] else 1)
