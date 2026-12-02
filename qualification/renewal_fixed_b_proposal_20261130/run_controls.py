# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Only the four new public proposal controls; retain failed command prefixes."""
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
record = dict(schema="hepta.native-fixed-b-proposal.commands.v1",
    source=os.environ["EXPECTED_SOURCE"], commands=[], complete=False,
    original_checkpoints=0, private_model_quality_or_owner_qualification=False,
    prior_solver_tests_rerun=False, prior_stored_controls_rerun=False,
    numerical_optimizer_calls=None, actual_hidden_forwards=None,
    actual_original_head_forwards=None, actual_candidate_q_contexts=None)
environment = dict(os.environ, PROPOSAL_CONTROL_ROOT=str(output))
commands = [
    ("check", ["cargo", "+1.95.0", "check", "--locked", "--all-targets"]),
    ("clippy", ["cargo", "+1.95.0", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"]),
    ("four-proposal-controls", ["cargo", "+1.95.0", "test", "--locked", "--release",
        "--lib", "--", "--test-threads=1", "--nocapture"]),
]
try:
    for name, command in commands:
        started = time.monotonic()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        row = dict(name=name, command=command, exit_code=None,
            complete_waited_child_cpu_seconds=None, wall_seconds=None)
        record["commands"].append(row)
        try:
            with (output / (name + ".stdout")).open("xb") as stdout, (output / (name + ".stderr")).open("xb") as stderr:
                child = subprocess.run(command, cwd=root, env=environment,
                    stdout=stdout, stderr=stderr, check=False)
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            row.update(exit_code=child.returncode, wall_seconds=time.monotonic()-started,
                complete_waited_child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime)
        finally:
            print("PROPOSAL_COMMAND " + json.dumps(row, sort_keys=True), flush=True)
            for suffix in ("stdout", "stderr"):
                path = output / (name + "." + suffix)
                if path.exists():
                    print(path.read_text(errors="replace"), end="", flush=True)
        if row["exit_code"] != 0:
            raise RuntimeError("required command failed: " + name)
    text = (output / "four-proposal-controls.stdout").read_text()
    if "4 passed" not in text or "0 failed" not in text:
        raise ValueError("four actual proposal controls required")
    accepted = json.loads((output / "ACCEPTED_PUBLIC.json").read_bytes())
    rejected = json.loads((output / "REJECTED_PUBLIC.json").read_bytes())
    if accepted["proposal_work"]["counts"]["proposal_completed"] != 1 or rejected["certificate_returned"]:
        raise ValueError("independent generation and refusal scopes")
    values = [accepted, rejected]
    record["numerical_optimizer_calls"] = sum(x["new_optimizer_calls"] for x in values)
    record["actual_hidden_forwards"] = sum(x["new_hidden_forwards"] for x in values)
    record["actual_original_head_forwards"] = sum(x["new_original_head_forwards"] for x in values)
    record["actual_candidate_q_contexts"] = sum(x["proposal_work"]["exact_stored_gate"]["counts"]
        .get("candidate_q_readout_contexts_completed",0) for x in values)
    if record["numerical_optimizer_calls"] != 2:
        raise ValueError("exact two public numerical generations")
    record["complete"] = True
except BaseException as error:
    record["error"] = dict(type=type(error).__name__,
        message_sha256=hashlib.sha256(str(error).encode()).hexdigest())
finally:
    record["artifacts"] = {}
    for path in sorted(output.iterdir()):
        if path.is_file():
            raw=path.read_bytes()
            record["artifacts"][path.name] = dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    with (output / "COMMAND_RESULT.json").open("x") as stream:
        json.dump(record,stream,sort_keys=True,indent=2);stream.write("\n")
    print("PUBLIC_PROPOSAL_COMMAND_RESULT " + json.dumps(record, sort_keys=True), flush=True)
raise SystemExit(0 if record["complete"] else 1)
