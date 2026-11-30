# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Only new typed source-bridge controls; preserve all command prefixes and costs."""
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
record = dict(schema="hepta.fixed-b-source-bridge.public-commands.v1",
    source=os.environ["EXPECTED_SOURCE"], complete=False, commands=[],
    original_checkpoint_calls=0, previous_actual_trials_replayed=False,
    production_owner_or_write_qualification=False)
environment = dict(os.environ, FIXEDB_BRIDGE_CONTROL_OUT=str(output / "BRIDGE_CONTROL.json"))
commands = [
    ("format", ["cargo", "+1.95.0", "fmt", "--all", "--", "--check"]),
    ("check", ["cargo", "+1.95.0", "check", "--locked", "--all-targets"]),
    ("clippy", ["cargo", "+1.95.0", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"]),
    ("three-new-controls", ["cargo", "+1.95.0", "test", "--locked", "--release", "--lib",
        "mcp::bridge_tests", "--", "--test-threads=1", "--nocapture"]),
]
try:
    protocol = json.loads((root / "PROTOCOL.json").read_bytes())
    assert protocol["status"] == "FROZEN_FOR_THREE_PUBLIC_CONTROLS"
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
        print("BRIDGE_COMMAND " + json.dumps(row, sort_keys=True), flush=True)
        for suffix in ("stdout", "stderr"):
            print((output / (name + "." + suffix)).read_text(errors="replace"), end="", flush=True)
        if child.returncode:
            raise RuntimeError("required command failed: " + name)
    text = (output / "three-new-controls.stdout").read_text()
    assert "3 passed" in text and "0 failed" in text
    evidence = json.loads((output / "BRIDGE_CONTROL.json").read_bytes())
    assert evidence["public_fixture_compilations"] == 1
    assert evidence["original_checkpoint_calls"] == 0
    assert evidence["work"]["completed"] is True
    assert evidence["work"]["phases"]["proposal"]["counts"]["numerical_solver_calls_attempted"] == 1
    assert evidence["receipt"]["attainment"]["attains_bound_fixed_b_initial_upper"] is True
    record["fixture_work"] = evidence["work"]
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
    print("BRIDGE_PUBLIC_COMMAND_RESULT " + json.dumps(record, sort_keys=True), flush=True)
raise SystemExit(0 if record["complete"] else 1)

