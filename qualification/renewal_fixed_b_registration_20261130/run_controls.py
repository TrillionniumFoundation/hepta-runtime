#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# Licensed under the Apache License, Version 2.0.
"""Only new registration controls; preserve command outputs and complete waited CPU."""
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
mode = sys.argv[1]
output = Path(sys.argv[2]).resolve()
output.mkdir(mode=0o700, parents=True, exist_ok=False)
record = {"schema": "hepta.fixed-b.registration-controls.v1", "mode": mode,
          "source_commit": os.environ["EXPECTED_SOURCE"], "complete": False,
          "commands": [], "original_checkpoint_calls": 0,
          "previous_actual_trials_replayed": False, "registered_original_positive_qualified": False}
environment = dict(os.environ, FIXEDB_BRIDGE_CONTROL_OUT=str(output / "BRIDGE_CONTROL.json"))
commands = {
    "root": [
        ("format", ["cargo", "+1.95.0", "fmt", "--all", "--", "--check"]),
        ("seven-registration-and-compatibility-controls", ["cargo", "+1.95.0", "nextest", "run", "--locked",
            "--lib", "--all-features", "--test-threads", "1", "--retries", "0", "--no-fail-fast",
            "--no-capture", "-E", "test(fixed_b_registration_) | test(session_request_schema_preserves_all_nine_closed_object_branches) | test(session_request_wire_keeps_f32_and_all_eight_fixed_profiles_disjoint)"]),
    ],
    "bridge-root-resolution": [
        ("three-bridge-controls-root-lock", ["cargo", "+1.95.0", "test", "--locked", "--release",
            "-p", "hepta-renewal-fixed-b-source-bridge-research", "--lib", "mcp::bridge_tests",
            "--", "--test-threads=1", "--nocapture"]),
    ],
}
try:
    protocol = json.loads((HERE / "PROTOCOL.json").read_bytes())
    assert protocol["status"] == "FROZEN_FOR_NEW_REGISTRATION_CONTROLS"
    assert mode in commands
    assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip() == record["source_commit"]
    for path, pin in protocol["source_pins"].items():
        raw = (ROOT / path).read_bytes()
        assert {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} == pin, path
    for name, command in commands[mode]:
        at = time.monotonic()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        with (output / (name + ".stdout")).open("xb") as out, (output / (name + ".stderr")).open("xb") as err:
            status = subprocess.call(command, cwd=ROOT, env=environment, stdout=out, stderr=err)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        row = {"name": name, "argv": command, "returncode": status,
               "complete_waited_child_cpu_seconds": after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
               "wall_seconds": time.monotonic()-at}
        record["commands"].append(row)
        print("REGISTRATION_COMMAND " + json.dumps(row, sort_keys=True), flush=True)
        for suffix in ("stdout", "stderr"):
            print((output / (name + "." + suffix)).read_text(errors="replace"), end="", flush=True)
        if status:
            raise RuntimeError("required registration command failed: " + name)
    if mode == "root":
        stdout = (output / "seven-registration-and-compatibility-controls.stdout").read_text()
        stderr = (output / "seven-registration-and-compatibility-controls.stderr").read_text()
        text = stdout + stderr
        assert "7 passed" in text and "FIXED_B_REGISTERED_CLAIM_PROOF" in text and "FIXED_B_REGISTERED_INVERSE_PROOF" in text
        record["new_registration_controls_passed"] = 5
        record["updated_closed_profile_compatibility_controls_passed"] = 2
        record["model_calls"] = 0
    else:
        text = (output / "three-bridge-controls-root-lock.stdout").read_text()
        assert "3 passed" in text and "0 failed" in text
        evidence = json.loads((output / "BRIDGE_CONTROL.json").read_bytes())
        assert evidence["public_fixture_compilations"] == 1 and evidence["original_checkpoint_calls"] == 0
        assert evidence["work"]["completed"] is True
        assert evidence["receipt"]["attainment"]["attains_bound_fixed_b_initial_upper"] is True
        record["new_root_resolution_bridge_controls_passed"] = 3
        record["fixture_work"] = evidence["work"]
    record["complete"] = True
except BaseException as error:
    record["error"] = {"type": type(error).__name__, "message_sha256": hashlib.sha256(str(error).encode()).hexdigest()}
finally:
    record["artifacts"] = {}
    for path in sorted(output.iterdir()):
        if path.is_file():
            raw = path.read_bytes()
            record["artifacts"][path.name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    (output / "COMMAND_RESULT.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print("REGISTRATION_RESULT " + json.dumps(record, sort_keys=True), flush=True)
raise SystemExit(0 if record["complete"] else 1)
