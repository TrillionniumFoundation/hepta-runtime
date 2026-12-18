#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Verify retained source/results only. No builds, models, native calls or network."""
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[3]
sha = lambda raw: hashlib.sha256(raw).hexdigest()
load = lambda name: json.loads((ROOT / name).read_bytes())

manifest = load("FORMATTED_SOURCE_MANIFEST.json")
assert len(manifest["all_source_files"]) == 669
for row in manifest["all_source_files"]:
    raw = (REPO / row["path"]).read_bytes()
    assert len(raw) == row["bytes"] and sha(raw) == row["sha256"], row["path"]

build = load("BUILD_CONTROLLER_ACCEPTANCE.json")
assert build["qualified"] and not build["full_release_gates"]
for name, key in [
    ("BUILD_CONTROLLER_STATUS.json", "authoritative_status_sha256"),
    ("BUILD_CONTROLLER_LOGS.json", "complete_controller_logs_sha256"),
    ("build-v2/BUILD_RESULT.json", "build_receipt_sha256"),
]:
    assert sha((ROOT / name).read_bytes()) == build[key], name
selected = []
for feature in ("all-features", "no-default-features"):
    raw = (ROOT / ("build-v2/focused-" + feature + ".stderr")).read_bytes()
    assert sha(raw) == build["tests"][feature]["log_sha256"]
    text = raw.decode()
    names = re.findall(r"^\s*PASS \[[^\n]+?hepta-runtime (\S+)", text, re.M)
    assert len(names) == len(set(names)) == 10
    assert sorted(names) == build["tests"][feature]["names"]
    assert re.search(r"Summary \[.*\] 10 tests run: 10 passed, [0-9]+ skipped", text)
    selected.append(set(names))
assert selected[0] == selected[1]

acceptance = load("STDIO_CONTROLLER_ACCEPTANCE.json")
assert acceptance["qualified"] and not acceptance["production_eligible"]
for name, digest in acceptance["files"].items():
    assert sha((ROOT / name).read_bytes()) == digest, name
status = load("STDIO_CONTROLLER_STATUS.json")
logs = load("STDIO_CONTROLLER_LOGS.json")
result = load("qualification-v1/RESULT.json")
assert status["job_id"] == logs["job_id"] == acceptance["job_id"]
assert status["state"] == "succeeded" and status["exit_code"] == 0
assert status["output_complete"] and status["output_durable"]
assert status["terminal_publication_confirmed"] and not status["timed_out"]
for stream in ("stdout", "stderr"):
    row = logs[stream]
    size = len(row["text"].encode())
    assert row["offset"] == 0 and row["eof"]
    assert row["next_offset"] == row["size"] == size
    assert status["log_bytes"][stream]["seen"] == size
    assert status["log_bytes"][stream]["stored"] == size
    assert status["log_synced"][stream] and not status["log_truncated"][stream]
    assert status["log_errors"][stream] is None
observed = [json.loads(line) for line in logs["stdout"]["text"].splitlines()]
assert next(row for row in observed if "passed" in row) == result
assert observed[-1]["returncode"] == 0
assert result["passed"] and result["calls"] == 13 and result["sessions"] == 4
assert result["native_support_calls"] == 2 and result["exact_parent_restore"]
for name in ("new_actor_calls", "new_value_dp_calls", "new_quality_samples",
             "new_statistical_slots", "new_patch_operations"):
    assert result[name] == 0
sessions = load("qualification-v1/MCP_SESSIONS.json")
assert len(sessions) == 4
for session in sessions:
    close = session["close"]
    assert session["closed"] and session["close_attempts"] == 1
    assert close["graceful_exit"] and close["process_returncode"] == 0
    assert close["reader_joined"] and close["stdin_closed"]
    assert not close["signal_fallback_used"]
refusals = load("qualification-v1/REFUSAL_RESPONSES_PUBLIC.json")["calls"]
assert [row["ordinal"] for row in refusals] == [2, 3, 4, 5, 6, 11, 12, 13]
assert all(row["matched_expected_refusal"] for row in refusals)
print(json.dumps({"retained_integrity_verified": True, "source_files": 669,
                  "unique_tests": 10, "feature_modes": 2, "stdio_calls": 13,
                  "stdio_sessions": 4, "new_native_or_model_calls": 0,
                  "model_quality_or_production_qualification": False}, sort_keys=True))
