#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read real retained B49 artifacts through an isolated production MCP binary.

This consumes the twelve immutable archive members qualified on 2026-12-20.
No model, optimizer, patch transaction or production service is launched.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import resource
import sys
import time

sys.dont_write_bytecode = True
CLIENT_ROOT = Path(__file__).resolve().parents[1] / "mcp_eof_lifecycle_20261217"
sys.path.insert(0, str(CLIENT_ROOT))
from mcp_fixture_client import Mcp, pin_binary, verify_binary

PATCH = "wc1_fd8db5f636f098cb71b8be6538bd52c9d150ee3abadfd0b969288320818e44aa"
RESTORE = "wc1_48eca1dd5ade34c6e394ce34390815a14ae0111053e4fd3073ea1d1d88f76801"
SOURCE = "1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134"
TARGET = "b980a64de159f9f6c1b7aaf4881d088c62a5e64599d76549b46f4b0950635feb"
TOOL = "weight_cohort_complete_subject"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def need(ok, detail):
    if not ok:
        raise ValueError(detail)


def save(path, value):
    raw = value if isinstance(value, bytes) else (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o600)


def verified_inputs(root, pins):
    expected = json.loads(pins.read_text())
    need(len(expected) == 12, "exact twelve qualified archive members")
    result = {}
    for item in expected:
        path = root / item["name"]
        need(not path.is_symlink() and path.resolve().is_relative_to(root), "confined regular evidence")
        raw = path.read_bytes()
        need(len(raw) == item["bytes"] and digest(raw) == item["sha256"], "original evidence identity: " + item["name"])
        result[item["name"]] = raw
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--binary-sha256", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--input-pins", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    start = time.monotonic()
    before_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    root = args.output.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    evidence = args.evidence.resolve()
    inputs = verified_inputs(evidence, args.input_pins)
    state = root / "state"
    store = state / "weight-artifacts-v1"
    store.mkdir(mode=0o700, parents=True)
    for artifact in (PATCH, RESTORE):
        destination = store / artifact
        destination.mkdir(mode=0o700)
        for filename in ("manifest.json", "model.safetensors"):
            relative = f"state/weight-artifacts-v1/{artifact}/{filename}"
            save(destination / filename, inputs[relative])
    config = root / "runtime.private.json"
    # RuntimeConfig requires a host entry even for controller-local readback.
    # Reuse the existing EOF fixture's disabled host; this task has no host calls.
    save(config, {
        "state_dir": str(state), "controller_workspace_roots": [str(root)],
        "hosts": {"fixture": {
            "ssh_target": "unused-never-contacted",
            "remote_state_dir": str(root / "unused"),
            "allow_execute": False, "allow_write": False,
        }},
    })
    binary, binary_sha, binary_stat = pin_binary(args.binary.resolve(), root)
    need(binary_sha == args.binary_sha256, "exact independent production binary")
    save(root / "PROTOCOL_FROZEN.json", {
        "schema": "hepta.weight.complete-subject-mcp-protocol.v1",
        "binary_sha256": binary_sha,
        "input_pins_sha256": digest(args.input_pins.read_bytes()),
        "driver_sha256": digest(Path(__file__).read_bytes()),
        "client_sha256": digest((CLIENT_ROOT / "mcp_fixture_client.py").read_bytes()),
        "runtime_config_sha256": digest(config.read_bytes()),
        "tool_calls": 5, "model_calls": 0, "patch_restore_calls": 0,
        "fixture_is_previously_exposed": True, "production_installation": False,
    })
    result = {"schema": "hepta.weight.complete-subject-mcp-result.v1", "passed": False,
              "binary_sha256": binary_sha, "new_model_calls": 0, "new_training_calls": 0,
              "new_patch_restore_transactions": 0, "production_installation": False,
              "scope_admitted": False, "quality_admitted": False}
    client = None
    returned = []
    try:
        client = Mcp(binary, config, root / "MCP.stderr.private.log")
        catalog = client.request("tools/list", {})
        entries = {entry["name"]: entry for entry in catalog["tools"]}
        need(TOOL in entries, "registered MCP tool")
        entry = entries[TOOL]
        need(entry["annotations"]["readOnlyHint"] is True, "read-only route")
        need(entry["inputSchema"]["additionalProperties"] is False, "closed request schema")
        need(set(entry["inputSchema"]["properties"]) == {"artifact_id"}, "no selectable owner path")
        save(root / "TOOL_SCHEMA.json", entry)
        for artifact, expected_source, expected_target in ((PATCH, SOURCE, TARGET), (RESTORE, TARGET, SOURCE)):
            value = client.call(TOOL, {"artifact_id": artifact})
            returned.append(value)
            save(root / f"SUBJECT_{len(returned)}.private.json", value)
            need(value["schema"] == "hepta.weight.cohort-complete-evaluation-subject.v1", "complete schema")
            subject = value["subject"]
            need(subject["schema"] == "hepta.weight.cohort-evaluation-subject.v1", "original nested schema")
            need(subject["artifact_id"] == artifact and subject["source_sha256"] == expected_source and subject["target_sha256"] == expected_target, "complete original identity")
            need(value["reconstructed_source_sha256"] == expected_source, "whole inverse source readback")
            original = json.loads(inputs[f"state/weight-artifacts-v1/{artifact}/manifest.json"])
            need(subject["identity"] == original["request"]["identity"], "original five identities")
            members = value["members"]
            need(len(members) == 2 and sum(len(m["requested_indices"]) for m in members) == 49, "entire edited cohort")
            for member in members:
                patch = next(p for p in original["patches"] if p["tensor_name"] == member["tensor_name"])
                need(member["requested_indices"] == [p["index"] for p in patch["changes"]], "all original indices")
                need(member["verified_elements"] == [{"index": p["index"], "file_offset": p["file_offset"]} for p in patch["changes"]], "all original offsets")
            need(all(value[k] is False for k in ("behavior_evaluated", "scope_admitted", "production_eligible")), "readback does not admit model quality")
            need("expected_hex" not in json.dumps(value) and "replacement_hex" not in json.dumps(value), "no weight words in projection")
        need(client.call(TOOL, {"artifact_id": PATCH}) == returned[0], "repeat read is identical")
        for arguments in ({"artifact_id": "wc1_" + "0" * 64}, {"artifact_id": PATCH, "state_dir": str(state)}):
            try:
                response = client.request("tools/call", {"name": TOOL, "arguments": arguments})
                need(response.get("isError") is True, "invalid request is refused")
            except RuntimeError as error:
                # rmcp may encode a parameter-deserialization failure as a
                # JSON-RPC invalid-params error rather than a tool result.
                need("state_dir" in arguments and "unknown field" in str(error)
                     and "state_dir" in str(error), "exact extra-field rejection")
        closed = client.close()
        client = None
        need(closed["graceful_exit"], "normal EOF exit")
        need(not (state / "weight-cohort-journal-v1").exists(), "readback creates no cohort transaction journal")
        need(verified_inputs(evidence, args.input_pins) == inputs, "all original evidence unchanged")
        for artifact in (PATCH, RESTORE):
            for filename in ("manifest.json", "model.safetensors"):
                need((store / artifact / filename).read_bytes() == inputs[f"state/weight-artifacts-v1/{artifact}/{filename}"], "retained model and manifest unchanged")
        verify_binary(binary, binary_sha, binary_stat)
        result.update(passed=True, mcp_processes=1, mcp_tool_calls=5,
                      complete_readback_calls=3, rejected_requests=2,
                      original_artifacts=2, members_per_artifact=2,
                      edited_elements_per_artifact=49, old_five_identities_preserved=True,
                      original_and_copied_bytes_unchanged=True, cohort_journal_created=False,
                      normal_eof_exit=True, configured_public_wrapper_executed=True,
                      non_test_binary=True, descriptor_route="production isolated worker",
                      process_spawn_count_measured=False)
    except BaseException as error:
        result["error"] = type(error).__name__ + ": " + str(error)
        raise
    finally:
        if client is not None:
            try:
                result["cleanup"] = client.close()
            except BaseException as error:
                result["cleanup_error"] = str(error)
        after_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
        result["child_cpu_seconds"] = (after_cpu.ru_utime + after_cpu.ru_stime) - (before_cpu.ru_utime + before_cpu.ru_stime)
        result["child_peak_rss_kib"] = after_cpu.ru_maxrss
        result["wall_seconds"] = time.monotonic() - start
        save(root / "RESULT.json", result)
        print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
