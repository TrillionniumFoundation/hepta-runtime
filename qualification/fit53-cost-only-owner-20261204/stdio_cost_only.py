"""Registered MCP owner qualification over the already sealed ten-case Q32 matrix.

No new model, world, optimizer or caller-selected graph enters this run. Native
Audit results become expected Summary objects only by removing world.rows.
"""

import argparse
import copy
import json
import os
import struct
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fit53-reference-owner-20261204"))
from mcp_transport import Client, digest, encoded
from owned_cleanup import cleanup_owned
from stdio_reference import read_bound, source_identity, words, payload, overlay, exact_radius, private_write

TOOL = "weight_policy_semantic_roundtrip"
SEAL_SHA = "0d0b278940bc729794855c2858788daef756763a0d1c073ae41140c51ebc7d68"
EXECUTION_SHA = "17eb9a101bd644517aabef9b8328dfeb7b259b3940dfb16f72ff405d9cdcbf3b"
OBJECTIVE = "hepta.joint-renewal.cost-only-q32-policy-delta.v1"
PROFILES = {
    "stored_normalized": "hepta.joint-renewal.cost-only-q32-normalized-policy-delta-guard.v1",
    "fixed_reference": "hepta.joint-renewal.fit53-fixed-reference-cost-only-q32-policy-delta-guard.v1",
}
CORE_PINS = {
    "policy_cost_only.rs": "4fd54bc5d6d2f21c25d5bd9339d2b1c6817e76fded59f40226b448a3a49f8132",
    "policy_cost_only_replay.rs": "e0287351a9b1f48c47cb2b2e202c91c405bfee3867d8390de3f266961f18f439",
}


class CompleteClient(Client):
    def rpc(self, method, params):
        response = super().rpc(method, params)
        # Keep the full catalogue response so every response digest is replayable.
        if method == "tools/list":
            self.transcript[-1]["response"] = response
        return response


def main():
    if sys.flags.optimize:
        raise RuntimeError("owner qualification requires Python assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--expected-binary-sha256", required=True)
    parser.add_argument("--frozen-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    started = time.monotonic()
    source, binary, frozen = (p.resolve(strict=True) for p in (args.source, args.binary, args.frozen_root))
    output = args.output.absolute()
    output.mkdir(mode=0o700, exist_ok=False)
    fixtures, state, authority = [output / name for name in ("fixtures", "state", "authority")]
    for path in (fixtures, state, authority):
        path.mkdir(mode=0o700)
    client, transcript, cases, pins = None, [], [], {}
    report = {"schema": "hepta.cost-only-q32-owner.actual-mcp.v1", "status": "RUNNING",
              "cases": cases, "new_models_fit": 0, "new_worlds_drawn": 0, "optimizer_calls": 0,
              "gpu_used": False, "production_eligible": False, "independent_holdout_verified": False,
              "incumbent_adoption": False, "live_service_modified": False,
              "separate_client_patch_or_restore": False, "all_wire_responses_retained": True,
              "python_optimize": sys.flags.optimize}

    def bound(path, maximum):
        raw = read_bound(path, maximum)
        pins[str(path)] = digest(raw)
        return raw

    def artifact_names():
        return sorted(p.name for p in (state / "weight-artifacts-v1").glob("wa1_*"))

    def check_bytes(result, request, expected_acceptance):
        assert result["accepted"] is expected_acceptance
        assert result["current_durable_completion"] and result["restored_original_bytes"]
        assert result["source_revalidated"] and not result["active_model_modified"]
        assert not result["production_eligible"] and not result["independent_holdout_verified"]
        original = overlay(request["checkpoint_json"].encode())
        offset = 8 + struct.unpack("<Q", original[:8])[0]
        for name in ("candidate", "restoration"):
            receipt = result[name]
            path = Path(receipt["artifact_path"])
            path.relative_to(state)
            raw = read_bound(path, 3 * 1024 * 1024)
            expected = original if name == "restoration" else original[:offset] + payload(words(request["candidate_checkpoint_json"].encode()))
            assert raw == expected and digest(raw) == receipt["sha256"]
            assert receipt["observed_from_owner_descriptor"]
        assert read_bound(Path(request["path"]), 3 * 1024 * 1024) == original

    def check_ndu(result, request, expected):
        check_bytes(result, request, expected["accepted"])
        assert result["objective_profile"] == OBJECTIVE and result["profile"] == request["profile"]
        assert result["transaction_semantics"] == "hepta.policy-cost-only-q32.owner-roundtrip.v1"
        assert encoded(result["quality"]) == encoded(expected)
        entry = state / "weight-guard-journal-v1" / result["journal_id"]
        intent_raw = read_bound(entry / "intent.json", 65536)
        intent = json.loads(intent_raw)
        assert intent["canonical_request_sha256"] == result["request_sha256"]
        assert intent["owner_profile"] == request["profile"] and intent["objective_profile"] == OBJECTIVE
        assert intent["environment_law"] == expected["environment_law"]
        completion = json.loads(read_bound(entry / "completion.json", 1024 * 1024))
        assert completion["semantic_result"] == result["result"]
        assert result["result"]["owner_profile"] == request["profile"]

    try:
        assert digest(bound(binary, 256 * 1024 * 1024)) == args.expected_binary_sha256
        implementation, source_files = source_identity(source)
        for name, pin in CORE_PINS.items():
            assert digest(bound(source / "src/mcp/weight_semantic" / name, 1024 * 1024)) == pin
        seal_raw = bound(frozen / "QUALIFICATION_SEAL.json", 1024 * 1024)
        execution_raw = bound(frozen / "execution-v1/EXECUTION.json", 1024 * 1024)
        assert digest(seal_raw) == SEAL_SHA and digest(execution_raw) == EXECUTION_SHA
        seal, execution = json.loads(seal_raw), json.loads(execution_raw)
        assert execution["status"] == "PASS" and execution["seal_sha256"] == SEAL_SHA
        assert [row["name"] for row in execution["cases"]] == [row[0] for row in seal["cases"]]
        assert len(execution["cases"]) == 10
        report.update(implementation_sha256=implementation, named_source_files=source_files,
                      runtime_sha256=args.expected_binary_sha256, frozen_seal_sha256=SEAL_SHA,
                      frozen_execution_sha256=EXECUTION_SHA, real_private_effect_fence=True)
        config = output / "runtime.json"
        private_write(config, encoded({"state_dir": str(state), "controller_workspace_roots": [str(fixtures)],
            "hosts": {"disabled": {"ssh_target": "never-connect.invalid", "platform": "linux",
                "remote_state_dir": str(output / "never-launch"), "allow_execute": False,
                "allow_pty": False, "allow_write": False, "allow_job_network": False,
                "allow_detached_fallback": False}}, "weight_workers": {}}))
        private_write(authority / ".owner.lock", b"")
        private_write(authority / ".owner.json", encoded({"schema": "hepta-effect-owner-fence-v1",
            "owner": "v4", "epoch": 1, "phase": "admitting", "state_root": str(state)}))
        os.environ.update(HEPTA_EFFECT_OWNER_FENCE_DIR=str(authority), HEPTA_EFFECT_OWNER_SELF="v4",
                          HEPTA_EFFECT_OWNER_FENCE_REQUIRED="1")
        client = CompleteClient(binary, config, fixtures, output, 1, transcript)
        listing = client.rpc("tools/list", {})["result"]
        entry = next(t for t in listing["tools"] if t["name"] == TOOL)
        assert "cost-only-q32" in entry["description"]
        requests, expected_results, completed = {}, {}, {}
        for item in execution["cases"]:
            name = item["name"]
            request_raw = bound(frozen / "execution-v1" / (name + ".request.json"), 4 * 1024 * 1024)
            response_raw = bound(frozen / "execution-v1" / item["response_path"], 4 * 1024 * 1024)
            assert digest(request_raw) == item["request_sha256"] and digest(response_raw) == item["response_sha256"]
            native = json.loads(request_raw)
            expected = json.loads(response_raw)["quality"]
            for world in expected["worlds"]:
                assert "rows" in world
                del world["rows"]
            assert expected["profile"] == OBJECTIVE and expected["environment_law"] == item["law"]
            assert expected["native_states"] == 792 and expected["augmented_contexts"] == 5219
            original, candidate = native["original_json"].encode(), native["candidate_json"].encode()
            assert digest(original) == item["baseline_sha256"] == native["expected_original_sha256"]
            assert digest(candidate) == item["candidate_sha256"] == native["expected_candidate_sha256"]
            original_bytes = overlay(original)
            path = fixtures / (digest(original) + ".safetensors")
            if not path.exists():
                private_write(path, original_bytes)
            request = {"operation": "roundtrip", "profile": PROFILES[item["law"]],
                "expected_implementation_sha256": implementation, "path": str(path),
                "expected_sha256": digest(original_bytes), "checkpoint_json": original.decode(),
                "expected_checkpoint_sha256": digest(original), "candidate_checkpoint_json": candidate.decode(),
                "expected_candidate_checkpoint_sha256": digest(candidate), "worlds": native["worlds"],
                "maximum_update_l2_norm": exact_radius(words(original), words(candidate)),
                "declared_edit_cost": native["declared_edit_cost"], "minimum_net_gain": native["minimum_net_gain"]}
            if item["law"] == "fixed_reference":
                request["environment_reference"] = {"packet_json": native["environment_reference_json"],
                    "expected_packet_sha256": native["expected_environment_reference_sha256"]}
            requests[name], expected_results[name] = request, expected
            if original == candidate:
                before = artifact_names()
                refusal = client.call(TOOL, request, expect_error=True)
                assert artifact_names() == before
                cases.append({"name": name, "kind": "prepublication_noop_refusal", "response": refusal,
                              "no_artifacts_published": True, "native_identity_gain_recomputed_by_owner": False})
                continue
            planned = client.call(TOOL, dict(request, operation="plan"))
            assert not planned["artifacts_published"] and encoded(planned["quality"]) == encoded(expected)
            first = client.call(TOOL, request)
            check_ndu(first, request, expected)
            repeated = client.call(TOOL, request)
            check_ndu(repeated, request, expected)
            assert repeated["completed_request_revalidated"] and first["result"] == repeated["result"]
            completed[name] = first
            cases.append({"name": name, "kind": "sealed_native_summary_comparison", "response": first,
                          "repeat_response": repeated, "plan_quality_sha256": digest(encoded(planned["quality"])),
                          "quality_byte_identical_to_frozen_summary": True})

        key = "b49_v1_fixed_reference"
        reference_request = requests[key]
        assert sum(w["all_contexts"]["strict_negative"] for w in completed[key]["quality"]["worlds"]) == 24
        linear_request = dict(reference_request, profile="hepta.joint-renewal.fit53-fixed-reference-policy-delta-guard.v1")
        linear = client.call(TOOL, linear_request)
        check_bytes(linear, linear_request, True)
        assert linear["journal_id"] != completed[key]["journal_id"]
        assert linear["candidate"]["artifact_id"] == completed[key]["candidate"]["artifact_id"]
        cases.append({"name": "same_bytes_linear_pass_ndu_24_context_refusal", "kind": "distinct_objective_control",
                      "linear_response": linear, "ndu_response": completed[key]})
        for field in ("ndu_output", "audit"):
            bad = dict(reference_request)
            bad[field] = "Audit"
            before = artifact_names()
            refused = client.call(TOOL, bad, expect_error=True)
            assert artifact_names() == before
            cases.append({"name": "forbidden_" + field, "response": refused, "no_artifacts_published": True})

        client.close()
        client = None
        client = CompleteClient(binary, config, fixtures, output, 2, transcript)
        key = "b49_v1_stored_normalized"
        fresh = client.call(TOOL, requests[key])
        check_ndu(fresh, requests[key], expected_results[key])
        assert fresh["completed_request_revalidated"]
        cases.append({"name": "fresh_process_ndu_completion_revalidation", "response": fresh})

        quota_request = copy.deepcopy(requests[key])
        quota_source = fixtures / "quota-baseline.safetensors"
        private_write(quota_source, overlay(quota_request["checkpoint_json"].encode()))
        quota_request["path"] = str(quota_source)
        store = state / "weight-artifacts-v1"
        current = list(store.iterdir())
        assert len(current) < 127 and all(p.is_dir() and not p.is_symlink() for p in current)
        fillers = [store / f".pending-ndu-owner-qualification-{i}" for i in range(127 - len(current))]
        for p in fillers:
            p.mkdir(mode=0o700)
        try:
            refused = client.call(TOOL, quota_request)
            assert not refused["accepted"] and not refused["restored_original_bytes"]
            assert refused["quality"]["accepted"] and not refused["current_durable_completion"]
            assert "count budget exhausted" in refused["result"]["restoration_error"]
            directory = state / "weight-guard-journal-v1" / refused["journal_id"]
            failure = read_bound(directory / "first_failure.json", 65536)
        finally:
            for p in fillers:
                p.rmdir()
        recovered = client.call(TOOL, quota_request)
        check_bytes(recovered, quota_request, False)
        assert encoded(recovered["quality"]) == encoded(expected_results[key])
        assert recovered["interruption_recovery_verified"] and recovered["previous_rejection_retained"]
        assert read_bound(directory / "first_failure.json", 65536) == failure
        cases.append({"name": "ndu_inverse_quota_failure_and_identical_reconcile", "first_refusal": refused,
                      "response": recovered, "first_failure_preserved": True})

        stored_entry = state / "weight-guard-journal-v1" / completed[key]["journal_id"]
        reference_result = completed["b49_v1_fixed_reference"]
        reference_entry = state / "weight-guard-journal-v1" / reference_result["journal_id"]
        transplanted = read_bound(stored_entry / "completion.json", 1024 * 1024)
        old = read_bound(reference_entry / "completion.json", 1024 * 1024)
        private_write(output / "reference_completion_before_negative_control.json", old)
        (reference_entry / "completion.json").write_bytes(transplanted)
        inverse = Path(reference_result["restoration"]["artifact_path"])
        inverse.relative_to(state)
        private_write(output / "inverse_before_negative_control.bin", read_bound(inverse, 3 * 1024 * 1024))
        inverse.unlink()
        refusal = client.call(TOOL, reference_request, expect_error=True)
        assert not inverse.exists() and read_bound(reference_entry / "completion.json", 1024 * 1024) == transplanted
        cases.append({"name": "different_law_completion_cannot_recreate_missing_inverse", "response": refusal,
                      "missing_inverse_not_rebuilt": True, "bad_completion_unchanged": True})
        client.close()
        client = None
        assert source_identity(source) == (implementation, source_files)
        for path, pin in pins.items():
            assert digest(read_bound(Path(path), 256 * 1024 * 1024)) == pin
        fixture_sources = {}
        for request in [*requests.values(), quota_request]:
            path = request["path"]
            expected_source = overlay(request["checkpoint_json"].encode())
            assert digest(expected_source) == request["expected_sha256"]
            assert read_bound(Path(path), 3 * 1024 * 1024) == expected_source
            fixture_sources[path] = request["expected_sha256"]
        report.update(status="PASS", sealed_cases=10, actual_changed_model_comparisons=7,
                      prepublication_noop_refusals=3, complete_contexts_per_comparison=5219,
                      actual_model_summaries_byte_identical=True, source_inputs_and_binary_unchanged=True,
                      linear_pass_not_reused_for_ndu=True, caller_audit_selection_refused=True,
                      all_fixture_sources_finally_revalidated=fixture_sources)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
    finally:
        if client is not None:
            report["owned_cleanup_after_original_failure"] = cleanup_owned(client)
        report["wall_seconds"] = time.monotonic() - started
        wire = encoded(transcript) + b"\n"
        private_write(output / "wire.private.json", wire)
        report.update(wire_sha256=digest(wire), wire_bytes=len(wire), rpc_count=len(transcript), input_pins=pins)
        private_write(output / "RESULT.json", encoded(report) + b"\n")
        print(json.dumps({"status": report["status"], "cases": len(cases), "rpc_count": len(transcript),
                          "wall_seconds": report["wall_seconds"], "error": report.get("error")}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
