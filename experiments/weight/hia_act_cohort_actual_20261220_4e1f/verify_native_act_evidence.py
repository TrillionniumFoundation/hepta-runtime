#!/usr/bin/env python3
"""Verify collected original-owner evidence; never launches an owner or model.

Inputs are private h-tool receipts in hia_native_readiness. Public output contains
hashes and bounded status summaries; no parameter words or host paths.
"""
from pathlib import Path
import base64
import hashlib
import json
import os


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    root = Path(__file__).resolve().parent
    evidence = root / "hia_native_readiness"
    private = evidence / "collected_native_actual"
    public = root / "native_act_owner_public"
    private.mkdir(mode=0o700, exist_ok=True)
    public.mkdir(mode=0o700, exist_ok=True)
    os.umask(0o077)

    def unpack(name):
        x = json.loads((evidence / (name + ".private.json")).read_bytes())
        x = x.get("value", x)
        assert not x.get("isError", False), name
        return json.loads(next(c["text"] for c in x["content"] if c["type"] == "text"))

    files = {}
    for name in ("native_actual_four_call_evidence_files", "native_actual_independent_readback_3", "native_actual_journals_requests"):
        package = unpack(name)
        assert not package["truncated"]
        for item in package["files"]:
            raw = item["text"].encode("utf-8")
            assert len(raw) == item["size"] and sha(raw) == item["sha256"]
            tail = item["path"].split("/actual-transaction/", 1)[1]
            if tail in files:
                assert files[tail] == item
            files[tail] = item
            dst = private / tail
            dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if dst.exists():
                assert dst.read_bytes() == raw
            else:
                dst.write_bytes(raw)

    result = json.loads(files["RESULT.json"]["text"])
    assert result["status"] == "PASSED" and result["owner_calls"] == 4
    assert result["quality_admission"] is False and result["model_calls"] == 0
    assert result["optimizer_calls"] == 0 and result["production_changed"] is False
    expected_source = (root / "local_results/direct_unprotected.rollback.safetensors").read_bytes()
    expected_candidate = (root / "local_results/direct_unprotected.safetensors").read_bytes()
    for index, expected, label in ((0, expected_candidate, "candidate"), (1, expected_source, "restored"), (2, expected_source, "unchanged_source")):
        item = unpack("native_actual_independent_readback_" + str(index))
        raw = base64.b64decode(item["data_base64"], validate=True)
        assert item["eof"] and item["offset"] == 0 and item["next_offset"] == 9988
        assert len(raw) == item["size"] == 9988 and sha(raw) == item["chunk_sha256"]
        assert raw == expected, label + " complete byte comparison"
        dst = private / (label + ".safetensors")
        if dst.exists():
            assert dst.read_bytes() == raw
        else:
            dst.write_bytes(raw)

    labels = ["01_patch", "02_patch_exact_replay", "03_restore", "04_restore_exact_replay"]
    responses, receipts = [], []
    for label in labels:
        response = json.loads(files["calls/" + label + ".stdout"]["text"])
        assert response["ok"] is True
        receipt = json.loads(files["calls/" + label + ".receipt.json"]["text"])
        assert receipt["exit_code"] == 0
        assert receipt["stdout_sha256"] == files["calls/" + label + ".stdout"]["sha256"]
        assert receipt["stderr_sha256"] == sha(b"")
        assert receipt["request_sha256"] == files["calls/" + label + ".request.json"]["sha256"]
        responses.append(response["result"])
        receipts.append(receipt)
    assert files["calls/01_patch.request.json"]["text"] == files["calls/02_patch_exact_replay.request.json"]["text"]
    assert files["calls/03_restore.request.json"]["text"] == files["calls/04_restore_exact_replay.request.json"]["text"]
    assert [r["reused"] for r in responses] == [False, True, False, True]
    assert responses[0]["artifact_id"] == responses[1]["artifact_id"]
    assert responses[2]["artifact_id"] == responses[3]["artifact_id"]
    assert responses[0]["artifact_id"] != responses[2]["artifact_id"]
    for item in responses:
        assert item["source_modified"] is False and item["all_members_verified"] is True
        assert item["members"] == 2 and item["changed_bytes"] == 262
        assert item["behavior_evaluated"] is False and item["production_eligible"] is False
        assert item["incumbent_pointer_modified"] is False
        assert item["hia_patch"]["batch_records"] == 66 and item["hia_patch"]["ffi_return_word"] == 0
        assert item["hia_patch"]["identity"] == responses[0]["hia_patch"]["identity"]
    frozen = json.loads(files["FROZEN.json"]["text"])
    journals = []
    manifests = []
    for item in (responses[0], responses[2]):
        prefix = item["journal_path"].split("/actual-transaction/", 1)[1]
        intent_item, outcome_item = files[prefix + "/intent.json"], files[prefix + "/outcome.json"]
        intent, outcome = json.loads(intent_item["text"]), json.loads(outcome_item["text"])
        manifest_item = files[item["manifest_path"].split("/actual-transaction/", 1)[1]]
        manifest = json.loads(manifest_item["text"])
        assert intent["artifact_id"] == item["artifact_id"]
        assert intent["manifest_sha256"] == manifest_item["sha256"]
        assert outcome["intent"] == intent and outcome["all_members_verified"] is True
        assert outcome["target_sha256"] == item["sha256"]
        assert manifest["request"]["request_id"] == prefix.rsplit("/", 1)[1]
        assert manifest["request"]["identity"] == frozen["identity"]
        assert item["global_budget"]["elements_checked"] == 66
        for k in ("radius_f64_bits", "squared_update_units_hex", "squared_update_unit_exponent", "within_budget"):
            assert item["global_budget"][k] == frozen["factor_budgets"]["global_budget"][k]
        journals.append({"request_id": manifest["request"]["request_id"], "intent_sha256": intent_item["sha256"], "outcome_sha256": outcome_item["sha256"]})
        manifests.append(manifest_item["sha256"])

    status = unpack("native_actual_four_call_observe_0")
    assert status["state"] == "succeeded" and status["exit_code"] == 0
    assert status["terminal_publication_confirmed"] and not status["timed_out"]
    final = {"schema": "hepta.laya-act.native-actual-independent-readback.v1",
             "status": "PASSED", "job_id": status["job_id"], "authoritative_exit_code": 0,
             "owner_sha256": result["owner_sha256"], "driver_sha256": frozen["driver_sha256"],
             "protocol_sha256": result["protocol_sha256"], "result_sha256": files["RESULT.json"]["sha256"],
             "frozen_sha256": files["FROZEN.json"]["sha256"], "identity": frozen["identity"],
             "source_sha256": sha(expected_source), "candidate_sha256": sha(expected_candidate),
             "adapter_bytes": len(expected_source), "changed_f32_words": 66, "changed_bytes": 262,
             "changed_tensors": 2, "owner_calls": 4, "owner_wall_seconds": [x["wall_seconds"] for x in receipts],
             "driver_wall_seconds": result["wall_seconds"], "independent_full_byte_comparisons": 3,
             "original_source_unchanged": True, "same_key_patch_replay": True, "same_key_restore_replay": True,
             "same_native_identity": True, "native_identity": responses[0]["hia_patch"]["identity"],
             "native_ffi_return_words": [0, 0, 0, 0], "native_factor_budget": responses[0]["global_budget"],
             "factor_storage_radius_is_effective_weight_radius": False,
             "patch_artifact_id": responses[0]["artifact_id"], "restore_artifact_id": responses[2]["artifact_id"],
             "manifest_sha256": manifests, "journals": journals,
             "model_calls": 0, "optimizer_calls": 0, "quality_admission": False,
             "production_changed": False, "new_publisher_or_journal_implementation": False,
             "scope": "Actual original Rust owner consuming HIA output; fixed candidate transport and restoration only"}
    output = public / "ACTUAL_NATIVE_RESULT_PUBLIC.json"
    raw = (json.dumps(final, indent=2, sort_keys=True) + "\n").encode()
    output.write_bytes(raw)
    print(json.dumps({"status": "PASSED", "public_result": str(output), "bytes": len(raw), "sha256": sha(raw), "private_files": len(files), "owner_calls_in_this_verifier": 0}))


if __name__ == "__main__":
    main()
