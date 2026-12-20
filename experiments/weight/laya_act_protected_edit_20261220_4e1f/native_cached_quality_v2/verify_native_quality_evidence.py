"""Read-only independent verification of the completed two-owner/one-gate event.

No subprocess, owner, HIA invocation, model inference or optimizer is called.
"""
from fractions import Fraction
import gzip
import hashlib
import json
import math
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parent
EVENT = ROOT/"actual-protected-native-quality-reject-v2"
PROTOCOL = Path("/tmp/wsp_literature_cached_quality_20261220/native_cached_quality_v2/LOCAL_NATIVE_QUALITY_PROTOCOL.json")
PROTOCOL_SHA = "ca94d7749001735146ac7abde895f11872ee569c736a2839fe8868956c57b52e"
SOURCE_SHA = "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
CANDIDATE_SHA = "b8ed910f31b153e3de09efb87e095b368be866986718d392c349084aa737fef5"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)+"\n").encode()

def read(path):
    p = Path(path)
    s = p.lstat()
    assert p.is_file() and not p.is_symlink() and s.st_nlink == 1
    raw = p.read_bytes()
    assert len(raw) == s.st_size
    return raw

def doc(path):
    return json.loads(read(path))

def f32_fraction(word):
    value = struct.unpack("<f", word)[0]
    assert math.isfinite(value)
    return Fraction.from_float(value)

def check_budget(found, squared, count, radius):
    units = squared * (1 << 298)
    assert units.denominator == 1
    assert found["within_budget"] is True
    assert found["elements_checked"] == count
    assert found["squared_update_unit_exponent"] == -298
    assert int(found["squared_update_units_hex"], 16) == units.numerator
    assert found["maximum_update_l2_norm"] == radius
    assert found["radius_f64_bits"] == struct.pack(">d", radius).hex()
    assert squared <= Fraction.from_float(radius)**2

def main():
    raw_protocol = read(PROTOCOL)
    assert sha(raw_protocol) == PROTOCOL_SHA
    p = json.loads(raw_protocol)
    assert encoded(p) == raw_protocol
    for key in ("owner", "owner_qualification", "profile", "kernel", "source", "candidate", "helper", "cached_consumer"):
        assert sha(read(p[key]["path"])) == p[key]["sha256"]
    for pin in list(p["cache"].values()) + list(p["native_quality"].values()):
        assert sha(read(pin["path"])) == pin["sha256"]
    source, candidate = read(p["source"]["path"]), read(p["candidate"]["path"])
    assert len(source) == len(candidate) == 9988
    assert sha(source) == SOURCE_SHA and sha(candidate) == CANDIDATE_SHA
    header_len = struct.unpack("<Q", source[:8])[0]
    data_at = 8 + header_len
    assert source[:data_at] == candidate[:data_at]
    header = json.loads(source[8:data_at])
    assert len(header) == 6 and all(x["dtype"] == "F32" for x in header.values())
    differences = {}
    for name, spec in header.items():
        start, end = [data_at + x for x in spec["data_offsets"]]
        assert (end-start) % 4 == 0
        words = []
        for at in range(start, end, 4):
            before, after = source[at:at+4], candidate[at:at+4]
            if before != after:
                words.append(((at-start)//4, before, after, (f32_fraction(after)-f32_fraction(before))**2))
        if words:
            differences[name] = words
    assert set(differences) == {"model.act_head.2.A", "model.act_head.2.B"}
    assert len(differences["model.act_head.2.A"]) == 64 and len(differences["model.act_head.2.B"]) == 2
    expected_squares = {name:sum((x[3] for x in words), Fraction()) for name,words in differences.items()}
    global_squared = sum(expected_squares.values(), Fraction())
    patch_request = doc(EVENT/"PATCH_REQUEST.json")
    restore_request = doc(EVENT/"RESTORE_REQUEST.json")
    patch_params_without_id = dict(patch_request["params"])
    patch_id = patch_params_without_id.pop("request_id")
    assert patch_id == sha(encoded({"domain":"hepta.act.native-gate-patch.v2", "protocol_sha256":PROTOCOL_SHA, "params":patch_params_without_id}))
    assert patch_request["params"]["identity"] == p["identity"]
    assert sha(read(EVENT/"DEPENDENCIES.json")) == p["identity"]["dependency_manifest_sha256"]
    for m in patch_request["params"]["members"]:
        expected = differences[m["tensor_name"]]
        assert [(e["index"], bytes.fromhex(e["expected_hex"]), bytes.fromhex(e["replacement_hex"])) for e in m["edits"]] == [(x[0],x[1],x[2]) for x in expected]
    gate_raw = read(EVENT/"GATE_DECISION.json")
    gate = json.loads(gate_raw)
    result_raw = read(EVENT/"RESULT.json")
    result = json.loads(result_raw)
    assert result["gate_sha256"] == sha(gate_raw) and result["gate"] == gate
    assert result["status"] == "REJECTED_BY_HIA_AND_NATIVE_RESTORED"
    assert result["owner_calls"] == 2 and result["native_calls_completed"] == 1
    assert len(list((EVENT/"calls").glob("*.receipt.json"))) == 2
    artifacts = {}
    manifests = {}
    for label, expected, req in (("01_patch", candidate, patch_request), ("02_quality_reject_restore", source, restore_request)):
        call_raw = read(EVENT/"calls"/(label+".request.json"))
        stdout = read(EVENT/"calls"/(label+".stdout"))
        stderr = read(EVENT/"calls"/(label+".stderr"))
        receipt = doc(EVENT/"calls"/(label+".receipt.json"))
        assert call_raw == encoded(req)
        assert receipt["request_sha256"] == sha(call_raw) and receipt["exit_code"] == 0
        assert receipt["stdout_sha256"] == sha(stdout) and receipt["stderr_sha256"] == sha(stderr) and stderr == b""
        response = json.loads(stdout)
        assert response["ok"] is True
        v = response["result"]
        assert read(v["artifact_path"]) == expected and sha(expected) == v["sha256"]
        assert v["reused"] is False
        assert all(v[flag] is False for flag in ("source_modified", "incumbent_pointer_modified", "production_eligible", "behavior_evaluated"))
        assert v["hia_patch"]["ffi_return_word"] == 0 and v["hia_patch"]["batch_records"] == 66
        assert v["hia_patch"]["identity"]["kernel_sha256"] == p["kernel"]["sha256"]
        assert v["hia_patch"]["identity"]["profile_sha256"] == p["profile"]["sha256"]
        mraw = read(v["manifest_path"])
        m = json.loads(mraw)
        assert m["artifact_id"] == v["artifact_id"] and m["target_sha256"] == sha(expected)
        assert m["request"]["request_id"] == req["params"]["request_id"]
        assert m["request"]["identity"] == p["identity"]
        check_budget(v["global_budget"], global_squared, 66, patch_request["params"]["maximum_update_l2_norm"])
        for found, member in zip(m["member_budgets"], patch_request["params"]["members"]):
            check_budget(found, expected_squares[member["tensor_name"]], len(member["edits"]), member["maximum_update_l2_norm"])
        journal = EVENT/"owner-state/weight-cohort-journal-v1"/req["params"]["request_id"]
        intent, outcome = doc(journal/"intent.json"), doc(journal/"outcome.json")
        assert intent["artifact_id"] == v["artifact_id"] and intent["manifest_sha256"] == sha(mraw)
        assert outcome["intent"] == intent and outcome["all_members_verified"] is True and outcome["target_sha256"] == sha(expected)
        artifacts[label] = v
        manifests[label] = m
    forward, reverse = artifacts["01_patch"], artifacts["02_quality_reject_restore"]
    fm, rm = manifests["01_patch"], manifests["02_quality_reject_restore"]
    assert rm["parent_artifact_id"] == forward["artifact_id"] and rm["restored_source_sha256"] == SOURCE_SHA
    assert reverse["hia_patch"]["identity"] == forward["hia_patch"]["identity"]
    assert reverse["hia_patch"]["output_sha256"] == forward["hia_patch"]["snapshot_sha256"]
    assert reverse["hia_patch"]["snapshot_sha256"] == forward["hia_patch"]["output_sha256"]
    for fmember, rmember in zip(fm["request"]["members"], rm["request"]["members"]):
        assert fmember["tensor_name"] == rmember["tensor_name"]
        for fe, re in zip(fmember["edits"], rmember["edits"]):
            assert fe["index"] == re["index"] and fe["expected_hex"] == re["replacement_hex"] and fe["replacement_hex"] == re["expected_hex"]
    assert restore_request["params"]["artifact_id"] == forward["artifact_id"]
    assert restore_request["params"]["request_id"] == sha(encoded({"domain":"hepta.act.native-gate-reject-restore.v2", "protocol_sha256":PROTOCOL_SHA, "artifact_id":forward["artifact_id"], "gate_sha256":sha(gate_raw)}))
    native_request = doc(EVENT/"NATIVE_GATE_REQUEST.json")
    native_stdout_raw = read(EVENT/"NATIVE_GATE.stdout")
    native_stdout = json.loads(native_stdout_raw)
    native_receipt_raw = read(EVENT/"NATIVE_GATE_RECEIPT.json")
    native_receipt = json.loads(native_receipt_raw)
    assert native_request["artifact_id"] == forward["artifact_id"] and native_request["candidate_sha256"] == CANDIDATE_SHA
    assert native_stdout["native_calls"] == 1 and native_stdout["native_return"] == 0 and native_stdout["status"] == "RETURNED"
    assert native_stdout["library_sha256"] == p["native_quality"]["library"]["sha256"]
    assert native_stdout["protocol_sha256"] == PROTOCOL_SHA
    assert native_stdout["request_sha256"] == sha(read(EVENT/"NATIVE_GATE_REQUEST.json"))
    assert native_receipt["exit_code"] == 0 and native_receipt["stdout_sha256"] == sha(native_stdout_raw)
    assert gate["native_receipt_sha256"] == sha(native_receipt_raw)
    details = doc(p["cache"]["DETAILS.private.json"]["path"])
    capture = json.loads(gzip.decompress(read(p["cache"]["capture.private.json.gz"]["path"])))
    rows = capture["rows"]
    act = [i for i,x in enumerate(rows) if x["kind"] == "ACT"]
    price = [i for i,x in enumerate(rows) if x["kind"] == "PRICE"]
    assert len(act) == 40 and len(price) == 32
    counts, outputs = {}, {}
    for arm in ("noop", "direct_protected"):
        d = details["arms"][arm]
        recommendations = d["decisions"]["inference"]["recommendations"]
        incorrect = sum(recommendations[i] == "RESEARCH_ONLY_ACT_CANDIDATE" and not rows[i]["parent_correct"] for i in act)
        escalated = sum(recommendations[i] != "RESEARCH_ONLY_ACT_CANDIDATE" for i in act)
        counts[arm] = (incorrect, escalated)
        outputs[arm] = bytes.fromhex(d["unmerged_logits_f32le_hex"])
        assert d["original_norm_report_executed"] is True and d["global_budget_complete"] is True
        assert d["original_norm_report"]["within_profile"] is True
        assert set(d["original_norm_report"]["layers"]) == {"scorer.1", "scorer.3", "act_head.2"}
    assert all(outputs["noop"][8*i:8*i+8] == outputs["direct_protected"][8*i:8*i+8] for i in price)
    ci,ce = counts["direct_protected"];bi,be = counts["noop"]
    args = [ci,ce,bi,be,len(act),7]
    assert native_request["arguments"] == native_stdout["arguments"] == gate["native_arguments"] == args == [0,40,0,40,40,7]
    candidate_cost, baseline_cost = Fraction(6*ci+ce,2*len(act)), Fraction(6*bi+be,2*len(act))
    assert candidate_cost == baseline_cost == Fraction(1,2)
    assert gate["native_return"] == gate["python_exact_reference_return"] == 0 and gate["native_error"] is None
    assert gate["decision"] == "REJECT_AND_RESTORE" and gate["native_gate_verified"] is True
    assert gate["native_python_agree"] is True and gate["python_fallback_claimed_as_native"] is False
    assert read(p["source"]["path"]) == source
    report = {"schema":"hepta.act.native-quality-independent-evidence-review.v1", "status":"PASSED",
              "protocol_sha256":PROTOCOL_SHA, "result_sha256":sha(result_raw), "gate_sha256":sha(gate_raw),
              "owner_calls_observed":2, "native_quality_calls_observed":1, "new_verifier_native_or_model_calls":0,
              "source_sha256":SOURCE_SHA, "candidate_sha256":CANDIDATE_SHA, "file_bytes":9988,
              "changed_tensors":2, "changed_f32_words":66, "changed_file_bytes":sum(a!=b for a,b in zip(source,candidate)),
              "forward_artifact_id":forward["artifact_id"], "restored_artifact_id":reverse["artifact_id"],
              "complete_forward_candidate_equal":True, "complete_reverse_source_equal":True,
              "source_original_unchanged":True, "exact_factor_budgets_independently_verified":True,
              "reverse_words_exactly_swapped":True, "original_journal_intent_outcome_verified":True,
              "restore_request_identity_bound_to_exact_gate":True, "native_arguments":args,
              "native_return":0, "strict_cost_improvement":False, "candidate_mean_cost":0.5, "baseline_mean_cost":0.5,
              "protected_ACT_logits_on_PRICE_input_words":64, "protected_word_mismatches":0,
              "norm_source":"authenticated original Torch complete three-layer report; no new matrix norm evaluation",
              "storage_factor_budget_is_effective_BA_budget":False, "retrospective_exposed_cache":True,
              "fresh_holdout_rows":0, "production_changed":False, "quality_improvement_claimed":False,
              "scope":"actual local native rejection condition triggers existing owner restore into a new immutable artifact"}
    with (ROOT/"INDEPENDENT_NATIVE_QUALITY_VERIFICATION.json").open("xb") as f:
        f.write(encoded(report))
    print(json.dumps(report,sort_keys=True))

if __name__ == "__main__":
    main()
