"""Audit saved MCP observations; execute no compiler, native code or model."""
import hashlib
import gzip
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))
from reference import admitted, exact_product


def read(name):
    path = ROOT / name
    raw = path.read_bytes() if path.exists() else gzip.decompress((ROOT / (name + ".gz")).read_bytes())
    return json.loads(raw), {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def main():
    workload, wid = read("workload.json")
    measured, mid = read("measurements.artifact.json")
    evaluation, eid = read("evaluation_receipt.artifact.json")
    native_verify, nvid = read("native_verify.receipt.json")
    core_verify, cvid = read("core_verify.receipt.json")
    assert wid["sha256"] == measured["workload"]["sha256"]
    assert mid["sha256"] == evaluation["measurements"]["sha256"]
    assert mid["sha256"] == "d6bfe7cfd1cb7feb1aba73b066aea6b3e45f3b995c157e59995888366e7076d1"
    assert eid["sha256"] == "f92f55a8e30ed565e32eb565c10eb913dd7146c9ef16dcaf6f5546484d330d2c"
    assert measured["baseline_artifact"] == measured["candidate_artifact"] == evaluation["candidate_artifact"]
    assert measured["baseline_artifact"]["sha256"] == "8290f9c003941a1c11684c3de078f6ce43948bed8e9f902d6abed5ac49db8e8b"
    assert evaluation["baseline_core_sha256"] == evaluation["candidate_core_sha256"]
    assert measured["context"] == evaluation["context"]
    assert workload["warmup_iterations"] == 0 and workload["repetitions"] == 1
    assert measured["planned_cases"] == len(workload["cases"]) == len(measured["observations"]) == 192
    assert measured["planned_workload_complete"] and evaluation["planned_workload_complete"]
    assert evaluation["report_complete"] and evaluation["termination_confirmed"]
    assert evaluation["adopted"] is False and evaluation["net_optimization_benefit_proved"] is False
    assert measured["universal_equivalence_or_native_refinement_proved"] is False
    assert measured["outcome"] == evaluation["outcome"] == "unchanged"
    assert measured["metric"] == "artifact_bytes" and measured["improvement_ratio"] == 0
    assert measured["baseline_value"] == measured["candidate_value"] == "18000"
    pairs = {}
    for index, (case, obs) in enumerate(zip(workload["cases"], measured["observations"])):
        assert obs["index"] == index and obs["function"] == case["function"]
        assert obs["arguments"] == case["arguments"]
        w, k = case["arguments"]
        assert type(w) is int and type(k) is int and 0 <= w < 2**64 and 0 <= k < 2**64
        if case["function"] == "weight_f64_scale_admit":
            expected = 1 if admitted(w, k) else 2
        else:
            assert case["function"] == "weight_f64_scale_rne"
            expected = exact_product(w, k)
        assert case["expected"] == {"status": "returned", "values": [expected]}
        pairs.setdefault((w, k), set()).add(case["function"])
        for side in ("baseline", "candidate"):
            native, vm = obs[side + "_native"], obs[side + "_vm"]
            assert native["status"] == vm["status"] == "returned"
            assert native["values"] == vm["values"] == [expected]
            assert native["mismatch"] is False and int(native["elapsed_ns"]) >= 0
            ledger = vm["ledger"]
            assert ledger["function"] == case["function"] and ledger["status"] == "returned"
            assert ledger["program_sha256"] == ledger["input_sha256"] == evaluation["candidate_core_sha256"]
            assert ledger["values"] == [expected] and ledger["result"] == expected
            assert ledger["source_used"] is False
            assert ledger["claims"]["finite_core_execution"] is True
            assert ledger["claims"]["backend_refinement_proved"] is False
            assert ledger["claims"]["whole_language_soundness_proved"] is False
            assert all(value == 0 for value in ledger["resources"].values())
            assert measured["native_runs"][side]["normal"]["report"]["observations"][index] == native
            assert measured["reference_runs"][side]["report"]["observations"][index] == vm
    assert len(pairs) == 96 and sum(admitted(*p) for p in pairs) == 32
    assert all(fs == {"weight_f64_scale_admit", "weight_f64_scale_rne"} for fs in pairs.values())
    summary = {}
    for side in ("baseline", "candidate"):
        native, vm = measured["native_runs"][side]["normal"], measured["reference_runs"][side]
        for run in (native, vm):
            assert run["started"] and run["termination_confirmed"]
            assert run["status"] == "returned" and run["returncode"] == 0
            report = run["report"]
            assert report["complete"]
            assert report["planned_cases"] == report["completed_cases"] == len(report["observations"]) == 192
            assert report["repetitions"] == 1 and report["warmup"] == 0
        assert native["report"]["artifact_sha256"] == evaluation["candidate_artifact"]["sha256"]
        assert vm["report"]["artifact_sha256"] == evaluation["candidate_core_sha256"]
        assert vm["report"]["native_code_executed"] is False
        assert native["report"]["measured_calls"] == 192 and measured["native_runs"][side]["traps"] == []
        elapsed = sum(int(o["elapsed_ns"]) for o in native["report"]["observations"])
        assert elapsed == int(native["report"]["total_native_ns"]) == int(measured["native_runs"][side]["total_native_ns"])
        summary[side] = {"native_calls": 192, "reference_VM_calls": 192,
            "native_call_total_ns_including_FFI": elapsed,
            "native_subprocess_wall_ns": int(native["wall_ns"]),
            "reference_subprocess_wall_ns": int(vm["wall_ns"])}
    proofs = {}
    for worker in (core_verify, native_verify):
        assert worker["complete"] and worker["response"]["status"] == "completed"
        result = worker["response"]["result"]
        assert result["candidate"]["sha256"] == evaluation["candidate_core_sha256"]
        assert result["verification_receipt"] in evaluation["verification_receipts"]
        for check in result["checks"]:
            assert check["subject"]["context"] == evaluation["context"]
            assert check["global_safety_proved"] is False
            proofs[check["claim"]] = check["status"]
    assert proofs == {"core_admission": "proved", "encoding_check": "proved", "lowering_refinement": "unsupported"}
    result = {"schema": "hepta.wsp.native-scale.mcp-saved-result-review.v1", "status": "PASS",
        "review_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "input_identities": {"workload": wid, "measurements": mid, "evaluation": eid,
            "native_verify_worker": nvid, "core_verify_worker": cvid},
        "context": evaluation["context"], "artifact": evaluation["candidate_artifact"],
        "exact_integer_parsing": True, "oracle": "full-integer product and independent RN-even rounding",
        "planned_cases": 192, "legal_pairs": 32, "invalid_pairs": 64,
        "observed_native_calls": 384, "observed_reference_VM_calls": 384,
        "all_case_expected_native_and_VM_values_equal": True, "same_artifact_control": True,
        "run_summary": summary, "proof_status": proofs, "adopted": False,
        "net_optimization_benefit_proved": False, "new_native_calls_by_this_review": 0,
        "new_model_calls_by_this_review": 0, "new_compiler_calls_by_this_review": 0,
        "scope": "Installed MCP build/verification/evaluation of the same frozen artifact. Timing variation is not an optimization comparison."}
    (ROOT / "MCP_RESULT_REVIEW.public.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": "PASS", "native_calls_observed": 384, "reference_VM_calls_observed": 384,
        "new_execution_calls": 0, "proof_status": proofs}, sort_keys=True))


if __name__ == "__main__":
    main()
