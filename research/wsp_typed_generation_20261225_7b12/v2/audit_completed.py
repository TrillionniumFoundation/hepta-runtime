"""Read-only forensic consistency checks; never instantiate a worker or owner."""
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import time


def pin(path):
    body = path.read_bytes()
    return {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def main(root):
    started = time.process_time()
    captured = root / "collected_state"
    run = captured / "run"
    manifest = json.loads((captured / "CAPTURE_MANIFEST.json").read_bytes())
    for name, expected in manifest["files"].items():
        assert pin(captured / name) == expected, name
    assert (captured / "SOURCE_FREEZE.json").read_bytes() == (root / "SOURCE_FREEZE.json").read_bytes()
    result = json.loads((run / "RESULT.json").read_bytes())
    summary = json.loads((run / "SUMMARY.json").read_bytes())
    assert set(summary) == set(result)
    for name in set(result) - {"artifacts", "costs_so_far"}:
        assert summary[name] == result[name], name
    assert summary["artifacts"] == result["artifacts"] + [
        {"file": "RESULT.json", **pin(run / "RESULT.json")}
    ]
    for name in ("host_CPU_seconds", "child_CPU_seconds", "wall_seconds"):
        assert summary["costs_so_far"][name] >= result["costs_so_far"][name]
    assert result["completed"] and len(result["checks"]) == 63
    assert all(item["passed"] is True for item in result["checks"])
    for item in result["artifacts"]:
        assert pin(run / item["file"]) == {k: item[k] for k in ("bytes", "sha256")}
    workload = json.loads((root / "WORKLOAD.json").read_bytes())
    measurements = json.loads((run / "FORMAL_MEASUREMENTS.private.json").read_bytes())
    rows = measurements["observations"]
    assert len(rows) == len(workload["cases"]) == 226
    assert measurements["planned_workload_complete"] is True
    assert measurements["universal_equivalence_or_native_refinement_proved"] is False
    assert measurements["baseline_artifact"] == measurements["candidate_artifact"]
    native_elapsed = []
    vm_steps = []
    for index, (row, case) in enumerate(zip(rows, workload["cases"])):
        assert row["index"] == index and row["function"] == case["function"]
        assert row["arguments"] == case["arguments"]
        for key in ("baseline_native", "candidate_native", "baseline_vm", "candidate_vm"):
            outcome = row[key]
            assert outcome["status"] == case["expected"]["status"] == "returned"
            assert outcome["values"] == case["expected"]["values"]
            if key.endswith("native"):
                assert outcome["mismatch"] is False
                native_elapsed.append(int(outcome["elapsed_ns"]))
            else:
                ledger = outcome["ledger"]
                assert ledger["values"] == outcome["values"]
                assert ledger["claims"]["backend_refinement_proved"] is False
                vm_steps.append(ledger["steps"])
    database = run / "native_service/state.sqlite3"
    before = pin(database)
    db = sqlite3.connect("file:" + str(database) + "?mode=ro&immutable=1", uri=True)
    db.row_factory = sqlite3.Row
    try:
        owners = list(db.execute("SELECT * FROM hia_owned_lease_owners_v1"))
        leases = list(db.execute("SELECT * FROM hia_owned_leases_v1"))
        calls = list(db.execute("SELECT * FROM hia_owned_lease_calls_v1"))
        assert len(owners) == 1 and owners[0]["state"] == "closed"
        assert len(leases) == len(calls) == 10
        by_lease = {x["lease_id"]: x for x in leases}
        for lease in leases:
            assert lease["owner"] == owners[0]["owner"]
            assert lease["state"] == "released" and lease["released_ns"]
            assert json.loads(lease["release_result"])["released"] is True
        call_results = []
        for call in calls:
            assert call["state"] == "complete" and call["completed_ns"]
            assert call["owner"] == owners[0]["owner"]
            request = json.loads(call["request"])
            lease = by_lease[request["lease"]["id"]]
            assert call["acquire_request_id"] == lease["request_id"]
            assert request["lease"] == json.loads(lease["lease"])
            response = json.loads(call["result"])
            assert response["status"] == "returned" and response["termination_confirmed"] is True
            assert response["artifact"] == request["lease"]["artifact"]
            assert response["generation"] == request["lease"]["generation"]
            call_results.append((request["arguments"], response))
        for index in range(10):
            item = json.loads((run / f"OWNED_CONTROL_{index}.private.json").read_bytes())
            pair = (item["context"]["arguments"], item["native_response"])
            assert pair in call_results
            call_results.remove(pair)
            assert item["new_native_calls"] == 1 and item["terminal_replay"] is False
            assert item["release"]["released"] is True
            assert item["execution_permit"] is False and item["production_authority"] is False
        assert not call_results
        assert db.execute("SELECT count(*) FROM leases WHERE active != 0").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM requests WHERE state != 'completed'").fetchone()[0] == 0
        request_count = db.execute("SELECT count(*) FROM requests").fetchone()[0]
        cost_rows = db.execute("SELECT tool,status,count(*) AS n FROM costs GROUP BY tool,status").fetchall()
        service_budget_ns = int(db.execute("SELECT used_native_ns FROM execution_budgets").fetchone()[0])
    finally:
        db.close()
    assert pin(database) == before
    closed = json.loads((run / "ORIGINAL_OWNER_CLOSED.private.json").read_bytes())
    assert closed["closed"] is True and closed["state"] == "closed"
    assert not closed["active"] and not closed["blocked"]
    observation = json.loads((run / "ORIGINAL_OWNER_OBSERVATION.private.json").read_bytes())
    assert observation["completed_invocations"] == 10 and not observation["pending_invocations"]
    assert observation["native_execution_performed"] is False
    out = {
        "schema": "hepta.typed-generation-readonly-evidence-audit.v1",
        "original_result": pin(run / "RESULT.json"),
        "source_freeze": pin(root / "SOURCE_FREEZE.json"),
        "capture_manifest": pin(captured / "CAPTURE_MANIFEST.json"),
        "captured_files_verified": len(manifest["files"]),
        "result_artifacts_verified": len(result["artifacts"]),
        "summary_follows_original_finish_append_and_cost_refresh": True,
        "original_finish_helper": pin(root / "dependencies/qualification_support.py"),
        "finite_cases": 226, "formal_native_returns_verified": len(native_elapsed),
        "formal_VM_returns_verified": len(vm_steps), "owned_returns_verified": 10,
        "released_owned_leases": 10, "closed_original_owners": 1,
        "pending_owned_invocations": 0, "active_service_leases": 0,
        "formal_service_requests_completed": request_count,
        "cost_ledger_groups": [dict(x) for x in cost_rows],
        "formal_native_elapsed_ns_sum_includes_FFI": sum(native_elapsed),
        "formal_native_elapsed_ns_max": max(native_elapsed),
        "formal_VM_steps_range": [min(vm_steps), max(vm_steps)],
        "service_execution_budget_native_ns": service_budget_ns,
        "service_execution_budget_is_not_whole_pipeline_CPU": True,
        "metadata_database_open": "read-only immutable connection; never owner construction",
        "database_bytes_unchanged": True,
        "restoring_capture_does_not_restore_authority": True,
        "new_native_VM_model_DP_calls": [0, 0, 0, 0],
        "audit_CPU_seconds": time.process_time() - started,
    }
    print(json.dumps(out, sort_keys=True, indent=2))


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
