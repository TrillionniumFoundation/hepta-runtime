"""Read-only audit of retained interval evidence; never execute a model or kernel.

This delivery-time review is separate from the original frozen postcheck.  It
compares already-saved bytes and records, and does not recompute the oracle.
"""
from pathlib import Path
import argparse
import base64
import collections
import hashlib
import json

PINS = {
    "WORKLOAD.json": "1f187646c121dc80c2d76d58c2580a2cb547fa60d68f64c2ae56b23be26cf02c",
    "WORKLOAD_WIRE.json": "843ee9d9a68a42a80967f71943f1e834c5a5134f42819a5ecac9f925607d4ace",
    "ORACLE_EXPECTED.json": "d38d2e1a30581eaaad2540af7950b45f34955b0c7cc9a9fc07ceddd1c9ded12a",
    "completed/MEASUREMENTS.private.json": "87e8b08ba1381cb4dd0c01f4d8df3ead38bdd7f2ae829945d9b2970bc14b8e94",
    "completed/ndu_q32_interval.native.so": "ea174dc70fe4d89de52ff4b877ab924ba6ce6d80531c0c9e9672b4920632f22a",
    "completed/ndu_q32_interval.native.o": "1c72bdf5efe5164ef777a43e8d5d7e91ed3dff45ecd2fc14895fd51b1d8997f8",
    "completed/NDU_INTERVAL_CANONICAL_CORE.json": "816400a9b95eabaf230cfd059e90ca51e06d91ba103ef435d48d16da790d4324",
    "completed/BUILD_RECEIPT.private.json": "84acb2aad194a62c3bfe9b9c40859ec9290557704047e26a8785bd45f0639737",
    "completed/CORE_VERIFICATION_RECEIPT.private.json": "36686877bf69e1cdc1ed87bf89738f6fb88a536c5fd4756a13dfdfbca8d290eb",
    "completed/EVALUATION_RECEIPT.private.json": "3e1ed0a5d47bbf1c17fb612b02c27ad9fbffe578893e9f0e708b6c656376462b",
    "completed/postcheck/SAVED_ORACLE_CHECK.json": "37b1a48b827c345c836e90bdbf2485716b51fa0ff010e1b8f6afcf8e08df55ec",
    "completed/postcheck/OWNER.json": "cfd9fbb1ac9cbf15fde5e64fd492cbaac4528ee1dbbaad1fdf6986c1c2f355a0",
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def parse(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def invalid(_):
        raise ValueError("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def unwrap(response):
    if response.get("structuredContent") is not None:
        return response["structuredContent"]
    texts = [x["text"] for x in response["content"] if x.get("type") == "text"]
    need(len(texts) == 1, "one JSON tool response")
    return parse(texts[0])


def terminal_status(response):
    s = unwrap(response)
    need(s["state"] == "succeeded" and s["exit_code"] == 0, "original operation terminal")
    need(s["output_complete"] is True and s["output_durable"] is True, "original output completeness")
    need(s["automatic_retry"] is False and s["timed_out"] is False, "original operation retry/timeout")
    return s


def review(root):
    def read(name):
        p = root / name
        need(p.is_file() and p.stat().st_size <= 8 << 20, "retained file bound")
        return p.read_bytes()
    def obj(name):
        return parse(read(name))
    pins = {}
    for name, expected in PINS.items():
        raw = read(name)
        need(digest(raw) == expected, "retained file identity: " + name)
        pins[name] = {"bytes": len(raw), "sha256": expected}
    protocol = obj("PROTOCOL_PREPARED.json")
    for pin in protocol["inputs"]:
        raw = read(pin["path"])
        need(len(raw) == pin["bytes"] and digest(raw) == pin["sha256"], "frozen input")
    work, wire = obj("WORKLOAD.json"), obj("WORKLOAD_WIRE.json")
    need(obj("ORACLE_EXPECTED.json")["cases"] == [c["expected"] for c in work["cases"]], "separate oracle identity")
    projected = {**work, "cases": [{k: v for k, v in c.items()
        if k != "expected" or c["expected"]["status"] == "trapped"} for c in work["cases"]]}
    need(wire == projected, "full/wire fixture identity")
    need(read("WORKLOAD_WIRE.json") == (json.dumps(projected, sort_keys=True, separators=(",", ":")) + "\n").encode(), "wire original bytes")

    retrieval = obj("receipts/COMPLETE_ORIGINAL_ARTIFACT_READS.private.json")
    need(len(retrieval["measurement_pages"]) == len(retrieval["measurement_reads"]) == 16, "sixteen saved pages")
    previous_cursor = None
    for index, (page, receipt) in enumerate(zip(retrieval["measurement_pages"], retrieval["measurement_reads"])):
        terminal_status(receipt["status"])
        result = parse(receipt["stdout_original"])
        need(result["complete"] is True and result["response"]["status"] == "completed", "read terminal complete")
        result = result["response"]["result"]
        need(result["artifact"] == retrieval["measurement_artifact"], "page artifact")
        need(result["encoding"] == "utf8" and result["content"] == page, "page original content")
        need(receipt["args"].get("cursor") == previous_cursor, "page cursor chain")
        previous_cursor = result["next_cursor"]
        need((index == 15) == (previous_cursor is None), "final cursor")
    need("".join(retrieval["measurement_pages"]).encode() == read("completed/MEASUREMENTS.private.json"), "exact full measurement reconstruction")
    mapping = {
        "evaluation_receipt_read": "completed/EVALUATION_RECEIPT.private.json",
        "native_binary_read": "completed/ndu_q32_interval.native.so",
        "object_binary_read": "completed/ndu_q32_interval.native.o",
        "canonical_core_read": "completed/NDU_INTERVAL_CANONICAL_CORE.json",
        "core_verification_receipt_read": "completed/CORE_VERIFICATION_RECEIPT.private.json",
    }
    for key, name in mapping.items():
        record = retrieval["artifact_reads"][key]
        terminal_status(record["status"])
        original = parse(record["stdout_original"])
        need(original["response"] == record["completed"], "original complete read response")
        result = record["completed"]["result"]
        need(result["next_cursor"] is None, "complete artifact read")
        raw = base64.b64decode(result["content"], validate=True) if result["encoding"] == "base64" else result["content"].encode()
        need(raw == read(name) and digest(raw) == result["artifact"]["sha256"], "raw artifact bytes")

    operations = obj("receipts/VERIFY_EMIT_EVALUATE_ORIGINAL.private.json")["operations"]
    operations_public = {}
    for key, operation in operations.items():
        status = terminal_status(operation["status"])
        need(operation["terminal"]["complete"] is True and operation["completed"]["status"] == "completed", "completed original service operation")
        need(operation["terminal"]["response"] == operation["completed"], "terminal response identity")
        need(status["job_id"] == operation["state"]["operation"]["job_id"], "original job identity")
        need(operation["terminal"]["request_sha256"] == operation["state"]["operation"]["request_sha256"], "original request identity")
        if "stdout_raw" in operation:
            need(parse(operation["stdout_raw"]) == operation["terminal"], "original operation stdout")
        operations_public[key] = {"status": "completed", "automatic_retry": False}
    need(operations["build_read"]["completed"]["result"]["content"].encode() == read("completed/BUILD_RECEIPT.private.json"), "original build bytes")
    claims = {key: operations[key]["completed"]["result"]["checks"] for key in ("verify_core", "verify_encoding")}
    need([(c["claim"], c["status"]) for c in claims["verify_core"]] == [("core_admission", "proved")], "core admission")
    need([(c["claim"], c["status"]) for c in claims["verify_encoding"]] == [("encoding_check", "proved")], "encoding check")

    m = obj("completed/MEASUREMENTS.private.json")
    core, native = PINS["completed/NDU_INTERVAL_CANONICAL_CORE.json"], PINS["completed/ndu_q32_interval.native.so"]
    need(m["planned_workload_complete"] is True and m["planned_cases"] == 288, "complete cases")
    need(m["baseline_artifact"] == m["candidate_artifact"] and m["baseline_artifact"]["sha256"] == native, "same actual native artifact")
    need(m["context"] == operations["context"]["completed"]["result"]["context"], "same context")
    need(m["workload"]["sha256"] == PINS["WORKLOAD_WIRE.json"], "same workload")
    rows = m["observations"]
    need(len(rows) == len(work["cases"]) == 288, "rows")
    roles = ("baseline_native", "candidate_native", "baseline_vm", "candidate_vm")
    counts = {role: collections.Counter() for role in roles}
    for index, (row, case) in enumerate(zip(rows, work["cases"])):
        need(type(row["index"]) is int and row["index"] == index and row["function"] == case["function"] and row["arguments"] == case["arguments"], "original row identity")
        need(all(type(x) is int and 0 <= x < 1 << 64 for x in row["arguments"]), "exact u64 arguments")
        expected = case["expected"]
        for role in roles:
            observed = row[role]
            need(observed["status"] == expected["status"] and observed.get("mismatch", False) is False, "retained status")
            if expected["status"] == "returned":
                need(observed["values"] == expected["values"] and all(type(x) is int for x in observed["values"]), "retained output word")
            if role.endswith("_vm"):
                ledger = observed["ledger"]
                need(ledger["program_sha256"] == core and ledger["function"] == case["function"] and ledger["status"] == expected["status"], "VM retained ledger identity")
                if expected["status"] == "returned":
                    need(ledger["values"] == expected["values"], "VM ledger word")
                else:
                    need(observed["trap_code"] == "bounds", "VM bounds trap")
            counts[role][expected["status"]] += 1
    need(all(dict(v) == {"returned": 268, "trapped": 20} for v in counts.values()), "four-role counts")
    calls, native_role_costs = 0, {}
    for role, run in m["native_runs"].items():
        normal = run["normal"]
        need(normal["started"] is True and normal["termination_confirmed"] is True and normal["returncode"] == 0, "native normal process")
        report = normal["report"]
        need(report["complete"] is True and report["completed_cases"] == report["planned_cases"] == report["measured_calls"] == 268 and report["warmup"] == 0 and report["repetitions"] == 1, "actual native normal count")
        need(report["artifact_sha256"] == native, "normal artifact")
        need(report["observations"] == [row[role + "_native"] for row in rows[:268]], "native batch records")
        need(len(run["traps"]) == 20, "trap process count")
        for trap, row in zip(run["traps"], rows[268:]):
            need(trap["index"] == row["index"] and trap["started"] is True and trap["termination_confirmed"] is True and trap["status"] == "trapped" and trap["returncode"] == -6, "trap attempt and reap")
            need(row[role + "_native"] == {"status": "trapped", "returncode": -6}, "trap retained role")
        calls += report["measured_calls"] + len(run["traps"])
        native_role_costs[role] = {"normal_FFI_elapsed_ns": int(run["total_native_ns"]), "normal_process_wall_ns": int(normal["wall_ns"]), "trap_process_wall_ns_sum": sum(int(x["wall_ns"]) for x in run["traps"])}
    for role, run in m["reference_runs"].items():
        report = run["report"]
        need(run["started"] is True and run["termination_confirmed"] is True and run["returncode"] == 0, "VM process")
        need(report["artifact_sha256"] == core and report["complete"] is True and report["completed_cases"] == report["planned_cases"] == 288 and report["repetitions"] == 1 and report["warmup"] == 0 and report["native_code_executed"] is False, "actual VM cases")
        need(report["observations"] == [row[role + "_vm"] for row in rows], "VM batch records")
    evaluation = obj("completed/EVALUATION_RECEIPT.private.json")
    need(evaluation["report_complete"] is True and evaluation["termination_confirmed"] is True and evaluation["adopted"] is False and evaluation["outcome"] == "unchanged", "original evaluation outcome")
    need(evaluation["measurements"]["sha256"] == PINS["completed/MEASUREMENTS.private.json"], "evaluation binding")
    post, owner = obj("completed/postcheck/SAVED_ORACLE_CHECK.json"), obj("completed/postcheck/OWNER.json")
    need(post["status"] == "PASS" and post["role_record_checks"] == counts and post["measurements_sha256"] == PINS["completed/MEASUREMENTS.private.json"], "original postcheck binding")
    need(owner["exit_code"] == 0 and owner["timeout"] is False and owner["child_reaped"] is True and owner["process_invocations"] == 1, "original postcheck owner")
    need(owner["native_calls"] == owner["VM_calls"] == owner["model_calls"] == 0, "postcheck no scientific invocation")
    return {
        "schema": "hepta.ndu.q32.interval.independent_saved_evidence_review.v1",
        "status": "PASS_RETAINED_EVIDENCE_REVIEW",
        "retained_file_pins": pins,
        "measurement_pages_reconstructed": 16,
        "additional_artifact_reads_reconstructed": 5,
        "saved_service_operations": operations_public,
        "role_record_checks": {k: dict(v) for k, v in counts.items()},
        "actual_counts": {"normal_native_measured_calls": 536, "native_trap_processes_started_and_reaped": 40, "native_case_attempts": calls, "native_child_processes": 42, "VM_case_executions": 576, "VM_child_processes": 2, "oracle_role_records_checked": 1152, "original_postcheck_processes": 1},
        "costs": {"preparation_owner": obj("PREPARATION_OWNER.json"), "native_role_costs": native_role_costs, "reference_wall_ns": int(m["reference_wall_ns"]), "reference_process_wall_ns": {k: int(v["wall_ns"]) for k, v in m["reference_runs"].items()}, "original_postcheck_qualifier_CPU_ns_nested": post["cpu_ns"], "original_postcheck_qualifier_wall_ns_nested": post["wall_ns"], "original_postcheck_owner": owner, "service_total_CPU_seconds": None, "model_or_agent_total_cost": None},
        "interpretation": {"baseline_equals_candidate": True, "outcome": evaluation["outcome"], "core_admission": "proved_by_installed_checker", "encoding_check": "proved_same_implementation_reemission", "encoding_check_includes_reemission_and_linkage": True, "independent_universal_machine_refinement": False, "model_quality_gain_proved": False, "speedup_proved": False, "production_adopted": False},
        "this_review_new_calls": {"native": 0, "VM": 0, "model": 0, "optimizer": 0, "oracle_evaluation": 0, "original_qualifier": 0},
        "limits": ["This delivery audit compares saved records; it does not repeat the original experiment or original qualifier.", "Normal native elapsed nanoseconds include FFI and are not CPU accounting or a speedup comparison.", "The original postcheck qualifier CPU is nested inside the reaped-child CPU; do not add them.", "Original service-wide CPU is unavailable in this retained subset; the full-cost-ledger handle remains private and was not downloaded.", "The encoding check uses the same emitter and linker and does not establish independent universal machine refinement."]
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--evidence-root", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    result = review(a.evidence_root)
    with a.output.open("x") as f:
        json.dump(result, f, ensure_ascii=False, sort_keys=True, indent=2)
        f.write("\n")
    print(json.dumps({"status": result["status"], "actual_counts": result["actual_counts"], "output_sha256": digest(a.output.read_bytes())}, sort_keys=True))


if __name__ == "__main__":
    main()
