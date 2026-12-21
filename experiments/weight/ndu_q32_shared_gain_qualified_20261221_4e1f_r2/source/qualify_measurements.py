"""Required fixed-oracle check of saved outputs; no Core/native/model execution."""
from pathlib import Path
import argparse
import hashlib
import json
import resource
import time

FULL_SHA = "2263d2ae52c3e8d633e8b9143f9573e0e56bc9ec08e662c4346fbc8fc7e09488"
WIRE_SHA = "1bc7f998820b01dde85c0d0c0b2e55d9732f80ccfc6c6680a6257e18eedc719d"


def need(value, reason):
    if not value:
        raise ValueError(reason)


def read(path, maximum):
    p = Path(path)
    need(p.is_file() and p.stat().st_size <= maximum, "INPUT_SIZE")
    raw = p.read_bytes()
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "DUPLICATE_JSON_KEY")
            out[key] = value
        return out
    def constant(_):
        raise ValueError("NONFINITE_JSON")
    return raw, json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def main():
    ap = argparse.ArgumentParser()
    for name in ("measurements", "workload", "wire", "context-id", "context-sha", "native-sha", "core-sha", "output"):
        ap.add_argument("--" + name, required=True)
    args = ap.parse_args()
    start_wall, start_cpu = time.monotonic_ns(), time.process_time_ns()
    work_bytes, work = read(args.workload, 200000)
    need(hashlib.sha256(work_bytes).hexdigest() == FULL_SHA, "FROZEN_ORACLE_IDENTITY")
    wire_bytes, wire = read(args.wire, 65536)
    need(hashlib.sha256(wire_bytes).hexdigest() == WIRE_SHA, "FROZEN_WIRE_IDENTITY")
    wanted = {**work, "cases": [{k: v for k, v in c.items()
        if k != "expected" or c["expected"]["status"] == "trapped"} for c in work["cases"]]}
    need(wire == wanted and wire_bytes == (json.dumps(wanted, sort_keys=True, separators=(",", ":")) + "\n").encode(),
         "EXACT_WIRE_ORIGINAL_PROJECTION")
    measure_bytes, measurements = read(args.measurements, 16777216)
    need(measurements.get("context") == {"id": args.context_id, "sha256": args.context_sha}, "CONTEXT_IDENTITY")
    need(measurements.get("workload", {}).get("sha256") == WIRE_SHA, "MEASURED_WORKLOAD_IDENTITY")
    for role in ("baseline_artifact", "candidate_artifact"):
        need(measurements.get(role, {}).get("sha256") == args.native_sha, "NATIVE_IDENTITY_" + role)
    need(measurements.get("planned_cases") == 256 and measurements.get("planned_workload_complete") is True,
         "FULL_WORKLOAD_COMPLETED")
    rows = measurements.get("observations")
    need(type(rows) is list and len(rows) == 256 and len(work["cases"]) == 256, "ROW_COUNT")
    roles = ("baseline_native", "candidate_native", "baseline_vm", "candidate_vm")
    checks = {role: {"returned": 0, "trapped": 0} for role in roles}
    for index, (actual, planned) in enumerate(zip(rows, work["cases"])):
        need(type(actual) is dict and type(actual.get("index")) is int and actual["index"] == index, "ROW_INDEX")
        need(actual.get("function") == planned["function"], "ROW_FUNCTION")
        values = actual.get("arguments")
        need(type(values) is list and all(type(v) is int for v in values) and values == planned["arguments"], "ROW_ARGUMENTS")
        expected = planned["expected"]
        for role in roles:
            observed = actual.get(role)
            need(type(observed) is dict and observed.get("status") == expected["status"], "ORACLE_STATUS_" + role)
            need(observed.get("mismatch", False) is False, "REPORTED_MISMATCH_" + role)
            if expected["status"] == "returned":
                output = observed.get("values")
                need(type(output) is list and len(output) == 1 and type(output[0]) is int
                     and output == expected["values"], "ORACLE_VALUE_" + role)
                if role.endswith("_vm"):
                    ledger = observed.get("ledger")
                    need(type(ledger) is dict and ledger.get("program_sha256") == args.core_sha, "VM_CORE_IDENTITY_" + role)
                    need(ledger.get("values") == expected["values"], "VM_LEDGER_VALUE_" + role)
            checks[role][expected["status"]] += 1
    need(all(x == {"returned": 232, "trapped": 24} for x in checks.values()), "GROUP_COUNTS")
    result = {"schema": "hepta.wsp.ndu-q32-shared-instant-gain-b60.saved-oracle-check.v1", "status": "PASS",
        "original_workload_sha256": FULL_SHA, "wire_sha256": WIRE_SHA,
        "measurements_sha256": hashlib.sha256(measure_bytes).hexdigest(), "context": measurements["context"],
        "native_sha256": args.native_sha, "core_sha256": args.core_sha, "planned_cases": 256,
        "role_record_checks": checks, "original_call_counts": "Read original runtime receipts; four records do not imply four executions",
        "new_core_calls": 0, "new_native_calls": 0, "new_model_forward_calls": 0,
        "quality_or_speedup_proved": False, "universal_machine_refinement_proved": False,
        "cpu_ns": time.process_time_ns() - start_cpu, "wall_ns": time.monotonic_ns() - start_wall,
        "ru_maxrss_platform_units": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    with Path(args.output).open("x") as stream:
        json.dump(result, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
