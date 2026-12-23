# SPDX-License-Identifier: Apache-2.0
"""Check the frozen synthetic workloads against the exact integer references."""
from pathlib import Path
import importlib.util
import json
import sys

ROOT = Path(__file__).resolve().parent


def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def reject_constant(value):
    raise ValueError("nonstandard JSON constant: " + value)


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "source" / filename)
    if spec is None or spec.loader is None:
        raise ValueError("reference module unavailable")
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def main():
    sys.dont_write_bytecode = True
    original = module("_q32_reference", "q32_reference.py")
    wide = module("_q32_wide_reference", "q32_wide_reference.py")
    groups = []
    for name, reference, count in (
        ("error_step", original, 14),
        ("advantage_gate", original, 17),
        ("error_step_wide", wide, 26),
    ):
        raw = (ROOT / "workloads" / (name + ".workload.json")).read_text("utf-8")
        workload = json.loads(raw, object_pairs_hook=unique,
                              parse_constant=reject_constant)
        if (workload["schema"] != "hepta.hia.agent.workload.v1"
                or workload["warmup_iterations"] != 0
                or workload["repetitions"] != 1
                or len(workload["cases"]) != count):
            raise ValueError("frozen workload shape")
        records = []
        for index, case in enumerate(workload["cases"]):
            if case["function"] != name:
                raise ValueError("workload function")
            actual = reference.evaluate_control_case(case)
            records.append({"case": index, "expected": case["expected"],
                            "actual": actual, "matches": actual == case["expected"]})
        groups.append({"function": name, "cases": records,
                       "count": count, "matched": sum(x["matches"] for x in records)})
    passed = all(g["matched"] == g["count"] for g in groups)
    print(json.dumps({"schema": "hepta.q32.public-reference-check.v1",
                      "all_match": passed, "groups": groups,
                      "native_execution": False}, indent=2, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
