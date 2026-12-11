#!/usr/bin/env python3
"""Compare every private-vector result, retaining all differences and ties.

The absolute tolerance is fixed before native execution. It is only a numeric
replay threshold, not a model-admission rule or a statistical superiority test.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time

TOLERANCE = 1e-12
VECTORS_SHA256 = "ba6cf1fe32d9fbe2494b13edbfc3f624991563349825f2dc3318067898986384"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--private-output", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    args = parser.parse_args()
    if args.private_output.exists() or args.summary.exists():
        raise SystemExit("Refusing to overwrite prior qualification evidence")
    if sha(args.vectors) != VECTORS_SHA256:
        raise SystemExit("Private fixture does not match the predeclared SHA256")
    started = time.monotonic()
    subprocess.run([str(args.binary), str(args.vectors), str(args.private_output)], check=True)
    elapsed = time.monotonic() - started
    result = json.loads(args.private_output.read_text())
    counts = {name: {"comparisons": 0, "bit_differences": 0,
                     "above_absolute_tolerance": 0, "maximum_absolute_error": 0.0}
              for name in ("path_values", "scalar_surrogates", "action_scores")}
    mismatches = []
    near_ties = []
    observed_count = 0
    maximum_fit_normalization_change = 0.0
    maximum_query_normalization_change = 0.0

    def record(group, comparison):
        stats = counts[group]
        stats["comparisons"] += 1
        stats["bit_differences"] += int(comparison["bits_differ"])
        stats["above_absolute_tolerance"] += int(comparison["absolute_difference"] > TOLERANCE)
        stats["maximum_absolute_error"] = max(stats["maximum_absolute_error"], comparison["absolute_difference"])

    for config in result["configs"]:
        maximum_fit_normalization_change = max(maximum_fit_normalization_change, config["fit_probability_normalization_change"])
        for row in config["value_comparisons"]:
            record("path_values", row["comparison"])
        for row in config["scalar_comparisons"]:
            record("scalar_surrogates", row["comparison"])
        for row in config["observed_comparisons"]:
            observed_count += 1
            maximum_query_normalization_change = max(maximum_query_normalization_change, row["probability_normalization_change"])
            for comparison in row["comparisons"]:
                record("action_scores", comparison)
            detail = {"config": config["id"], **row}
            if not row["action_matches"]:
                mismatches.append(detail)
            if min(row["expected_selection_gap"], row["actual_selection_gap"]) <= 2 * TOLERANCE:
                near_ties.append(detail)
    expected_counts = {"path_values": 3200, "scalar_surrogates": 2400, "action_scores": 11952}
    complete = len(result["configs"]) == 160 and observed_count == 3984 and all(
        counts[key]["comparisons"] == value for key, value in expected_counts.items())
    numeric_pass = all(row["above_absolute_tolerance"] == 0 for row in counts.values())
    # Never discard a near-tie action disagreement to manufacture a passing run.
    passed = complete and numeric_pass and not mismatches
    detail_path = args.private_output.with_name(args.private_output.stem + "_ties_and_actions.json")
    detail_path.write_text(json.dumps({"action_mismatches": mismatches, "all_near_ties": near_ties}, indent=2) + "\n")
    summary = {
        "schema": "hepta.wsp.path-utility.rust-qualification.v1",
        "status": "PASS_ALL_VALUES_AND_ACTIONS" if passed else "FAIL_RETAINED_DIFFERENCES",
        "objective_profile_id": result["objective_profile_id"],
        "objective_protocol_sha256": result["objective_protocol_sha256"],
        "private_fixture_sha256": sha(args.vectors),
        "private_result_sha256": sha(args.private_output),
        "private_ties_and_actions_sha256": sha(detail_path),
        "binary_sha256": sha(args.binary),
        "absolute_tolerance_predeclared": TOLERANCE,
        "configuration_count": len(result["configs"]), "observed_action_count": observed_count,
        "counts": counts, "action_mismatches": len(mismatches),
        "near_tie_queries_included": len(near_ties),
        "near_tie_action_mismatches": sum(min(row["expected_selection_gap"], row["actual_selection_gap"]) <= 2 * TOLERANCE for row in mismatches),
        "complete_expected_counts": complete,
        "maximum_fit_probability_normalization_change": maximum_fit_normalization_change,
        "maximum_query_probability_normalization_change": maximum_query_normalization_change,
        "elapsed_seconds": elapsed,
        "all_per_value_f64_bits_and_differences_retained_privately": True,
        "acceptance_or_production_authority": False,
        "independent_model_quality_claim": False,
    }
    args.summary.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
