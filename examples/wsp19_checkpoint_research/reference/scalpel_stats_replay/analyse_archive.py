"""Recompute published aggregate statistics from five hash-pinned archive files.

This self-authored runner never imports upstream project code or any model
library. It accepts only the frozen CSV/JSON bytes, creates a new output
directory, and records all discrepancies without changing the analysis.
"""
from __future__ import annotations

import argparse
import csv
from fractions import Fraction
import hashlib
import io
import json
from pathlib import Path
import platform
import resource
import sys
import time

import numpy as np

from statistics_core import (
    architecture_partition_test, architecture_trend, holm_adjust,
    paired_distribution, shuffled_group_test,
)

HERE = Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump_new(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")


class Comparison:
    def __init__(self, tolerance):
        self.tolerance = tolerance
        self.numeric_fields = 0
        self.structural_fields = 0
        self.maximum_absolute_difference = 0.0
        self.failures = []

    def numeric(self, label, observed, expected):
        self.numeric_fields += 1
        error = abs(float(observed) - float(expected))
        if not np.isfinite(error):
            self.failures.append({"field": label, "kind": "nonfinite"})
            return
        self.maximum_absolute_difference = max(self.maximum_absolute_difference, error)
        if error > self.tolerance:
            self.failures.append({"field": label, "recomputed": observed, "published": expected, "absolute_error": error})

    def structure(self, label, observed, expected):
        self.structural_fields += 1
        if observed != expected:
            self.failures.append({"field": label, "recomputed": observed, "published": expected})

    def report(self):
        return {
            "numeric_fields": self.numeric_fields, "structural_fields": self.structural_fields,
            "absolute_tolerance": self.tolerance,
            "maximum_absolute_difference": self.maximum_absolute_difference,
            "failures": self.failures, "passed": not self.failures,
        }


def verify_inputs(folder, identities):
    payloads = {}
    for identity in identities["inputs"]:
        data = (folder / identity["name"]).read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if (len(data), digest(data), blob) != (identity["bytes"], identity["sha256"], identity["git_blob"]):
            raise ValueError("input identity mismatch: " + identity["name"])
        payloads[identity["name"]] = data
    return payloads


def read_metric_rows(data, architectures):
    rows = list(csv.DictReader(io.StringIO(data.decode("utf-8"))))
    keys = [(row["arch"], int(row["seed"])) for row in rows]
    required = {(name, seed) for name in architectures for seed in range(5)}
    if len(rows) != 50 or len(set(keys)) != 50 or set(keys) != required:
        raise ValueError("archive must contain exactly ten architectures times five named seeds")
    for row in rows:
        for key, value in row.items():
            if key not in ("arch", "base_source") and not np.isfinite(float(value)):
                raise ValueError("non-finite metric")
        if "heads" in row and (int(row["heads"]), int(row["layers"])) != architectures[row["arch"]]:
            raise ValueError("architecture metadata mismatch")
    return rows


def compare_trend(check, label, result, expected):
    fit = expected["run_level_fit"]
    for i, name in enumerate(("intercept", "log2_heads", "layers2")):
        check.numeric(label + "/coef/" + name, result["run_coefficients"][i], fit["coef"][name])
    check.structure(label + "/rank_deficient", result["run_design_rank"] < 3, fit["coef"]["rank_deficient"])
    check.numeric(label + "/r2", result["run_r2"], fit["r2"])
    check.numeric(label + "/n_runs", 50, fit["n_runs"])
    check.structure(label + "/missing_cells", [], expected["missing_cells"])
    h = expected["heads_slope_arch_level"]
    check.numeric(label + "/head_slope", result["architecture_slope"], h["slope_per_log2_heads_mean_of_strata"])
    for i, number in enumerate(result["stratum_slopes"]):
        check.numeric(label + "/stratum/" + str(i), number, h["slope_per_stratum"][i])
    check.numeric(label + "/head_p", result["architecture_slope_p"], h["p_perm_two_sided"])
    check.numeric(label + "/head_permutations", result["architecture_permutations"], h["n_permutations"])
    check.structure(label + "/head_exact_enumeration", True, h["exact_enumeration"])
    layer = expected["layer_effect_arch_level"]
    for h, difference in result["layer_differences"].items():
        check.numeric(label + "/layer/" + h, difference, layer["diff_layers2_minus_layers1_by_heads"][h])
    check.numeric(label + "/layer_mean", result["layer_mean_difference"], layer["mean_diff"])
    check.numeric(label + "/layer_pairs", len(result["layer_differences"]), layer["n_pairs"])
    check.numeric(label + "/layer_positive", result["layer_positive"], layer["n_positive"])
    check.numeric(label + "/layer_p", result["layer_sign_p"], layer["p_sign_two_sided"])
    check.numeric(label + "/layer_min_possible_p", min(1, 2 / (2 ** result["layer_nonzero"])), layer["min_possible_p"])


def original_summary(rows, expected, protocol, architectures, check):
    rng = np.random.RandomState(protocol["author_statistics"]["permutation_seed"])
    labels = np.array([r["arch"] for r in rows])
    left = protocol["author_statistics"]["contrast_left"]
    right = protocol["author_statistics"]["contrast_right"]
    draws = protocol["author_statistics"]["permutation_draws"]
    summary = {}
    for metric in protocol["author_statistics"]["metric_order"]:
        y = np.array([float(r[metric]) for r in rows])
        per_arch = {
            name: {"mean": float(y[labels == name].mean()), "sd": float(y[labels == name].std(ddof=1)), "n": int(np.count_nonzero(labels == name))}
            for name in architectures
        }
        published = expected[metric]
        for name, record in per_arch.items():
            for field, value in record.items():
                check.numeric(metric + "/" + name + "/" + field, value, published["per_arch"][name][field])
        between = shuffled_group_test(y, labels, rng, draws)
        for own, target in (("F", "F"), ("between_variance_fraction", "share_var_between"), ("p", "p_perm")):
            check.numeric(metric + "/between/" + target, between[own], published["between_arch"][target])
        check.numeric(metric + "/between/null_share", (len(architectures) - 1) / (len(rows) - 1), published["between_arch"]["share_expected_if_no_effect"])
        group = np.array(["A" if name in left else "B" if name in right else "" for name in labels])
        selected = group != ""
        contrast = shuffled_group_test(y[selected], group[selected], rng, draws)
        contrast["mean_A"] = float(y[group == "A"].mean())
        contrast["mean_B"] = float(y[group == "B"].mean())
        partition = architecture_partition_test({name: record["mean"] for name, record in per_arch.items()}, left, right)
        published_contrast = published["contrast_M3_M4_M13_vs_M5_M8_M12"]
        for own, target in (("mean_A", "mean_A"), ("mean_B", "mean_B"), ("F", "F"), ("between_variance_fraction", "share_var_between"), ("p", "p_perm_runs")):
            check.numeric(metric + "/contrast/" + target, contrast[own], published_contrast[target])
        check.numeric(metric + "/contrast/architecture_p", partition["p"], published_contrast["p_exact_architectures"])
        summary[metric] = {"by_architecture": per_arch, "between_architectures": between, "six_architecture_contrast": contrast, "architecture_partition": partition}
    trends = {}
    for metric in protocol["author_statistics"]["trend_metrics"]:
        trends[metric] = architecture_trend(rows, metric, architectures)
        compare_trend(check, "trend/" + metric, trends[metric], expected["trend"][metric])
    return {"metrics": summary, "trends": trends}


def archive_alignment(all_rows, tolerance):
    index = {name: {(r["arch"], int(r["seed"])): r for r in rows} for name, rows in all_rows.items()}
    comparisons = [
        ("baseline_results_vs_round3", "results", "f1", "round3", "f1_E0"),
        ("raw_zero_results_vs_round3", "results", "zero_f1_raw", "round3", "f1_E1_raw"),
        ("centered_zero_results_vs_round3", "results", "zero_f1", "round3", "f1_E1"),
        ("baseline_unk_vs_round3", "unk", "f1_base", "round3", "f1_E0"),
        ("raw_zero_unk_vs_round3", "unk", "f1_zero", "round3", "f1_E1_raw"),
        ("round3_raw_unk_vs_round3", "unk", "f1_round3", "round3", "f1_R_raw"),
    ]
    result = {}
    for label, first, a, second, b in comparisons:
        errors = [abs(float(index[first][key][a]) - float(index[second][key][b])) for key in index[first]]
        result[label] = {"pairs": len(errors), "maximum_absolute_difference_pp": max(errors), "within_tolerance": max(errors) <= tolerance}
    gain_checks = [("results", "gain_f1", "zero_f1", "f1"), ("results", "gain_auc", "zero_auc", "auc"),
                   ("unk", "d_unk_vs_zero", "f1_unk", "f1_zero"), ("unk", "d_unk_vs_base", "f1_unk", "f1_base"),
                   ("unk", "d_unk_vs_round3", "f1_unk", "f1_round3"), ("unk", "d_zero_vs_base", "f1_zero", "f1_base"),
                   ("unk", "d_round3_vs_base", "f1_round3", "f1_base")]
    within = {}
    for table, stored, after, before in gain_checks:
        errors = [abs(float(row[stored]) - (float(row[after]) - float(row[before]))) for row in all_rows[table]]
        within[table + "/" + stored] = {"maximum_absolute_difference_pp": max(errors), "within_tolerance": max(errors) <= tolerance}
    return {
        "same_fifty_architecture_seed_keys": True,
        "cross_csv_metric_comparisons": result,
        "stored_difference_rechecks": within,
        "reported_round3_test_sizes": sorted({int(r["n_test"]) for r in all_rows["round3"]}),
        "reported_unk_base_source_values": sorted({r["base_source"] for r in all_rows["unk"]}),
        "scope": "consistency among recorded aggregate metrics; no verification of model, prediction or dataset bytes",
    }


def additional_pairs(all_rows, protocol, architectures):
    summaries = {}
    for item in protocol["additional_statistics"]["contrasts"]:
        rows = all_rows[item["table"]]
        differences = np.array([float(row[item["after"]]) - float(row[item["before"]]) for row in rows])
        record = paired_distribution(
            differences, [row["arch"] for row in rows], list(architectures),
            draws=protocol["additional_statistics"]["bootstrap_draws"],
            seed=protocol["additional_statistics"]["bootstrap_seed"],
        )
        rational = sum((Fraction(row[item["after"]]) - Fraction(row[item["before"]]) for row in rows), Fraction(0)) / len(rows)
        record["exact_decimal_mean_pp"] = str(rational)
        record["float_vs_exact_decimal_mean_absolute_error"] = abs(record["mean_pp"] - float(rational))
        record["intervention"] = item["description"]
        record["table"] = item["table"]
        record["after_field"] = item["after"]
        record["before_field"] = item["before"]
        summaries[item["name"]] = record
    adjusted = holm_adjust({name: result["run_sign_p"] for name, result in summaries.items()})
    for name, value in adjusted.items():
        summaries[name]["six_contrast_Holm_adjusted_run_sign_p"] = value
    return summaries


def check_unk_report(rows, comparisons, expected, architectures, check):
    for column in ("f1_base", "f1_zero", "f1_round3", "f1_unk"):
        check.numeric("unk/mean/" + column, np.mean([float(row[column]) for row in rows]), expected["mean_f1"][column])
    check.numeric("unk/n_pairs", len(rows), expected["n_pairs"])
    check.numeric("unk/n_expected", 50, expected["n_expected"])
    check.structure("unk/complete_count", len(rows) == 50, expected["complete"])
    check.structure("unk/k", sorted({int(row["unk_k"]) for row in rows}), expected["unk_k"])
    mapping = [
        ("unk_minus_raw_zero", expected["primary_unk_minus_zero"]),
        ("unk_minus_base", expected["secondary"]["unk_minus_base"]),
        ("unk_minus_round3_raw", expected["secondary"]["unk_minus_round3"]),
    ]
    for name, published in mapping:
        result = comparisons[name]
        for own, target in (("n_pairs", "n_pairs"), ("mean_pp", "mean"), ("positive", "n_positive"),
                            ("negative", "n_negative"), ("zero", "n_zero"), ("run_sign_p", "p_sign_two_sided")):
            check.numeric(name + "/" + target, result[own], published[target])
        for j in (0, 1):
            check.numeric(name + "/ci/" + str(j), result["run_bootstrap_ci95_pp"][j], published["ci95_bootstrap"][j])
    trends = {}
    for source, target in (("d_unk_vs_zero", "unk_minus_zero"), ("d_unk_vs_base", "unk_minus_base"), ("d_unk_vs_round3", "unk_minus_round3")):
        result = architecture_trend(rows, source, architectures)
        published = expected["slope_over_log2_heads"][target]
        for own, other in ((result["run_coefficients"][1], "run_level_slope_per_log2_heads"),
                           (result["run_coefficients"][2], "run_level_layers2"),
                           (result["architecture_slope"], "arch_level_slope_per_log2_heads"),
                           (result["architecture_slope_p"], "arch_level_p_perm")):
            check.numeric("unk/trend/" + target + "/" + other, own, published[other])
        check.structure("unk/trend/" + target + "/missing", [], published["missing_cells"])
        trends[target] = result
    for name, value in expected["per_arch_mean_d_unk_vs_zero"].items():
        check.numeric("unk/architecture/" + name, comparisons["unk_minus_raw_zero"]["by_architecture"][name]["mean"], value)
    return trends


def write_derived_tables(out, comparisons):
    with (out / "PAIRED_SUMMARY.csv").open("x", newline="", encoding="utf-8") as stream:
        columns = ["contrast", "pairs", "mean_f1_pp", "run_ci_low_pp", "run_ci_high_pp",
                   "architecture_sensitivity_low_pp", "architecture_sensitivity_high_pp",
                   "positive", "negative", "zero", "run_sign_p", "holm_six_run_sign_p", "architecture_sign_p"]
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        for name, result in comparisons.items():
            writer.writerow({
                "contrast": name, "pairs": result["n_pairs"], "mean_f1_pp": result["mean_pp"],
                "run_ci_low_pp": result["run_bootstrap_ci95_pp"][0], "run_ci_high_pp": result["run_bootstrap_ci95_pp"][1],
                "architecture_sensitivity_low_pp": result["architecture_sensitivity"]["bootstrap_ci95_pp"][0],
                "architecture_sensitivity_high_pp": result["architecture_sensitivity"]["bootstrap_ci95_pp"][1],
                "positive": result["positive"], "negative": result["negative"], "zero": result["zero"],
                "run_sign_p": result["run_sign_p"], "holm_six_run_sign_p": result["six_contrast_Holm_adjusted_run_sign_p"],
                "architecture_sign_p": result["architecture_sensitivity"]["sign_p"],
            })
    with (out / "ARCHITECTURE_SUMMARY.csv").open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=["contrast", "architecture", "n", "mean_f1_pp", "sd_f1_pp", "positive", "negative"])
        writer.writeheader()
        for name, result in comparisons.items():
            for architecture, group in result["by_architecture"].items():
                writer.writerow({"contrast": name, "architecture": architecture, "n": group["n"],
                                 "mean_f1_pp": group["mean"], "sd_f1_pp": group["sd"],
                                 "positive": group["positive"], "negative": group["negative"]})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        raise ValueError("output path must be new; no overwrite or retry into a partial run")
    protocol_bytes = (HERE / "PROTOCOL_FROZEN.json").read_bytes()
    protocol = json.loads(protocol_bytes)
    for name, sha in protocol["analysis_source_sha256"].items():
        if digest((HERE / name).read_bytes()) != sha:
            raise ValueError("frozen analysis source changed: " + name)
    if np.__version__ != protocol["runtime"]["numpy"]:
        raise ValueError("NumPy version differs from frozen statistical RNG/runtime")
    if platform.python_version() != protocol["runtime"]["python"]:
        raise ValueError("Python version differs from frozen statistical runtime")
    identities = json.loads((HERE / "INPUT_IDENTITIES.json").read_bytes())
    payloads = verify_inputs(args.input_dir, identities)
    architectures = {name: tuple(dimensions) for name, dimensions in protocol["architectures"]}
    rows = {label: read_metric_rows(payloads[filename], architectures)
            for label, filename in (("results", "results.csv"), ("round3", "round3_results.csv"), ("unk", "unk_results.csv"))}
    args.out.mkdir(parents=True, exist_ok=False)
    dump_new(args.out / "ATTEMPT.json", {
        "schema": "scalpel-statistical-recomputation-attempt-v1",
        "protocol_sha256": digest(protocol_bytes), "source_sha256": protocol["analysis_source_sha256"],
        "input_sha256": {name: digest(data) for name, data in payloads.items()},
        "model_forwards": 0, "model_training": 0, "upstream_code_executions": 0,
        "scope": "one frozen self-authored statistics pass over existing published aggregate CSVs",
    })
    wall_start, cpu_start = time.perf_counter(), time.process_time()
    checker = Comparison(protocol["numerical_comparison_absolute_tolerance"])
    original = original_summary(rows["results"], json.loads(payloads["summary.json"]), protocol, architectures, checker)
    comparisons = additional_pairs(rows, protocol, architectures)
    unk_trends = check_unk_report(rows["unk"], comparisons, json.loads(payloads["unk_summary.json"]), architectures, checker)
    alignment = archive_alignment(rows, protocol["numerical_comparison_absolute_tolerance"])
    report = {
        "schema": "scalpel-published-csv-statistical-recomputation-v1",
        "status": "pass" if not checker.failures else "published_statistic_discrepancy",
        "protocol_sha256": digest(protocol_bytes),
        "input_identities_sha256": digest((HERE / "INPUT_IDENTITIES.json").read_bytes()),
        "author_statistic_comparison": checker.report(),
        "archive_alignment": alignment,
        "recomputed_original_statistics": original,
        "additional_paired_contrasts": comparisons,
        "recomputed_unk_trends": unk_trends,
        "elapsed_seconds": time.perf_counter() - wall_start,
        "cpu_seconds": time.process_time() - cpu_start,
        "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "environment": {"python": platform.python_version(), "numpy": np.__version__, "machine": platform.machine()},
        "scope": {
            "original_model_checkpoints_available": False,
            "weight_edit_or_agent_reproduction": False, "new_independent_holdout": False,
            "model_forwards": 0, "training_runs": 0, "upstream_source_executed": False,
            "seed_metrics_are_author_reported": True,
            "raw_official_data_or_source_published": False,
            "not_reverified_from_csv": ["training warnings", "training hyperparameter identity", "saved model identity", "dataset bytes", "per-example predictions"],
            "bootstrap_interpretation": "conditional on the already used evaluation set; run and architecture summaries are sensitivity descriptions, not future-data confidence intervals",
        },
    }
    dump_new(args.out / "RESULTS.json", report)
    write_derived_tables(args.out, comparisons)
    print(json.dumps({
        "status": report["status"], "author_numeric_fields": checker.numeric_fields,
        "author_structural_fields": checker.structural_fields, "discrepancies": len(checker.failures),
        "maximum_absolute_error": checker.maximum_absolute_difference,
        "paired_means_pp": {name: result["mean_pp"] for name, result in comparisons.items()},
        "elapsed_seconds": report["elapsed_seconds"], "cpu_seconds": report["cpu_seconds"],
    }, sort_keys=True))
    if checker.failures:
        raise SystemExit(2)


if __name__ == "__main__":
    main()


