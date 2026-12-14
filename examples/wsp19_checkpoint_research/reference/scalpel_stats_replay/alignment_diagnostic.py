"""Post hoc metadata audit of a mismatch already found by the frozen replay.

This diagnostic adds no model execution or statistical test. It records
whether two nominal zero-edit tables agree on aggregate counts and F1.
The frozen six-contrast analysis and its successful result are unchanged.
"""
import argparse
import csv
from fractions import Fraction
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        raise ValueError("diagnostic output must be new")
    identities = json.loads((HERE / "INPUT_IDENTITIES.json").read_bytes())
    records = {x["name"]: x for x in identities["inputs"]}
    tables = {}
    for name in ("results.csv", "round3_results.csv"):
        data = (args.input_dir / name).read_bytes()
        if sha(data) != records[name]["sha256"]:
            raise ValueError("input identity differs")
        with (args.input_dir / name).open(newline="") as stream:
            rows = list(csv.DictReader(stream))
        tables[name] = {(r["arch"], int(r["seed"])): r for r in rows}
    a, b = tables["results.csv"], tables["round3_results.csv"]
    if set(a) != set(b) or len(a) != 50:
        raise ValueError("pair identities differ")
    differences = [Fraction(a[key]["zero_f1_raw"]) - Fraction(b[key]["f1_E1_raw"]) for key in a]
    mismatches = [key for key in a if a[key]["n_untrained"] != b[key]["n_untrained"]]
    changed_mismatches = [key for key in a if int(a[key]["n_untrained"]) != int(b[key]["n_rows_changed_E1"])]
    original_raw_recenter_f1_equal = all(Fraction(row["zero_f1_raw"]) == Fraction(row["zero_f1"]) for row in a.values())
    parent = (HERE / "revision_v2/run_v2/RESULTS.json").read_bytes()
    result = {
        "schema": "scalpel-posthoc-archive-alignment-diagnostic-v1",
        "timing": "specified after frozen aggregate replay disclosed a cross-CSV zero-edit mismatch",
        "parent_result_sha256": sha(parent),
        "diagnostic_source_sha256": sha(Path(__file__).read_bytes()),
        "input_sha256": {name: records[name]["sha256"] for name in tables},
        "pairs": len(a),
        "raw_zero_original_minus_round3": {
            "unequal_recorded_f1_pairs": sum(d != 0 for d in differences),
            "positive": sum(d > 0 for d in differences), "negative": sum(d < 0 for d in differences),
            "maximum_absolute_difference_pp": float(max(map(abs, differences))),
            "mean_difference_exact_decimal_pp": str(sum(differences, Fraction(0)) / len(differences)),
            "mean_difference_pp": float(sum(differences, Fraction(0)) / len(differences)),
        },
        "untrained_count_pairs_different": len(mismatches),
        "original_untrained_vs_round3_changed_E1_count_pairs_different": len(changed_mismatches),
        "original_untrained_count_distinct": sorted({int(r["n_untrained"]) for r in a.values()}),
        "round3_untrained_count_distinct": sorted({int(r["n_untrained"]) for r in b.values()}),
        "round3_changed_E1_count_distinct": sorted({int(r["n_rows_changed_E1"]) for r in b.values()}),
        "original_hit_count_distinct": sorted({int(r["n_hit"]) for r in a.values()}),
        "original_raw_and_recentered_f1_equal_all_fifty": original_raw_recenter_f1_equal,
        "claims": {
            "no_new_statistical_test": True, "no_models_or_forwards": True,
            "weights_or_prediction_equality_proved": False,
            "cause_of_archive_mismatch_proved": False,
            "unchanged_f1_does_not_prove_unchanged_margins": True,
        },
    }
    with args.out.open("x") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()

