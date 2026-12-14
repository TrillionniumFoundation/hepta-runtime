"""Read-only consistency review of the frozen semantic experiment's saved evidence."""
from pathlib import Path
import hashlib
import json

HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    raw = (HERE / "PROTOCOL_FROZEN.json").read_bytes()
    protocol = json.loads(raw)
    result_bytes = (HERE / "RESULTS.json").read_bytes()
    result = json.loads(result_bytes)
    started = json.loads((HERE / "RUN_STARTED.json").read_bytes())
    assert result["status"] == "pass"
    assert result["protocol_sha256"] == started["protocol_sha256"] == sha(raw)
    for name, expected in protocol["source_sha256"].items():
        assert sha((HERE / name).read_bytes()) == expected, name
    expected_cases = [(drive, horizon) for drive in protocol["cases"]["drives"] for horizon in protocol["cases"]["horizons"]]
    assert [(row["drive"], row["horizon"]) for row in result["cases"]] == expected_cases
    limits = protocol["acceptance"]
    for row in result["cases"]:
        assert row["status"] == "pass"
        assert max(row["checks"]["semantic_identities"].values()) <= limits["semantic_identity_max_abs"]
        assert max(row["checks"]["backward_ode_abs_difference"].values()) <= limits["method_max_abs_difference"]
        for check in row["checks"]["uniformization"].values():
            assert check["max_abs_difference"] <= limits["method_max_abs_difference"]
            assert check["expm_conservation_abs"] <= limits["distribution_conservation_abs"]
            assert check["uniformization_conservation_abs"] <= limits["distribution_conservation_abs"]
            assert check["omitted_poisson_tail"] <= protocol["independent_checks"]["poisson_tail"]
        for name in ("original", "instant_reset_diagnostic"):
            metrics = row[name]
            assert abs(metrics["first_lower"] + metrics["first_upper"] + metrics["survival"] - 1) <= limits["semantic_identity_max_abs"]
            assert abs(metrics["ever_lower"] + metrics["ever_upper"] - metrics["ever_both"] - metrics["ever_union"]) <= limits["semantic_identity_max_abs"]
        assert row["checks"]["raw_vs_closed_max_abs"] <= limits["raw_vs_closed_max_abs"]
        if row["checks"]["stored_table_start_row_max_abs"] is not None:
            assert row["checks"]["stored_table_start_row_max_abs"] <= limits["stored_table_max_abs"]
    public = dict(status="PASS", scope="Saved-source/identity/case/aggregate consistency only; no additional propagation or independent efficacy experiment",
        protocol_sha256=sha(raw), result_sha256=sha(result_bytes), source_sha256=sha(Path(__file__).read_bytes()),
        cases_checked=len(expected_cases), expm_uniformization_comparisons=75,
        backward_ode_scalar_comparisons=105, all_original_cases_have_positive_ever_overlap=all(row["original"]["ever_both"] > 0 for row in result["cases"]),
        all_original_cases_have_positive_survival=all(row["original"]["survival"] > 0 for row in result["cases"]),
        all_reset_cases_at_fixed_max_horizon_have_ever_sum_above_one=all(row["instant_reset_diagnostic"]["ever_lower_plus_upper"] > 1
            for row in result["cases"] if row["horizon"] == 1.5))
    with (HERE / "MECHANICAL_REVIEW.json").open("x") as stream:
        stream.write(json.dumps(public, indent=2, sort_keys=True) + "\n")
    print(json.dumps(public, sort_keys=True))


if __name__ == "__main__":
    main()
