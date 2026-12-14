"""Create-only precomputation protocol for the published Scalpel CSV replay."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILES = (
    "INPUT_IDENTITIES.json", "PROTOCOL_NOTES.zh-CN.md", "statistics_core.py",
    "analyse_archive.py", "fetch_inputs.py", "requirements.txt", "freeze_protocol.py",
)


def main():
    output = HERE / "PROTOCOL_FROZEN.json"
    if output.exists():
        raise ValueError("protocol already frozen")
    architectures = [
        ["M3", [1, 1]], ["M4", [2, 1]], ["M5", [8, 1]], ["M8", [16, 1]],
        ["M13", [1, 2]], ["M12", [8, 2]], ["H4L1", [4, 1]],
        ["H2L2", [2, 2]], ["H4L2", [4, 2]], ["H16L2", [16, 2]],
    ]
    contrasts = [
        dict(name="centered_zero_minus_base", table="results", after="zero_f1", before="f1",
             description="zero unseen rows plus evaluation-batch median-margin recentering minus baseline"),
        dict(name="raw_zero_minus_base", table="results", after="zero_f1_raw", before="f1",
             description="raw zero unseen rows minus baseline"),
        dict(name="centered_minus_raw_zero", table="results", after="zero_f1", before="zero_f1_raw",
             description="increment due to evaluation-batch median-margin recentering after zeroing"),
        dict(name="unk_minus_raw_zero", table="unk", after="f1_unk", before="f1_zero",
             description="separately UNK-trained recorded model minus raw zero edit; architecture and seed paired"),
        dict(name="unk_minus_round3_raw", table="unk", after="f1_unk", before="f1_round3",
             description="separately UNK-trained recorded model minus raw round-3 recipe; architecture and seed paired"),
        dict(name="unk_minus_base", table="unk", after="f1_unk", before="f1_base",
             description="separately UNK-trained recorded model minus baseline; architecture and seed paired"),
    ]
    protocol = dict(
        schema="scalpel-published-csv-statistics-frozen-protocol-v1",
        scope="independent recalculation of archived per-model metrics, not weight editing or Agent replication",
        prior_exposure=dict(paper_read=True, author_summary_json_read=True, author_statistics_source_read=True,
                            csv_obtained_before_freeze=True, blind_analysis=False,
                            confirmatory_new_trial=False),
        upstream_commit="19c04564c2de42edf12aab33b10c87553faca448",
        architectures=architectures, seeds=[0, 1, 2, 3, 4], rows_per_csv=50,
        analysis_source_sha256={name: hashlib.sha256((HERE / name).read_bytes()).hexdigest() for name in FILES},
        runtime=dict(python="3.12.16", numpy="2.3.5", model_framework_required=False),
        author_statistics=dict(
            metric_order=["f1", "auc", "zero_f1", "zero_auc", "gain_f1", "gain_auc", "nsr", "vnorm"],
            permutation_seed=2024, permutation_draws=10000, permutation_rng="numpy.random.RandomState",
            call_order="each metric: all-architecture shuffle, then six-architecture contrast; one shared RNG",
            permutation_tie_slack=1e-12, sample_sd_ddof=1,
            contrast_left=["M3", "M4", "M13"], contrast_right=["M5", "M8", "M12"],
            exact_six_architecture_partitions=20, trend_metrics=["gain_f1", "nsr", "f1"],
            exact_heads_permutations=14400, layer_sign_test="five same-head architecture-mean pairs",
            unk_paired_bootstrap_draws=10000, unk_paired_bootstrap_seed=12345,
            unk_bootstrap_rng="numpy.random.default_rng reset per contrast", quantiles=[0.025, 0.975],
            quantile_method="linear"),
        additional_statistics=dict(
            contrasts=contrasts, bootstrap_draws=10000, bootstrap_seed=12345,
            bootstrap_rng="numpy.random.default_rng reset separately per contrast and unit type",
            csv_row_order_preserved=True, run_bootstrap_unit="one architecture-seed paired difference",
            architecture_bootstrap_unit="one architecture mean over five seeds; ten fixed-grid units",
            architecture_bootstrap_is_sensitivity_only=True,
            sign_test="exact two-sided Binomial(n_nonzero, 1/2), zeros excluded",
            multiple_comparisons="Holm across six run-level sign tests; bootstrap CIs remain marginal",
            exact_decimal_mean=True, all_contrasts_reported=True),
        numerical_comparison_absolute_tolerance=1e-10,
        expected_author_observations_seen_before_freeze=dict(
            centered_zero_headline_gain_pp_approx=0.93,
            unk_minus_raw_zero_mean_pp=0.3964572811015455,
            unk_minus_round3_raw_mean_pp=0.07092545156438292,
            identical_interventions=False,
            all_author_numeric_statistics_expected_to_match_within_tolerance=True),
        execution=dict(
            full_archive_statistics_runs=1, upstream_code_executions=0,
            model_loads=0, model_forwards=0, training_runs=0,
            adaptation_on_statistics=False, changes_to_published_csv=False,
            on_discrepancy="save first result and report; no method or RNG selection",
            on_engineering_error="retain failed attempt and record any corrective version separately"),
        publication=dict(
            original_official_source=False, original_csv_or_json=False,
            model_or_prediction_data=False, only_self_authored_code_and_derived_aggregates=True),
        limitations=[
            "the original model checkpoints remain unavailable",
            "all model metrics were produced by the authors; this task does not verify their forward passes",
            "training and dataset provenance cannot be proved from aggregate CSVs",
            "all reported model runs use an already exposed evaluation set",
            "bootstrap intervals do not quantify future test-example uncertainty",
            "no evidence here of general superiority of direct weight editing over training",
        ],
    )
    protocol["engineering_amendment"] = {"parent_protocol_sha256": "c3541803dd0ede69479dbc46ecaad053d7d568f6fb04aabce43b7073993e9277", "reason": "Holm sorter did not handle undefined sign p from all-zero differences", "raw_sign_p_for_zero_nonzero_pairs": None, "Holm_effective_p_for_undefined_all_zero_sign_test": 1.0, "scientific_parameters_unchanged": True, "v1_partial_statistics_already_executed": True}
    encoded = (json.dumps(protocol, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    with output.open("xb") as stream:
        stream.write(encoded)
    print(json.dumps({"protocol_sha256": hashlib.sha256(encoded).hexdigest(), "source_files": len(FILES), "upstream_commit": protocol["upstream_commit"]}))


if __name__ == "__main__":
    main()

