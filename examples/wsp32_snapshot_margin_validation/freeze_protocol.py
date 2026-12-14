"""Freeze one independent WSP30-snapshot check after host-only qualification."""
from pathlib import Path
import argparse
import copy
import datetime
from common import bound, canonical, parse, regular, sha, write

HERE = Path(__file__).resolve().parent
SOURCE_NAMES = ("common.py", "snapshot_io.py", "gate_rows.py", "complete_forward.py",
                "run_validation.py", "profile_runtime.py", "freeze_protocol.py", "qualify_rows.py")
KERNEL_SHA = "fdfc59856750d36fbb13af423018bafb2767fcdba9304bfc6b1070fb1cab701d"
INTEGRATION_SHA = "21035769491d0ef7ad8c9710abd98f1056c4a6c2f0c8752ab0af5dde66ecd80f"
SNAPSHOT_PROTOCOL_SHA = "12aa39a621928438c40abeb2fc80698ce3d6dd5276572993baad063b5f22a231"
OBSERVED_H = (
    "600db1833111afe8b4fbc4bf0e4b69eed2f5c06acce7d453fde165c6c1543b2e",
    "e79a9bd37b4a05283f83d0d696d593bbf1636f4c1dc2b0cb6e823ef5a4c83dbe",
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--wsp28-root", type=Path, required=True)
    ap.add_argument("--wsp30-root", type=Path, required=True)
    ap.add_argument("--qualification", type=Path, required=True)
    ap.add_argument("--output", type=Path, default=HERE / "PROTOCOL_FROZEN.json")
    args = ap.parse_args()
    kernel = parse(bound(args.wsp28_root / "PROTOCOL_FROZEN.json", KERNEL_SHA))
    old = parse(bound(args.wsp28_root / "INTEGRATION_PROTOCOL_FROZEN.json", INTEGRATION_SHA))
    observation = parse(bound(args.wsp30_root / "PROTOCOL_FROZEN.json", SNAPSHOT_PROTOCOL_SHA))
    if (old["kernel_protocol_sha256"] != KERNEL_SHA
            or old["source_binding"] != observation["source_binding"]
            or old["world_ids"] != observation["world_ids"]):
        raise ValueError("parent source/world bindings differ")
    qualification_raw = regular(args.qualification)
    qualification = parse(qualification_raw)
    if (qualification["schema"] != "wsp32-host-row-qualification-v1"
            or not qualification["all_pass"] or qualification["checks_passed"] != 10
            or any(qualification[k] != 0 for k in
                   ("model_calls", "native_calls", "solver_calls", "checkpoint_weight_reads"))
            or qualification["snapshot_loaded"]
            or qualification["wsp28_kernel_protocol_sha256"] != KERNEL_SHA):
        raise ValueError("host-only qualification missing or failed")
    if set(qualification["source_sha256"]) != {"common.py", "gate_rows.py", "qualify_rows.py"}:
        raise ValueError("host qualification source set differs")
    for name, expected in qualification["source_sha256"].items():
        bound(HERE / name, expected)
    worlds = copy.deepcopy(old["oldguard_identity"])
    if len(worlds) != 2:
        raise ValueError("two frozen worlds required")
    for world, observed in zip(worlds, OBSERVED_H, strict=True):
        world["original_frozen_H_sha256"] = world.pop("features_sha256")
        world["snapshot_H_sha256"] = observed
    structure_keys = ("editable_comparisons", "fixed_terminal_comparisons",
                      "strict_tie_comparisons", "weak_tie_comparisons",
                      "exact_row_width", "row_metadata_sha256")
    protocol = dict(
        schema="wsp32-frozen-current-snapshot-validation-v1",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        question="Can unchanged WSP26 candidate pass a separately bound observed WSP30 current-platform snapshot?",
        source_sha256={name: sha(regular(HERE / name)) for name in SOURCE_NAMES},
        source_binding=old["source_binding"],
        qualification_sha256=sha(qualification_raw),
        wsp28_kernel_protocol_sha256=KERNEL_SHA,
        wsp28_integration_protocol_sha256=INTEGRATION_SHA,
        snapshot=dict(protocol_sha256=SNAPSHOT_PROTOCOL_SHA, archive_bytes=440923,
            archive_sha256="3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f",
            public_members=13, private_members=6, archive_is_private=True),
        baseline_canonical_sha256=old["baseline_canonical_sha256"],
        candidate=old["candidate"], world_ids=old["world_ids"], world_identity=worlds,
        comparison_structure={key: old["affine_identity"][key] for key in structure_keys},
        required_margin=old["required_margin"], actual_margin_gate=old["actual_margin_gate"],
        search_box=old["search_box"], frobenius_cap=old["frobenius_cap"],
        python_version=[3, 12, 16], numpy=old["numpy"], scipy=old["scipy"],
        budgets=dict(original_prepare_world_calls=0, candidate_predict_calls=1004,
            hidden_audit_calls=1004, additional_represent_calls=0,
            native_calls_max=2784, Q_rows=1500, fixed_terminal_rows=1284,
            optimizer_calls=0, parameter_edits=0, new_candidates=0, whole_attempts=1),
        numerical_profile_rule="same declared Python/NumPy/SciPy/CPU/dispatch and every previously loaded binary identity before and after; extra noncolliding loaded libraries disclosed",
        hidden_audit_rule="original W1 @ np.r_[pub,mass,bank] + b1 then tanh, using returned mass/bank; independent recomputation, not capture of inline predict temporary",
        terminal_rule="n=0; Fraction(snapshot stored target score)-Fraction(snapshot stored competing score); strict index rule threshold 2^-58, weak threshold 0",
        terminal_grid_is_not_platform_error_bound=True,
        delta_rule="Fraction(new stored binary64 word)-Fraction(old stored binary64 word), never Fraction(rounded subtraction)",
        finite_graph_value_rule="Fraction Bellman on frozen normalized finite point-law graph; original float DAG calculation separately reported",
        acceptance_rule="all 1500 Q and 1284 terminal native gates AND original 1004 predicts/hidden audits AND target/tie/terminal-word/value-retention/profile/input gates",
        original_failed_wsp28_retried=False, old_expected_hashes_replaced=False,
        no_optimization=True, no_parameter_edit=True, no_automatic_retry=True,
        no_new_holdout=True, no_new_candidate=True, no_tolerance_relaxation=True,
        no_library_or_simd_search=True, cross_platform_error_bound_proved=False,
        global_optimality=False, full_model_native=False, production_adoption=False,
        actual_scientific_execution_completed_before_freeze=False,
        public_outputs=["RUN_STARTED.json", "PROFILE_BEFORE.json", "PROFILE_AFTER.json",
            "PROBLEM.json", "NATIVE_Q.json", "NATIVE_terminal.json", "COMPLETE_FORWARD.json",
            "RESULTS.json", "FAILURE.json", "MANIFEST.json", "COMPLETE.json"],
        private_outputs=["ROW_AUDIT.jsonl.gz", "CANDIDATE_FORWARD.npz",
            "RUNTIME_BEFORE.json", "RUNTIME_AFTER.json", "MANIFEST.json"])
    if kernel["native_image_sha256"] != "dbc512b30fcf613f40ee332bb1f45503f3ed3ffef5c9342ecf3c86aab98649a2":
        raise ValueError("previously qualified native image differs")
    write(args.output, protocol)
    print(canonical(dict(protocol_sha256=sha(args.output.read_bytes()),
                         scientific_execution=False, budgets=protocol["budgets"])))


if __name__ == "__main__":
    main()
