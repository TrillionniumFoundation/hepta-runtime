"""Only hashes/copies already retained bytes and parses Python ASTs; no science."""
from pathlib import Path
import ast
import hashlib
import json
import shutil

ROOT = Path("/home/agent/pocket_hcsn_test_replay_preparation_20261221_v1")
ORIGINAL = Path("/home/agent/wsp_hcsn_component_attribution_20261221_v2/actual/complete")


def put(path, value):
    with path.open("x") as f:
        json.dump(value, f, sort_keys=True, indent=2, allow_nan=False)
        f.write("\n")


def pin(path):
    raw = path.read_bytes()
    return {"path": path.relative_to(ROOT).as_posix(), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def copy_exact(source, destination, expected):
    raw = source.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("original source identity")
    with destination.open("xb") as f:
        f.write(raw)
    if destination.read_bytes() != raw:
        raise ValueError("copy readback")


def main():
    copy_exact(ORIGINAL / "source/bounded_support.py", ROOT / "source/bounded_support.py",
               "98f043cbb522ab24159c0d979841b65838b056f3ae26522c74f5e0406dcc6ee9")
    for source, destination in [
        (ORIGINAL / "preparation/PROTOCOL_FROZEN.private.json", ROOT / "inherited/HISTORICAL_COMPONENT_PROTOCOL.private.json"),
        (ORIGINAL / "source/run_once.py", ROOT / "inherited/HISTORICAL_COMPONENT_OWNER.py"),
        (ORIGINAL / "execution/OWNER_RESULT.json", ROOT / "inherited/HISTORICAL_COMPONENT_OWNER_RESULT.json"),
    ]:
        with destination.open("xb") as f:
            f.write(source.read_bytes())
        if destination.read_bytes() != source.read_bytes():
            raise ValueError("historical byte copy")
    archive = Path("/home/agent/hcsn_original_source_review_20261221_r1/original_c3a/training_seed271_initial.tar.gz")
    copy_exact(archive, ROOT / "inherited/training_seed271_initial.original.tar.gz",
               "1ab993099dd0be33c78316837a4edd29f5377957fa7f7ae4f188a9eae40f4fd6")
    sources = [pin(p) for p in sorted((ROOT / "source").glob("*")) if p.is_file()]
    input_paths = sorted(p for d in [ROOT / "inputs", ROOT / "inherited"] for p in d.rglob("*") if p.is_file())
    inputs = [pin(p) for p in input_paths]
    parsed_python = []
    for p in sorted((ROOT / "source").glob("*.py")):
        ast.parse(p.read_text(), filename=str(p))
        parsed_python.append(p.name)
    put(ROOT / "preparation/SOURCE_MANIFEST_PREPARED.json", {"schema": "hcsn.full-replay.sources.prepared.v1", "files": sources})
    put(ROOT / "preparation/INPUT_MANIFEST_PREPARED.private.json", {"schema": "hcsn.full-replay.inputs.prepared.v1", "files": inputs,
        "official_test_included_or_opened": False, "optional_Q23_included": False})
    counts = {}
    for arms in [13, 14]:
        rows = 1495 + 3498
        comparisons = rows * (arms - 2)
        counts[str(arms)] = {
            "models_decoded_and_encoded": arms,
            "dev_forward": 1495 * arms, "test_forward": 3498 * arms,
            "total_full_forward": rows * arms, "complete_internal_steps": rows * arms * 80,
            "explicit_initial_state_calls": arms, "initial_state_word_comparisons": (arms - 2) * 400,
            "raw_dynamics_comparisons": comparisons, "raw_dynamics_word_comparisons": comparisons * 36258,
            "saved_dev_feature_word_comparisons": 1495 * arms * 8,
            "saved_dev_logit_word_comparisons": 1495 * arms * 10,
            "Q23_saved_feature_head_rows": 1495 if arms == 14 else 0,
            "metric_softmax_rows": rows * arms,
            "dev_feature_logit_output_bytes": 24 + 1495 + 1495 * arms * 18 * 8,
            "test_feature_logit_output_bytes": 24 + 3498 + 3498 * arms * 18 * 8,
            "call_journal_complete_bytes": 16 + (2 * rows * arms + rows + 3) * 24,
        }
    roster = json.loads((ROOT / "preparation/DEVELOPMENT_BINDING_READBACK.private.json").read_text())["model_roster"]
    protocol = {
        "schema": "hepta.hcsn.full-replay.prepared.v1",
        "status": "PREPARED_INCOMPLETE_13_PLUS_Q23_PENDING",
        "scientific_execution_authorized": False, "root_release": None,
        "event_key": "wsp4e1f-hcsn-fixed-roster-dev-then-test-20261221-v1",
        "event_root": None, "source_root": None, "binary_path": None, "unit_name": None,
        "execution_host": None,
        "primary": "stitch_ols",
        "arms": [row["arm"] for row in roster],
        "optional_Q23_qualified_artifact": None,
        "optional_Q23_rule": "append stitch_ols_q23_hia only from the predeclared all_fit OLS native-functional artifact, frozen before any test parse",
        "sealed_official_test": {
            "path": None,
            "known_local_origin": "/home/agent/hcsn_uci_official_test_byte_seal_20261221_r1/pendigits.tes.sealed",
            "bytes": 234366,
            "sha256": "8bd03229c5c5291fefe43e45465dd948d2645bf23328b9d993e0b777666b2015",
            "library_file_id": "libfile_fde3_f-a931e129910c8191942d3c33e4cfe86d_8da960a3c0b48191a74898256d846263",
            "source_url": "https://archive.ics.uci.edu/ml/machine-learning-databases/pendigits/pendigits.tes",
            "provenance": "root supplied opaque byte-seal identity; this preparation did not open the file",
        },
        "expected_counts_by_final_arm_count": counts,
        "source_manifest": pin(ROOT / "preparation/SOURCE_MANIFEST_PREPARED.json"),
        "input_manifest": pin(ROOT / "preparation/INPUT_MANIFEST_PREPARED.private.json"),
        "pins": [],
        "pins_pending_reason": "physical execution host/path and final 13/14 roster not frozen; sources, known inputs and historical runtime have separate complete identities",
        "support_identity": {"bytes": 9276, "sha256": "98f043cbb522ab24159c0d979841b65838b056f3ae26522c74f5e0406dcc6ee9"},
        "historical_compiler_identity": {
            "path": "/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc",
            "bytes": 644784, "sha256": "bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6",
            "current_observation": False, "full_sysroot_or_OS_closure_claimed": False,
        },
        "historical_python_identity": {"path": "/usr/bin/python3.12", "bytes": 8014048,
            "sha256": "665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a"},
        "build_command": {"argv": None, "wall_seconds": 60,
                          "fixed_flags": ["--edition=2021", "-C", "opt-level=2", "-C", "codegen-units=1", "-C", "debuginfo=0"]},
        "environment": None,
        "driver_wall_seconds": 270, "replay_wall_seconds": 180,
        "outer_cgroup": {"CPUQuotaPercent": 100, "MemoryMax": 1073741824, "RuntimeMax_seconds": 280,
                         "KillMode": "control-group", "KillSignal": "SIGKILL", "Restart": "no",
                         "h_process_wall_seconds": 310, "affinity": "retain inherited set"},
        "limits": {"cleanup_seconds": 5, "disk_poll_seconds": 0.5, "pipe_poll_seconds": 0.1,
                   "minimum_free_bytes_before": 1073741824, "minimum_free_bytes_during": 536870912,
                   "monitored_inner_CPU_seconds": 180, "monitored_owned_tree_bytes": 67108864,
                   "retained_log_bytes_per_stream": 1048576},
        "file_size_limit_bytes": 16777216,
        "test_gate": "all old dev models/codec/traces/logits/argmax pass; then owner pins and copies opaque test bytes; one stdin grant; no fallback",
        "one_event_attempt_only": True,
        "quality_selection_or_refitting": False,
        "tests_or_compiler_executed_during_preparation": False,
        "pending": ["root Q23 functional terminal and final fixed roster", "same qualified host/runtime and exact execution paths",
                    "opaque official test source path on that host", "final pins/ROSTER_FROZEN and exact one-event outer argv",
                    "independent source review and root execution release", "final Library prelaunch and complete staging readback"],
    }
    put(ROOT / "preparation/PROTOCOL_PREPARED.private.json", protocol)
    put(ROOT / "preparation/PREPARATION_IO_RECEIPT.json", {
        "schema": "hcsn.full-replay.preparation-io.v1", "status": "PREPARED_ONLY",
        "source_files": len(sources), "input_files": len(inputs), "input_bytes": sum(x["bytes"] for x in inputs),
        "Python_AST_files": parsed_python, "Rust_compiles": 0, "Rust_model_forwards": 0,
        "framework_imports": 0, "fitting": 0, "official_test_body_opened": False,
        "official_test_rows_or_labels_parsed": 0, "Q23_file_received": False,
        "new_inputs": "only copies and byte transposition of previously exposed dev artifacts",
    })
    print(json.dumps({"source_files": len(sources), "input_files": len(inputs), "input_bytes": sum(x["bytes"] for x in inputs),
                      "Python_AST_files": parsed_python, "test_body_opened": False, "compiles": 0, "forwards": 0}))


if __name__ == "__main__":
    main()
