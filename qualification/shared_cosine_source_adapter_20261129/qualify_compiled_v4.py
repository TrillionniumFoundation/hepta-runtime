"""Fixed V4 source-to-transaction replay; no proposal fitting or new holdout claim."""
import argparse
import io
import json
from pathlib import Path
import sys
import tarfile

import numpy as np

from qualify_adapter import exact_squares, invoke as prepare_process

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "shared_cosine_metric_20261129"))
from qualify_actual import PINS, cached_arrays, sha, write_json
from qualify_selected import HELD_PINS, eligible, metrics
from qualify_transaction import bundle_bytes, invoke, tree_hashes

HEADS_SHA = "cd4578fe0e4e128ac32b46a98d5d8fcbe1438afefad94867ed9127cd8f24bd20"
SELECTION_SHA = "28c39200870893c34180413befe25b8bb8bc99431e3b4eef6f1fcbe48569eaff"


def main():
    parser = argparse.ArgumentParser()
    for name in ["adapter", "transaction", "study", "scratch", "out"]:
        parser.add_argument(f"--{name}", type=Path, required=True)
    for seed in PINS:
        parser.add_argument(f"--archive{seed}", type=Path, required=True)
    parser.add_argument("--resume", type=Path)
    args = parser.parse_args()
    args.scratch.mkdir(parents=True, exist_ok=False)
    args.out.mkdir(parents=True, exist_ok=False)
    if (sha(args.adapter.read_bytes()) != "efa21aab5f27f17d57cc844cd7bde2249ce59fb612d511f2215f4a1e458ba09f"
            or sha(args.transaction.read_bytes()) != "4eae93a75b536193a121f149345fc514eba8c92895af0cd40e061b7a4a0c9615"):
        raise ValueError("previously qualified native executable differs")
    selection_raw = (args.study/"SELECTION.json").read_bytes()
    if sha(selection_raw) != SELECTION_SHA or sha((args.study/"SELECTED_HEADS.npz").read_bytes()) != HEADS_SHA:
        raise ValueError("V4 final selected matrix seal differs")
    selection = json.loads(selection_raw)
    if selection["held_decoded_this_round"] or selection["heads_sha256"] != HEADS_SHA:
        raise ValueError("original selection contract differs")
    prior_result = json.loads((args.study/"RESULTS.json").read_text())
    if (prior_result["selection_sha256"] != SELECTION_SHA
            or prior_result["scores_sha256"] != sha((args.study/"HELD_SCORES.npz").read_bytes())):
        raise ValueError("prior held reference binding differs")
    selection_path = args.scratch/"SELECTION.json"
    selection_path.write_bytes(selection_raw)
    with np.load(args.study/"SELECTED_HEADS.npz", allow_pickle=False) as source:
        heads = {seed: source[f"{seed}/objective_matched"].copy() for seed in PINS}
    with np.load(args.study/"HELD_SCORES.npz", allow_pickle=False) as source:
        references = {seed: source[f"{seed}/objective_matched"].copy() for seed in PINS}
    cases = []
    for seed in PINS:
        archive = getattr(args, f"archive{seed}")
        basis = cached_arrays(archive, seed)
        with tarfile.open(archive) as source:
            checkpoint, held_npz = source.extractfile("parent.pt").read(), source.extractfile("held.npz").read()
        if sha(checkpoint) != PINS[seed][1] or sha(held_npz) != HELD_PINS[seed]:
            raise ValueError("V4 original source changed")
        with np.load(io.BytesIO(held_npz), allow_pickle=False) as source:
            held, labels = source["held"].copy(), source["held_y"].copy()
        candidate = np.asarray(heads[seed], dtype="<f4").tobytes()
        parent = np.asarray(basis["W0"], dtype="<f4").tobytes()
        selected = selection["parents"][str(seed)]["objective_matched"]
        gain = 0.0 if selected["name"] == "keep" else float(selected["name"].removeprefix("scale"))
        expected = bundle_bytes(seed, gain, SELECTION_SHA, basis["W0"], heads[seed], held, basis["text"], labels)
        update, base = exact_squares(parent, candidate)
        if 25*update > base:
            raise ValueError("final represented candidate exceeds exact radius")
        pt_path, data_path, candidate_path = [args.scratch/f"{seed}-{name}" for name in ["parent.pt", "held.npz", "candidate.f32"]]
        for path, payload in [(pt_path, checkpoint), (data_path, held_npz), (candidate_path, candidate)]:
            path.write_bytes(payload)
        cases.append({"seed": seed, "candidate_sha256": sha(candidate), "expected_bundle_sha256": sha(expected),
                      "expected_existing_held_gate": prior_result["rows"][f"{seed}/objective_matched"]["held_pass"],
                      "input_sha256": sha(expected[84+2*96*256*4:]),
                      "source": [pt_path, data_path, candidate_path], "parent": parent,
                      "labels": labels, "gain": gain, "update": update, "base": base})
    protocol = {"schema": "hepta.compiled-v4-native-transaction-protocol.v1", "selection_sha256": SELECTION_SHA,
                "heads_sha256": HEADS_SHA, "prior_results_sha256": sha((args.study/"RESULTS.json").read_bytes()),
                "held_scores_sha256": sha((args.study/"HELD_SCORES.npz").read_bytes()),
                "adapter_binary_sha256": sha(args.adapter.read_bytes()), "transaction_binary_sha256": sha(args.transaction.read_bytes()),
                "driver_sha256": sha(Path(__file__).read_bytes()), "maximum_prepare_calls": 3,
                "maximum_complete_cached_head_forwards": 9, "maximum_cold_recoveries": 3,
                "new_optimizer_steps": 0, "new_gradients": 0, "fresh_independent_holdout": False,
                "upstream_method": "one analytic gradient plus exact two-sided JVP and objective-matched Fisher; not gradient-free",
                "original_quality_gate_unchanged": True, "per_seed_best_of_bp_and_compiler_allowed": False,
                "production_promotion": False, "automatic_retry": False,
                "cases": [{k: c[k] for k in ["seed", "candidate_sha256", "expected_bundle_sha256", "expected_existing_held_gate", "gain"]} for c in cases]}
    if args.resume:
        previous = json.loads((args.resume/"PROTOCOL.json").read_text())
        interruption = json.loads((args.resume/"CONTROLLER_INTERRUPTION.json").read_text())
        if (previous["cases"] != protocol["cases"] or previous["selection_sha256"] != SELECTION_SHA
                or previous["heads_sha256"] != HEADS_SHA
                or previous["adapter_binary_sha256"] != protocol["adapter_binary_sha256"]
                or previous["transaction_binary_sha256"] != protocol["transaction_binary_sha256"]
                or interruption["protocol_sha256"] != sha((args.resume/"PROTOCOL.json").read_bytes())
                or interruption["completed_forward_phases"] != 3
                or sorted(p.name for p in args.resume.glob("*.journal")) != ["137-objective-matched.journal"]
                or tree_hashes(args.resume/"137-objective-matched.journal") != interruption["journal_files"]):
            raise ValueError("continuation differs from the sole completed original transaction")
        protocol.update({"continuation_of_protocol_sha256": interruption["protocol_sha256"],
                         "controller_interruption_sha256": sha((args.resume/"CONTROLLER_INTERRUPTION.json").read_bytes()),
                         "completed_source_prepares_reused": 1, "completed_forward_phases_reused": 3,
                         "maximum_new_prepare_calls": 2, "maximum_new_complete_cached_head_forwards": 6,
                         "change": "Correct wrapper helper argument order; reuse the fully completed 137 journal without replay."})
    write_json(args.out/"PROTOCOL.json", protocol)
    records = []
    for case in cases:
        seed = case["seed"]
        reused = args.resume is not None and seed == 137
        if reused:
            prepared = Path(interruption["original_scratch"])/"137-prepared"
            admission = json.loads((prepared/"PREPARED.json").read_text())
            preparation = {"reused_original_complete_preparation": True, "wall_seconds": None}
        else:
            prepared = args.scratch/f"{seed}-prepared"
            preparation = prepare_process(args.adapter, [*case["source"], case["candidate_sha256"],
                                          selection_path, SELECTION_SHA, case["gain"], prepared])
            if preparation["exit_code"]:
                raise ValueError(preparation)
            admission = json.loads(preparation["stdout"])
        bundle = prepared/"bundle.bin"
        if (sha(bundle.read_bytes()) != case["expected_bundle_sha256"]
                or int(admission["exact_update_squared_units"]) != case["update"]
                or int(admission["exact_parent_squared_units"]) != case["base"]):
            raise ValueError("native original-source preparation differs")
        journal = (args.resume if reused else args.out)/f"{seed}-objective-matched.journal"
        if reused:
            original_result = (journal/"result.json").read_bytes()
            if (sha(original_result) != (journal/"result.sha256").read_text().strip()
                    or sha((journal/"input.bin").read_bytes()) != case["input_sha256"]
                    or sha((journal/"candidate.f32").read_bytes()) != case["candidate_sha256"]):
                raise ValueError("completed original result or function inputs differ")
            for phase in ["parent", "candidate", "restored"]:
                phase_result = json.loads((journal/f"{phase}.result.json").read_text())
                if (phase_result["score_sha256"] != sha((journal/f"{phase}.scores.f64").read_bytes())
                        or (journal/f"{phase}.claim").read_bytes() != (journal/"intent.sha256").read_bytes()):
                    raise ValueError("completed original phase commitment differs")
            execution = {"receipt": json.loads(original_result), "reused_original_complete_transaction": True,
                         "wall_seconds": None, "process_stdout": "UNKNOWN: not persisted before wrapper comparison error"}
        else:
            execution = invoke(args.transaction, ["run", bundle, case["expected_bundle_sha256"], journal])
        receipt = execution["receipt"]
        candidate_scores = np.frombuffer((journal/"candidate.scores.f64").read_bytes(), dtype="<f8").reshape(1311, 72)
        parent_scores = np.frombuffer((journal/"parent.scores.f64").read_bytes(), dtype="<f8").reshape(1311, 72)
        error = float(np.max(np.abs(candidate_scores-references[seed])))
        parent_metrics, candidate_metrics = metrics(parent_scores, case["labels"]), metrics(candidate_scores, case["labels"])
        passed = eligible(candidate_metrics, parent_metrics)
        if (error > 1e-9 or receipt["research_quality_pass"] != passed
                or passed != case["expected_existing_held_gate"] or receipt["promotion"]
                or not receipt["restored_bytes_verified"] or not receipt["restored_output_bit_equal"]
                or (journal/"working.f32").read_bytes() != case["parent"]
                or (journal/"parent.scores.f64").read_bytes() != (journal/"restored.scores.f64").read_bytes()):
            raise ValueError("V4 parity, original gate or inverse differs")
        bundle.unlink()
        before = tree_hashes(journal)
        recovery = invoke(args.transaction, ["recover", journal])
        if (recovery["receipt"]["model_forwards"] or recovery["receipt"]["promotion"]
                or not recovery["receipt"]["function_capsule_verified"] or tree_hashes(journal) != before):
            raise ValueError("V4 source-deleted cold recovery differs")
        records.append({"seed": seed, "reused_original_completed_transaction": reused, "journal": str(journal),
                        "preparation": preparation, "admission": admission, "execution": execution,
                        "max_score_error_to_sealed_reference": error, "parent_metrics": parent_metrics,
                        "candidate_metrics": candidate_metrics, "native_original_quality_pass": passed,
                        "source_deleted_cold_recovery": recovery, "persistent_files_unchanged_by_recovery": True})
    result = {"schema": "hepta.compiled-v4-native-transaction-result.v1", "status": "PASS",
              "protocol_sha256": sha((args.out/"PROTOCOL.json").read_bytes()), "records": records,
              "source_prepares": 3, "complete_cached_head_forwards": 9, "exact_rollbacks": 3,
              "new_source_prepares_this_invocation": 2 if args.resume else 3,
              "new_cached_head_forwards_this_invocation": 6 if args.resume else 9,
              "source_deleted_cold_recoveries": 3, "native_quality_pass_seeds": [x["seed"] for x in records if x["native_original_quality_pass"]],
              "native_quality_fail_seeds": [x["seed"] for x in records if not x["native_original_quality_pass"]],
              "new_gradients": 0, "new_optimizer_steps": 0, "fresh_independent_holdout": False,
              "per_seed_best_of_bp_and_compiler_used": False, "production_promotion": False}
    write_json(args.out/"RESULT.json", result)
    print(json.dumps({k: v for k, v in result.items() if k != "records"}))


if __name__ == "__main__":
    main()
