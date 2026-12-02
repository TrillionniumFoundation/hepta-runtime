"""Run one fixed native compilation cohort, then independent comparison, then seen-held."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback

from common import P, PROTOCOL_PATH, execute, helper, prepare, private_directory, read, save, sha, verified

REQUIRED_ARTIFACTS = {"selected.f32", "gradient.f64", "delta.f64",
                      "selected-dev.scores.f64", "directions.f64",
                      "candidate-0.f32", "candidate-1.f32", "candidate-2.f32", "candidate-3.f32"}


def native_result(directory, seed, binary_sha):
    payload = read(directory / "native" / "RESULT.json")
    result = json.loads(payload)
    if (not result["completed"] or result["held_loaded"] or result["promotion"]
            or result["intent"]["executable_sha256"] != binary_sha
            or result["intent_sha256"] != sha(read(directory / "native" / "intent.json"))
            or result["intent"] != json.loads(read(directory / "native" / "intent.json"))):
        raise ValueError("native completed-result binding differs")
    source = result["compilation"]["source"]
    pins = P["member_sha256"][str(seed)]
    if (source["seed"] != seed or source["checkpoint_sha256"] != pins["parent"]
            or source["basis_sha256"] != pins["basis"] or source["held_loaded"]
            or source["pickle_executed"] or not source["parent_head_from_original_storage"]):
        raise ValueError("native source admission differs")
    if set(result["artifacts"]) != REQUIRED_ARTIFACTS:
        raise ValueError("native bounded artifact set differs")
    for name, expected in result["artifacts"].items():
        if sha(read(directory / "native" / name)) != expected:
            raise ValueError("native artifact binding differs")
    expected_cost = {"train_score_contexts": 1, "target_ce_gradients": 1,
        "exact_two_sided_jvps": 16, "svd": 1, "symmetric_eigensolves": 1,
        "dev_score_contexts": 4, "held_score_contexts": 0, "optimizer_updates": 0, "encoder_forwards": 0}
    if result["compilation"]["cost"] != expected_cost:
        raise ValueError("native completed operation accounting differs")
    observed_stdout = json.loads(read(directory / "native.stdout"))
    if (not observed_stdout["completed"] or observed_stdout["result_sha256"] != sha(payload)
            or observed_stdout["candidate_sha256"] != sha(read(directory / "native" / "selected.f32"))):
        raise ValueError("observed process completion is not bound to its result")
    return result, sha(payload)


def run(args):
    started = time.monotonic()
    private_directory(args.output)
    private_directory(args.summary)
    binary = args.binary.resolve(strict=True)
    if not binary.is_file() or binary.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("bounded compiler executable required")
    binary_sha = sha(read(binary))
    source_head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    source_tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip()
    if source_head != os.environ["EXPECTED_HEAD_SHA"]:
        raise ValueError("actual checked-out driver source differs")
    qc = helper()
    import numpy as np
    if np.__version__ != P["expected_numpy"]:
        raise ValueError("fixed NumPy version differs")
    source_binding = {"commit": source_head, "tree": source_tree,
        "protocol_sha256": sha(read(PROTOCOL_PATH)), "native_binary_sha256": binary_sha,
        "driver_sha256": sha(read(__file__)),
        "common_sha256": sha(read(Path(__file__).with_name("common.py"))),
        "reference_driver_sha256": sha(read(Path(__file__).with_name("reference.py"))),
        "qualification_helper_sha256": P["qualification_helper_sha256"],
        "native_lock_sha256": sha(read(Path(P["native_crate"]) / "Cargo.lock")),
        "numpy": np.__version__, "run_id": os.environ.get("GITHUB_RUN_ID"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "started_unix_ns": time.time_ns(), "frozen_protocol": P}
    save(args.output / "EXECUTION_PROTOCOL.json", source_binding)
    save(args.summary / "EXECUTION_PROTOCOL.json", source_binding)
    state = {"native_attempted": [], "native_completed": [], "reference_attempted": [],
             "reference_completed": [], "held_attempted": [], "held_completed": []}
    prepared = False
    try:
        prepare(args.inputs)
        prepared = True
        save(args.summary / "INPUTS.json", json.loads(read(args.inputs / "INPUTS.json")))
        rows, native_hashes, native_result_hashes = {}, {}, {}
        for seed in P["seeds"]:
            directory = args.output / str(seed)
            private_directory(directory)
            input_dir = directory / "input"
            private_directory(input_dir)
            archive = args.inputs / P["archives"][str(seed)]["file"]
            verified(archive, P["archives"][str(seed)])
            admitted = qc.source(archive, seed, input_dir)
            save(directory / "NATIVE_CLAIM.json", {"seed": seed,
                "binary_sha256": binary_sha, "input_pins": P["member_sha256"][str(seed)],
                "planned_cost": {"gradients": 1, "exact_jvps": 16, "dev_contexts": 4,
                                 "train_contexts": 1, "optimizer_updates": 0},
                "retry": False, "interrupted_consumed_prefix": "UNKNOWN"})
            state["native_attempted"].append(seed)
            process = execute([str(binary), str(admitted["parent.pt"][0]),
                               str(admitted["basis.npz"][0]), str(directory / "native")],
                              directory, "native")
            row = {"seed": seed, "process": process}
            if process["completed"]:
                try:
                    result, result_sha = native_result(directory, seed, binary_sha)
                    compilation = result["compilation"]
                    selected_sha = sha(read(directory / "native" / "selected.f32"))
                    row.update(result_sha256=result_sha, selected_sha256=selected_sha,
                        source=compilation["source"], selection=compilation["selection"],
                        native_cost=compilation["cost"],
                        native_compute_seconds=compilation["cooperative_compute_seconds"],
                        complete=True)
                    native_hashes[str(seed)] = selected_sha
                    native_result_hashes[str(seed)] = result_sha
                    state["native_completed"].append(seed)
                except Exception as error:
                    row.update(complete=False, validation_error=str(error))
            else:
                row.update(complete=False, consumed_prefix="UNKNOWN",
                           stderr=read(directory / "native.stderr").decode(errors="replace")[-4000:])
            rows[str(seed)] = row
            save(args.summary / f"NATIVE_{seed}.json", row)
            print(json.dumps({"stage": "native", "seed": seed, "complete": row["complete"]}), flush=True)
        if len(state["native_completed"]) != 3:
            raise RuntimeError("native cohort incomplete; no reference or held execution")
        native_seal = {"protocol_sha256": sha(read(args.output / "EXECUTION_PROTOCOL.json")),
            "selected": native_hashes, "results": native_result_hashes,
            "held_decoded": False, "python_reference_computed": False}
        save(args.output / "NATIVE_SELECTION_SEAL.json", native_seal)
        save(args.summary / "NATIVE_SELECTION_SEAL.json", native_seal)
        references, ref_hashes, ref_results = {}, {}, {}
        worker = Path(__file__).with_name("reference.py")
        for seed in P["seeds"]:
            directory = args.output / str(seed)
            save(directory / "REFERENCE_CLAIM.json", {"seed": seed,
                "new_execution_of_frozen_v4_source": True, "old_raw_artifact_restored": False,
                "retry": False, "planned_cost": {"train_score_contexts": 3, "analytic_gradients": 2,
                    "exact_jvps": 16, "svd": 2, "eigh": 1, "dev_score_contexts": 10}})
            state["reference_attempted"].append(seed)
            process = execute([sys.executable, "-B", str(worker), "reference",
                "--inputs", str(args.inputs), "--work", str(args.output), "--seed", str(seed)],
                directory, "reference")
            row = {"seed": seed, "process": process}
            path = directory / "reference" / "RESULT.json"
            if path.is_file():
                result_bytes = read(path)
                result = json.loads(result_bytes)
                row["result"] = result
                if process["completed"] and result["numerical_pass"]:
                    ref_hashes[str(seed)] = result["reference_selected_sha256"]
                    ref_results[str(seed)] = sha(result_bytes)
                    state["reference_completed"].append(seed)
            if not process["completed"]:
                row["stderr"] = read(directory / "reference.stderr").decode(errors="replace")[-4000:]
            references[str(seed)] = row
            save(args.summary / f"REFERENCE_{seed}.json", row)
            print(json.dumps({"stage": "reference", "seed": seed,
                              "qualified": seed in state["reference_completed"]}), flush=True)
        if len(state["reference_completed"]) != 3:
            raise RuntimeError("reference cohort did not pass unchanged tolerances; no held execution")
        reference_seal = {"native_selection_seal_sha256": sha(read(args.output / "NATIVE_SELECTION_SEAL.json")),
                          "selected": ref_hashes, "results": ref_results, "held_decoded": False}
        save(args.output / "REFERENCE_SELECTION_SEAL.json", reference_seal)
        save(args.summary / "REFERENCE_SELECTION_SEAL.json", reference_seal)
        held = {}
        for seed in P["seeds"]:
            directory = args.output / str(seed)
            save(directory / "HELD_CLAIM.json", {"seed": seed, "maximum_head_contexts": 3,
                "fixed_native_sha256": native_hashes[str(seed)], "fixed_reference_sha256": ref_hashes[str(seed)],
                "seen_historical_held": True, "no_selection_from_held": True, "retry": False})
            state["held_attempted"].append(seed)
            process = execute([sys.executable, "-B", str(worker), "held",
                "--inputs", str(args.inputs), "--work", str(args.output), "--seed", str(seed)],
                directory, "held")
            row = {"seed": seed, "process": process}
            path = directory / "held" / "RESULT.json"
            if process["completed"] and path.is_file():
                row["result"] = json.loads(read(path))
                state["held_completed"].append(seed)
            else:
                row["stderr"] = read(directory / "held.stderr").decode(errors="replace")[-4000:]
            held[str(seed)] = row
            save(args.summary / f"HELD_{seed}.json", row)
        if len(state["held_completed"]) != 3:
            raise RuntimeError("held cohort incomplete; preserve every completed row")
        quality = {}
        for method in ("native", "recomputed_python", "historical_bp128"):
            records = [held[str(seed)]["result"]["rows"][method] for seed in P["seeds"]]
            quality[method] = {"joint_passes": sum(row["joint_pass"] for row in records),
                "mean": {group: {metric: float(np.mean([row["metrics"][group][metric] for row in records]))
                                for metric in ("nll", "top1")} for group in ("new", "old", "all")}}
        costs = {"native": {"analytic_gradients": 3, "exact_jvps": 48, "train_contexts": 3, "dev_contexts": 12, "svd": 3, "eigh": 3},
            "new_reference": {"analytic_gradients": 6, "exact_jvps": 48, "train_contexts": 9, "svd": 6, "eigh": 3,
                "dev_contexts": sum(references[str(seed)]["result"]["completed_cost"]["dev_score_contexts"] for seed in P["seeds"])},
            "held_head_contexts": sum(held[str(seed)]["result"]["held_head_score_contexts"] for seed in P["seeds"]),
            "new_optimizer_updates": 0, "encoder_forwards": 0}
        result = dict(schema="hepta.native-wsp.real-source-result.v1", all_qualification_passed=True,
            execution_protocol_sha256=sha(read(args.output / "EXECUTION_PROTOCOL.json")),
            native_selection_seal_sha256=sha(read(args.output / "NATIVE_SELECTION_SEAL.json")),
            reference_selection_seal_sha256=sha(read(args.output / "REFERENCE_SELECTION_SEAL.json")),
            state=state, quality=quality, costs=costs, historical_held_known=True,
            elapsed_wall_seconds=time.monotonic() - started, gradient_free=False,
            native_model_transaction_executed=False, full_model_write=False,
            full_encoder_or_HIP_qualification=False, new_blind_test=False, production_promotion=False,
            equal_quality_speedup_claim=False)
        save(args.summary / "RESULT.json", result)
        print(json.dumps(result, sort_keys=True), flush=True)
    except Exception as error:
        failure = {"schema": "hepta.native-wsp.real-source-failure.v1", "error": str(error),
            "state": state, "inputs_prepared": prepared, "elapsed_wall_seconds": time.monotonic() - started,
            "retry": False, "incomplete_invocation_exact_cost": "UNKNOWN; retain the charged bounds",
            "production_promotion": False}
        save(args.summary / "FAILURE.json", failure)
        save(args.output / "FAILURE.json", {**failure, "traceback": traceback.format_exc()})
        print(json.dumps(failure, sort_keys=True), flush=True)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("binary", "inputs", "output", "summary"):
        parser.add_argument("--" + name, type=Path, required=True)
    run(parser.parse_args())
