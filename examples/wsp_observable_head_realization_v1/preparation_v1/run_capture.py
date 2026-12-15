"""One future local A replay and hidden tap. No solver or parameter edits.

Prepared only. Run requires the separately approved frozen request and exact seal.
"""
import argparse
import hashlib
import importlib.metadata
import math
import os
from pathlib import Path
import platform
import resource
import shutil
import signal
import sys
import time

from capture_io import need, canonical, sha, record, parse, read_exact, file_pin
from capture_io import source_seal, load_pinned_inputs, Output
from actor_tap import make_actor, TAP_KEY
from audit_view import public_view, state_view

WORLDS = tuple(f"{s}_{i:02d}" for s in ("iid", "ood") for i in range(16))
TOTAL = 15066

def fresh_counts():
    return {k: 0 for k in (
        "whole_ZIP_hashes_started", "whole_ZIP_hashes_completed", "whole_ZIP_bytes_hashed",
        "selected_byte_reads_started", "selected_byte_reads_completed",
        "selected_private_decompressions", "selected_payload_bytes",
        "checkpoint_gzip_decodes_started", "checkpoint_gzip_decodes_completed",
        "worlds_started", "worlds_completed", "original_INPUTS_JSON_decodes",
        "original_raw_graph_objects_JSON_decoded", "original_FORWARD_JSON_decodes",
        "original_world_summary_JSON_decodes", "actor_constructors_started",
        "actor_constructors_returned", "complete_A_predict_calls_started",
        "complete_A_predict_calls_returned", "actual_word_gated_rows",
        "consumed_view_rows", "target_class_members", "hidden_rows_copied",
        "hidden_words_written", "changed_target_label_rows",
        "separate_hidden_forward_calls", "separate_represent_calls",
        "new_graph_calls", "new_value_DP_calls", "new_occupancy_calls",
        "LP_QP_calls", "gradient_updates", "model_candidates_created",
        "parameter_words_written", "native_calls", "new_schedule_or_seed_calls",
        "truth_transition_NPZ_reads", "unselected_private_member_decompressions",
    )}

def first_legal(q, mask):
    winner = None
    for a in range(6):
        if mask[a] and (winner is None or q[a] > q[winner]):
            winner = a
    need(winner is not None, "nonempty legal mask")
    return winner

def set_limits(plan):
    limits = plan["limits"]
    for key in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS",
                "NUMEXPR_NUM_THREADS", "VECLIB_MAXIMUM_THREADS"):
        os.environ[key] = "1"
    available = sorted(os.sched_getaffinity(0))
    need(bool(available), "one available CPU")
    os.sched_setaffinity(0, {available[0]})
    resource.setrlimit(resource.RLIMIT_AS, (limits["address_space_bytes"],) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (limits["CPU_seconds"],) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (limits["single_file_bytes"],) * 2)
    def timeout(_signum, _frame):
        raise TimeoutError("fixed capture wall budget")
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(limits["inner_wall_seconds"])
    return available[0]

def profile_before_numpy(expected):
    need(file_pin(Path(sys.executable).resolve()) ==
         {"bytes": expected["python_bytes"], "sha256": expected["python_sha256"]},
         "frozen local Python ELF")
    need(sys.version == expected["python"] and platform.machine() == "x86_64"
         and sys.byteorder == "little", "frozen local interpreter/architecture")
    libc = list(platform.libc_ver())
    need(libc == ["glibc", "2.41"], "declared new local libc profile")
    for p in expected["packages"]:
        need(importlib.metadata.version(p["name"]) == p["version"], "package version metadata")
        for f in p["bound_native_files"]:
            need(file_pin(f["path"]) == {"bytes": f["bytes"], "sha256": f["sha256"]},
                 "bound native library identity")
    return {"python": sys.version, "python_executable": sys.executable,
            "libc": libc, "machine": platform.machine(),
            "same_ROG_profile_claim": False, "original_ROG_libc_reported": ["glibc", "2.43"],
            "NumPy_and_BLAS_equal_file_identity_is_not_output_identity": True}

def capture_world(np, Actor, parent, world, payload, witness, counts, out, check):
    counts["worlds_started"] += 1
    counts["original_INPUTS_JSON_decodes"] += 1
    inputs = parse(payload["private/" + world + "/INPUTS.json"])
    # The pinned JSON decoder necessarily parses raw graphs. We never inspect/evaluate them.
    counts["original_raw_graph_objects_JSON_decoded"] += 2
    need(set(inputs) == {"schema", "public", "states", "masks", "raw", "state_keys"}
         and inputs["schema"] == "additional-frozen-fit53-new-graph-v1",
         "original retained INPUTS schema")
    del inputs["raw"]
    counts["original_FORWARD_JSON_decodes"] += 1
    saved = parse(payload["private/" + world + "/FORWARD.json"])
    counts["original_world_summary_JSON_decodes"] += 1
    summary = parse(payload["worlds/" + world + ".json"])
    public, states, masks, keys = (inputs[k] for k in ("public", "states", "masks", "state_keys"))
    n = len(states)
    need(0 < n <= 2000 and len(masks) == len(keys) == n and summary["states"] == n,
         "original world extent")
    need(public["id"] == summary["world_id"] and
         sha(canonical(public).encode()) == summary["public_sha256"] and
         sha(canonical(keys).encode()) == summary["state_order_sha256"], "public and state order identity")
    need(all(type(m) is list and len(m) == 6 and all(type(v) is bool for v in m) for m in masks),
         "typed six-action masks")
    mask_array = np.asarray(masks, dtype=bool)
    need(sha(mask_array.astype(np.uint8).tobytes()) == summary["mask_sha256"], "original mask words")
    need(saved["complete_original_predict_calls"] == 4 * n
         and saved["separate_hidden_audit_calls"] == 0
         and saved["internal_hidden_activation_capture_claim"] is False
         and saved["first_legal_index_tie"] is True, "original forward provenance")
    q_old = np.asarray(saved["scores"]["A"], dtype="<f8")
    a_old_list = saved["actions"]["A"]
    need(len(a_old_list) == n and all(type(a) is int and 0 <= a < 6 for a in a_old_list),
         "old typed actions")
    a_old = np.asarray(a_old_list, dtype="<i8")
    p_old = np.asarray(saved["returned_belief"]["A"], dtype="<f8")
    z_old = np.asarray(saved["returned_logit"]["A"], dtype="<f8")
    need(q_old.shape == (n, 6) and p_old.shape == z_old.shape == (n,)
         and np.isfinite(q_old).all() and np.isfinite(p_old).all()
         and np.isfinite(z_old).all(), "old finite complete readout extent")
    need(sha(q_old.tobytes()) == summary["full_forward"]["scores_sha256"]["A"]
         and sha(a_old.tobytes()) == summary["full_forward"]["actions_sha256"]["A"],
         "saved baseline words linked to original public summary")
    check()
    counts["actor_constructors_started"] += 1
    actor = Actor(parent)
    counts["actor_constructors_returned"] += 1
    need(actor.network["w2"].shape == (4, 48) and actor.network["b2"].shape == (4,)
         and actor.network["w1"].shape == (48, 85) and actor.network["b1"].shape == (48,),
         "original fixed physical architecture")
    need(all(v.dtype == np.dtype("float64") and np.isfinite(v).all()
             for v in actor.network.values()), "original finite F64 network")
    hidden = np.empty((n, 49), dtype="<f8")
    labels = np.array(a_old, dtype="<i8", copy=True)
    representation = hashlib.sha256()
    scores_hash = hashlib.sha256()
    actions_hash = hashlib.sha256()
    pkey = public_view(public)
    world_members = []
    predict_wall = predict_cpu = 0.0
    for i, (state, mask, key) in enumerate(zip(states, masks, keys, strict=True)):
        if i % 32 == 0:
            check()
        need(type(key) is str and canonical(state) == key, "canonical original state key")
        view, legal, tick = state_view(public, state, pkey)
        counts["consumed_view_rows"] += 1
        need(tuple(mask) == legal and first_legal(q_old[i], mask) == int(a_old[i]),
             "original legal mask and first-index action")
        is_target = view == witness["consumed_view_canonical_json"].encode()
        if is_target:
            need(sha(view) == witness["consumed_view_sha256"] and tick == 5,
                 "fixed witness observable key")
            identity = {"world": world, "state_index": i, "state_key_sha256": sha(key.encode()),
                        "baseline_action": int(a_old[i]), "selected_action": 1}
            expected = witness["members"][0]
            need(all(identity[k] == expected[k] for k in identity), "exact fixed witness member")
            need(mask[1] and int(a_old[i]) == 3, "fixed REPAIR-to-WAIT switch")
            counts["target_class_members"] += 1
            need(counts["target_class_members"] <= 1, "no new target-class members")
            counts["changed_target_label_rows"] += 1
            labels[i] = 1
            world_members.append(identity)
        counts["complete_A_predict_calls_started"] += 1
        need(counts["complete_A_predict_calls_started"] <= TOTAL, "one original A call per state")
        w0, c0 = time.perf_counter(), time.process_time()
        result = actor.predict(public, state)
        predict_wall += time.perf_counter() - w0
        predict_cpu += time.process_time() - c0
        counts["complete_A_predict_calls_returned"] += 1
        q = np.asarray(result["q"], dtype="<f8")
        pz = np.asarray([result["belief"], result["logit"]], dtype="<f8")
        mass = np.asarray(result["mass"], dtype="<f8")
        bank = np.asarray(result["bank"], dtype="<f8")
        h = result[TAP_KEY]
        need(type(h) is np.ndarray and h.shape == (48,) and h.dtype == np.dtype("float64")
             and np.isfinite(h).all() and np.all(np.abs(h) <= 1), "actual tanh hidden vector")
        need(q.shape == (6,) and q.tobytes() == q_old[i].tobytes(), "retained A all-six score words")
        need(pz.tobytes() == np.asarray([p_old[i], z_old[i]], dtype="<f8").tobytes(),
             "retained A returned Belief/logit words")
        need(mass.shape == (int(parent["n_grid"]) + 2,) and bank.shape == (9,)
             and np.isfinite(mass).all() and np.isfinite(bank).all(), "returned mass-bank extent")
        action = first_legal(q, mask)
        need(action == int(a_old[i]), "retained A actual action")
        representation.update(mass.tobytes())
        representation.update(bank.tobytes())
        scores_hash.update(q.tobytes())
        actions_hash.update(np.asarray([action], dtype="<i8").tobytes())
        hidden[i, :48] = h
        hidden[i, 48] = 1.0
        counts["hidden_rows_copied"] += 1
        counts["actual_word_gated_rows"] += 1
    need(representation.hexdigest() == saved["returned_representation_sha256"]["A"],
         "retained A ordered full-world mass-bank word hash")
    need(scores_hash.hexdigest() == summary["full_forward"]["scores_sha256"]["A"]
         and actions_hash.hexdigest() == summary["full_forward"]["actions_sha256"]["A"],
         "complete replay output hashes")
    hpin = out.write("private/" + world + ".H49.f64", hidden.tobytes())
    label_pin = out.write("private/" + world + ".target.i64", labels.tobytes())
    counts["hidden_words_written"] += n * 49
    counts["worlds_completed"] += 1
    return {"world": world, "states": n, "H_shape": [n, 49], "H_dtype": "<f8",
            "H": hpin, "target": label_pin,
            "state_order_sha256": summary["state_order_sha256"],
            "scores_sha256": scores_hash.hexdigest(), "actions_sha256": actions_hash.hexdigest(),
            "returned_mass_bank_sha256": representation.hexdigest(),
            "retained_original_A_all_word_gates_passed": True,
            "target_class_members": len(world_members),
            "predict_wall_seconds": predict_wall, "predict_CPU_seconds": predict_cpu}

def main():
    args = argparse.ArgumentParser()
    args.add_argument("--source-seal-sha256", required=True)
    args.add_argument("--request-id", required=True)
    opts = args.parse_args()
    here = Path(__file__).resolve().parent
    started_wall, started_cpu = time.perf_counter(), time.process_time()
    counts, reports = fresh_counts(), []
    out = None
    status, error, profile, tap_report = "NOT_STARTED", None, None, None
    plan = parse((here / "CAPTURE_PLAN.json").read_bytes())
    need(opts.request_id == plan["request_id"], "one frozen capture request")
    seal_report = source_seal(here, opts.source_seal_sha256)
    try:
        cpu = set_limits(plan)
        deadline = started_wall + plan["limits"]["inner_wall_seconds"]
        def check():
            need(time.perf_counter() < deadline, "fixed capture deadline")
        output_path = Path(plan["paths"]["output"])
        need(output_path.parent.is_dir(), "prepared output parent")
        need(shutil.disk_usage(output_path.parent).free >= 256 * 1024 * 1024,
             "256MiB free-space admission")
        out = Output(output_path)
        out.save("STARTED.json", {"request_id": opts.request_id, "source_seal": seal_report,
                 "single_attempt": True, "counts": dict(counts), "CPU_affinity": [cpu]})
        dependencies = parse((here / "DEPENDENCY_IDENTITY.json").read_bytes())
        profile = profile_before_numpy(dependencies)
        pins = parse((here / "INPUT_PINS.json").read_bytes())
        payload, parent, witness = load_pinned_inputs(plan, pins, counts, check)
        need(witness["action"] == 1 and witness["fixed_tick"] == 5 and
             len(witness["members"]) == 1 and witness["class_ordinal"] == 245,
             "one fixed target witness, no reselection")
        need(witness["owner"]["original_A_canonical_sha256"] == pins["parent_canonical"]["sha256"]
             and witness["owner"]["original_manifest"] == pins["original_manifest"],
             "witness owner links")
        need(sha(witness["consumed_view_canonical_json"].encode()) ==
             witness["consumed_view_sha256"], "witness exact observable bytes")
        need(parent["family"] != "gru" and "tables" in parent["core"], "fixed renewal artifact")
        # Numeric library loading is counted separately from original Actor predictions.
        import numpy as np
        need(np.__version__ == "2.3.5", "frozen NumPy version")
        Actor, tap_report = make_actor(np, plan["paths"]["vendor_source_root"])
        out.save("ADMISSION.json", {"source_seal": seal_report, "profile": profile,
                 "tap": tap_report, "selected_input_bytes_all_verified": True,
                 "counts": dict(counts), "candidate_calls": 0, "solver_calls": 0})
        status = "BASELINE_CAPTURE_RUNNING"
        for world in WORLDS:
            check()
            reports.append(capture_world(np, Actor, parent, world, payload, witness,
                                         counts, out, check))
        need(counts["worlds_completed"] == 32 and counts["actual_word_gated_rows"] == TOTAL
             and counts["hidden_rows_copied"] == TOTAL
             and counts["complete_A_predict_calls_started"] ==
                 counts["complete_A_predict_calls_returned"] == TOTAL
             and counts["target_class_members"] == counts["changed_target_label_rows"] == 1,
             "complete single-pass gate and one fixed target")
        need(counts["hidden_words_written"] == TOTAL * 49, "complete hidden extent")
        need(record(canonical(parent).encode()) == pins["parent_canonical"],
             "original A object unchanged after all forwards")
        status = "BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE"
    except BaseException as exc:
        status = "REJECTED_OR_UNRESOLVED_NO_CANDIDATE"
        error = {"type": type(exc).__name__, "message": str(exc)[:1000]}
    finally:
        signal.alarm(0)
        result = {"schema": "observable-fixed-witness-hidden-capture-v1", "status": status,
                  "request_id": opts.request_id, "source_seal": seal_report, "counts": counts,
                  "worlds": reports, "profile": profile, "tap": tap_report, "error": error,
                  "eligible_for_later_frozen_Q147_attempt":
                      status == "BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE",
                  "parameters_modified": False, "candidate_generated": False,
                  "same_old_internal_H_claim": False, "same_ROG_profile_claim": False,
                  "wall_seconds": time.perf_counter() - started_wall,
                  "CPU_seconds": time.process_time() - started_cpu}
        if out is not None:
            out.save("RESULTS.json", result)
            out.save("OUTPUT_MANIFEST.json", {"files": dict(out.files),
                     "private_hidden_and_targets": True, "delete_partial_failure_outputs": False})
        else:
            print(canonical(result))
    return 0 if status == "BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE" else 1

if __name__ == "__main__":
    raise SystemExit(main())
