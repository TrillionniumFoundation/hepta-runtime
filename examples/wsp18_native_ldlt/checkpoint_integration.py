"""Fixed fit53 checkpoint integration of the HIA solve, without efficacy claims.

Only aggregate identities and errors enter the public report. The actual input
packet and candidate models are written exclusively outside this repository.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import importlib.util
import json
import os
from pathlib import Path
import platform
import time

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
import numpy as np

from qualify import HERE, Solver, packet, sha

AUDIT_PROGRAM_SHA256 = "a6f4fb24c706c989ae716a95a619b032b7bb3f08840dd41cea48492fe0012821"
AUDIT_PROTOCOL_SHA256 = "1e334647cc75cd88e9d59fe760c140dd006b4087149ffd16c0468b14df23469f"
RIDGE = 0.001
BACKWARD_LIMIT = 2e-13
FORWARD_LIMIT = 2e-11


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def uint_equal(a, b):
    a, b = np.asarray(a, dtype=np.float64), np.asarray(b, dtype=np.float64)
    return a.shape == b.shape and np.array_equal(a.view(np.uint64), b.view(np.uint64))


def candidate(base_model, base_head, update, ctx):
    head = base_head.copy()
    head[0] += update
    artifact = copy.deepcopy(base_model)
    artifact["network"]["w2"][0] = head[0, :-1].tolist()
    artifact["network"]["b2"][0] = float(head[0, -1])
    encoded = canonical(artifact)
    loaded = json.loads(encoded)
    if not uint_equal(ctx.head(loaded), head):
        raise AssertionError("candidate serialization changed binary64 head words")
    frozen = copy.deepcopy(loaded)
    frozen["network"]["w2"][0] = base_model["network"]["w2"][0]
    frozen["network"]["b2"][0] = base_model["network"]["b2"][0]
    if frozen != base_model or not uint_equal(head[1:], base_head[1:]):
        raise AssertionError("candidate exceeded the declared output-row support")
    return head, loaded, encoded


def backward_error(matrix, x, d):
    residual = matrix @ x - d
    denominator = np.linalg.norm(matrix, np.inf) * np.linalg.norm(x, np.inf) + np.linalg.norm(d, np.inf)
    return float(np.linalg.norm(residual, np.inf) / denominator)


def run(args):
    started, cpu = time.perf_counter(), time.process_time()
    audit_root = args.audit_root.resolve()
    audit_program = audit_root / "fresh_law_audit" / "run_audit.py"
    audit_protocol = audit_program.with_name("PROTOCOL_FROZEN.json")
    if sha(audit_program.read_bytes()) != AUDIT_PROGRAM_SHA256:
        raise ValueError("frozen checkpoint audit program changed")
    if sha(audit_protocol.read_bytes()) != AUDIT_PROTOCOL_SHA256:
        raise ValueError("frozen checkpoint audit protocol changed")
    private = args.private_out.resolve()
    repository = HERE.parents[1]
    if private.is_relative_to(repository):
        raise ValueError("private model output must be outside the git repository")
    if private.exists():
        raise ValueError("private output must be a fresh directory")
    spec = importlib.util.spec_from_file_location("wsp18_bound_fit53_audit", audit_program)
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    protocol = json.loads(audit_protocol.read_bytes())
    models = audit.load_bound_inputs(protocol)
    ctx = audit.p.load_context(audit.SOURCE / "vendor" / "frozen_joint")
    original_path = audit.SOURCE / "inputs" / "fit_53_A.json.gz"
    original_gzip = original_path.read_bytes()
    original_bytes = gzip.decompress(original_gzip)
    original_sha = sha(original_bytes)
    original_model_sha = sha(canonical(models["A"]))
    train_path = audit.SOURCE / "inputs" / "fit_53_TRAIN_PUBLICS.json.gz"
    train_bytes = train_path.read_bytes()
    if sha(train_bytes) != protocol["training"]["input_gzip_sha256"]:
        raise ValueError("original training public schedules changed")
    original_train = audit.read_gzip(train_path)
    public = original_train[0]
    base_model = models["A"]
    base_head = ctx.head(base_model)
    if base_head.shape != (4, 49):
        raise ValueError("unexpected fit53 affine head shape")
    base_policy = ctx.NumpyPolicy(base_model)
    world = audit.TrainWorld(ctx, public, base_policy, base_head, 1, protocol)
    selected = np.flatnonzero(world.masks[:, 1])[:7]
    if len(selected) != 7:
        raise ValueError("the fixed first training world has fewer than seven legal wait states")
    h = world.H[selected].copy()
    # Use the source audit's explicit-sum arithmetic, checked independently
    # against matmul. No label, held-out selection, or alternate state is used.
    d = world.targets[selected, 0] - ctx.checked_mm(h, base_head[0])
    gram = ctx.checked_mm(h, h.T)
    wire = packet(gram, d, RIDGE)
    solver = Solver(args.target.resolve())
    dual_hia, dual_bytes = solver.solve(wire)
    matrix = gram + RIDGE * np.eye(7)
    dual_numpy = np.linalg.solve(matrix, d)
    condition = float(np.linalg.cond(matrix))
    dual_relative_error = float(np.linalg.norm(dual_hia - dual_numpy, np.inf)
                                / max(np.linalg.norm(dual_numpy, np.inf), np.finfo(float).tiny))
    dual_limit = max(FORWARD_LIMIT, condition * np.finfo(float).eps * 64)
    native_backward = backward_error(matrix, dual_hia, d)
    numpy_backward = backward_error(matrix, dual_numpy, d)
    if max(native_backward, numpy_backward) > BACKWARD_LIMIT or dual_relative_error > dual_limit:
        raise ArithmeticError("fixed checkpoint dual solve failed independent numeric gates")
    # The following 49-coordinate reconstruction and parameter addition are
    # explicitly host operations. The HIA image only produced seven duals.
    delta_hia = ctx.checked_mm(h.T, dual_hia)
    delta_numpy = ctx.checked_mm(h.T, dual_numpy)
    head_hia, model_hia, encoded_hia = candidate(base_model, base_head, delta_hia, ctx)
    head_numpy, model_numpy, encoded_numpy = candidate(base_model, base_head, delta_numpy, ctx)
    policy_hia, policy_numpy = ctx.NumpyPolicy(model_hia), ctx.NumpyPolicy(model_numpy)
    max_forward_error, max_feature_error, max_unchanged_channel_error = 0., 0., 0.
    actions_hia, actions_numpy, actions_base = [], [], []
    selected_forward_error, candidate_hia_actions_changed = 0., 0
    selected_set = set(int(x) for x in selected)
    for index, state in enumerate(world.states):
        actual_hia = policy_hia.predict(public, state)
        actual_numpy = policy_numpy.predict(public, state)
        actual_base = base_policy.predict(public, state)
        q_hia, q_numpy, q_base = (np.asarray(x["q"]) for x in (actual_hia, actual_numpy, actual_base))
        cached_hia, _ = ctx.predicted(head_hia, world.H[index])
        cached_numpy, _ = ctx.predicted(head_numpy, world.H[index])
        err = float(np.max(abs(q_hia - q_numpy)))
        max_forward_error = max(max_forward_error, err)
        max_feature_error = max(max_feature_error, float(np.max(abs(q_hia - cached_hia))),
                                float(np.max(abs(q_numpy - cached_numpy))))
        max_unchanged_channel_error = max(max_unchanged_channel_error,
            float(np.max(abs(q_hia[[0, 2, 3, 4, 5]] - q_base[[0, 2, 3, 4, 5]]))))
        if index in selected_set:
            selected_forward_error = max(selected_forward_error, err)
        legal = world.masks[index]
        ah = int(np.where(legal, q_hia, -np.inf).argmax())
        an = int(np.where(legal, q_numpy, -np.inf).argmax())
        ab = int(np.where(legal, q_base, -np.inf).argmax())
        actions_hia.append(ah)
        actions_numpy.append(an)
        actions_base.append(ab)
        candidate_hia_actions_changed += ah != ab
    action_disagreements = sum(a != b for a, b in zip(actions_hia, actions_numpy))
    if max(max_forward_error, max_feature_error) > FORWARD_LIMIT:
        raise ArithmeticError("reloaded model forward gate failed")
    if action_disagreements or max_unchanged_channel_error != 0:
        raise ArithmeticError("fixed support/action equivalence gate failed")
    if sha(original_path.read_bytes()) != sha(original_gzip) or sha(canonical(base_model)) != original_model_sha:
        raise AssertionError("original checkpoint changed")
    # A deliberately rejected scratch copy verifies byte restoration only. It
    # neither calls Runtime adoption APIs nor represents production rollback.
    private.mkdir(parents=True, exist_ok=False)
    (private / "input.bin").write_bytes(wire)
    (private / "hia_solution.bin").write_bytes(dual_bytes)
    (private / "candidate_hia.json").write_bytes(encoded_hia)
    (private / "candidate_numpy.json").write_bytes(encoded_numpy)
    store = private / "isolated_candidate_store.json"
    store.write_bytes(original_bytes)
    store.write_bytes(encoded_hia)
    staged_sha = sha(store.read_bytes())
    if staged_sha != sha(encoded_hia):
        raise AssertionError("scratch candidate staging changed bytes")
    deliberate_test_gate = False
    if not deliberate_test_gate:
        store.write_bytes(original_bytes)
    restored = store.read_bytes()
    if restored != original_bytes or sha(restored) != original_sha:
        raise AssertionError("scratch store did not restore original parent bytes")
    # Read from the source file once more after the restoration drill.
    if original_path.read_bytes() != original_gzip:
        raise AssertionError("source checkpoint changed after scratch restoration")
    return dict(
        schema="wsp18-actual-fit53-functional-integration-v1", status="pass",
        scope="Actual trained finite synthetic HCSN fit53 A checkpoint; functional numerical integration only."
              " Not the live pocket4 HeptaTrader model, not r17's ModernBERT activation packet,"
              " not an efficacy experiment or an NDU optimality claim.",
        identities=dict(audit_program_sha256=AUDIT_PROGRAM_SHA256,
            audit_protocol_sha256=AUDIT_PROTOCOL_SHA256, checkpoint_gzip_sha256=sha(original_gzip),
            checkpoint_decompressed_sha256=original_sha, checkpoint_canonical_sha256=original_model_sha,
            checkpoint_decompressed_bytes=len(original_bytes), train_gzip_sha256=sha(train_bytes),
            public_sha256=sha(canonical(public)), state_order_sha256=world.report["state_order_sha256"],
            packet_sha256=sha(wire), packet_bytes=len(wire), h_sha256=sha(h.tobytes()),
            gram_sha256=sha(gram.tobytes()), residual_sha256=sha(d.tobytes()),
            hia_image_sha256=solver.record["build"]["artifact_sha256"],
            script_sha256=sha(Path(__file__).read_bytes()),
            hia_candidate_sha256=sha(encoded_hia), numpy_candidate_sha256=sha(encoded_numpy)),
        fixed_selection=dict(public_index=0, public_id=public["id"],
            state_rule="First seven wait/action-1 legal states in unchanged original full-state enumeration order",
            enumeration_indices=selected.tolist(), evaluated_states=len(world.states), h_shape=list(h.shape),
            residual="anchoredTarget[:,0] - H @ theta_A[0]", gram="H @ H.T", ridge=RIDGE,
            candidate_search=False, held_out_input=False, alternate_trials=0),
        native_boundary=dict(hia="All 7x7 LDLT factorization/substitution and software binary64 arithmetic",
            host="Checkpoint loading, representation, anchored targets, Gram/residual construction,"
                 " H.T @ dual reconstruction, row edit, JSON serialization, model forward and scratch restoration",
            ffi="Python ctypes; compiled image hash checked; input bytes preserved",
            language="HIA integer-only software binary64, not primitive F64"),
        numeric=dict(condition_number_2=condition, hia_normalized_backward_error=native_backward,
            numpy_normalized_backward_error=numpy_backward, backward_error_limit=BACKWARD_LIMIT,
            dual_relative_inf_error=dual_relative_error, dual_relative_limit=dual_limit,
            delta_max_abs_difference=float(np.max(abs(delta_hia - delta_numpy))),
            head_max_abs_difference=float(np.max(abs(head_hia - head_numpy))),
            all_states_forward_max_abs_difference=max_forward_error,
            selected_states_forward_max_abs_difference=selected_forward_error,
            reloaded_forward_vs_cached_feature_max_abs_difference=max_feature_error,
            forward_abs_limit=FORWARD_LIMIT, unchanged_channels_max_abs_difference=max_unchanged_channel_error),
        parameter_scope=dict(authorized_affine_row=0, authorized_words=49,
            actually_changed_words=int(np.count_nonzero(head_hia[0].view(np.uint64) != base_head[0].view(np.uint64))),
            other_rows_bitwise_unchanged=True, all_other_artifact_fields_unchanged=True,
            serialized_reload_preserves_head_binary64_bits=True, source_checkpoint_unchanged=True),
        actions=dict(hia_numpy_disagreements=action_disagreements,
            hia_vs_original_changed_count=candidate_hia_actions_changed,
            hia_sha256=sha(canonical(actions_hia)), numpy_sha256=sha(canonical(actions_numpy)),
            original_sha256=sha(canonical(actions_base)),
            interpretation="Action differences from A are recorded without utility or improvement interpretation."),
        local_restoration_drill=dict(scope="Explicitly rejected host-side scratch artifact only; no production adoption",
            rejection="deliberate_test_gate_false", candidate_sha256=staged_sha,
            restored_sha256=sha(restored), exact_parent_bytes_restored=True,
            runtime_api_exercised=False, crash_consistency_tested=False, production_rollback_claim=False),
        environment=dict(python=platform.python_version(), numpy=np.__version__, machine=platform.machine()),
        wall_seconds=time.perf_counter() - started, cpu_seconds=time.process_time() - cpu,
        claims=dict(model_improvement=False, trading_performance=False, gradient_training_comparison=False,
            live_pocket4_checkpoint=False, private_r17_packet=False, production_adoption=False,
            global_ndu_optimality=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-root", required=True, type=Path)
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--private-out", required=True, type=Path)
    parser.add_argument("--report", type=Path, default=HERE / "evidence" / "checkpoint_integration.json")
    args = parser.parse_args()
    result = run(args)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n")
    print(json.dumps(dict(status=result["status"], states=result["fixed_selection"]["evaluated_states"],
        forward_error=result["numeric"]["all_states_forward_max_abs_difference"],
        action_disagreements=result["actions"]["hia_numpy_disagreements"],
        original_unchanged=result["parameter_scope"]["source_checkpoint_unchanged"]), sort_keys=True))


if __name__ == "__main__":
    main()
