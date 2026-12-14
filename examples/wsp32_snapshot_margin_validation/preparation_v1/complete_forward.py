"""Exactly one original candidate predict per state plus one explicit H audit."""
from fractions import Fraction as F
import numpy as np
from common import sha
from gate_rows import EDITABLE, tie_pass


def validate(candidate, worlds, ActualPolicy, ctx, follow, protocol, progress, saved):
    policy = ActualPolicy(candidate)
    records, all_scores = [], []
    actual_gate = F(protocol["actual_margin_gate"])
    for wi, world in enumerate(worlds):
        decisions, world_scores, h_rows, gaps = [], [], [], []
        tie_failures = fixed_changes = h_changed_states = h_changed_words = 0
        h_max_error = 0.0
        for si, (state, mask, target, ids) in enumerate(zip(
                world["states"], world["masks"], world["target"], world["action_map"], strict=True)):
            progress.update(world_index=wi, state_index=si)
            progress["candidate_predict_calls_started"] += 1
            output = policy.predict(world["public"], state)
            progress["candidate_predict_calls_completed"] += 1
            scores = np.asarray(output["q"], dtype=np.float64)
            if scores.shape != (6,) or not np.isfinite(scores).all():
                raise ValueError("original candidate predict returned invalid scores")
            # predict returns mass and bank, not its inline hidden temporary.
            # This audit uses the same expression/layout as original prepare_world,
            # with no second represent call, trace hook, or modified predict source.
            mass, bank = np.asarray(output["mass"]), np.asarray(output["bank"])
            pub = ctx.ns["public_features"](world["public"], state)
            if mass.shape != (33,) or bank.shape != (9,) or np.asarray(pub).shape != (43,):
                raise ValueError("original representation schema differs")
            if not np.isfinite(np.r_[pub, mass, bank]).all():
                raise ValueError("original representation is nonfinite")
            progress["hidden_audit_calls_started"] += 1
            net = policy.network
            hidden = np.tanh(net["w1"] @ np.r_[pub, mass, bank] + net["b1"])
            h = np.r_[hidden, 1.]
            progress["hidden_audit_calls_completed"] += 1
            if h.shape != (49,) or not np.isfinite(h).all():
                raise ValueError("single-layer hidden audit returned invalid values")
            saved["coordinates"].append((wi, si))
            saved["scores"].append(scores.copy())
            saved["hidden_audit"].append(h.copy())
            changed = int(np.count_nonzero(h.view(np.uint64) != world["H"][si].view(np.uint64)))
            h_changed_words += changed;h_changed_states += changed > 0
            h_max_error = max(h_max_error, float(np.max(abs(h - world["H"][si]))))
            h_rows.append(h);world_scores.append(scores)
            decision = int(np.argmax(np.where(mask, scores, -np.inf)))
            decisions.append(decision)
            target = int(target)
            for other in ids:
                if other == target:
                    continue
                gap = F(float(scores[target])) - F(float(scores[other]))
                tie_failures += not tie_pass(target, other, gap)
                if target in EDITABLE or other in EDITABLE:
                    gaps.append(gap)
            for action in (0, 4, 5):
                fixed_changes += np.float64(scores[action]).view(np.uint64) != np.float64(
                    world["base_scores"][si, action]).view(np.uint64)
        decisions = np.asarray(decisions, dtype="<i8")
        matrix = np.asarray(world_scores, dtype="<f8")
        mismatch = np.flatnonzero(decisions != world["target"])
        local = [ids.index(int(a)) for ids, a in zip(world["action_map"], decisions, strict=True)]
        baseline = [ids.index(int(a)) for ids, a in zip(
            world["action_map"], world["baseline_actions"], strict=True)]
        values = {law: follow.value_report(point, world["raw"][law], local, baseline, world["action_map"])
                  for law, point in world["points"].items()}
        value_hash_matches = {law: value["exact_value_sha256"] ==
                              world["oldguard_values"][law]["exact_value_sha256"]
                              for law, value in values.items()}
        if len(mismatch) == 0 and not all(value_hash_matches.values()):
            raise ValueError("identical target actions changed exact finite-graph values")
        minimum = min(gaps) if gaps else None
        margin_pass = minimum is None or minimum >= actual_gate
        retention = all(v["all_state_negative_count"] == 0 for v in values.values())
        okay = (len(mismatch) == 0 and tie_failures == 0 and fixed_changes == 0 and
                h_changed_states == 0 and margin_pass and retention and all(value_hash_matches.values()))
        records.append(dict(world_id=world["public"]["id"], states=len(decisions),
            actual_action_sha256=sha(decisions.tobytes()), target_action_sha256=sha(world["target"].tobytes()),
            actual_score_sha256=sha(matrix.tobytes()), hidden_audit_sha256=sha(np.asarray(h_rows, dtype="<f8").tobytes()),
            target_action_mismatches=len(mismatch), mismatch_examples=mismatch[:20].tolist(),
            original_tie_rule_failures=int(tie_failures), fixed_terminal_word_changes=int(fixed_changes),
            actual_editable_margin_exact=None if minimum is None else str(minimum),
            actual_margin_gate_exact=str(actual_gate), actual_margin_gate_pass=margin_pass,
            hidden_audit_changed_states=h_changed_states, hidden_audit_changed_words=h_changed_words,
            hidden_audit_maximum_absolute_difference=h_max_error,
            hidden_audit_recomputes_layer_from_returned_mass_bank=True,
            internal_hidden_temporary_captured=False, evaluations=values,
            exact_target_value_hash_matches=value_hash_matches,
            exact_two_law_all_state_retention=retention, all_execution_gates_pass=bool(okay)))
        all_scores.append(matrix)
    report = dict(full_original_numpy_predict=True, states=sum(x["states"] for x in records),
                  all_execution_gates_pass=all(x["all_execution_gates_pass"] for x in records), worlds=records,
                  candidate_predict_calls=progress["candidate_predict_calls_completed"],
                  additional_single_layer_hidden_audits=progress["hidden_audit_calls_completed"],
                  additional_represent_calls=0, no_monkeypatch_or_trace_hook=True,
                  exact_values_scope="Fraction Bellman on frozen normalized finite point-law graph",
                  original_float_dp_reported_separately=True,
                  hidden_audit_error_is_finite_observation_not_platform_bound=True)
    return report, all_scores


def actual_affine_discrepancy(specs, scores):
    differences = []
    for spec in specs:
        meta = spec["meta"];row = scores[meta["world"]][meta["state"]]
        machine_gap = F(float(row[meta["target"]])) - F(float(row[meta["competitor"]]))
        differences.append(abs(machine_gap - spec["gap"]))
    return dict(comparisons=len(differences), maximum_absolute_difference_exact=str(max(differences, default=F(0))),
                used_to_relax_any_gate=False, scope="these fixed comparisons only, not a general floating error bound")
