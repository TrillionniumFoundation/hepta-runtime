"""One retained-artifact diagnosis; no model, solver, DP, occupancy recurrence or edit."""
from fractions import Fraction as F
import math, struct

LAWS = ("learned", "independent")
WORLD = "iid_09"
WORDS = ("bf83adbf316f892d", "bf8480383956717e")
ACTIONS = ("STOP", "WAIT", "READ", "REPAIR", "SUBMIT_0", "SUBMIT_1")

def need(ok, message):
    if not ok:
        raise ValueError(message)

def rat(s):
    need(type(s) is str and 0 < len(s) <= 65536, "bounded exact rational")
    q = F(s)
    need(str(q) == s, "canonical exact rational")
    return q

def word(x):
    need(type(x) in (int, float) and math.isfinite(x), "finite recorded binary64")
    y = float(x)
    need(type(x) is not int or int(y) == x, "lossless integer to binary64")
    return struct.pack(">d", y).hex()

def dyadic(x):
    word(x)
    return F(float(x))

def word_value(h):
    need(type(h) is str and len(h) == 16 and h == h.lower(), "canonical word")
    v = struct.unpack(">d", bytes.fromhex(h))[0]
    need(math.isfinite(v), "finite word")
    return F(v)

def first(ss, mask):
    need(len(ss) == len(mask) == 6 and all(type(m) is bool for m in mask)
         and any(mask), "complete legal mask")
    best = None
    for a in range(6):
        if mask[a] and (best is None or ss[a] > ss[best]):
            best = a
    return best

def chart(ss, mask):
    k = first(ss, mask)
    return {"first_index_winner": k, "winner_name": ACTIONS[k],
            "legal_margins_from_winner_exact":
                {str(j): str(ss[k] - ss[j]) for j in range(6) if mask[j] and j != k},
            "legal_tied_max_actions": [j for j in range(6) if mask[j] and ss[j] == ss[k]]}

def check_dag(x, prepared, counts, check):
    n = len(x["states"])
    for law in LAWS:
        raw = x["raw"][law]
        packed = prepared["laws"][law]
        need(set(raw) == {"posterior", "terminal_rewards", "edges", "probability_sum_error_max"},
             "original four-key raw law")
        need(len(raw["posterior"]) == len(raw["terminal_rewards"]) == len(raw["edges"]) == n,
             "complete original law axes")
        need(packed["n"] == n and packed["masks"] == x["masks"], "original packed law mask")
        need(len(packed["rewards"]) == len(packed["edges"]) == n, "packed complete extent")
        need(dyadic(raw["probability_sum_error_max"]) >= 0, "stored sum-error metadata")
        for i, state in enumerate(x["states"]):
            if i % 32 == 0:
                check()
            need(type(state["tick"]) is int and 0 <= state["tick"] <= 6, "fixed clock domain")
            need(len(raw["edges"][i]) == 3 and len(raw["terminal_rewards"][i]) == 6,
                 "raw action axes")
            for action in (1, 2, 3):
                row = raw["edges"][i][action - 1]
                counts["structural_continuation_rows"] += 1
                need(type(row) is list and len(row) <= 64, "bounded retained row")
                need(bool(row) == x["masks"][i][action], "legal continuation support presence")
                need(not row or any(type(e) is list and len(e) == 3 and
                     type(e[0]) in (int, float) and math.isfinite(e[0]) and e[0] > 0 for e in row),
                     "positive legal row probability")
                for item in row:
                    need(type(item) is list and len(item) == 3, "edge triple")
                    child = item[1]
                    need(type(child) is int and i < child < n
                         and x["states"][child]["tick"] == state["tick"] + 1,
                         "time-layer DAG, strictly later child")
                    need(type(item[0]) in (int, float) and math.isfinite(item[0]) and item[0] >= 0
                         and type(item[2]) in (int, float) and math.isfinite(item[2]) and item[2] >= 0,
                         "nonnegative finite original probability and fee")
                    counts["structural_edge_checks"] += 1
                    need(counts["structural_edge_checks"] <= 352512, "structural edge cap")
    need(counts["structural_continuation_rows"] == 5508, "exact two-law structural row count")

def local_action(x, prepared, law, index, action, values, counts):
    """One row substitution from saved child values, never a value recurrence."""
    need(x["masks"][index][action], "local compared action legal")
    counts["local_action_value_substitutions"] += 1
    need(counts["local_action_value_substitutions"] <= 8, "eight local action rows maximum")
    raw = x["raw"][law]
    packed = prepared["laws"][law]
    if action in (0, 4, 5):
        q = dyadic(raw["terminal_rewards"][index][action])
        need(q == rat(packed["rewards"][index][action]), "exact retained terminal reward")
        counts["local_terminal_reward_substitutions"] += 1
        return q, {"action": action, "name": ACTIONS[action], "kind": "terminal",
                   "reward_exact": str(q), "edge_products": []}
    row = raw["edges"][index][action - 1]
    kept = packed["edges"][index][action]
    need(type(kept) is list and len(kept) == len(row) <= 64, "same retained local edge order")
    triples = []
    for p, child, fee in row:
        p, fee = dyadic(p), dyadic(fee)
        need(p >= 0 and fee >= 0, "nonnegative retained probability/fee")
        triples.append((p, child, fee))
    total = sum((p for p, _, _ in triples), F(0))
    need(total > 0, "strictly positive normalizer")
    q = F(0)
    terms = []
    for (p, child, fee), old in zip(triples, kept, strict=True):
        probability = p / total
        need(old == [str(probability), child, str(fee)], "original packed normalized exact row")
        child_value = rat(values[child])
        term = probability * (child_value - fee)
        q += term
        counts["fraction_edge_substitutions"] += 1
        need(counts["fraction_edge_substitutions"] <= 512, "at most 512 new Fraction edge products")
        terms.append({"stored_probability_exact": str(p), "normalized_probability_exact": str(probability),
                      "child": child, "child_tick": x["states"][child]["tick"],
                      "stored_fee_exact": str(fee), "retained_child_value_exact": str(child_value),
                      "weighted_value_minus_fee_exact": str(term)})
    return q, {"action": action, "name": ACTIONS[action], "kind": "continuation",
               "stored_probability_sum_exact": str(total), "value_exact": str(q),
               "edge_products": terms}

def diagnose(data, counts, check):
    x = data["inputs"]
    prepared = data["prepared"]
    forward = data["actual_forward"]
    points = data["selected_points"]
    planned = data["selected_reference_actions"]
    result = data["actual_results"]
    event = data["events"]
    report = data["actual_world"]
    worlds = tuple(f"{split}_{i:02d}" for split in ("iid", "ood") for i in range(16))
    root_keys = {w + "/" + law for w in worlds for law in LAWS}
    need(type(points) is list and len(points) == 2, "two original points")
    need(planned["selected_count"] == 2 and set(planned["by_world"]) == set(worlds)
         and planned["scope"] == "reference only; not original NumPy actual verification",
         "original reference-only action authority")
    need(x["schema"] == "additional-frozen-fit53-new-graph-v1" and len(x["states"]) == 918
         and len(x["state_keys"]) == len(x["masks"]) == 918, "one fixed original world")
    need(set(x["raw"]) == set(LAWS), "same two frozen laws")
    need(set(prepared) == {"reference_scores", "masks", "baseline_actions", "C_keys", "laws", "baseline_values"},
         "whole original prepared schema")
    need(prepared["masks"] == x["masks"]
         and len(prepared["reference_scores"]) == len(prepared["baseline_actions"])
         == len(prepared["C_keys"]) == 918, "fixed prepared order and masks")
    need(prepared["baseline_actions"] == forward["actions"]["A"], "saved reference A action identity")
    need(forward["all_A_word_gates_pass"] is True
         and forward["independent_H_audit_calls"] == 0, "old complete A word gates")
    need(set(forward["actions"]) == set(forward["scores"]) == {"A", "0", "1"},
         "original A and two existing candidates")
    need(all(len(forward["actions"][k]) == len(forward["scores"][k]) == 918 for k in ("A", "0", "1")),
         "complete retained action and score vectors")
    need(event["world"] == WORLD and set(event["axes"]) == {"1", "2", "3"},
         "original event geometry")
    need(report["world"] == WORLD and report["states"] == 918, "original world report")
    need(result["status"] == "COMPLETE_ACTUAL_AXIS_PROPOSALS"
         and result["fixed_reference_proposal_indices"] == [0, 1],
         "old completed physical validation")
    check_dag(x, prepared, counts, check)
    witnesses = []
    public = []
    for ordinal in (0, 1):
        check()
        key = str(ordinal)
        point = points[ordinal]
        need(point["proposal_ordinal"] == ordinal and point["axis_action"] == 2
             and point["proposed_word_hex"] == WORDS[ordinal], "original selected words unchanged")
        delta = word_value(point["proposed_word_hex"]) - word_value(point["original_word_hex"])
        need(rat(point["actual_delta_exact"]) == delta, "physical original bias delta")
        expected = planned["by_world"][WORLD][key]
        actual = forward["actions"][key]
        need(len(expected) == len(actual) == 918, "complete fixed action pairs")
        mismatch = []
        for i, (a, b, mask) in enumerate(zip(actual, expected, x["masks"], strict=True)):
            need(type(a) is int and type(b) is int and 0 <= a < 6 and 0 <= b < 6
                 and mask[a] and mask[b], "both complete policies legal")
            counts["action_pair_comparisons"] += 1
            if a != b:
                mismatch.append(i)
        evaluation = result["candidate_evaluations"][key]
        need(len(mismatch) == 1 and evaluation["reference_action_disagreements"] == 1,
             "exactly one whole-cohort mismatch, localized in fixed world")
        i = mismatch[0]
        mask = x["masks"][i]
        parent_reference = list(map(rat, prepared["reference_scores"][i]))
        ref = list(parent_reference)
        ref[2] += delta
        act_words = list(map(word, forward["scores"][key][i]))
        parent_words = list(map(word, forward["scores"]["A"][i]))
        act = list(map(dyadic, forward["scores"][key][i]))
        parent_actual = list(map(dyadic, forward["scores"]["A"][i]))
        counts["reference_rational_score_words"] += 6
        counts["recorded_binary64_score_words"] += 12
        need(first(ref, mask) == expected[i] and first(act, mask) == actual[i],
             "retained exact and physical first-index winners")
        need(first(parent_reference, mask) == prepared["baseline_actions"][i]
             and first(parent_actual, mask) == forward["actions"]["A"][i],
             "parent first-index winner")
        need(all(act_words[j] == parent_words[j] for j in (0, 4, 5)),
             "retained fixed STOP/terminal words unchanged")
        need(forward["returned_representation_sha256"][key] ==
             forward["returned_representation_sha256"]["A"]
             and forward["candidate_representation_different_from_A_state_count"][key] == 0,
             "retained entire-world representation output gate")
        increments = [act[j] - parent_actual[j] for j in range(6)]
        ideal_increments = [delta if j == 2 else F(0) for j in range(6)]
        intercept_error = [parent_actual[j] - parent_reference[j] for j in range(6)]
        increment_error = [increments[j] - ideal_increments[j] for j in range(6)]
        full_error = [act[j] - ref[j] for j in range(6)]
        need(all(full_error[j] == intercept_error[j] + increment_error[j] for j in range(6)),
             "exact additive error accounting")
        event_row = event["axes"]["2"]["geometry"]["rows"][i]
        need(event_row["state"] == i, "original retained crossing row identity")
        threshold = None
        if "threshold_exact" in event_row:
            need(type(event_row.get("other_action")) is int and 0 <= event_row["other_action"] < 6,
                 "recorded event competitor")
            threshold = parent_reference[event_row["other_action"]] - parent_reference[2] + word_value(point["original_word_hex"])
            need(rat(event_row["threshold_exact"]) == threshold, "existing threshold exact substitution")
        else:
            need(event_row["kind"] in ("AXIS_ILLEGAL", "AXIS_ONLY_LEGAL"),
                 "constant-row event schema retained without inventing a threshold")
        ae, re = chart(act, mask), chart(ref, mask)
        aa, ar = actual[i], expected[i]
        pair_margin_actual = act[aa] - act[ar]
        pair_margin_reference = ref[aa] - ref[ar]
        need(pair_margin_actual >= 0 and pair_margin_reference <= 0, "opposed actual/reference ordering")
        root_deltas = {}
        for root_key in sorted(root_keys):
            need(set(evaluation["root_values_exact"]) == set(point["root_values_exact"]) == root_keys,
                 "same64 retained roots")
            rd = rat(evaluation["root_values_exact"][root_key]) - rat(point["root_values_exact"][root_key])
            need(rd == rat(evaluation["actual_minus_reference_root_exact"][root_key]), "retained root difference")
            if not root_key.startswith(WORLD + "/"):
                need(rd == 0, "all other31 worlds exact root identity")
            root_deltas[root_key] = rd
            counts["retained_root_difference_terms"] += 1
        mean_delta = sum(root_deltas.values(), F(0)) / 64
        need(mean_delta == rat(evaluation["actual_minus_reference_mean_exact"]), "equal64 mean difference")
        law_out = {}
        for law in LAWS:
            check()
            values_raw = data["actual_values_" + law]
            values = values_raw["values"][key]
            need(len(values) == 918, "complete saved physical candidate values")
            need(rat(values[0]) == rat(evaluation["root_values_exact"][WORLD + "/" + law])
                 == rat(report["laws"][law][key]["primary"]["root_exact"]), "same retained physical root")
            need(report["laws"][law][key]["reference_action_disagreements"] == 1,
                 "original per-law discrepancy count")
            qa, ta = local_action(x, prepared, law, i, aa, values, counts)
            qr, tr = local_action(x, prepared, law, i, ar, values, counts)
            counts["local_Bellman_difference_blocks"] += 1
            need(qa == rat(values[i]), "one actual Bellman substitution matches saved value")
            local_delta = qa - qr
            root_delta = root_deltas[WORLD + "/" + law]
            if local_delta == 0:
                need(root_delta == 0, "zero local difference implies zero root difference")
                mass = None
                inference = "VALUE_NEUTRAL_FOR_THIS_DIFFERENCE; reach mass not identified"
            else:
                mass_q = root_delta / local_delta
                need(0 <= mass_q <= 1, "implied single-visit reach mass in unit interval")
                counts["implied_reach_quotients"] += 1
                mass = str(mass_q)
                inference = "PDI_IMPLIED_REACH_MASS; no independent occupancy recurrence"
            law_out[law] = {
                "actual_action_local": ta, "reference_action_local_using_common_saved_suffix": tr,
                "actual_value_at_state_exact": str(qa),
                "reference_value_at_state_derived_exact": str(qr),
                "local_actual_minus_reference_exact": str(local_delta),
                "retained_root_actual_exact": values[0],
                "retained_root_reference_exact": point["root_values_exact"][WORLD + "/" + law],
                "retained_root_actual_minus_reference_exact": str(root_delta),
                "PDI_implied_reach_mass_exact": mass, "reach_inference_scope": inference,
                "stored_evaluator_posterior": x["raw"][law]["posterior"][i],
                "stored_terminal_rewards": x["raw"][law]["terminal_rewards"][i],
                "retained_actual_state_risk_metrics": values_raw["all_state_risk_metrics"][key][i],
                "reference_risk_distribution_not_evaluated_or_retained": True}
        witness = {
            "proposal_index": ordinal, "candidate_word_hex": WORDS[ordinal], "world": WORLD,
            "state_index": i, "state": x["states"][i], "state_key": x["state_keys"][i],
            "public": x["public"], "observable_key": prepared["C_keys"][i], "legal_mask": mask,
            "actual_action": aa, "reference_action": ar,
            "actual_action_name": ACTIONS[aa], "reference_action_name": ACTIONS[ar],
            "point_original": point, "stored_event_row": event_row,
            "candidate_bias_minus_real_threshold_exact": (None if threshold is None else str(word_value(WORDS[ordinal]) - threshold)),
            "actual_score_word_hex": act_words, "A_actual_score_word_hex": parent_words,
            "actual_scores_exact": list(map(str, act)),
            "reference_scores_exact": list(map(str, ref)),
            "A_reference_scores_exact": list(map(str, parent_reference)),
            "actual_first_index": ae, "reference_first_index": re,
            "pair_actual_winner_minus_reference_winner_exact": str(pair_margin_actual),
            "pair_same_order_reference_margin_exact": str(pair_margin_reference),
            "A_actual_minus_reference_intercept_exact": list(map(str, intercept_error)),
            "physical_edit_increment_exact": list(map(str, increments)),
            "edit_increment_minus_ideal_delta_exact": list(map(str, increment_error)),
            "actual_minus_reference_score_exact": list(map(str, full_error)),
            "non_READ_score_word_drift": [j for j in range(6) if j != 2 and act_words[j] != parent_words[j]],
            "mean_actual_minus_reference_exact": str(mean_delta),
            "laws": law_out,
            "root_PDI_scope": "single changed state; strict time-layer DAG; same policies and frozen law elsewhere",
            "unproven": ["independent actual occupancy", "historical hidden-word identity",
                         "global NumPy/BLAS enclosure", "pure roundoff causal attribution"]}
        witnesses.append(witness)
        public.append({
            "proposal_index": ordinal, "fixed_word": WORDS[ordinal],
            "world": WORLD, "state_index": i, "tick": x["states"][i]["tick"],
            "actual_action": ACTIONS[aa], "reference_action": ACTIONS[ar],
            "actual_pair_margin_exact": str(pair_margin_actual),
            "reference_pair_margin_exact": str(pair_margin_reference),
            "actual_tie": pair_margin_actual == 0, "reference_tie": pair_margin_reference == 0,
            "other31_world_roots_identical": True,
            "actual_minus_reference_equal64_mean_exact": str(mean_delta),
            "per_law": {law: {k: v for k, v in law_out[law].items()
                        if k in ("local_actual_minus_reference_exact",
                                 "retained_root_actual_minus_reference_exact",
                                 "PDI_implied_reach_mass_exact", "reach_inference_scope")}
                        for law in LAWS},
            "existing_acceptance_not_changed": True})
    need(counts["action_pair_comparisons"] == 1836
         and counts["local_Bellman_difference_blocks"] == 4
         and counts["local_action_value_substitutions"] == 8
         and counts["retained_root_difference_terms"] == 128, "fixed complete accounting")
    return {"status": "COMPLETE_RETAINED_AXIS_DIVERGENCE_DIAGNOSIS", "cases": public,
            "zero_new": ["forward", "H capture", "DP recurrence", "occupancy recurrence",
                         "risk distribution construction", "solver", "training", "new point", "world", "seed"],
            "new_arithmetic": "recorded-score comparisons, whole DAG structural index checks, at most four local Bellman differences / eight action-row substitutions /512 Fraction edge products;128 root differences",
            "counts": dict(counts), "existing_candidates_and_acceptance_unchanged": True,
            "reference_H_provenance_does_not_imply_old_ROG_H_word_identity": True}, witnesses
