"""Validate an already completed paired checkpoint evaluation using saved bytes.

This module performs no head, argmax, sigmoid, new label, law, DP, or optimizer.
Only the exact bound candidate artifact may consume this historical receipt.
"""
import hashlib
import json

N = 2288
PAIRED_KEY = "wsp601614-belief49-paired2288-20261220-v1"
POLICY = {
    "name": "preserve_baseline_correct_and_original_same50.v1",
    "maximum_regressions": 0,
    "require_non_decreasing_total_matches": True,
    "require_all_original_same50": True,
    "require_original_R4": True,
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def validate_saved_quality(inputs, owner_protocol, applied_bytes, artifact_id):
    """Return a decision only after complete source and result identity checks."""
    need(owner_protocol["quality_policy"] == POLICY, "fixed explicit protection policy")
    need(type(artifact_id) is str and artifact_id.startswith("wc1_"), "actual cohort artifact identity")
    need(applied_bytes == inputs["CANDIDATE_B49.safetensors"], "complete actual applied candidate bytes")
    candidate_sha = digest(applied_bytes)
    parent_sha = digest(inputs["BP4.safetensors"])
    need(candidate_sha == owner_protocol["candidate_sha256"]
         and parent_sha == owner_protocol["parent_sha256"], "exact stored checkpoint identities")

    prior = json.loads(inputs["PAIRED2288_PROTOCOL_FROZEN.json"])
    result = json.loads(inputs["PAIRED2288_RESULT.json"])
    root_review = json.loads(inputs["PAIRED2288_ROOT_SAVED_OUTPUT_REVIEW.json"])
    need(prior["schema"] == "hepta.belief49-paired2288.v1"
         and prior["scientific_key"] == PAIRED_KEY and prior["states"] == N,
         "bound original full paired evaluation")
    need(result["schema"] == "hepta.belief49-paired2288-result.v1"
         and result["scientific_key"] == PAIRED_KEY
         and result["scientific_completed"] is True and result["error"] is None
         and result["exit_code"] == 0, "completed historical evaluation")
    need(prior["candidate_sha256"] == result["candidate_sha256"] == candidate_sha,
         "candidate byte identity throughout original evaluation")
    need(result["input_source_pins_unchanged"] is True
         and result["matched_current_platform_two_arm_forward"] is True
         and result["paired_numeric_profile_unchanged"] is True,
         "original paired data and platform identity")
    need(result["deployment_eligible"] is False
         and result["NDU_or_value_law_qualification"] is False
         and result["new_OOS_qualification"] is False, "historical quality limitations preserved")
    need(root_review["schema"] == "hepta.root-paired2288-saved-output-review.v1"
         and root_review["passed"] is True
         and root_review["original_result_sha256"] == digest(inputs["PAIRED2288_RESULT.json"]),
         "original independent saved-output review identity")
    need(root_review["quality_admission"] is False
         and root_review["original_numeric_operations_reexecuted"] is False,
         "review is a saved-byte check with no quality upgrade")

    roles = {
        "BP4": "BP4.safetensors", "CANDIDATE": "CANDIDATE_B49.safetensors",
        "LABELS": "LABELS.uint8", "MASKS": "MASKS.uint8", "IDENTITIES": "ROW_IDENTITIES.json",
    }
    for role, local in roles.items():
        raw = inputs[local]
        pin = prior["files"][role]
        need((len(raw), digest(raw)) == (pin["bytes"], pin["sha256"]),
             "complete original input identity " + role)
    need((len(inputs["PAIRED2288_SOURCE.py"]), digest(inputs["PAIRED2288_SOURCE.py"]))
         == (prior["worker"]["bytes"], prior["worker"]["sha256"]),
         "retained original paired implementation")

    output_pins = {pin["path"]: pin for pin in result["outputs"]}
    need(len(output_pins) == len(result["outputs"]), "unique original output names")
    names = (
        "BASELINE_ACTIONS.uint8", "CANDIDATE_ACTIONS.uint8",
        "BASELINE_MATCHES.uint8", "CANDIDATE_MATCHES.uint8",
        "PROFILE_BEFORE.json", "PROFILE_AFTER.json",
    )
    for name in names:
        raw = inputs[name]
        pin = output_pins[name]
        need((len(raw), digest(raw)) == (pin["bytes"], pin["sha256"]),
             "complete original saved output identity " + name)
    need(inputs["PROFILE_BEFORE.json"] == inputs["PROFILE_AFTER.json"],
         "original paired profile unchanged")

    ids = json.loads(inputs["ROW_IDENTITIES.json"])
    need(ids["domain_codes"] == {"0": "design161", "1": "fresh128"}
         and type(ids["rows"]) is list and len(ids["rows"]) == N,
         "complete original ordered row identity")
    labels, masks = inputs["LABELS.uint8"], inputs["MASKS.uint8"]
    baseline, candidate = inputs["BASELINE_ACTIONS.uint8"], inputs["CANDIDATE_ACTIONS.uint8"]
    bm, cm = inputs["BASELINE_MATCHES.uint8"], inputs["CANDIDATE_MATCHES.uint8"]
    need(len(labels) == len(baseline) == len(candidate) == len(bm) == len(cm) == N
         and len(masks) == N * 6, "fixed complete integer array extents")
    changes, corrections, regressions, baseline_failures, candidate_failures = [], [], [], [], []
    domains = {"design161": [], "fresh128": []}
    for i in range(N):
        mask = masks[6 * i:6 * i + 6]
        need(all(v in (0, 1) for v in mask) and any(mask), "legal saved mask")
        y, a, b = labels[i], baseline[i], candidate[i]
        need(0 <= y < 6 and 0 <= a < 6 and 0 <= b < 6
             and mask[y] and mask[a] and mask[b], "legal original label and both saved actions")
        need(bm[i] in (0, 1) and cm[i] in (0, 1)
             and bm[i] == int(a == y) and cm[i] == int(b == y),
             "saved match flags equal exact action-label equality")
        row_id = ids["rows"][i]
        need(type(row_id) is dict and row_id.get("domain") in domains,
             "original domain-tagged row provenance")
        required_keys = {"domain", "global_state", "state", "world_index"}
        if row_id["domain"] == "fresh128":
            required_keys |= {"source_policy", "world"}
            world = row_id.get("world")
            need(row_id.get("source_policy") in
                 ("BP4", "COMPLETE_CK_V1", "FORCED_WAIT_V3", "SQ")
                 and type(world) is str and len(world) == 6
                 and world[:4] in ("iid_", "ood_")
                 and all(ch in "0123456789" for ch in world[4:])
                 and 0 <= int(world[4:]) < 64,
                 "original fresh128 policy and world provenance")
        need(set(row_id) == required_keys
             and all(type(row_id[k]) is int and row_id[k] >= 0
                     for k in ("global_state", "state", "world_index")),
             "complete domain-specific bound row provenance")
        domains[row_id["domain"]].append(i)
        if a != b:
            changes.append(i)
        if not bm[i]:
            baseline_failures.append(i)
        if not cm[i]:
            candidate_failures.append(i)
        if not bm[i] and cm[i]:
            corrections.append(i)
        if bm[i] and not cm[i]:
            regressions.append(i)

    def summary(positions):
        return {
            "rows": len(positions),
            "baseline_matches": sum(bm[i] for i in positions),
            "candidate_matches": sum(cm[i] for i in positions),
            "corrections": sum(not bm[i] and bool(cm[i]) for i in positions),
            "regressions": sum(bool(bm[i]) and not cm[i] for i in positions),
            "both_incorrect": sum(not bm[i] and not cm[i] for i in positions),
            "action_changes": sum(baseline[i] != candidate[i] for i in positions),
        }

    all_summary = summary(range(N))
    same50 = prior["same50_positions"]
    need(type(same50) is list and len(same50) == 50
         and all(type(i) is int and 0 <= i < N for i in same50)
         and sorted(set(same50)) == same50, "original fifty row subset")
    domain_summaries = {name: summary(positions) for name, positions in domains.items()}
    domain_summaries["original_same50"] = summary(same50)
    need(all_summary == result["summary"] == root_review["summary"],
         "computed full2288 summary agrees with both saved receipts")
    need(domain_summaries == result["fixed_domain_summaries"] == root_review["fixed_domain_summaries"],
         "all original domain summaries retained")
    for name, positions in (
        ("action_change_positions", changes), ("correction_positions", corrections),
        ("regression_positions", regressions), ("baseline_failure_positions", baseline_failures),
        ("candidate_failure_positions", candidate_failures),
    ):
        need(result[name] == positions, "complete exact saved positions " + name)
    need(result["no_baseline_correct_target_regressions"] == (len(regressions) == 0)
         and result["actual_all2288_candidate_targets_passed"] == (sum(cm) == N),
         "saved quality flags agree with complete data")

    required_counts = {
        "completed_rows": N, "body_gemv_completed": N, "tanh_completed": N,
        "baseline_head_completed": N, "candidate_head_completed": N,
        "baseline_argmax_completed": N, "candidate_argmax_completed": N,
        "baseline_target_groups_completed": N, "candidate_target_groups_completed": N,
        "new_DP": 0, "new_LP": 0, "new_candidate": 0, "new_labels": 0, "new_optimizer": 0,
    }
    need(all(result["counts"][name] == value for name, value in required_counts.items()),
         "historical evaluation completed its full paired extent")
    cg = result["candidate_gate"]
    need(cg["candidate_sha256"] == candidate_sha and cg["common_body_bytes_equal"] is True
         and cg["Q147_words_unchanged"] is True and cg["all_non_B_checkpoint_bytes_unchanged"] is True
         and cg["original_R4_norm_gate_passed"] is True, "original candidate structural and norm gate")

    gates = {
        "zero_baseline_correct_regressions": len(regressions) <= POLICY["maximum_regressions"],
        "non_decreasing_total_target_matches": all_summary["candidate_matches"] >= all_summary["baseline_matches"],
        "all_original_same50_targets": domain_summaries["original_same50"]["candidate_matches"] == 50,
        "original_R4_gate": cg["original_R4_norm_gate_passed"],
    }
    label_gate_passed = all(gates.values())
    return {
        "schema": "hepta.saved-paired2288-owner-quality-decision.v1",
        "artifact_id": artifact_id, "artifact_sha256": candidate_sha, "parent_sha256": parent_sha,
        "policy": POLICY, "saved_result_sha256": digest(inputs["PAIRED2288_RESULT.json"]),
        "saved_protocol_sha256": digest(inputs["PAIRED2288_PROTOCOL_FROZEN.json"]),
        "root_review_sha256": digest(inputs["PAIRED2288_ROOT_SAVED_OUTPUT_REVIEW.json"]),
        "complete_binding_verified": True, "summary": all_summary,
        "domain_summaries": domain_summaries, "regression_positions": regressions,
        "correction_positions": corrections, "gates": gates,
        "label_gate_passed": label_gate_passed,
        "decision": "retain_immutable_research_artifact" if label_gate_passed else "rollback",
        "decision_derived_from_saved_complete_actions": True,
        "new_integer_rows_validated": N, "new_action_label_equalities": 2 * N,
        "new_model_head_argmax_DP_training_calls": 0,
        "quality_or_NDU_or_production_admission": False,
        "scope": "historical complete paired label-protection gate; no new inference or NDU claim",
    }

