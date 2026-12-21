"""Bind retained first-sweep evidence; compare saved dual scalars exactly.
No decoding, floating-point evaluation or native work occurs on import.
"""
import hashlib

OLD_KEY = "wsp601614-q147-native-fixed-sweep-20261220-v1"
NEW_KEY = "wsp601614-q147-native-cumulative8-continuation-20261220-v1"
SEED_SHA = "9860c4605d92e37e019dc6ca9142b685e4e166ac5fb9deca9011852c81ccc822"
OLD_PROTOCOL_SHA = "0aff4ca5c2b894f5a6348831599481843db0843f8ecde69517019c1af9f64375"
MEMBERS = {"old_protocol", "old_result", "old_postcheck", "old_calls", "old_pack",
           "old_process", "old_local_manifest", "external_tool_observation",
           "root_byte_review", "old_data_binding"}

def need(ok, why):
    if not ok:
        raise ValueError(why)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def admit_predecessor(raw, seed, protocol, parse):
    proof = parse(raw)
    need(proof["schema"] == "hepta.q147.cumulative8.predecessor.v1"
         and proof["old_scientific_key"] == OLD_KEY
         and proof["new_scientific_key"] == protocol["scientific_key"] == NEW_KEY
         and proof["inherited_completed_sweeps"] == 1
         and proof["new_fixed_sweeps"] == 7 and proof["new_target_calls"] == 189
         and proof["cumulative_sweeps"] == 8
         and proof["no_intermediate_candidate_selection"] is True,
         "explicit one-plus-seven continuation identity")
    need(set(proof["members"]) == set(protocol["predecessor_members"]) == MEMBERS,
         "all ten original evidence objects")
    originals, decoded = {}, {}
    for name in sorted(MEMBERS):
        item = proof["members"][name]
        need(set(item) == {"bytes", "sha256", "utf8"}, "closed original object")
        blob = item["utf8"].encode("utf-8")
        pin = {"bytes": len(blob), "sha256": sha(blob)}
        need(pin == protocol["predecessor_members"][name]
             and pin == {k: item[k] for k in ("bytes", "sha256")},
             "whole retained original bytes")
        originals[name], decoded[name] = blob, parse(blob)
    old = decoded["old_protocol"]
    need(sha(originals["old_protocol"]) == OLD_PROTOCOL_SHA
         and old["scientific_key"] == OLD_KEY
         and old["target_calls"] == 27 and old["sweeps"] == 1,
         "actual immutable old run contract")
    for key in ("exact_problem_sha256", "native_matrix_sha256", "numeric_profile",
                "dimension", "rows"):
        need(old[key] == protocol[key], "unchanged old/new domain or arithmetic: " + key)
    need(len(old["private_inputs"]) == 13
         and set(protocol["private_inputs"]) == set(old["private_inputs"]) | {"seed_output", "predecessor"}
         and all(protocol["private_inputs"][k] == v for k, v in old["private_inputs"].items()),
         "same thirteen original inputs plus two explicit handoff inputs")
    need(type(seed) is bytes and len(seed) == 129224 and sha(seed) == SEED_SHA,
         "unique actual old native output, never RN32 substitute")
    x_sha, lambda_sha = sha(seed[384:1560]), sha(seed[1560:109232])
    result = decoded["old_result"]
    need(result["scientific_key"] == OLD_KEY and result["exit_code"] == 0
         and result["execution_completed"] is True
         and result["evidence_complete"] is True and result["resource_gate_passed"] is True
         and result["native_counts"]["target_calls_returned"] == 27
         and result["proposal"]["last_actual_output_sha256"] == SEED_SHA
         and result["proposal"]["point_x_sha256"] == x_sha
         and result["proposal"]["lambda_sha256"] == lambda_sha,
         "old successful execution, without requiring old primal feasibility")
    process = decoded["old_process"]
    need(process["parent_exit_code"] == process["child_exit_code"] == 0
         and process["child_terminal_confirmed"] is True
         and process["all17_declared_artifacts_present"] is True
         and process["input_and_source_bytes_unchanged_after"] is True
         and process["original_worker_result"] == {
             "bytes": len(originals["old_result"]), "sha256": sha(originals["old_result"])}
         and process["local_artifact_manifest"] == {
             "bytes": len(originals["old_local_manifest"]),
             "sha256": sha(originals["old_local_manifest"])},
         "actual completed parent, child and collection identity")
    external = decoded["external_tool_observation"]["terminal"]
    need(external["exit_code"] == 0, "original external exec terminal exit zero")
    terminal = parse(external["output"].encode("utf-8"))
    need(terminal["stage"] == "local_native_terminal" and terminal["key"] == OLD_KEY
         and terminal["exit_code"] == terminal["child_exit_code"] == 0
         and terminal["child_terminal_confirmed"] is True
         and terminal["receipt"] == {"bytes": len(originals["old_process"]),
                                      "sha256": sha(originals["old_process"])},
         "actual outer result bound to the exact local process receipt")
    manifest = decoded["old_local_manifest"]
    review = decoded["root_byte_review"]
    need(len(manifest["files"]) == 17 and all(i["present"] for i in manifest["files"])
         and manifest["total_bytes"] == process["retained_declared_artifact_bytes"]
         and review["all17_actual_artifact_full_SHA_verified"] is True
         and review["all55_original_logical_objects_full_SHA_verified"] is True
         and review["native_targets_returned"] == 27,
         "complete prior collection and independent saved-byte review")
    pack, calls = decoded["old_pack"], decoded["old_calls"]
    need(pack["all_objects_complete"] is True and pack["completed_objects"] == 55
         and calls["complete_sweep"] is True and len(calls["calls"]) == 27
         and all(c["full_u64_return"] == 0 for c in calls["calls"]),
         "original complete twenty-seven call prefix")
    matches = [i for i in pack["objects"] if i["path"] == "native_outputs/26.bin"]
    need(len(matches) == 1 and matches[0]["bytes"] == len(seed)
         and matches[0]["sha256"] == SEED_SHA
         and calls["calls"][-1]["ordinal"] == 26
         and calls["calls"][-1]["output"] == matches[0],
         "the sole inherited endpoint is the retained original return")
    projection = decoded["old_postcheck"]["projection"]
    need(projection["matrix_sha256"] == protocol["native_matrix_sha256"]
         and projection["point_x_sha256"] == x_sha
         and projection["nonnegative_lambda_sha256"] == lambda_sha
         and projection["weak_dual_lower_bound_valid_for_given_complete_linear_domain"] is True,
         "saved old weak dual belongs to this matrix and actual state")
    return {"old_protocol_sha256": OLD_PROTOCOL_SHA,
            "old_result_sha256": sha(originals["old_result"]),
            "old_postcheck_sha256": sha(originals["old_postcheck"]),
            "seed_output_sha256": SEED_SHA, "seed_x_sha256": x_sha,
            "seed_lambda_sha256": lambda_sha, "inherited_sweeps": 1,
            "new_sweeps": 7, "new_target_calls": 189,
            "cumulative_sweeps": 8, "old_target_calls_repeated": 0,
            "saved_dual_lower_bound_exact": projection["dual_lower_bound_exact"],
            "old_primal_feasible": projection["all_rows_exactly_feasible"],
            "intermediate_candidate_selection": False}

def exact_dual_integer(item):
    need(set(item) == {"denominator_power_of_two", "signed_numerator_hex"}
         and type(item["denominator_power_of_two"]) is int
         and item["denominator_power_of_two"] == 4297, "same exact dyadic dual scale")
    text = item["signed_numerator_hex"]
    need(type(text) is str and 0 < len(text) <= 2049, "bounded saved dual numerator")
    value = int(text, 16)
    need(format(value, "x") == text and value.bit_length() <= 8192,
         "canonical exact scalar, no floating conversion")
    return value

def compare_saved_dual(handoff, new_projection):
    need(new_projection["weak_dual_lower_bound_valid_for_given_complete_linear_domain"] is True,
         "new exact weak dual, independent of primal feasibility")
    old = exact_dual_integer(handoff["saved_dual_lower_bound_exact"])
    new = exact_dual_integer(new_projection["dual_lower_bound_exact"])
    difference = new - old
    return {"old_saved_dual": handoff["saved_dual_lower_bound_exact"],
            "new_saved_dual": new_projection["dual_lower_bound_exact"],
            "new_minus_old_exact": {"denominator_power_of_two": 4297,
                                     "signed_numerator_hex": format(difference, "x")},
            "strictly_increased": difference > 0, "unchanged": difference == 0,
            "decreased": difference < 0, "old_point_or_per_round_postcheck_reexecuted": False,
            "original_NDU_or_quality_gain_claimed": False,
            "feasible_gap_and_KKT_require_the_separate_new_exact_predicates": True}
