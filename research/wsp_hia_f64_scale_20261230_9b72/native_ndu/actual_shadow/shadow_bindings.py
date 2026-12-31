"""Pure-data binding of retained G outputs to fixed-law NDU shadow inputs.

No Torch, model load, forward pass, FFI, process launch, or network operation.
Raw terminal vectors exist only in private source files and transient memory.
"""
from fractions import Fraction
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import struct

ARMS = ("original_mean", "original_ndu", "context_mean", "context_ndu")
SPLITS = ("train", "validation", "test", "lineage_unseen", "external")
METHODS = ("zero", "constant", "direct", "GD128", "GD512", "permuted")
EDIT_NAMES = ("speech.decoder.2.weight", "speech.decoder.2.bias")
BETA = Fraction(3602879701896397, 36028797018963968)
Q = 1 << 128
ELF_SHA = "a9cfb1a2a4c8813e92c91185347ee45b4464135409516141941f22162b9d5295"
SOURCE_SHA = "15244e18d4202c1351249ee26b4ae307964f65f72c7098d094f6dc279b6d11ef"
CORE_SHA = "1e1d1af8cc92c94011d7dd4bcc20c15d75af85bbc0866786440023a66d707633"
QUALIFICATION_SHA = "f6c07e981047c32cf0013e32dbabc638877c42d51ebde2f8997744800e12a2be"
QUALIFICATION_REVIEW_SHA = "3367ed7fd439c9a3e0893b568e7468fdf4a53bff6e6beed7b15e211a2159f405"
EXPECTED_G_COUNTS = {"checkpoint_load_attempts": 4, "checkpoint_loads_completed": 4,
    "speech_model_constructions": 4, "predictor_attempts": 2080, "predictor_completed": 2080,
    "parameter_edit_attempts": 24, "parameter_edits_completed": 24,
    "restore_attempts": 24, "restores_completed": 24, "restore_replay_batches": 960}


def need(condition, code):
    if not condition:
        raise ValueError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def wire(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                       separators=(",", ":")) + "\n").encode()


def pin(data):
    return {"bytes": len(data), "sha256": sha(data)}


def q(value):
    need(type(value) is dict and set(value) == {"numerator", "denominator"}, "RATIONAL_SCHEMA")
    need(type(value["numerator"]) is str and type(value["denominator"]) is str,
         "RATIONAL_DECIMAL_STRINGS")
    need(len(value["numerator"]) <= 8192 and len(value["denominator"]) <= 8192,
         "RATIONAL_BIT_BUDGET")
    return Fraction(int(value["numerator"]), int(value["denominator"]))


def rational(value):
    return {"numerator": str(value.numerator), "denominator": str(value.denominator)}


def read_stable(path, maximum=16 << 20):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path, "CANONICAL_PRIVATE_INPUT_PATH")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= maximum, "BOUNDED_REGULAR_SOURCE")
        chunks, remaining = [], before.st_size + 1
        while remaining:
            piece = os.read(fd, min(remaining, 1 << 20))
            if not piece:
                break
            chunks.append(piece)
            remaining -= len(piece)
        raw = b"".join(chunks)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode)
    need(stamp(before) == stamp(after) == stamp(path.stat()) and len(raw) == before.st_size,
         "SOURCE_STABLE_DURING_READ")
    return raw


def read_inventory(locations, include_g=True):
    need(locations["schema"] == "hepta.ndu-shadow.private-locations.v1", "LOCATION_SCHEMA")
    raw, identities = {}, {}
    for label, path in sorted(locations["paths"].items()):
        if label == "G_result" and not include_g:
            continue
        raw[label] = read_stable(path)
        identities[label] = pin(raw[label])
    return raw, identities


def packed64(values):
    need(type(values) is list and len(values) == 64, "EXACTLY_64_OBSERVED_VALUES")
    need(all(type(x) in (float, int) and math.isfinite(x) and -2.25 <= x <= -.25 for x in values),
         "FINITE_OBSERVED_TERMINAL_SUPPORT")
    return struct.pack("<64d", *values)


def tensor64(raw):
    need(len(raw) == 512, "EXACT_TENSOR64_BYTES")
    return {"shape": [64], "dtype": "torch.float64", "device": "cpu", "sha256": sha(raw)}


def evaluate_words(raw):
    need(len(raw) == 1024, "FULL_128_TERMINAL_BYTES")
    vals = struct.unpack("<128d", raw)
    need(all(math.isfinite(x) and -2.25 <= x <= -.25 for x in vals), "FULL_TERMINAL_SUPPORT")
    vals = tuple(Fraction(x) for x in vals)
    mean = sum(vals, Fraction()) / 128
    variance = sum((x * x for x in vals), Fraction()) / 128 - mean * mean
    need(0 <= variance <= 1, "SUPPORT_VARIANCE_BOUND")
    radicand = 1 + variance
    lower, upper = Q, 2 * Q + 1
    while upper - lower > 1:
        middle = (lower + upper) // 2
        if middle * middle * radicand.denominator <= radicand.numerator * Q * Q:
            lower = middle
        else:
            upper = middle
    lo = Fraction(lower, Q)
    hi = lo if lo * lo == radicand else Fraction(lower + 1, Q)
    need(lo * lo <= radicand <= hi * hi, "Q128_CONTAINMENT")
    return {"mean": rational(mean), "variance": rational(variance),
            "interval": [rational(mean - BETA * (hi - 1)), rational(mean - BETA * (lo - 1))],
            "terminal_bytes_sha256": sha(raw)}, vals


def compare_objective(observed, expected):
    need(type(observed) is dict and set(observed) == set(expected), "G_OBJECTIVE_SCHEMA")
    need(q(observed["mean"]) == q(expected["mean"]) and
         q(observed["variance"]) == q(expected["variance"]), "G_EXACT_MEAN_VARIANCE")
    need(len(observed["interval"]) == 2 and
         tuple(map(q, observed["interval"])) == tuple(map(q, expected["interval"])), "G_EXACT_Q128_INTERVAL")
    need(observed["terminal_bytes_sha256"] == expected["terminal_bytes_sha256"], "G_FULL_TERMINAL_SHA")


def quality(candidate, baseline):
    if candidate["terminal_bytes_sha256"] == baseline["terminal_bytes_sha256"]:
        return {"interval": [rational(Fraction()), rational(Fraction())], "decision": "UNCHANGED"}
    lo = q(candidate["interval"][0]) - q(baseline["interval"][1])
    hi = q(candidate["interval"][1]) - q(baseline["interval"][0])
    return {"interval": [rational(lo), rational(hi)],
            "decision": "NONDEGRADING" if lo >= 0 else "DEGRADING" if hi < 0 else "UNRESOLVED"}


def compare_quality(observed, expected):
    need(set(observed) == {"interval", "decision"} and observed["decision"] == expected["decision"]
         and tuple(map(q, observed["interval"])) == tuple(map(q, expected["interval"])),
         "G_EXACT_QUALITY_VS_UNCHANGED")


def validate_kernel(raw):
    need(sha(raw["NDU_source"]) == SOURCE_SHA and sha(raw["NDU_ELF"]) == ELF_SHA,
         "QUALIFIED_KERNEL_IDENTITY")
    build = json.loads(raw["NDU_build_receipt"])
    need(build["core_sha256"] == CORE_SHA and build["artifact_sha256"] == ELF_SHA and
         build["exports"] == ["ndu_y128_order"] and build["foreign_buffer_exports"] == [["ndu_y128_order", 1024]],
         "QUALIFIED_KERNEL_ABI")
    need(sha(raw["NDU_qualification_result"]) == QUALIFICATION_SHA and
         sha(raw["NDU_qualification_review"]) == QUALIFICATION_REVIEW_SHA, "QUALIFICATION_RESULT_IDENTITIES")
    qualification = json.loads(raw["NDU_qualification_result"])
    review = json.loads(raw["NDU_qualification_review"])
    need(qualification["status"] == "PASSED_FROZEN_PUBLIC_MATRIX" and
         qualification["native_calls"] == qualification["full_owned_bytes_unchanged"] == 348 and
         qualification["artifact_sha256"] == ELF_SHA and qualification["core_sha256"] == CORE_SHA,
         "QUALIFIED_348_CALL_RESULT")
    need(review["status"] == "PASSED_RETAINED_RESULT_REVIEW" and
         review["original_result"]["sha256"] == QUALIFICATION_SHA and
         review["independent_review_native_calls"] == 0, "INDEPENDENT_QUALIFICATION_REVIEW")
    need(sha(raw["NDU_qualification_events"]) == qualification["observations_sha256"] ==
         review["original_events"]["sha256"] and
         sha(raw["NDU_qualification_protocol"]) == qualification["protocol_sha256"],
         "QUALIFICATION_EVENTS_AND_PROTOCOL_BINDING")
    for label, old_label in {"NDU_source": "local/ndu_y128_order.hepta",
            "NDU_ELF": "local/build_v1/ndu_y128_order.so", "NDU_core": "local/build_v1/core.json",
            "NDU_build_receipt": "local/build_v1/build_receipt.json",
            "NDU_build_result": "local/build_v1/BUILD_RESULT.json"}.items():
        need(pin(raw[label]) == qualification["source_identities"][old_label], "SAME_QUALIFIED_BUILD_INPUT")
    for label, identity in qualification["source_identities"].items():
        if label.startswith("compiler/"):
            need(pin(raw[label]) == identity, "SAME_QUALIFIED_LOADER_SOURCE")


def bind_matrix(raw):
    """Validate all records first; return all 120 cases, with private bytes only in RAM."""
    validate_kernel(raw)
    protocol = json.loads(raw["G_protocol"])
    result = json.loads(raw["G_result"])
    stage = json.loads(raw["stage_A_inputs"])
    candidates = json.loads(raw["candidates"])
    solve = json.loads(raw["solve_result"])
    need(protocol["schema"] == "hepta.head-refit.evaluation-protocol.v1" and
         tuple(protocol["arm_order"]) == ARMS and tuple(protocol["matrix"]["splits"]) == SPLITS and
         tuple(protocol["matrix"]["methods"]) == ("unchanged",) + METHODS, "EXACT_G_MATRIX")
    need(pin(raw["stage_A_inputs"]) == protocol["stage_A_inputs_copy"] and
         pin(raw["candidates"]) == {k: protocol["candidate_manifest"][k] for k in ("bytes", "sha256")} and
         pin(raw["solve_result"]) == {k: protocol["solve_result"][k] for k in ("bytes", "sha256")},
         "G_SOURCE_LINEAGE")
    for name, ident in protocol["sources"].items():
        need(pin(raw["G_source/" + name]) == ident, "G_EVALUATION_SOURCE_IDENTITY")
    need(result["schema"] == "hepta.head-refit.evaluation-result.v1" and
         result["status"] == "COMPLETED_ALL_FROZEN_HEAD_CANDIDATE_REPLAYS_AND_RESTORES" and
         all(result[k] is True for k in ("execution_completed", "matrix_completed", "all_before_after_identities_pass"))
         and "error" not in result and "postcheck_error" not in result, "COMPLETE_SUCCESSFUL_G_RESULT")
    need(result["protocol_sha256"] == sha(raw["G_protocol"]) and result["counts"] == EXPECTED_G_COUNTS,
         "G_PROTOCOL_AND_COMPLETE_COUNTS")
    need(result["original_identities_before"] == result["original_identities_after"] and
         result["additional_identities_before"] == result["additional_identities_after"], "G_SOURCE_POSTCHECKS")
    need(all(result[k] == 0 for k in ("gradient_calls", "image_forward_calls", "original_checkpoint_files_written"))
         and result["gamma_or_parameter_reselected"] is False and result["editable_model_value_head_scores_used"] is False,
         "G_ACTUAL_TERMINALS_NO_RESELECTION")
    need(candidates["status"] == "FROZEN_ALL_24_COMPLETE_HOST_PARAMETER_PAYLOADS" and
         candidates["frozen_before_any_new_train_validation_test_lineage_external_full_Predictor_evaluation"] is True and
         candidates["selection_uses_only_existing_TRAIN_cache"] is True, "ALL_CANDIDATES_FROZEN_BEFORE_G")
    need(solve["status"] == "COMPLETED_ALL_TRAIN_ONLY_HEAD_CANDIDATES_FROZEN" and
         solve["protocol_sha256"] == candidates["solve_protocol_sha256"] == protocol["solve_protocol"]["sha256"] and
         {k: solve["frozen_candidates"][k] for k in ("bytes", "sha256")} == pin(raw["candidates"]),
         "SOLVE_CANDIDATE_LINEAGE")
    need([x["arm"] for x in result["arms"]] == [x["arm"] for x in stage["arms"]] ==
         [x["arm"] for x in candidates["arms"]] == list(ARMS), "ALL_FOUR_ARMS_IN_ORDER")
    groups, calls = [], []
    for arm, original, selected in zip(result["arms"], stage["arms"], candidates["arms"]):
        name = arm["arm"]
        arm_raw = raw["ARM/" + name]
        need(pin(arm_raw) == {k: original["arm_record"][k] for k in ("bytes", "sha256")}, "ORIGINAL_ARM_PIN")
        source = json.loads(arm_raw)
        need(source["arm"] == name and source["status"] == "COMPLETED" and source["completed"] is True and
             source["accepted_updates"] == 6 and len(source["updates"]) == 6 and
             source["updates"][-1]["final_generation"] == original["generation"], "ARM_GENERATION_SOURCE")
        need(source["final_parameter_identities"] == original["all_parameter_identities"], "ALL_ORIGINAL_PARAMETER_BINDING")
        need(arm["generation"] == original["generation"] == selected["original_generation"] and
             {k: arm["checkpoint"][k] for k in ("bytes", "sha256")} ==
             {k: original["checkpoint"][k] for k in ("bytes", "sha256")}, "G_CHECKPOINT_GENERATION")
        old_ids = {k: v for k, v in original["all_parameter_identities"].items() if k.startswith("speech.")}
        need(arm["original_parameter_ids"] == old_ids and arm["all_original_CURRENT_tensors_unchanged"] is True and
             arm["selected_storage_alias_check_pass"] is True, "G_WHOLE_ORIGINAL_RESTORED")
        need([x["method"] for x in arm["candidates"]] == [x["method"] for x in selected["methods"]] == list(METHODS)
             and set(arm["splits"]) == set(SPLITS), "NO_CANDIDATE_OR_SPLIT_SELECTION")
        runtime_candidates = {}
        for evaluated, frozen in zip(arm["candidates"], selected["methods"]):
            method = evaluated["method"]
            need(evaluated["artifact_parent_generation"] == frozen["generation"] == original["generation"] and
                 {k: evaluated["host_artifact"][k] for k in ("bytes", "sha256")} ==
                 {k: frozen["private_weights"][k] for k in ("bytes", "sha256")}, "FULL_CANDIDATE_ARTIFACT_BINDING")
            need(all(evaluated[k] is True for k in ("original_parameter_ids_replaced_only_in_two_selected_tensors",
                 "all_selected_and_unselected_parameter_ids_pass", "actual_full_payload_bytes_pass", "all_original_parameter_bytes_restored")),
                 "G_PARAMETER_INSTALL_AND_RESTORE")
            need(set(evaluated["restore_replays"]) == set(SPLITS) and
                 all(evaluated["restore_replays"][s]["all_output_bits_identical"] is True for s in SPLITS) and
                 "error" not in evaluated and "restore_error" not in evaluated, "ALL_FIVE_FULL_OUTPUT_RESTORES")
            expected_ids = {**old_ids, EDIT_NAMES[0]: frozen["weight"], EDIT_NAMES[1]: frozen["bias"]}
            expected_generation = sha(wire({"parent": original["generation"], "method": method,
                "payload_sha256": frozen["private_weights"]["sha256"], "actual_parameters": expected_ids}))
            need(evaluated["runtime_generation"] == expected_generation != original["generation"], "CONTENT_BOUND_RUNTIME_GENERATION")
            runtime_candidates[method] = evaluated
        for split in SPLITS:
            group = arm["splits"][split]
            anchor = "test" if split in ("lineage_unseen", "external") else split
            source_group = source["final_train"] if anchor == "train" else source["final"][anchor]
            if anchor == "train":
                need(source_group["reused_last_actual_same_value_generation"] is True and
                     source_group["new_forward_for_this_summary"] is False, "TRAIN_SAME_GENERATION_IMAGE_ANCHOR")
            else:
                need(source_group["heldout_kind"] == "development_heldout" and source_group["used_for_step_selection"] is False,
                     "DEVELOPMENT_IMAGE_ANCHOR_SCOPE")
            continuation = source_group["content"]["continuation"]
            need(type(continuation) is list and len(continuation) == 128, "ORIGINAL_CONTINUATION_SHAPE")
            image = packed64(continuation[:64])
            need(group["image_anchor_split"] == anchor and group["image_anchor_identity"] == tensor64(image)
                 and group["image_forward_calls"] == 0, "G_IMAGE_ANCHOR_EXACT_BITS")
            if split == "train":
                need(sha(image) == original["image_Y_sha256"], "TRAIN_IMAGE_PIN")
            need([x["method"] for x in group["methods"]] == ["unchanged", *METHODS], "ALL_SEVEN_G_METHOD_ROWS")
            baseline = group["methods"][0]
            baseline_speech = packed64(baseline["Y"])
            need(baseline["identities"]["y"] == tensor64(baseline_speech), "UNCHANGED_SPEECH_Y_IDENTITY")
            known = split in ("train", "validation", "test")
            need(group["known_original_output_bits_pass"] is known, "UNCHANGED_ORIGINAL_SCOPE")
            if known:
                need(baseline_speech == packed64(continuation[64:]), "UNCHANGED_EXACT_ORIGINAL_SPEECH_Y")
            baseline_raw = image + baseline_speech
            baseline_objective, baseline_values = evaluate_words(baseline_raw)
            compare_objective(baseline["rounded_terminal_objective"], baseline_objective)
            compare_quality(baseline["quality_vs_unchanged"], quality(baseline_objective, baseline_objective))
            group_id = name + "/" + split
            groups.append({"id": group_id, "arm": name, "split": split, "exposure": group["exposure"],
                "image_anchor_split": anchor, "image_anchor_identity": tensor64(image),
                "baseline_generation": original["generation"], "checkpoint": {k: original["checkpoint"][k] for k in ("bytes", "sha256")},
                "baseline_speech_identity": tensor64(baseline_speech), "baseline_objective": baseline_objective,
                "G_data_binding_sha256": sha(wire(result["data_identities"][split])),
                "known_original_speech_bits_checked": known})
            for record in group["methods"][1:]:
                method = record["method"]
                runtime = runtime_candidates[method]
                speech = packed64(record["Y"])
                need(record["identities"]["y"] == tensor64(speech) and record["upstream_h_bits_equal_unchanged"] is True
                     and record["identities"]["h"] == baseline["identities"]["h"], "ACTUAL_SPEECH_Y_AND_UNCHANGED_H")
                candidate_raw = image + speech
                objective, values = evaluate_words(candidate_raw)
                compare_objective(record["rounded_terminal_objective"], objective)
                difference = quality(objective, baseline_objective)
                compare_quality(record["quality_vs_unchanged"], difference)
                better = sum(y > x for x, y in zip(baseline_values, values))
                worse = sum(y < x for x, y in zip(baseline_values, values))
                equal = 128 - better - worse
                need(equal >= 64, "SAME_64_IMAGE_TERMINAL_WORDS")
                expected_core = 2 if worse else 1 if better else 0
                bound = (1 - 2 * BETA) * (q(objective["mean"]) - q(baseline_objective["mean"])) if expected_core == 1 else None
                if bound is not None:
                    need(bound > 0 and q(difference["interval"][0]) > 0, "STRICT_FIXED_NDU_DOMINANCE")
                case = {"id": group_id + "/" + method, "group": group_id, "arm": name, "split": split,
                    "method": method, "baseline_generation": original["generation"],
                    "candidate_runtime_generation": runtime["runtime_generation"],
                    "host_artifact": {k: runtime["host_artifact"][k] for k in ("bytes", "sha256")},
                    "previous": pin(baseline_raw), "candidate": pin(candidate_raw),
                    "candidate_speech_identity": tensor64(speech), "expected_abi": 0, "expected_core": expected_core,
                    "coordinate_counts": {"improved": better, "regressed": worse, "equal": equal},
                    "candidate_objective": objective, "quality_vs_unchanged": difference,
                    "analytic_gain_lower_bound": rational(bound) if bound is not None else None,
                    "G_full_parameter_restore_recorded": True, "G_full_output_restore_for_split_recorded": True}
                calls.append({"public": case, "previous_bytes": baseline_raw, "candidate_bytes": candidate_raw})
    need(len(groups) == 20 and len(calls) == 120 and len({x["public"]["id"] for x in calls}) == 120,
         "EXACT_120_COMPLETE_SHADOW_MATRIX")
    return groups, calls
