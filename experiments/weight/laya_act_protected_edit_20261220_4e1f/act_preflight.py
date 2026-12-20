# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen-feature ACT candidate checks and unexecuted native-owner requests.

No model loading, training, publication, deployment, ledger or native call occurs
here. PyTorch graph execution is opt-in; original deployment APIs are available
through the pinned loader, not silently replaced by NumPy or this reference.
"""
from __future__ import annotations

import argparse
import base64
from fractions import Fraction
import json
import math
from pathlib import Path
import struct

from act_contract import (Adapter, Capture, ContractError, canonical, decode,
                          read_pinned, require_sha, unique_json, verify_bindings)
from act_numeric import (difference_report, effective_head, exact_relative_guard,
                         fraction_record, replay_sequential, sha, squared_difference,
                         squared_norm, torch_replay, value, words)

IDENTITY_FIELDS = {"code_sha256", "tensor_map_sha256", "data_manifest_sha256",
                   "objective_sha256", "dependency_manifest_sha256"}


def _factor_radius(old, new):
    square = squared_difference(old, new)
    radius = math.sqrt(float(square))
    while Fraction.from_float(radius) ** 2 < square:
        radius = math.nextafter(radius, math.inf)
    return radius


def native_request_plan(capture, candidate, source_path, identity=None):
    """Exact schemas of deployed single-tensor tools and existing isolated owner.

    Two single-tensor requests are alternative descriptions, not an atomic
    cohort or executable sequence. No state path or returned artifact is guessed.
    """
    if not Path(source_path).is_absolute():
        raise ContractError("OWNER_SOURCE_REQUIRES_ABSOLUTE_PATH")
    names = (capture.a_name, capture.b_name)
    changes = capture.adapter.changes(candidate, names)
    single = [{"tool": "h_weight_artifact_patch", "arguments": {
        "path": str(source_path), "expected_sha256": sha(capture.adapter.raw),
        "tensor_name": member["tensor_name"], "edits": member["edits"]}}
        for member in changes]
    result = {"schema": "hepta.laya-act.native-request-plan.v1",
              "executed": False, "native_calls": 0, "new_publisher_or_ledger": False,
              "candidate_sha256": sha(candidate.raw), "changed_tensors": len(changes),
              "changed_words": sum(len(m["edits"]) for m in changes),
              "deployed_single_tensor_requests": single,
              "single_tensor_route_expresses_complete_candidate": len(changes) == 1,
              "single_tensor_requests_are_not_an_atomic_sequence": True,
              "restore_requires_actual_returned_artifact_id": True,
              "isolated_owner_request": None,
              "existing_owner_source": "hepta-runtime@cd55ec4d1be8db5dbb7f086d7e8ec01c06ef35ac",
              "factor_word_budget_is_not_effective_matrix_budget": True}
    if not changes:
        result["status"] = "NO_CHANGED_WORDS_NO_PATCH_REQUEST"
        return result
    if identity is None:
        result["status"] = "PLANNED_NOT_EXECUTED_NEEDS_OWNER_IDENTITY_AND_INSTALLATION"
        return result
    if not isinstance(identity, dict) or set(identity) != IDENTITY_FIELDS:
        raise ContractError("COHORT_IDENTITY_FIELDS")
    for key, digest in identity.items():
        require_sha(digest, key)
    members = []
    old_words, new_words = [], []
    for member in changes:
        old, new = capture.adapter.tensors[member["tensor_name"]].raw, candidate.tensors[member["tensor_name"]].raw
        members.append({**member, "maximum_update_l2_norm": _factor_radius(old, new)})
        old_words.append(old)
        new_words.append(new)
    params = {"path": str(source_path), "expected_sha256": sha(capture.adapter.raw),
              "identity": identity, "members": members,
              "maximum_update_l2_norm": _factor_radius(b"".join(old_words), b"".join(new_words)),
              "training": {"policy": "inference_only"}}
    params["request_id"] = sha(canonical({"domain": "hepta.laya-act.offline-factor-transport.v1", "params": params}))
    result["isolated_owner_request"] = {"op": "patch", "params": params}
    result["status"] = "PLANNED_NOT_EXECUTED_EXISTING_ISOLATED_COHORT_OWNER"
    return result


def verify_byte_restoration(source: bytes, restored: bytes):
    """Readback check only; it does not claim the owner actually ran."""
    if source != restored:
        raise ContractError("RESTORED_COMPLETE_BYTES_DIFFER")
    return {"complete_bytes_equal": True, "source_sha256": sha(source),
            "restored_sha256": sha(restored), "bytes": len(source),
            "native_execution_claimed": False}


def global_exact_guard(capture, candidate_effective, bindings):
    context = None if bindings is None else bindings.get("global_norm")
    if context is None:
        return {"complete": False, "passed": None, "reason": "OTHER_EFFECTIVE_LAYERS_NOT_BOUND"}
    expected = ["model.act_head.2", "model.scorer.1", "model.scorer.3"]
    if sorted(context.get("required_layer_names", [])) != expected:
        raise ContractError("GLOBAL_LAYER_DOMAIN")
    require_sha(context.get("source_manifest_sha256"), "GLOBAL_SOURCE_MANIFEST")
    others = context.get("other_layers")
    if not isinstance(others, list) or sorted(x.get("name", "") for x in others) != expected[1:]:
        raise ContractError("GLOBAL_OTHER_LAYER_DOMAIN")
    parent2 = squared_norm(capture.parent_effective)
    delta2 = squared_difference(candidate_effective, capture.parent_effective)
    records = []
    for layer in others:
        parent, current = decode(layer["parent_effective_f32le_b64"]), decode(layer["candidate_effective_f32le_b64"])
        if (sha(parent) != require_sha(layer["parent_effective_sha256"])
                or sha(current) != require_sha(layer["candidate_effective_sha256"])):
            raise ContractError("GLOBAL_EFFECTIVE_WORD_HASH")
        if not parent or len(parent) != len(current):
            raise ContractError("GLOBAL_EFFECTIVE_WORD_SHAPE")
        p2, d2 = squared_norm(parent), squared_difference(parent, current)
        parent2 += p2
        delta2 += d2
        records.append({"name": layer["name"], "parent_sha256": sha(parent),
                        "candidate_sha256": sha(current), "parent_squared": fraction_record(p2),
                        "delta_squared": fraction_record(d2)})
    if not parent2:
        raise ContractError("ZERO_GLOBAL_PARENT_NORM")
    limit = Fraction.from_float(float(capture.document["global_relative_limit"]))
    return {"complete": True, "passed": delta2 <= limit * limit * parent2,
            "is_original_norm_report": False,
            "arithmetic": "exact_F32_effective_values_additional_guard",
            "delta_squared": fraction_record(delta2), "parent_squared": fraction_record(parent2),
            "relative_l2_approximate": math.sqrt(float(delta2 / parent2)), "other_layers": records}


def action_metrics(capture, logits, decision_contract=None):
    """Retrospective ACT labels only; target_class is never supervision.

    Optional probability and cost numbers are a binary64 mathematical reference.
    Actual deployment threshold/softmax behavior still needs its original API.
    """
    values = words(logits, 144)
    rows = capture.action_rows_and_labels()
    correct = sum((0 if value(values[2 * i]) >= value(values[2 * i + 1]) else 1) == target for i, target in rows)
    result = {"ACT_rows": len(rows), "ACT_label_source": "parent_correct_true_to_0_false_to_1",
              "PRICE_target_class_used_for_supervision": False, "raw_argmax_correct": correct,
              "raw_argmax_accuracy": correct / len(rows), "research_decision": None,
              "fresh_holdout": False, "original_PRICE_NDU_improvement_claimed": False}
    if decision_contract is None:
        return result
    if (decision_contract.get("act_index") != 0
            or decision_contract.get("escalate_index") != 1):
        raise ContractError("ACT_DECISION_INDEX_CONTRACT")
    temperature = decision_contract.get("temperature")
    threshold = decision_contract.get("probability_threshold")
    multiplier = decision_contract.get("ood_margin_temperature_multiplier")
    if any(type(x) not in (int, float) or not math.isfinite(x) for x in (temperature, threshold, multiplier)):
        raise ContractError("ACT_DECISION_FINITE_CONTRACT")
    if temperature <= 0 or not 0 < threshold < 1 or multiplier <= 0:
        raise ContractError("ACT_DECISION_RANGE")
    records, nll = [], 0.0
    for index, target in rows:
        margin = float(value(values[2 * index]) - value(values[2 * index + 1]))
        normalized = margin / temperature
        probability = 1 / (1 + math.exp(-normalized)) if normalized >= 0 else math.exp(normalized) / (1 + math.exp(normalized))
        ood = abs(margin) > multiplier * temperature
        # A two-logit CE uses this binary64 stable formula; no fitted temperature.
        signed = normalized if target == 0 else -normalized
        nll += max(-signed, 0.0) + math.log1p(math.exp(-abs(signed)))
        records.append({"index": index, "label": target, "margin": margin,
                        "p_act_reference": probability, "ood_reference": ood,
                        "ACT_reference": not ood and probability >= threshold})
    result["research_decision"] = {"implementation": "python_binary64_reference_not_original_softmax",
                                   "temperature": temperature, "probability_threshold": threshold,
                                   "mean_cross_entropy": nll / len(rows),
                                   "ACT_count": sum(x["ACT_reference"] for x in records),
                                   "OOD_count": sum(x["ood_reference"] for x in records), "rows": records}
    return result


def _serialize_replay(replay):
    return {key: ({"bytes": len(item), "sha256": sha(item), "f32le_b64": base64.b64encode(item).decode()}
                  if isinstance(item, bytes) else item) for key, item in replay.items()}


def preflight(capture, candidate, *, bindings=None, use_torch=False, protected_max_absolute=None):
    changes = capture.adapter.changes(candidate, (capture.a_name, capture.b_name))
    binding_result = verify_bindings(capture, bindings)
    a, b = candidate.tensors[capture.a_name].raw, candidate.tensors[capture.b_name].raw
    old_a, old_b = capture.adapter.tensors[capture.a_name].raw, capture.adapter.tensors[capture.b_name].raw
    original_effective = effective_head(capture.base, old_a, old_b)
    candidate_effective = effective_head(capture.base, a, b)
    reference = replay_sequential(capture.hidden, capture.base, capture.bias, a, b)
    factor_delta = squared_difference(old_a + old_b, a + b)
    layer = exact_relative_guard(candidate_effective, capture.parent_effective, 0.005)
    global_guard = global_exact_guard(capture, candidate_effective, bindings)
    decision = None if bindings is None or "profile" not in binding_result["source_and_profile_checks"] else bindings.get("decision_contract")
    report = {"schema": "hepta.laya-act.candidate-preflight.v1", "identity": capture.identity(),
              "candidate_sha256": sha(candidate.raw), "binding": binding_result,
              "changed_words": sum(len(x["edits"]) for x in changes), "changed_tensors": len(changes),
              "factor_word_delta_squared_from_source": fraction_record(factor_delta),
              "effective_delta_squared_from_source": fraction_record(squared_difference(candidate_effective, original_effective)),
              "effective_delta_squared_from_parent_center": fraction_record(squared_difference(candidate_effective, capture.parent_effective)),
              "factor_word_norm_is_effective_budget": False,
              "additional_exact_layer_guard": layer, "additional_exact_global_guard": global_guard,
              "reference": _serialize_replay(reference),
              "reference_vs_captured_unmerged": difference_report(reference["unmerged"], capture.logits),
              "merged_vs_unmerged_reference": difference_report(reference["merged"], reference["unmerged"]),
              "ACT_reference_metrics": action_metrics(capture, reference["unmerged"], decision),
              "torch_graph_oracle": None, "original_norm_report_executed": False,
              "original_inference_function_executed": False, "protected_max_absolute": protected_max_absolute,
              "native_calls": 0, "optimizer_steps": 0, "encoder_calls": 0, "new_labels": 0,
              "quality_admission": False, "production_eligible": False,
              "preflight_complete": False}
    # Protection is a paired candidate-versus-source comparison, never a demand
    # that a different CPU reduction tree equal an old GPU result bit-for-bit.
    source_reference = replay_sequential(capture.hidden, capture.base, capture.bias, old_a, old_b)
    protected_indices = [r["index"] for r in capture.document["rows"] if r["kind"].upper() == "PRICE"]
    select = lambda raw: b"".join(raw[8 * i:8 * (i + 1)] for i in protected_indices)
    protected = difference_report(select(reference["unmerged"]), select(source_reference["unmerged"]))
    protected["row_count"] = len(protected_indices)
    protected["passed"] = None
    if protected_max_absolute is not None:
        if type(protected_max_absolute) not in (int, float) or not math.isfinite(protected_max_absolute) or protected_max_absolute < 0:
            raise ContractError("PROTECTED_ABSOLUTE_LIMIT")
        delta = [abs(value(x) - value(y)) for x, y in zip(words(select(reference["unmerged"])), words(select(source_reference["unmerged"])))]
        protected["passed"] = all(x <= Fraction.from_float(float(protected_max_absolute)) for x in delta)
    report["protected_ACT_outputs_on_PRICE_inputs_reference"] = protected
    if use_torch:
        oracle = torch_replay(capture.hidden, capture.base, capture.bias, a, b)
        source_oracle = torch_replay(capture.hidden, capture.base, capture.bias, old_a, old_b)
        report["torch_graph_oracle"] = _serialize_replay(oracle)
        report["torch_vs_captured_unmerged"] = difference_report(oracle["unmerged"], capture.logits)
        report["torch_vs_integer_reference"] = difference_report(oracle["unmerged"], reference["unmerged"])
        report["torch_merged_vs_unmerged"] = difference_report(oracle["merged"], oracle["unmerged"])
        report["torch_effective_vs_integer_reference"] = difference_report(oracle["effective"], candidate_effective)
        report["protected_ACT_outputs_on_PRICE_inputs_torch"] = difference_report(select(oracle["unmerged"]), select(source_oracle["unmerged"]))
        report["ACT_torch_graph_metrics"] = action_metrics(capture, oracle["unmerged"], decision)
    report["remaining_requirements"] = list(binding_result["missing"]) + [
        "original_deployment_norm_report_with_all_layers", "original_ACT_inference_function",
        "existing_native_owner_execution_and_readback", "independent_quality_data_for_admission"]
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True)
    parser.add_argument("--input-sha256", required=True)
    parser.add_argument("--candidate")
    parser.add_argument("--candidate-sha256")
    parser.add_argument("--bindings")
    parser.add_argument("--bindings-sha256")
    parser.add_argument("--owner-identity")
    parser.add_argument("--owner-source-path")
    parser.add_argument("--torch", action="store_true")
    parser.add_argument("--protected-max-absolute", type=float)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    capture = Capture.from_bytes(read_pinned(args.input, args.input_sha256), args.input_sha256)
    candidate = capture.adapter
    if args.candidate:
        if not args.candidate_sha256:
            parser.error("--candidate requires its complete --candidate-sha256")
        candidate = Adapter.parse(read_pinned(args.candidate, args.candidate_sha256))
    bindings = None
    if args.bindings:
        if not args.bindings_sha256:
            parser.error("--bindings requires its complete --bindings-sha256")
        bindings = unique_json(read_pinned(args.bindings, args.bindings_sha256))
    report = preflight(capture, candidate, bindings=bindings, use_torch=args.torch,
                       protected_max_absolute=args.protected_max_absolute)
    if args.owner_source_path:
        identity = unique_json(Path(args.owner_identity).read_bytes()) if args.owner_identity else None
        report["native_request_plan"] = native_request_plan(capture, candidate, args.owner_source_path, identity)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as stream:
        stream.write(canonical(report))
    print(json.dumps({"output": str(output), "sha256": sha(output.read_bytes()),
                      "candidate_sha256": sha(candidate.raw), "preflight_complete": report["preflight_complete"],
                      "layer_exact_guard": report["additional_exact_layer_guard"]["passed"],
                      "global_exact_guard": report["additional_exact_global_guard"]["passed"],
                      "native_calls": 0, "quality_admission": False}))


if __name__ == "__main__":
    main()
