# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute pinned original Laya APIs on saved tensors, without an encoder.

This adapter never initializes the original whole model, trains, publishes,
modifies a source artifact, or opens the Broker. Original Python definitions
and their small original dependencies are executed from SHA-pinned bytes.
"""
from __future__ import annotations

from pathlib import Path
import struct
import sys
import types

from act_contract import ContractError, load_pinned_module, read_pinned, unique_json
from act_numeric import sha


SOURCE_ORDER = ("integrity", "tokenizer", "model", "resident_model", "resident_action_v2_research")
SNAPSHOT_NAMES = ("parent_scorer_1", "parent_scorer_3", "parent_act_head_2",
                  "base_scorer_1_rows", "base_scorer_3_rows", "base_act_head_2",
                  "bias_scorer_1", "bias_scorer_3", "bias_act_head_2")


def safe_relative(name):
    path = Path(name)
    if not isinstance(name, str) or path.is_absolute() or not path.parts or ".." in path.parts:
        raise ContractError("SNAPSHOT_RELATIVE_PATH")
    return path


def read_snapshot(root, expected_sha256, capture):
    root = Path(root)
    raw = read_pinned(root / "MANIFEST.json", expected_sha256, cap=65536)
    manifest = unique_json(raw)
    if (manifest.get("schema") != "wsp.laya.readonly-head-snapshot.v1"
            or expected_sha256 != capture.document["head_manifest_sha256"]
            or manifest.get("latest_adapter_sha256") != sha(capture.adapter.raw)
            or manifest.get("parent_adapter_sha256") != capture.document["parent_adapter_sha256"]
            or manifest.get("base_manifest_sha256") != capture.document["base_manifest_sha256"]
            or manifest.get("parent_anchor_is_actual_F32_norm_reference") is not True
            or manifest.get("scorer_1_base_rows") != [0, 1, 2, 3]
            or manifest.get("scorer_3_base_rows") != [0]):
        raise ContractError("ORIGINAL_SNAPSHOT_BINDING")
    entries = {item["name"]: item for item in manifest["tensors"]}
    if len(entries) != len(manifest["tensors"]) or set(entries) != set(SNAPSHOT_NAMES):
        raise ContractError("ORIGINAL_SNAPSHOT_DOMAIN")
    tensors, evidence = {}, {}
    for name in SNAPSHOT_NAMES:
        item = entries[name]
        if (item.get("dtype") != "float32" or not 0 < item["bytes"] <= 3 * 1024 * 1024
                or item.get("layout") != "C_CONTIGUOUS_LITTLE_ENDIAN_RAW_WORDS"):
            raise ContractError("ORIGINAL_SNAPSHOT_LAYOUT")
        fragments, offset = [], 0
        for part in item["parts"]:
            if part["offset"] != offset:
                raise ContractError("ORIGINAL_SNAPSHOT_PART_OFFSET")
            data = read_pinned(root / safe_relative(part["name"]), part["sha256"], cap=1024 * 1024)
            if len(data) != part["bytes"]:
                raise ContractError("ORIGINAL_SNAPSHOT_PART_SIZE")
            fragments.append(data)
            offset += len(data)
        data = b"".join(fragments)
        if len(data) != item["bytes"] or sha(data) != item["sha256"]:
            raise ContractError("ORIGINAL_SNAPSHOT_TENSOR_SHA")
        tensors[name] = (data, tuple(item["shape"]))
        evidence[name] = {"bytes": len(data), "shape": item["shape"], "sha256": sha(data)}
    for name, expected in (("parent_act_head_2", capture.parent_effective),
                           ("base_act_head_2", capture.base), ("bias_act_head_2", capture.bias)):
        if tensors[name][0] != expected:
            raise ContractError("CAPTURE_SNAPSHOT_HEAD_MISMATCH")
    return tensors, {"manifest_sha256": sha(raw), "tensors": evidence,
                     "source_basis": "ACTUAL_STORED_PARENT_EFFECTIVE_NORM_ANCHORS"}


def tensor_bytes(tensor):
    tensor = tensor.detach().cpu().contiguous()
    if str(tensor.dtype) != "torch.float32":
        raise ContractError("ORIGINAL_ORACLE_OUTPUT_DTYPE")
    return tensor.numpy().astype("<f4", copy=False).tobytes()


def load_context(specification, capture):
    import torch

    directory = Path(specification["source_directory"])
    package_name = "_wsp_pinned_laya_cell"
    if package_name in sys.modules:
        raise ContractError("ORIGINAL_ORACLE_PACKAGE_ALREADY_LOADED")
    package = types.ModuleType(package_name)
    package.__path__ = [str(directory)]
    package.__package__ = package_name
    sys.modules[package_name] = package
    modules, source_evidence = {}, {}
    for name in SOURCE_ORDER:
        expected = specification["sources"][name + ".py"]
        path = directory / (name + ".py")
        modules[name] = load_pinned_module(path, expected, module_name=package_name + "." + name)
        source_evidence[name] = {"sha256": expected, "path": str(path), "original_bytes_executed": True}
    candidate_spec = specification["candidate_manifest"]
    candidate_raw = read_pinned(candidate_spec["path"], candidate_spec["sha256"])
    candidate = unique_json(candidate_raw)
    config_spec = specification["config"]
    config_raw = read_pinned(config_spec["path"], config_spec["sha256"])
    config = unique_json(config_raw)
    profile = candidate["action_training_profile"]
    integrity = modules["integrity"]
    if (candidate.get("adapter_sha256") != capture.document["latest_adapter_sha256"]
            or candidate.get("candidate_id") != integrity.digest({k: v for k, v in candidate.items() if k != "candidate_id"})
            or profile.get("profile_id") != specification["action_profile_id"]
            or candidate["profile"] != modules["resident_model"].PROFILE
            or config["profile"] != modules["resident_model"].PROFILE):
        raise ContractError("ORIGINAL_CANDIDATE_CONFIG_PROFILE_BINDING")
    modules["resident_action_v2_research"]._check_profile(profile)
    tensors, snapshot_evidence = read_snapshot(specification["snapshot_directory"],
                                               capture.document["head_manifest_sha256"], capture)

    def tensor(raw, shape):
        result = torch.frombuffer(bytearray(raw), dtype=torch.float32).clone().reshape(shape)
        if not torch.isfinite(result).all():
            raise ContractError("ORIGINAL_SNAPSHOT_NONFINITE")
        return result

    parents = {}
    adapters = {}
    construction = {}
    # A RowLoRA wrapper can change only its declared rows. All other original
    # base rows therefore equal the stored actual parent effective rows.
    # Replace the editable rows with separately pinned frozen base rows.
    # No full checkpoint is opened and no fake zero rows enter the denominator.
    for index, (path, suffix, rows, rank) in enumerate((
            ("scorer.1", "scorer_1", [0, 1, 2, 3], 2),
            ("scorer.3", "scorer_3", [0], 1))):
        parent_raw, shape = tensors["parent_" + suffix]
        if shape != ((768, 768) if index == 0 else (1, 768)):
            raise ContractError("ORIGINAL_PRICE_HEAD_SHAPE")
        parent = tensor(parent_raw, shape)
        base_weight = parent.clone()
        base_rows, base_shape = tensors["base_" + suffix + "_rows"]
        if base_shape != (len(rows), 768):
            raise ContractError("ORIGINAL_PRICE_BASE_ROWS_SHAPE")
        base_weight[rows] = tensor(base_rows, base_shape)
        base = torch.nn.Linear(shape[1], shape[0], bias=True, dtype=torch.float32)
        with torch.no_grad():
            base.weight.copy_(base_weight)
            bias_raw, bias_shape = tensors["bias_" + suffix]
            base.bias.copy_(tensor(bias_raw, bias_shape))
        wrapper = modules["model"].RowLoRALinear(base, rows, rank, 20261007 + index)
        with torch.no_grad():
            for factor in ("A", "B"):
                stored = capture.adapter.tensors["model." + path + "." + factor]
                getattr(wrapper, factor).copy_(tensor(stored.raw, stored.shape))
        wrapper.requires_grad_(False).eval()
        adapters[path], parents[path] = wrapper, parent
        construction[path] = {"full_parent_reference_sha256": sha(parent_raw),
                              "frozen_editable_base_rows_sha256": sha(base_rows),
                              "reconstructed_full_base_sha256": sha(tensor_bytes(base_weight)),
                              "outside_rows_basis": "ORIGINAL_RowLoRALinear_ONLY_DECLARED_ROWS_CAN_CHANGE",
                              "full_checkpoint_current_bytes_read": False}
    base = torch.nn.Linear(256, 2, bias=True, dtype=torch.float32)
    with torch.no_grad():
        base.weight.copy_(tensor(capture.base, (2, 256)))
        base.bias.copy_(tensor(capture.bias, (2,)))
    wrapper = modules["resident_model"].MaskedActionLinear(base)
    wrapper.requires_grad_(False).eval()
    adapters["act_head.2"] = wrapper
    parents["act_head.2"] = tensor(capture.parent_effective, (2, 256))
    context = {"modules": modules, "adapters": adapters, "parents": parents,
               "hidden": tensor(capture.hidden, (72, 256)), "profile": profile,
               "tensor": tensor, "specification": specification,
               "evidence": {"sources": source_evidence,
                            "candidate_manifest_sha256": sha(candidate_raw),
                            "candidate_id": candidate["candidate_id"],
                            "config_sha256": sha(config_raw), "profile_id": profile["profile_id"],
                            "config_and_candidate_objective_equal": config["objective"] == candidate["objective"],
                            "candidate_objective_digest": integrity.digest(candidate["objective"]),
                            "config_objective_digest": integrity.digest(config["objective"]),
                            "snapshot": snapshot_evidence, "base_construction": construction,
                            "original_whole_cell_initialized": False,
                            "original_PRICE_forward_executed": False}}
    return context


def replay_original(context, capture, candidate):
    import torch
    wrapper = context["adapters"]["act_head.2"]
    with torch.no_grad():
        for factor, name in (("A", capture.a_name), ("B", capture.b_name)):
            stored = candidate.tensors[name]
            getattr(wrapper, factor).copy_(context["tensor"](stored.raw, stored.shape))
        logits = wrapper(context["hidden"])
        effective = wrapper.full_effective_weight()
        # Execute the unmodified original method on its complete three-layer
        # contract. The lightweight receiver excludes the unused encoder.
        receiver = types.SimpleNamespace(adapters=context["adapters"], parent_effective=context["parents"])
        norm = context["modules"]["model"].TradingDecisionCell.norm_report(receiver)
        inference = context["modules"]["resident_action_v2_research"].v2_action_inference(logits, context["profile"])
    if set(norm["layers"]) != {"scorer.1", "scorer.3", "act_head.2"}:
        raise ContractError("ORIGINAL_NORM_INCOMPLETE_DOMAIN")
    labels = capture.action_rows_and_labels()
    selected = [inference["recommendations"][i] for i, _ in labels]
    accepts = [signal == "RESEARCH_ONLY_ACT_CANDIDATE" for signal in selected]
    costs = [0.0 if accept and label == 0 else 3.0 if accept else 0.5
             for accept, (_, label) in zip(accepts, labels)]
    decisions = {"ACT_count": sum(accepts), "mean_cost": sum(costs) / len(costs),
                 "rows": len(labels), "PRICE_labels_used": False,
                 "original_v2_action_inference_executed": True,
                 "cost_formula": "0 correct ACT; 3 incorrect ACT; 0.5 ESCALATE",
                 "cost_formula_scope": "ORIGINAL_PROFILE_COSTS_EVALUATED_ON_CAPTURE_PARENT_CORRECTNESS",
                 "inference": inference}
    return {"unmerged": tensor_bytes(logits), "effective": tensor_bytes(effective),
            "norm_report": norm, "decisions": decisions,
            "original_MaskedActionLinear_forward_executed": True,
            "original_full_effective_weight_executed": True,
            "original_three_layer_norm_report_executed": True,
            "encoder_forward_calls": 0, "PRICE_forward_calls": 0, "optimizer_steps": 0}


def recheck_source_identity(context):
    specification = context["specification"]
    for name in SOURCE_ORDER:
        read_pinned(Path(specification["source_directory"]) / (name + ".py"),
                    specification["sources"][name + ".py"], cap=1024 * 1024)
    for key in ("candidate_manifest", "config"):
        item = specification[key]
        read_pinned(item["path"], item["sha256"])
    return {"source_and_profile_paths_still_match_frozen_sha256": True,
            "source_model_or_config_mutation_calls": 0}
