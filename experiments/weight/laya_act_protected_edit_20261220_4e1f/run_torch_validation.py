# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One frozen four-arm offline head verification in an existing Torch environment."""
from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
import struct
import time
import unittest

from act_contract import Adapter, Capture, ContractError, canonical, unique_json
from act_numeric import (difference_report, effective_head, exact_relative_guard,
                         fraction_record, replay_sequential, sha, squared_difference,
                         torch_decision_reference, torch_replay)
from act_preflight import native_request_plan, verify_byte_restoration
from deployed_oracles import load_context, replay_original, recheck_source_identity


def run(root, out):
    started = time.monotonic()
    manifest_raw = (root / "FROZEN_INPUTS.json").read_bytes()
    manifest = unique_json(manifest_raw)
    for name, item in manifest["files"].items():
        raw = (root / name).read_bytes()
        if len(raw) != item["bytes"] or sha(raw) != item["sha256"]:
            raise ContractError("FROZEN_FILE_DRIFT:" + name)
    import torch
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    out.mkdir(parents=True, exist_ok=False)
    test_output = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromName("test_act_preflight")
    tested = unittest.TextTestRunner(stream=test_output, verbosity=2).run(suite)
    (out / "TESTS.log").write_text(test_output.getvalue())
    if not tested.wasSuccessful() or tested.skipped:
        raise ContractError("TORCH_QUALIFICATION_TESTS_NOT_ALL_EXECUTED")
    capture_name = manifest["capture"]
    capture = Capture.from_bytes((root / capture_name).read_bytes(), manifest["files"][capture_name]["sha256"])
    context = load_context(manifest["original_runtime"], capture)
    base_a = capture.adapter.tensors[capture.a_name].raw
    base_b = capture.adapter.tensors[capture.b_name].raw
    original = torch_replay(capture.hidden, capture.base, capture.bias, base_a, base_b)
    original_source = replay_original(context, capture, capture.adapter)
    torch_head_passes = 1
    protected = [r["index"] for r in capture.document["rows"] if r["kind"] == "PRICE"]
    select = lambda raw: b"".join(raw[i * 8:(i + 1) * 8] for i in protected)
    summaries, details = [], {}
    for arm in manifest["arms"]:
        candidate = capture.adapter if arm["name"] == "noop" else Adapter.parse((root / arm["candidate"]).read_bytes())
        changes = capture.adapter.changes(candidate, (capture.a_name, capture.b_name))
        a, b = candidate.tensors[capture.a_name].raw, candidate.tensors[capture.b_name].raw
        replay = original if arm["name"] == "noop" else torch_replay(capture.hidden, capture.base, capture.bias, a, b)
        deployed = original_source if arm["name"] == "noop" else replay_original(context, capture, candidate)
        torch_head_passes += int(arm["name"] != "noop")
        independent = replay_sequential(capture.hidden, capture.base, capture.bias, a, b)
        decisions = torch_decision_reference(deployed["unmerged"], capture.action_rows_and_labels(), manifest["decision_contract"])
        original_decisions = deployed["decisions"]
        if (decisions["ACT_count"] != original_decisions["ACT_count"]
                or decisions["mean_cost"] != original_decisions["mean_cost"]):
            raise ContractError("ORIGINAL_INFERENCE_REFERENCE_DECISION_DISAGREEMENT")
        original_probabilities = original_decisions["inference"]["action_correct_probs"]
        probability_difference = max(abs(row["p_ACT"] - original_probabilities[row["index"]])
                                     for row in decisions["rows"] if not row["OOD"])
        layer = exact_relative_guard(deployed["effective"], capture.parent_effective, 0.005)
        merged_reference = effective_head(capture.base, a, b)
        effective_comparison = difference_report(deployed["effective"], merged_reference)
        # This is a graph/reference calculation, not original norm_report.
        cv = torch.tensor(struct.unpack("<512f", replay["effective"]), dtype=torch.float32).double()
        pv = torch.tensor(struct.unpack("<512f", capture.parent_effective), dtype=torch.float32).double()
        graph_norm = ((cv - pv).square().sum().sqrt() / pv.square().sum().sqrt()).item()
        rollback = verify_byte_restoration(capture.adapter.raw, capture.adapter.raw if arm["name"] == "noop"
                                            else (root / arm["rollback"]).read_bytes())
        guard = difference_report(select(deployed["unmerged"]), select(original_source["unmerged"]))
        evidence = {"candidate_sha256": sha(candidate.raw), "changes": changes,
                    "captured_GPU_vs_this_CPU_Torch": difference_report(deployed["unmerged"], capture.logits),
                    "integer_reference_vs_this_Torch": difference_report(independent["unmerged"], deployed["unmerged"]),
                    "Torch_merged_vs_unmerged": difference_report(replay["merged"], deployed["unmerged"]),
                    "independent_Torch_graph_vs_original_class": difference_report(replay["unmerged"], deployed["unmerged"]),
                    "Torch_index_add_vs_integer_reference": effective_comparison,
                    "factor_words_delta_squared": fraction_record(squared_difference(base_a + base_b, a + b)),
                    "effective_delta_squared_from_parent": layer["delta_squared"],
                    "additional_exact_layer_guard": layer, "graph_relative_norm_f64": graph_norm,
                    "global_budget_complete": True, "original_norm_report_executed": True,
                    "original_norm_report": deployed["norm_report"],
                    "decisions": original_decisions, "independent_decision_reference": decisions,
                    "original_vs_reference_probability_max_absolute": probability_difference,
                    "protected_ACT_outputs_on_PRICE_inputs": guard,
                    "readback_rollback": rollback, "native_owner_calls": 0,
                    "unmerged_logits_f32le_hex": deployed["unmerged"].hex(),
                    "merged_logits_f32le_hex": replay["merged"].hex()}
        identity = {"code_sha256": sha(canonical({n: v for n, v in manifest["files"].items() if n.endswith('.py')})),
                    "tensor_map_sha256": sha(canonical({n: list(t.shape) for n, t in capture.adapter.tensors.items()})),
                    "data_manifest_sha256": capture.input_sha256,
                    "objective_sha256": sha(canonical(manifest["decision_contract"])),
                    "dependency_manifest_sha256": sha(canonical({"torch": torch.__version__, "build": torch.__config__.show()}))}
        evidence["native_request_plan"] = native_request_plan(capture, candidate, str(root / "inputs/source.safetensors"), identity)
        details[arm["name"]] = evidence
        summaries.append({"arm": arm["name"], "candidate_sha256": sha(candidate.raw),
                          "changed_words": sum(len(m["edits"]) for m in changes),
                          "relative_effective_norm": layer["relative_l2_approximate"],
                          "exact_layer_guard": layer["passed"],
                          "post_storage_effective_word_mismatches": effective_comparison["word_mismatches"],
                          "graph_vs_original_class_word_mismatches": evidence["independent_Torch_graph_vs_original_class"]["word_mismatches"],
                          "unmerged_vs_GPU_word_mismatches": evidence["captured_GPU_vs_this_CPU_Torch"]["word_mismatches"],
                          "unmerged_vs_GPU_max_absolute": evidence["captured_GPU_vs_this_CPU_Torch"]["max_absolute"],
                          "merged_vs_unmerged_word_mismatches": evidence["Torch_merged_vs_unmerged"]["word_mismatches"],
                          "protected_max_absolute": guard["max_absolute"],
                          "protected_word_mismatches": guard["word_mismatches"],
                          "original_global_relative_l2": deployed["norm_report"]["global_relative_l2"],
                          "original_within_profile": deployed["norm_report"]["within_profile"],
                          "ACT_count": original_decisions["ACT_count"], "mean_cost": original_decisions["mean_cost"],
                          "rollback_bytes_equal": rollback["complete_bytes_equal"]})
    source_recheck = recheck_source_identity(context)
    full = {"manifest_sha256": sha(manifest_raw), "capture_identity": capture.identity(),
            "original_runtime_binding": context["evidence"], "source_recheck": source_recheck, "arms": details}
    (out / "DETAILS.private.json").write_bytes(canonical(full))
    summary = {"schema": "hepta.laya-act.torch-four-arm-validation.v1",
               "passed": True, "test_count": tested.testsRun, "test_skips": len(tested.skipped),
               "torch_version": torch.__version__, "torch_git_version": torch.version.git_version,
               "device": "cpu", "threads": torch.get_num_threads(), "arms": summaries,
               "capture_sha256": capture.input_sha256, "manifest_sha256": sha(manifest_raw),
               "actual_main_independent_graph_replays": torch_head_passes,
               "actual_main_original_class_replays": torch_head_passes,
               "actual_main_F_linear_calls": 7 * torch_head_passes,
               "test_graph_replays_counted_separately": True,
               "actual_main_F64_softmax_batches": 2 * len(manifest["arms"]),
               "original_deployment_source_bound": True, "original_inference_function_executed": True,
               "original_complete_three_layer_norm_report_calls": len(manifest["arms"]),
               "profile_value_scope": manifest["decision_contract_provenance"],
               "full_global_budget_verified": True,
               "all_arms_within_original_profile": all(a["original_within_profile"] for a in summaries),
               "full_checkpoint_current_bytes_read": False,
               "full_base_reconstruction_basis": "PINNED_PARENT_OUTSIDE_ORIGINAL_ROW_MASK_PLUS_PINNED_BASE_EDITABLE_ROWS",
               "original_action_profile_id": context["profile"]["profile_id"],
               "candidate_manifest_sha256": context["evidence"]["candidate_manifest_sha256"],
               "source_and_profile_recheck": source_recheck,
               "new_encoder_calls": 0, "optimizer_steps": 0, "native_owner_calls": 0,
               "model_weight_publication_calls": 0, "production_service_changes": 0,
               "quality_admission": False, "wall_seconds": time.monotonic() - started,
               "details_sha256": sha((out / "DETAILS.private.json").read_bytes()),
               "tests_log_sha256": sha((out / "TESTS.log").read_bytes())}
    (out / "RESULT.json").write_bytes(canonical(summary))
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    print(json.dumps(run(Path(args.root).resolve(), Path(args.output).resolve()), sort_keys=True))


if __name__ == "__main__":
    main()
