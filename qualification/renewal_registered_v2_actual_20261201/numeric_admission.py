# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read frozen prior receipts and bind the actual v2 return; no numerical replay."""
import json
from pathlib import Path

PROFILE = "renewal_gen0_fixed_b147_fused_tanh_exp235_trial_v2"
METHOD = "renewal-gen0-fixed-b147-fused-tanh-exp235-certified-candidate-v2"
GRAPH_PROFILE = "hepta.renewal.complete-fixed-b-source-graph.fused-tanh-exp235.v2"
MATH_SHA = "f8169d5b65658cf7e1a3ebba0726ad4212e7b08e8ef87c2eab69bfe25c41caac"
ROLES = {
    "controls_result", "controls_readback", "root_build_result", "root_build_readback",
    "root_binary_manifest", "probe_result", "probe_readback", "probe_owner", "probe_external",
    "graph_identity", "graph_identity_source",
}
NEW_GATES = {
    "frozen_v2_prior_receipts_admitted_before_original_inputs",
    "v2_prepared_math_and_method_bound_without_compute",
    "v2_numeric_binding_matches_all_returned_stages",
    "v2_generated_graph_matches_independently_qualified_identity",
    "v2_tanh_and_raw4_work_completely_accounted",
    "v2_completed_recovery_preserves_original_numeric_identity",
}
EXPECTED_WORK = {
    "decision_nodes": 306, "positive_edges": 318, "hidden_forwards": 306, "head_forwards": 306,
    "compatible_tanh_calls_attempted": 14688, "compatible_tanh_calls_returned": 14688,
    "compatible_tanh_fused_fma_returned": 235008,
    "compatible_tanh_unfused_mul_add_returned": 235008, "raw4_words_retained": 1224,
}


def binding():
    return dict(graph_profile=GRAPH_PROFILE, math_source_sha256=MATH_SHA,
        math_source_not_executable_attestation=True, full_head_consumes_trace_six_words=True,
        tanh_selected_variant="fused", unfused_tanh_diagnostic_retained=True,
        tanh_fused_and_unfused_rounds_each=16, encoder_or_raw4_parity_verified=False,
        five_parent_numpy_gate_verified=False)


def require(condition, label):
    if not condition:
        raise ValueError(label)


def admit(protocol, original_root, io, source, work):
    """The frozen protocol is a reviewed trusted-controller commitment, not a caller assertion."""
    declared = protocol["prerequisites"]
    require(declared["status"] == "FROZEN_ORIGINAL_RECEIPTS", "unfrozen v2 prerequisites")
    require(declared["authority"] == "TRUSTED_CONTROLLER_FULL_ORIGINAL_READBACK", "explicit evidence trust boundary")
    require(set(declared["files"]) == ROLES, "complete exact v2 prerequisite set")
    require(protocol["profile"]["trial"] == PROFILE and protocol["profile"]["method"] == METHOD
            and protocol["math_source_sha256"] == MATH_SHA, "v2 source/method fixed")
    records, raw_files, pins = {}, {}, {}
    for role in sorted(ROLES):
        item = declared["files"][role]
        require(type(item) is dict and set(item) == {"path", "bytes", "sha256"}, "exact prerequisite whole pin")
        require(type(item["bytes"]) is int and 0 < item["bytes"] <= 524288
                and type(item["sha256"]) is str and len(item["sha256"]) == 64
                and all(c in "0123456789abcdef" for c in item["sha256"]), "non-null frozen prerequisite pin")
        path = source.relative(Path(original_root), item["path"])
        work["v2_prior_reads_attempted"] = work.get("v2_prior_reads_attempted", 0) + 1
        raw = io.read_bound(path, item["sha256"], 524288)
        require(len(raw) == item["bytes"], "complete prior byte count")
        work["v2_prior_reads_completed"] = work.get("v2_prior_reads_completed", 0) + 1
        work["v2_prior_bytes_read"] = work.get("v2_prior_bytes_read", 0) + len(raw)
        raw_files[role] = raw
        pins[role] = dict(bytes=len(raw), sha256=io.sha(raw))
        records[role] = source.parsed(raw)

    controls, control_read = records["controls_result"], records["controls_readback"]
    require(controls["schema"] == "hepta-registered-numeric-optin-official-controls-v1"
            and controls["source_commit"] == "c90ac5460b7f9113f0544e42e14dc134cbeea15b"
            and controls["complete"] is True and controls["control_completion_unknown"] is False
            and controls["public_controls_executed"] == 5 and controls["new_controls_passed"] == 4
            and controls["legacy_inverse_regressions_passed"] == 1, "original four-plus-one control terminal")
    require(control_read["source_commit"] == controls["source_commit"]
            and control_read["all_five_exact_names_matched"] is True
            and control_read["all_five_separate_processes_reaped"] is True, "independent original controls readback")

    build, built, build_read = (records[k] for k in ("root_build_result", "root_binary_manifest", "root_build_readback"))
    require(build["schema"] == "hepta-combined-v2-root-build-v1" and build["complete"] is True
            and build["root_build_attempts"] == 1 and build["root_executable_invocations"] == 0
            and build["test_invocations"] == 0, "one complete root-only build")
    require(built["schema"] == "hepta.combined-v2.root-only-executable.v1"
            and built["source_commit"] == protocol["runtime_source_commit"] == build["source_commit"]
            and built["source_tree"] == build["source_tree"]
            and built["math_source_sha256"] == MATH_SHA
            and built["binary"] == build["root_binary"]
            and built["binary"]["sha256"] == protocol["runtime_release_elf_sha256"]
            and built["binary"]["bytes"] == protocol["runtime_release_elf_bytes"]
            and build["root_binary_manifest"] == pins["root_binary_manifest"], "actual root manifest/ELF/source identity")
    require(build_read["schema"] == "hepta-combined-v2-root-build-readback-v1"
            and build_read["complete"] is True
            and build_read["official"]["conclusion"] == "success"
            and build_read["source_commit"] == built["source_commit"]
            and build_read["source_tree"] == built["source_tree"]
            and build_read["build_result"] == pins["root_build_result"]
            and build_read["root_binary_manifest"] == pins["root_binary_manifest"]
            and build_read["binary"] == {k: built["binary"][k] for k in ("bytes", "sha256")}
            and build_read["source_archive"] == built["source_archive"]
            and build_read["complete_root_elf_verified"] is True
            and build_read["source_archive_full_verified"] is True, "whole official root artifact readback")

    result, readback, owner, external = (records[k] for k in ("probe_result", "probe_readback", "probe_owner", "probe_external"))
    require(result["schema"] == "hepta.combined-v2-five-graph-result.v1"
            and result["scope"] == "ORIGINAL_FIVE_GEN0_V2"
            and all(result[k] is True for k in ("all_word_parity", "complete_diagnostic", "cleanup_certain", "source_and_numeric_gates"))
            and result["error"] is None and result["native_child_launch_attempts"] == 1, "original five-graph complete return")
    require(owner["schema"] == "hepta.combined-v2.owned-final.v1"
            and owner["complete_diagnostic_qualified"] is True
            and owner["new_combined_v2_five_graph_parity_qualified"] is True
            and owner["error"] is None and owner["result"] == pins["probe_result"]
            and owner["study_protocol_sha256"] == result["study_protocol_sha256"], "five-graph owned result identity")
    process = owner["original_process_result"]
    require(process["terminal"] == "SUCCEEDED" and process["child_exit_code"] == 0
            and process["child_signal"] is None
            and all(process[k] is True for k in ("child_reaped", "cleanup_certain", "process_group_terminated", "scientific_cost_complete")),
            "five-graph actual process lifecycle")
    require(external["schema"] == "hepta.combined-v2.external-wait.v1"
            and external["exit_code"] == 0 and external["reaped"] is True and external["error"] is None,
            "original external waiter exit")
    require(readback["schema"] == "hepta.combined-v2.independent-original-readback.v1"
            and readback["complete"] is True and readback["result"] == pins["probe_result"]
            and readback["external"] == pins["probe_external"]
            and readback["archive"] == owner["archive"]
            and readback["all_archive_crc_sha_and_outer_bytes_equal"] is True
            and readback["all_12_frames_hash_authenticated"] is True
            and readback["new_v2_five_graph_bitwise_parity_qualified"] is True
            and [r["fit"] for r in readback["per_fit"]] == [11, 23, 37, 53, 71]
            and all(r["all_word_and_edge_checks"] is True for r in readback["per_fit"]), "independent full five-graph readback")

    graph, origin = records["graph_identity"], records["graph_identity_source"]
    require(origin["schema"] == "hepta.combined-v2.fit53-identity-projection.v1"
            and origin["identity_json"] == pins["graph_identity"]
            and origin["archive"] == readback["archive"]
            and origin["archive_member"] == "attempt/native/NATIVE.bin", "fit53 original-frame projection binding")
    require(graph["fit"] == 53 and graph["profile"] == GRAPH_PROFILE
            and graph["numeric_math_source_sha256"] == MATH_SHA
            and graph["checkpoint_sha256"] == "56f1440b6ac62ed8c35edbeabfff7503e8aab4c5d739f9dc1487f6845890e437"
            and graph["public_sha256"] == "30278de019c3713afa14669099adab401ab918d181fb6a1e04fbe47e5931331b",
            "same frozen fit53 source and generated-graph profile")
    require(result["native_completion"]["source"]["math_source_sha256"] == MATH_SHA
            and result["quality"] is False and result["registered_transaction_executed"] is False
            and readback["registered_transaction_verified"] is False and readback["old_0_of_5_unchanged"] is True,
            "scope and old result preservation")
    return dict(pins=pins, graph_identity=graph,
                authority="Frozen protocol binds trusted-controller full original byte readback; these JSON booleans are not independent provider signatures."), raw_files


def prepared_matches(prepared):
    semantic = prepared["semantic_binding"]
    return (prepared["numeric_profile"] == binding() and semantic["method"] == METHOD
            and semantic["arithmetic_profile"] == GRAPH_PROFILE
            and semantic["numeric_contract"] == "fused-tanh-exp235-trace19-six-score-consumer-v2")


def returned_gates(completed, certificate, full_execution, qualified_graph):
    execution, trial = completed["native_execution"], completed["trial"]
    records = (completed, execution, certificate, full_execution, trial["native_fixed_b_binding"])
    work = execution["graph_work"]
    return dict(
        v2_numeric_binding_matches_all_returned_stages=all(r["numeric_profile"] == binding() for r in records),
        v2_generated_graph_matches_independently_qualified_identity=certificate["graph"] == qualified_graph,
        v2_tanh_and_raw4_work_completely_accounted=(all(type(work.get(k)) is int and work[k] == n for k, n in EXPECTED_WORK.items())
            and full_execution["work"]["phases"]["graph"] == work),
    )


def recovery_matches(recovered):
    return (recovered["method"] == METHOD and recovered["numeric_profile"] == binding()
            and recovered["trial"]["native_fixed_b_binding"]["numeric_profile"] == binding())


def qualified_native(native):
    return (native.get("numeric_profile") == binding()
            and type(native.get("graph_work")) is dict
            and all(type(native["graph_work"].get(k)) is int and native["graph_work"][k] == n
                    for k, n in EXPECTED_WORK.items()))
