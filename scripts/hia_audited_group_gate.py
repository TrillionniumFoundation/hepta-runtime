#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind independently executed audited profile groups to one source pair and run."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
NATIVE_SOURCE = ("tests/hia_native_helper_mcp_integration.py",
                 524529, "a5884fe77a19e63de4b4d34964d4ad5d4bb07582707c911731e13e68d7553970")
GROUPS = {
    "native-scalar": {
        "flags": [
            "--assembly-v2",
            "--native-slot-status",
            "--selfhost-object-producer",
            "--selfhost-scalar-shared-producer",
            "--selfhost-scalar-shared-execution",
            "--selfhost-scalar-leaf-execution"
        ],
        "checks": [
            "actual_identity_image_accept_and_reject",
            "actual_request_profile_and_helper_bound_report_retained",
            "actual_tools_list_and_frozen_family_contract_match",
            "assembly_v2_restart_replays_without_new_job",
            "assembly_v2_twelve_tool_native_cycle",
            "common_catalog_and_native_installation",
            "eleven_tool_scripted_loop",
            "fixed_candidate_source_preserved",
            "native_leaf_execution_MCP_adoption_replay_keeps_original_owner",
            "native_leaf_execution_fresh_proof_full_RX_and_full_RAX_observed",
            "native_leaf_execution_held_and_future_leases_survive_rollback",
            "native_leaf_execution_pair_actual_MCP_evaluated_all_256_inputs",
            "native_leaf_execution_released_lease_refused",
            "native_leaf_execution_unknown_external_costs_not_promoted",
            "native_leaf_explicit_plans_and_HIA_object_final_bytes_bound",
            "native_lease_survives_rollback_and_release_refuses",
            "native_slot_status_actual_MCP_SSH_journal13_ledger2",
            "native_slot_status_key_conflict_keeps_original_owner",
            "native_slot_status_restart_keeps_original_snapshot_and_provenance",
            "native_slot_status_same_key_replay_new_key_fresh",
            "old_operation_observed_through_native_owner",
            "restart_exact_replay_without_new_job",
            "reviewed_and_current_runtime_catalog_original_controls",
            "selfhost_MCP_object_executed_all_256_u8_inputs",
            "selfhost_MCP_object_matches_public_CLI_object",
            "selfhost_cold_B3_installed_through_actual_MCP_and_SSH",
            "selfhost_execution_MCP_adoption_replay_keeps_original_owner",
            "selfhost_execution_fresh_proof_full_RX_and_full_RAX_observed",
            "selfhost_execution_held_and_future_leases_survive_rollback",
            "selfhost_execution_original_object_and_final_bytes_retained",
            "selfhost_execution_pair_actual_MCP_evaluated_all_256_inputs",
            "selfhost_execution_released_lease_refused",
            "selfhost_execution_unknown_external_costs_not_promoted",
            "selfhost_object_receipt_and_same_producer_encoding",
            "selfhost_scalar_leaf_evaluation_and_adoption_refused",
            "selfhost_scalar_leaf_five_queries_bind_actual_object_and_final",
            "selfhost_scalar_leaf_proof_replay_preserves_original_result",
            "selfhost_scalar_leaf_through_actual_MCP_and_SSH",
            "selfhost_scalar_shared_evaluation_and_adoption_refused",
            "selfhost_scalar_shared_five_queries_bind_actual_object_and_final",
            "selfhost_scalar_shared_proof_replay_preserves_original_result",
            "selfhost_scalar_shared_through_actual_MCP_and_SSH",
            "typed_workspace_actual_MCP_SSH_compile_only",
            "typed_workspace_machine_proof_and_execution_routes_refused",
            "typed_workspace_original_raw_module_Core_ELF_binding",
            "typed_workspace_restart_replay_keeps_original_owner",
            "wrong_pin_unknown_keeps_original_job_across_restart"
        ]
    },
    "native-arm64": {
        "flags": [
            "--hosted-arm64-objects",
            "--hosted-arm64-object-proofs",
            "--hosted-arm64-native-owners",
            "--hosted-arm64-native-core-owners",
            "--hosted-arm64-native-json-core-owners"
        ],
        "checks": [
            "actual_identity_image_accept_and_reject",
            "actual_request_profile_and_helper_bound_report_retained",
            "actual_tools_list_and_frozen_family_contract_match",
            "common_catalog_and_native_installation",
            "eleven_tool_scripted_loop",
            "fixed_candidate_source_preserved",
            "hosted-arm64-android_actual_MCP_SSH_object_and_original_worker",
            "hosted-arm64-android_target_bytes_receipt_replay_and_Core_only_scope",
            "hosted-arm64-macos_actual_MCP_SSH_object_and_original_worker",
            "hosted-arm64-macos_target_bytes_receipt_replay_and_Core_only_scope",
            "hosted-arm64-proof-android_actual_installed_MCP_SSH_owned_refinement",
            "hosted-arm64-proof-android_original_queries_terminal_and_replay_scope",
            "hosted-arm64-proof-macos_actual_installed_MCP_SSH_owned_refinement",
            "hosted-arm64-proof-macos_original_queries_terminal_and_replay_scope",
            "hosted_arm64_proof_actual_sdist_wheel_and_installed_source_binding",
            "native-arm64-owner-core-android_Core_only_refinement_refused",
            "native-arm64-owner-core-android_actual_installed_MCP_SSH_two_owner_object",
            "native-arm64-owner-core-android_selected_identity_original_receipt_and_replay",
            "native-arm64-owner-core-macos_Core_only_refinement_refused",
            "native-arm64-owner-core-macos_actual_installed_MCP_SSH_two_owner_object",
            "native-arm64-owner-core-macos_selected_identity_original_receipt_and_replay",
            "native-arm64-owner-proof-android_actual_installed_MCP_SSH_two_owner_object",
            "native-arm64-owner-proof-android_fresh_owned_supplied_object_proof_and_raw_queries",
            "native-arm64-owner-proof-android_selected_identity_original_receipt_and_replay",
            "native-arm64-owner-proof-macos_actual_installed_MCP_SSH_two_owner_object",
            "native-arm64-owner-proof-macos_fresh_owned_supplied_object_proof_and_raw_queries",
            "native-arm64-owner-proof-macos_selected_identity_original_receipt_and_replay",
            "native-core-arm64-owner-core-android_Core_only_refinement_refused",
            "native-core-arm64-owner-core-android_actual_current_Core_entry_and_original_replay",
            "native-core-arm64-owner-core-android_actual_installed_MCP_SSH_three_owner_object",
            "native-core-arm64-owner-core-android_fresh_Core_worker_does_not_relabel_prior_observation",
            "native-core-arm64-owner-core-android_selected_identity_original_receipt_and_replay",
            "native-core-arm64-owner-core-macos_Core_only_refinement_refused",
            "native-core-arm64-owner-core-macos_actual_current_Core_entry_and_original_replay",
            "native-core-arm64-owner-core-macos_actual_installed_MCP_SSH_three_owner_object",
            "native-core-arm64-owner-core-macos_fresh_Core_worker_does_not_relabel_prior_observation",
            "native-core-arm64-owner-core-macos_selected_identity_original_receipt_and_replay",
            "native-core-arm64-owner-proof-android_actual_current_Core_entry_and_original_replay",
            "native-core-arm64-owner-proof-android_actual_installed_MCP_SSH_three_owner_object",
            "native-core-arm64-owner-proof-android_fresh_Core_worker_does_not_relabel_prior_observation",
            "native-core-arm64-owner-proof-android_fresh_owned_supplied_object_proof_and_raw_queries",
            "native-core-arm64-owner-proof-android_selected_identity_original_receipt_and_replay",
            "native-core-arm64-owner-proof-macos_actual_current_Core_entry_and_original_replay",
            "native-core-arm64-owner-proof-macos_actual_installed_MCP_SSH_three_owner_object",
            "native-core-arm64-owner-proof-macos_fresh_Core_worker_does_not_relabel_prior_observation",
            "native-core-arm64-owner-proof-macos_fresh_owned_supplied_object_proof_and_raw_queries",
            "native-core-arm64-owner-proof-macos_selected_identity_original_receipt_and_replay",
            "native-json-core-arm64-owner-core-android_Core_only_refinement_refused",
            "native-json-core-arm64-owner-core-android_actual_current_Core_entry_and_original_replay",
            "native-json-core-arm64-owner-core-android_actual_installed_MCP_SSH_six_owner_object",
            "native-json-core-arm64-owner-core-android_fresh_Core_worker_does_not_relabel_prior_observation",
            "native-json-core-arm64-owner-core-android_packet_receipt_bound_without_independent_packet_proof",
            "native-json-core-arm64-owner-core-android_raw_import_and_program_two_original_caller_chains",
            "native-json-core-arm64-owner-core-android_raw_intake_has_zero_packet_lowering_container_entries",
            "native-json-core-arm64-owner-core-android_selected_identity_original_receipt_and_replay",
            "native-json-core-arm64-owner-core-macos_Core_only_refinement_refused",
            "native-json-core-arm64-owner-core-macos_actual_current_Core_entry_and_original_replay",
            "native-json-core-arm64-owner-core-macos_actual_installed_MCP_SSH_six_owner_object",
            "native-json-core-arm64-owner-core-macos_fresh_Core_worker_does_not_relabel_prior_observation",
            "native-json-core-arm64-owner-core-macos_packet_receipt_bound_without_independent_packet_proof",
            "native-json-core-arm64-owner-core-macos_raw_import_and_program_two_original_caller_chains",
            "native-json-core-arm64-owner-core-macos_raw_intake_has_zero_packet_lowering_container_entries",
            "native-json-core-arm64-owner-core-macos_selected_identity_original_receipt_and_replay",
            "native-json-core-arm64-owner-proof-android_actual_current_Core_entry_and_original_replay",
            "native-json-core-arm64-owner-proof-android_actual_installed_MCP_SSH_six_owner_object",
            "native-json-core-arm64-owner-proof-android_fresh_Core_worker_does_not_relabel_prior_observation",
            "native-json-core-arm64-owner-proof-android_fresh_owned_supplied_object_proof_and_raw_queries",
            "native-json-core-arm64-owner-proof-android_packet_receipt_bound_without_independent_packet_proof",
            "native-json-core-arm64-owner-proof-android_raw_import_and_program_two_original_caller_chains",
            "native-json-core-arm64-owner-proof-android_raw_intake_has_zero_packet_lowering_container_entries",
            "native-json-core-arm64-owner-proof-android_selected_identity_original_receipt_and_replay",
            "native-json-core-arm64-owner-proof-macos_actual_current_Core_entry_and_original_replay",
            "native-json-core-arm64-owner-proof-macos_actual_installed_MCP_SSH_six_owner_object",
            "native-json-core-arm64-owner-proof-macos_fresh_Core_worker_does_not_relabel_prior_observation",
            "native-json-core-arm64-owner-proof-macos_fresh_owned_supplied_object_proof_and_raw_queries",
            "native-json-core-arm64-owner-proof-macos_packet_receipt_bound_without_independent_packet_proof",
            "native-json-core-arm64-owner-proof-macos_raw_import_and_program_two_original_caller_chains",
            "native-json-core-arm64-owner-proof-macos_raw_intake_has_zero_packet_lowering_container_entries",
            "native-json-core-arm64-owner-proof-macos_selected_identity_original_receipt_and_replay",
            "native_arm64_two_actual_matching_cold_components",
            "native_core_arm64_three_actual_matching_cold_components",
            "native_json_core_arm64_six_actual_matching_cold_components",
            "native_lease_survives_rollback_and_release_refuses",
            "old_operation_observed_through_native_owner",
            "restart_exact_replay_without_new_job",
            "reviewed_and_current_runtime_catalog_original_controls",
            "typed_workspace_actual_MCP_SSH_compile_only",
            "typed_workspace_machine_proof_and_execution_routes_refused",
            "typed_workspace_original_raw_module_Core_ELF_binding",
            "typed_workspace_restart_replay_keeps_original_owner",
            "wrong_pin_unknown_keeps_original_job_across_restart"
        ]
    },
    "complete-pipeline": {
        "flags": [],
        "checks": []
    }
}
PIPELINE_CHECKS = {
    "mcp": [
        "actual_MCP_candidate_Core_proof_native_object_and_complete_originals",
        "actual_matching_cold_pipeline_and_worker_installation",
        "actual_tools_list_and_registered_family",
        "complete_original_worker_reports_and_confirmed_terminals",
        "fixed_sources_and_original_inputs_preserved",
        "same_key_and_restart_keep_original_jobs_results_and_terminals"
    ],
    "consumer": [
        "actual_MCP_candidate_Core_proof_native_object_and_complete_originals",
        "actual_MCP_object_HIA_linked_and_three_native_results",
        "actual_matching_cold_pipeline_and_worker_installation",
        "actual_tools_list_and_registered_family",
        "complete_original_worker_reports_and_confirmed_terminals",
        "fixed_sources_and_original_inputs_preserved",
        "prepared_original_source_bytes_and_owner_custody_revalidated",
        "same_key_and_restart_keep_original_jobs_results_and_terminals",
        "same_source_HIA_static_linker_and_independent_Core_controls"
    ]
}
BUDGETS = {"job_minutes": 60, "cold_seconds": 180, "cold_cleanup_seconds": 3}
SCHEMA = "hepta.runtime.audited-profile-group.v1"
STAGES = ("build", "cold", "language", "integration", "source_controls",
          "typed_installed", "typed_agent", "typed_selection",
          "complete_pipeline_controls", "complete_pipeline_api", "complete_pipeline_agent",
          "complete_pipeline_mcp", "complete_pipeline_object_consumer")

def require(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def decode(raw):
    def constant(value):
        raise ValueError("nonfinite JSON number: " + value)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=constant)

def read(path, maximum=128 << 20):
    path = Path(path)
    require(path.resolve(strict=True) == path, "noncanonical artifact path")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 <= before.st_size <= maximum, "bounded ordinary artifact required")
        parts = []
        remaining = before.st_size
        while remaining:
            data = os.read(descriptor, min(remaining, 1 << 20))
            require(data, "short artifact read")
            parts.append(data)
            remaining -= len(data)
        after = os.fstat(descriptor)
        named = path.lstat()
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(not os.read(descriptor, 1)
                and all(getattr(before, key) == getattr(after, key) == getattr(named, key)
                        for key in fields), "artifact changed during read")
        return b"".join(parts)
    finally:
        os.close(descriptor)

def write(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        require(stream.write(raw) == len(raw), "short record write")
        stream.flush()
        os.fsync(stream.fileno())
    require(read(Path(path)) == raw, "record readback differs")
    return pin(raw)

def assert_harness(root):
    path, size, digest = NATIVE_SOURCE
    require(pin(read(Path(root) / path, 1 << 20)) == {"bytes": size, "sha256": digest},
            "the reviewed native harness bytes changed")

def native_flags(route):
    require(route in GROUPS and route != "complete-pipeline", "unknown native profile group")
    return list(GROUPS[route]["flags"])

def validate_outcomes(route, stage):
    require(route in GROUPS and stage.get("route") == route and stage.get("status") == "PASS",
            "original route did not pass")
    values = {}
    for key in ("original_stage_outcomes", "typed_stage_outcomes", "complete_pipeline_stage_outcomes"):
        current = stage[key]
        require(type(current) is dict and not set(values).intersection(current), "overlapping stage outcomes")
        values.update(current)
    require(set(values) == set(STAGES), "original stage inventory differs")
    omitted = {"integration"} if route == "complete-pipeline" else {
        "complete_pipeline_mcp", "complete_pipeline_object_consumer"}
    require(all(value == ("skipped" if key in omitted else "success") for key, value in values.items()),
            "an original prerequisite or selected stage did not pass")
    require(stage.get("original_job_timeout_minutes") == 60
            and stage.get("cold_wall_seconds") == 180
            and stage.get("cold_cleanup_seconds") == 3, "original budgets changed")
    return values


# The local contract is explicitly selected. The original hosted inventories
# above remain the only inventories used by the default record/verify route.
HOSTED_ENVIRONMENT = "github-disposable-ssh-v1"
LOCAL_ENVIRONMENT = "audited-local-ssh-v1"
PRIVATE_LOCAL_ENVIRONMENT = "audited-private-local-ssh-v1"
LOCAL_ENVIRONMENTS = (LOCAL_ENVIRONMENT, PRIVATE_LOCAL_ENVIRONMENT)
ENVIRONMENT_CONTRACTS = (HOSTED_ENVIRONMENT, *LOCAL_ENVIRONMENTS)
LOCAL_SCHEMA = "hepta.runtime.audited-local-profile-group.v1"
LOCAL_SCOPE = "same-host observation and accepted resource properties; not enforcement or HIA execution proof"
LOCAL_SOURCE_PINS = {
    "tests/hia_private_local_ssh.py": (19331, "67aac151fcc6337766f3e52703ac49a12c700665b21a6ccf9c3725f9ebc7ede9"),
    "tests/hia_complete_pipeline_mcp_integration.py": (55281, "11538be08866950f274470bebb1b78994474a808d50b8cf8a98dd4d740423c0f"),
    "hia-source/hepta/clang_capture.py": (20223, "9e57d955ec8456ebee4b78148c8542faaf3142f9521b17e171749ca7349733a7"),
}
LOCAL_INVOCATION_KEYS = {
    "schema", "namespace", "github_hosted", "numeric_GITHUB_fields_mean",
    "runtime_commit", "core_commit", "uuid_hex", "run_id", "attempt", "uid",
    "boot_id", "created_unix_ns", "artifact_root", "claim_root",
}
LEGACY_LOCAL_INVOCATION_KEYS = (LOCAL_INVOCATION_KEYS - {"numeric_GITHUB_fields_mean"}) | {"host"}

def local_profile(route, environment_contract=LOCAL_ENVIRONMENT):
    require(route in GROUPS and environment_contract in LOCAL_ENVIRONMENTS,
            "unknown local route or environment contract")
    return ("existing-dev-ssh-v1", "existing_same_host_SSH_and_user_resource_properties") \
        if route == "complete-pipeline" and environment_contract == LOCAL_ENVIRONMENT else (
            "private-local-ssh-v1", "private_same_user_host_and_resource_properties_observed")

def local_source_names(route, environment_contract=LOCAL_ENVIRONMENT):
    profile, _ = local_profile(route, environment_contract)
    names = ["hia-source/hepta/clang_capture.py"]
    if route == "complete-pipeline":
        names.append("tests/hia_complete_pipeline_mcp_integration.py")
    if profile == "private-local-ssh-v1":
        names.append("tests/hia_private_local_ssh.py")
    return names

def selected_checks(route, consumer=False, *, environment_contract=HOSTED_ENVIRONMENT):
    require(environment_contract in ENVIRONMENT_CONTRACTS,
            "unknown environment contract")
    original = PIPELINE_CHECKS["consumer" if consumer else "mcp"] \
        if route == "complete-pipeline" else GROUPS[route]["checks"]
    if environment_contract == HOSTED_ENVIRONMENT:
        return list(original)
    return sorted([*original, local_profile(route, environment_contract)[1]])

def local_stamp(path):
    observed = Path(path).lstat()
    return tuple(getattr(observed, name) for name in (
        "st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
        "st_size", "st_mtime_ns", "st_ctime_ns"))

class LocalInputs:
    """Hold complete retained inputs; publishing PASS follows their final check."""
    def __init__(self):
        self.held = {}

    def read(self, path, maximum=128 << 20):
        path = Path(path)
        before = local_stamp(path)
        raw = read(path, maximum)
        require(before == local_stamp(path), "local input changed")
        if path in self.held:
            require(self.held[path] == (raw, before), "local input replaced")
        else:
            self.held[path] = (raw, before)
        return raw

    def close(self):
        for path, (raw, stamp) in self.held.items():
            require(read(path) == raw and local_stamp(path) == stamp,
                    "local input final bytes or physical identity changed")

def validate_local_invocation(value, runtime_sha, hepta_sha, run_id, attempt, *,
                              environment_contract=LOCAL_ENVIRONMENT):
    require(environment_contract in LOCAL_ENVIRONMENTS and type(value) is dict,
            "explicit local invocation required")
    canonical = set(value) == LOCAL_INVOCATION_KEYS
    legacy = (environment_contract == PRIVATE_LOCAL_ENVIRONMENT
              and set(value) == LEGACY_LOCAL_INVOCATION_KEYS)
    require(canonical or legacy, "explicit local invocation required")
    require(value["schema"] == "hepta.audit.local-product-invocation.v1"
            and value["namespace"] == "local-product-replay"
            and value["github_hosted"] is False, "explicit local invocation required")
    if canonical:
        require(value["numeric_GITHUB_fields_mean"] == "this real local invocation only; no GitHub run identity",
                "explicit local invocation required")
    else:
        # Retain the original invocation bytes. The legacy host label carries no
        # authority; UUID, exact source pair, UID and boot remain mandatory below.
        require(type(value["host"]) is str
                and re.fullmatch(r"[a-z][a-z0-9_-]{0,62}", value["host"]) is not None,
                "invalid legacy local host label")
    require((value["runtime_commit"], value["core_commit"], value["run_id"], value["attempt"])
            == (runtime_sha, hepta_sha, run_id, attempt), "local source/run/attempt mixing refused")
    require(positive_decimal(run_id) and positive_decimal(attempt)
            and re.fullmatch(r"[0-9a-f]{32}", value["uuid_hex"]) is not None
            and int(value["uuid_hex"], 16) == int(run_id), "local UUID/run identity differs")
    require(type(value["uid"]) is int and value["uid"] > 0
            and type(value["created_unix_ns"]) is int and value["created_unix_ns"] > 0
            and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value["boot_id"]) is not None,
            "local owner/boot identity missing")
    for name in ("artifact_root", "claim_root"):
        require(type(value[name]) is str and Path(value[name]).is_absolute(),
                "local invocation root differs")
    return value

def load_local_invocation(args, inputs):
    require(isinstance(getattr(args, "local_invocation", None), Path)
            and re.fullmatch(r"[0-9a-f]{64}", getattr(args, "local_invocation_sha256", "") or "") is not None,
            "local invocation file and digest are required")
    raw = inputs.read(args.local_invocation, 32768)
    require(pin(raw)["sha256"] == args.local_invocation_sha256, "local invocation digest differs")
    value = validate_local_invocation(decode(raw), args.runtime_sha, args.hepta_sha, args.run_id, args.attempt,
                                      environment_contract=args.environment_contract)
    return value, {"path": str(args.local_invocation), **pin(raw)}

def local_source_identity(root, inputs, route, environment_contract=LOCAL_ENVIRONMENT):
    names = local_source_names(route, environment_contract)
    result = {}
    for name in names:
        raw = inputs.read(root / name, 1 << 20)
        size, digest = LOCAL_SOURCE_PINS[name]
        require(pin(raw) == {"bytes": size, "sha256": digest}, "local fixture source differs")
        result[name] = pin(raw)
    inputs.read(root / NATIVE_SOURCE[0], 1 << 20)
    return result

def validate_local_capture(directory, event, index, private, inputs):
    prefix = ("private-ssh-" if private else "dev-ssh-") + "%03d-" % index + event["label"]
    require(event["capture_prefix"] == prefix, "retained command prefix differs")
    require(set(event) == {"argv", "label", "status", "capture_prefix", "returncode",
                          "stdout_sha256", "stderr_sha256"}
            and event["status"] == "COMPLETED" and type(event["returncode"]) is int
            and event["returncode"] == 0, "retained local prerequisite incomplete")
    raw = inputs.read(directory / (prefix + ".json"), 65536)
    receipt = decode(raw)
    require(receipt.get("argv") == event["argv"] and receipt.get("status") == "COMPLETED"
            and type(receipt.get("returncode")) is int and receipt["returncode"] == 0
            and receipt.get("wall_limit_seconds") == 30
            and type(receipt.get("wall_seconds")) in (int, float)
            and 0 <= receipt["wall_seconds"] <= 30
            and receipt.get("leader_reaped") is True
            and receipt.get("owned_process_group_cleanup_returned") is True
            and receipt.get("stdout_limit_bytes") == 131072
            and receipt.get("stderr_limit_bytes") == 65536
            and receipt.get("capture_source_sha256") == LOCAL_SOURCE_PINS["hia-source/hepta/clang_capture.py"][1]
            and receipt.get("capture_implementation") == "hepta.clang_capture.run_bounded"
            and receipt.get("capture_scope") == "owned_process_group_and_direct_leader"
            and receipt.get("detached_descendant_containment") is False,
            "original retained local command owner differs")
    streams = {}
    for name, maximum in (("stdout", 131072), ("stderr", 65536)):
        data = inputs.read(directory / (prefix + "." + name), maximum)
        expected = {"path": prefix + "." + name, **pin(data)}
        require(receipt.get(name) == expected and event[name + "_sha256"] == expected["sha256"],
                "retained local command stream differs")
        streams[name] = data
    return {"receipt": {"path": prefix + ".json", **pin(raw)},
            **{name: receipt[name] for name in streams}}, streams

def local_probe_command(root, directory, private, python, inputs):
    """Use the actual fixed fixture's probe, including its task marker."""
    import ast
    import shlex
    source = "tests/hia_private_local_ssh.py" if private else NATIVE_SOURCE[0]
    raw = inputs.read(root / source, 1 << 20)
    expected = LOCAL_SOURCE_PINS[source] if private else NATIVE_SOURCE[1:]
    require(pin(raw) == {"bytes": expected[0], "sha256": expected[1]}, "same-host probe source differs")
    tree = ast.parse(raw)
    class_name, method_name = ("PrivateLocalSSH", "observe_same_host") if private else ("ExistingDevSSH", "start")
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name]
    require(len(classes) == 1, "same-host probe class differs")
    methods = [node for node in classes[0].body if isinstance(node, ast.FunctionDef) and node.name == method_name]
    require(len(methods) == 1, "same-host probe method differs")
    scripts = [node.value for node in methods[0].body if isinstance(node, ast.Assign)
               and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
               and node.targets[0].id == "script"]
    require(len(scripts) == 1 and isinstance(scripts[0], ast.Constant)
            and type(scripts[0].value) is str, "fixed same-host probe literal missing")
    marker = Path(str(directory) + ".private")
    marker = marker / "ssh/original-inode" if private else marker / "existing-dev-original"
    return shlex.join([python, "-I", "-B", "-c", scripts[0].value, str(marker)])

def validate_local_environment(report, directory, route, root, invocation, inputs, *,
                               environment_contract=LOCAL_ENVIRONMENT):
    import shlex
    profile, extra = local_profile(route, environment_contract)
    private = profile == "private-local-ssh-v1"
    require(report.get("schema") == ("hepta.runtime.complete-pipeline-source-mcp.v1"
                                     if route == "complete-pipeline"
                                     else "hepta.runtime.hia-native-helper-integration.v1")
            and report.get("environment_profile") == profile
            and report.get("environment_observation") == {"GITHUB_ACTIONS": None, "RUNNER_ENVIRONMENT": None},
            "report local environment selection differs")
    if private and route != "complete-pipeline":
        require(report.get("original_github_qualification_inherited") is False
                and report.get("private_local_ssh_fixture_sha256") == LOCAL_SOURCE_PINS["tests/hia_private_local_ssh.py"][1],
                "private local fixture provenance differs")
    source_pins = local_source_identity(root, inputs, route, environment_contract)
    names = {"identity": "private-local-ssh-identity.json" if private else "existing-dev-identity.json",
             "commands": "private-local-ssh-commands.json" if private else "existing-dev-ssh.json",
             "configuration": "runtime-config.json"}
    if private:
        names["cleanup"] = "private-local-ssh-cleanup.json"
    documents, references = {}, {}
    for name, filename in names.items():
        raw = inputs.read(directory / filename, 16 << 20)
        documents[name] = decode(raw)
        references[name] = {"path": filename, **pin(raw)}
    identity, commands, config = (documents[name] for name in ("identity", "commands", "configuration"))
    common_keys = {"observed", "ssh_target", "systemd_unit", "scope"}
    identity_keys = common_keys | ({"schema", "profile", "rootless_daemon", "private_authentication_created",
        "existing_system_or_user_ssh_configuration_changed", "existing_authentication_changed",
        "github_qualification_inherited"} if private else {"system_configuration_changed", "authentication_changed"})
    require(type(identity) is dict and set(identity) == identity_keys and identity["scope"] == LOCAL_SCOPE,
            "local fixture identity/scope differs")
    if private:
        require(identity["schema"] == "hepta.runtime.private-local-ssh.v1" and identity["profile"] == profile
                and identity["rootless_daemon"] is True and identity["private_authentication_created"] is True
                and all(identity[name] is False for name in ("existing_system_or_user_ssh_configuration_changed",
                    "existing_authentication_changed", "github_qualification_inherited")),
                "private daemon/authentication scope differs")
        cleanup = documents["cleanup"]
        require(set(cleanup) == {"schema", "original_daemon_pid", "original_daemon_returncode",
                    "removed_private_credentials", "errors", "existing_ssh_configuration_restored_or_modified"}
                and cleanup["schema"] == "hepta.runtime.private-local-ssh-cleanup.v1"
                and cleanup["errors"] == [] and type(cleanup["original_daemon_pid"]) is int
                and cleanup["original_daemon_pid"] > 0
                and type(cleanup["original_daemon_returncode"]) is int
                and cleanup["removed_private_credentials"] == ["client_key", "host_key", "authorized_keys"]
                and cleanup["existing_ssh_configuration_restored_or_modified"] is False,
                "private daemon or credential cleanup incomplete")
    else:
        require(identity["system_configuration_changed"] is False and identity["authentication_changed"] is False,
                "existing SSH configuration/authentication changed")
    observed = identity["observed"]
    require(type(observed) is dict and set(observed) == {
        "uid", "platform", "machine", "python", "version", "boot_sha256",
        "original_sha256", "original_dev", "original_ino", "original_bytes"},
        "observed local identity inventory differs")
    require(type(observed["uid"]) is int and observed["uid"] == invocation["uid"]
            and observed["platform"] == "linux" and observed["machine"] == "x86_64"
            and observed["boot_sha256"] == hashlib.sha256((invocation["boot_id"] + "\n").encode()).hexdigest()
            and observed["python"] == report["python"]["executable"]
            and observed["version"] == report["python"]["version"]
            and re.fullmatch(r"[0-9a-f]{64}", observed["original_sha256"]) is not None
            and observed["original_bytes"] == 32
            and all(type(observed[name]) is int and observed[name] > 0 for name in ("original_dev", "original_ino")),
            "observed local user/boot/Python/original marker differs")
    target = identity["ssh_target"]
    match = re.fullmatch(r"ssh://([A-Za-z0-9_-]+)@127[.]0[.]0[.]1:([0-9]+)", target)
    require(match is not None and (1024 <= int(match[2]) <= 65535 if private else match[2] == "22"),
            "explicit loopback target differs")
    local_private = Path(str(directory) + ".private")
    ssh_directory = local_private / "ssh"
    expected_unit = ("hia-private-local-probe-" if private else "hia-existing-dev-probe-") \
        + hashlib.sha256(str(ssh_directory if private else local_private).encode()).hexdigest()[:24]
    require(identity["systemd_unit"] == expected_unit, "original resource probe identity differs")
    host, worker = config["hosts"]["loopback"], config["hia_worker"]
    require(host["ssh_target"] == target and host["allow_detached_fallback"] is False
            and host["execution_mode"] == "operator" and host["platform"] == "linux"
            and worker["host"] == "loopback" and worker["python_executable"] == observed["python"],
            "actual selected Runtime configuration differs")
    if private:
        require(host["ssh_config_file"] == str(ssh_directory / "ssh_config"), "private SSH policy path differs")
    else:
        require("ssh_config_file" not in host, "existing SSH cannot substitute private policy")
    installation_keys = ("worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256") \
        if route != "complete-pipeline" else ("worker_sha256", "backend_sha256", "catalog_sha256")
    require(all(re.fullmatch(r"[0-9a-f]{64}", report["installation"][name]) is not None
                and worker[name] == report["installation"][name] for name in installation_keys),
            "local installed source configuration differs")
    initial = ("create-client_key", "create-host_key", "validate-daemon-config", "effective-policy",
               "same-host-original", "existing-user-resource-controls", "policy-recheck") if private else (
               "effective-policy", "policy-recheck", "same-host-original",
               "existing-user-resource-controls", "policy-recheck")
    require(type(commands) is list and len(initial) <= len(commands) <= 4096
            and tuple(event.get("label") for event in commands[:len(initial)]) == initial
            and all(event.get("label") == "policy-recheck" for event in commands[len(initial):]),
            "original local prerequisite/recheck sequence differs")
    captures, policy = [], None
    for index, event in enumerate(commands, 1):
        capture, streams = validate_local_capture(directory, event, index, private, inputs)
        captures.append(capture)
        label = event["label"]
        if label in ("effective-policy", "policy-recheck", "same-host-original", "existing-user-resource-controls"):
            ssh = ["/usr/bin/ssh", *(["-G"] if label in ("effective-policy", "policy-recheck") else []),
                   *(["-F", str(ssh_directory / "ssh_config")] if private else []),
                   "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                   "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", "-o", "UpdateHostKeys=no", target]
            argv = event["argv"]
            require(argv[:len(ssh)] == ssh, "actual local SSH command differs")
            if label in ("effective-policy", "policy-recheck"):
                require(argv == ssh, "unexpected policy command suffix")
                if policy is None:
                    policy = streams["stdout"]
                require(streams["stdout"] == policy, "original effective policy changed")
            elif label == "same-host-original":
                require(argv == [*ssh, local_probe_command(root, directory, private, observed["python"], inputs)]
                        and streams["stdout"] == (json.dumps(observed, sort_keys=True) + "\n").encode(),
                        "actual original same-host observation differs")
            else:
                probe = ["/usr/bin/env", "XDG_RUNTIME_DIR=/run/user/" + str(observed["uid"]),
                    "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/" + str(observed["uid"]) + "/bus",
                    "/usr/bin/systemd-run", "--user", "--quiet", "--collect", "--wait",
                    "--unit=" + expected_unit, "--property=CPUQuota=100%",
                    "--property=MemoryMax=67108864", "/usr/bin/true"]
                require(argv == [*ssh, shlex.join(probe)], "actual accepted-resource-property probe differs")
    require(policy, "effective local SSH policy missing")
    return {"schema": "hepta.runtime.audited-local-environment-evidence.v1",
            "profile": profile, "additional_check": extra, "scope": LOCAL_SCOPE,
            "uid": observed["uid"], "boot_sha256": observed["boot_sha256"],
            "installation": report["installation"], "source_pins": source_pins,
            "files": references, "command_captures": captures,
            "resource_enforcement_proved": False, "hosted_qualified": False}

def validate_report(report, sources, route, *, consumer=False, environment_contract=HOSTED_ENVIRONMENT):
    require(type(report) is dict and report.get("status") == "PASS"
            and report.get("cleanup_errors") == [], "report is incomplete or cleanup failed")
    require(report.get("sources") == sources and report.get("sources_after") == sources,
            "report source pair or final source check differs")
    checks = report.get("checks")
    require(type(checks) is dict and checks and all(value is True for value in checks.values()),
            "report has missing or failed checks")
    require(environment_contract in ENVIRONMENT_CONTRACTS, "unknown environment contract")
    if environment_contract in LOCAL_ENVIRONMENTS:
        require(set(checks) == set(selected_checks(route, consumer, environment_contract=environment_contract)),
                "complete local check inventory differs")
        if route != "complete-pipeline":
            require(report.get("client_sha256") == NATIVE_SOURCE[2], "native report harness differs")
    elif route != "complete-pipeline":
        require(set(checks) == set(GROUPS[route]["checks"]), "selected native check inventory differs")
        require(report.get("client_sha256") == NATIVE_SOURCE[2], "native report harness differs")
    else:
        require(set(checks) == set(PIPELINE_CHECKS["consumer" if consumer else "mcp"]),
                "complete pipeline check inventory differs")
    if consumer:
        actual = report.get("external_object_consumer")
        require(type(actual) is dict and actual.get("status") == "PASS"
                and actual.get("generated_object_executed") is True
                and actual.get("cases_passed") == 3, "reviewed object consumer did not pass")
        cases = actual.get("cases")
        require(type(cases) is list and len(cases) == 3, "consumer case inventory differs")
        require([case.get("entry") for case in cases] == ["probe_zero", "probe_five", "probe_eight"],
                "consumer entries differ")
        for case, expected in zip(cases, (37, 47, 65)):
            execution = case["execution"]
            require(case.get("execution_attempted") is True
                    and execution.get("status") == "PASS"
                    and type(execution.get("returncode")) is int
                    and execution["returncode"] == execution.get("expected_exit") == expected
                    and execution.get("wall_limit_seconds") == 5
                    and execution.get("executable_process_observed") is True
                    and execution.get("leader_reaped") is True
                    and execution.get("owned_process_group_cleanup_returned") is True
                    and execution.get("exact_sealed_bytes_before_and_after") is True,
                    "original native object execution differs")
    return sorted(checks)

def source_identity(stage_dir, expected_runtime, expected_core, *, read_input=read):
    result = {}
    for role, prefix, expected in (("runtime", "runtime", expected_runtime), ("hepta", "hepta", expected_core)):
        row = {}
        for field in ("commit", "tree"):
            raw = read_input(stage_dir / (prefix + "-" + field + ".txt"), 41)
            require(re.fullmatch(rb"[0-9a-f]{40}\n", raw) is not None, "exact Git identity required")
            row[field] = raw.decode().strip()
        require(row["commit"] == expected, "original checkout commit differs")
        result[role] = row
    return result

def positive_decimal(value):
    return type(value) is str and re.fullmatch(r"[1-9][0-9]*", value) is not None

def record_group(args):
    stage_dir, root = args.stage_dir.resolve(), args.runtime_source.resolve()
    environment = getattr(args, "environment_contract", HOSTED_ENVIRONMENT)
    local_inputs = LocalInputs() if environment in LOCAL_ENVIRONMENTS else None
    read_input = local_inputs.read if local_inputs is not None else read
    invocation = None
    result = {"schema": SCHEMA, "status": "HOLD", "route": args.route,
              "run_id": args.run_id, "run_attempt": args.attempt,
              "runtime_commit": args.runtime_sha, "hepta_commit": args.hepta_sha,
              "budgets": BUDGETS, "native_flags": [], "sources": {},
              "catalog_sha256": None, "stages": {}, "reports": [], "error": None,
              "single_original_native_sequence_qualified": False,
              "whole_worker_native": False, "production_activated": False}
    if local_inputs is not None:
        result.update(schema=LOCAL_SCHEMA, environment_contract=environment,
                      hosted_qualified=False, resource_enforcement_proved=False,
                      github_qualification_inherited=False, local_input_closure_errors=[])
    try:
        require(environment in ENVIRONMENT_CONTRACTS, "unknown environment contract")
        if local_inputs is not None:
            invocation, result["local_invocation"] = load_local_invocation(args, local_inputs)
        else:
            require(getattr(args, "local_invocation", None) is None
                    and getattr(args, "local_invocation_sha256", None) is None
                    and getattr(args, "output", None) is None, "local fields require the explicit local contract")
        require(re.fullmatch(r"[0-9a-f]{40}", args.runtime_sha) is not None
                and re.fullmatch(r"[0-9a-f]{40}", args.hepta_sha) is not None,
                "exact source commit required")
        require(args.route in GROUPS and positive_decimal(args.run_id) and positive_decimal(args.attempt),
                "profile group or original run identity differs")
        if local_inputs is not None:
            local_inputs.read(root / NATIVE_SOURCE[0], 1 << 20)
        assert_harness(root)
        result["sources"] = source_identity(stage_dir, args.runtime_sha, args.hepta_sha, read_input=read_input)
        stage_raw = read_input(stage_dir / "stage-outcomes.json", 65536)
        stage = decode(stage_raw)
        require(stage.get("runtime_source") == args.runtime_sha and stage.get("hepta_source") == args.hepta_sha,
                "stage source identity differs")
        result["stages"] = validate_outcomes(args.route, stage)
        result["stage_report"] = pin(stage_raw)
        catalog = read_input(root / "src/mcp/hia_tool_catalog.json", 1 << 20)
        result["catalog_sha256"] = hashlib.sha256(catalog).hexdigest()
        base = stage_dir.parent
        paths = [("hia-complete-pipeline-mcp/report.json", False),
                 ("hia-complete-pipeline-object-consumer/report.json", True)]
        if args.route != "complete-pipeline":
            result["native_flags"] = native_flags(args.route)
            require(read_input(stage_dir / "native-profile-arguments.txt", 8192).decode()
                    == "".join(flag + "\n" for flag in result["native_flags"]),
                    "actual original argument file differs")
            paths = [("hia-common-native/report.json", False)]
        for relative, consumer in paths:
            raw = read_input(base / relative)
            report = decode(raw)
            checks = validate_report(report, result["sources"], args.route, consumer=consumer,
                                     environment_contract=environment)
            local_evidence = None
            if local_inputs is not None:
                local_evidence = validate_local_environment(report, (base / relative).parent,
                                                           args.route, root, invocation, local_inputs,
                                                           environment_contract=environment)
            require(report["installation"]["catalog_sha256"] == result["catalog_sha256"],
                    "actual installed catalog differs")
            row = {"path": relative, **pin(raw), "checks": checks, "status": "PASS"}
            if local_evidence is not None:
                row["local_environment"] = local_evidence
            result["reports"].append(row)
        result["status"] = "PASS_LOCAL_GROUP" if local_inputs is not None else "PASS"
    except Exception as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        if local_inputs is not None:
            try:
                local_inputs.close()
            except Exception as error:
                result["local_input_closure_errors"].append({"type": type(error).__name__, "message": str(error)})
                if result["error"] is None:
                    result["error"] = result["local_input_closure_errors"][0]
                result["status"] = "HOLD"
    output = getattr(args, "output", None) or stage_dir / "profile-group.json"
    output = output.absolute()
    require(local_inputs is None or (output not in local_inputs.held
            and output.parent.resolve(strict=True) == output.parent),
            "local output must be new and cannot replace a retained input")
    digest = write(output, result)
    print(json.dumps({"status": result["status"], "report": {"path": str(output), **digest}}, sort_keys=True))
    return 0 if result["status"] == ("PASS_LOCAL_GROUP" if local_inputs is not None else "PASS") else 1


def local_file_pin(value, *, with_path=True):
    keys = {"bytes", "sha256"} | ({"path"} if with_path else set())
    require(type(value) is dict and set(value) == keys and type(value["bytes"]) is int
            and value["bytes"] >= 0 and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None,
            "complete local evidence pin required")
    if with_path:
        require(type(value["path"]) is str and value["path"] and "\x00" not in value["path"],
                "local evidence path missing")

def validate_local_record(row, invocation_pin, invocation, *, environment_contract=LOCAL_ENVIRONMENT):
    local_file_pin(invocation_pin)
    require(environment_contract in LOCAL_ENVIRONMENTS
            and row.get("environment_contract") == environment_contract
            and row.get("local_invocation") == invocation_pin
            and row.get("local_input_closure_errors") == []
            and all(row.get(name) is False for name in (
                "hosted_qualified", "resource_enforcement_proved", "github_qualification_inherited")),
            "local record selection, provenance or closure differs")
    profile, extra = local_profile(row["route"], environment_contract)
    private = profile == "private-local-ssh-v1"
    source_names = set(local_source_names(row["route"], environment_contract))
    names = {"identity": "private-local-ssh-identity.json" if private else "existing-dev-identity.json",
             "commands": "private-local-ssh-commands.json" if private else "existing-dev-ssh.json",
             "configuration": "runtime-config.json"}
    if private:
        names["cleanup"] = "private-local-ssh-cleanup.json"
    for report in row["reports"]:
        evidence = report.get("local_environment", {})
        require(set(evidence) == {"schema", "profile", "additional_check", "scope", "uid", "boot_sha256",
                "installation", "source_pins", "files", "command_captures",
                "resource_enforcement_proved", "hosted_qualified"}
                and evidence["schema"] == "hepta.runtime.audited-local-environment-evidence.v1"
                and evidence["profile"] == profile and evidence["additional_check"] == extra
                and evidence["scope"] == LOCAL_SCOPE and evidence["uid"] == invocation["uid"]
                and evidence["boot_sha256"] == hashlib.sha256((invocation["boot_id"] + "\n").encode()).hexdigest()
                and evidence["resource_enforcement_proved"] is False and evidence["hosted_qualified"] is False,
                "local environment evidence missing or widened")
        sources = evidence["source_pins"]
        require(set(sources) == source_names, "local source evidence inventory differs")
        for name in source_names:
            size, digest = LOCAL_SOURCE_PINS[name]
            require(sources[name] == {"bytes": size, "sha256": digest}, "local fixture source pin differs")
        files = evidence["files"]
        require(set(files) == set(names), "local fixture file inventory differs")
        for name, filename in names.items():
            local_file_pin(files[name])
            require(files[name]["path"] == filename and files[name]["bytes"] > 0,
                    "local fixture file identity differs")
        installation = evidence["installation"]
        require(type(installation) is dict and installation.get("catalog_sha256") == row["catalog_sha256"]
                and all(re.fullmatch(r"[0-9a-f]{64}", installation.get(name, "")) is not None
                        for name in ("worker_sha256", "backend_sha256")),
                "local installed source evidence differs")
        captures = evidence["command_captures"]
        require(type(captures) is list and (7 if private else 5) <= len(captures) <= 4096,
                "original local command captures missing")
        for index, capture in enumerate(captures, 1):
            require(type(capture) is dict and set(capture) == {"receipt", "stdout", "stderr"},
                    "local command capture inventory differs")
            for part in capture.values():
                local_file_pin(part)
            prefix = capture["receipt"]["path"].removesuffix(".json")
            pattern = ("private-ssh-" if private else "dev-ssh-") + "%03d-" % index + r"[a-z_-]+"
            require(re.fullmatch(pattern, prefix) is not None
                    and capture["receipt"]["path"] == prefix + ".json"
                    and capture["receipt"]["bytes"] > 0
                    and capture["stdout"]["path"] == prefix + ".stdout"
                    and capture["stderr"]["path"] == prefix + ".stderr",
                    "local command capture order or path differs")

def validate_records(records, runtime_sha, hepta_sha, run_id, attempt, *,
                     environment_contract=HOSTED_ENVIRONMENT, local_invocation=None, invocation_value=None):
    require(environment_contract in ENVIRONMENT_CONTRACTS, "unknown environment contract")
    local = environment_contract in LOCAL_ENVIRONMENTS
    require((local_invocation is not None) is local and (invocation_value is not None) is local,
            "explicit local aggregate invocation required")
    if local:
        validate_local_invocation(invocation_value, runtime_sha, hepta_sha, run_id, attempt,
                                  environment_contract=environment_contract)
    require(re.fullmatch(r"[0-9a-f]{40}", runtime_sha) is not None
            and re.fullmatch(r"[0-9a-f]{40}", hepta_sha) is not None, "exact source commit required")
    require(positive_decimal(run_id) and positive_decimal(attempt), "invalid original run identity")
    require(len(records) == 3 and {row.get("route") for row in records} == set(GROUPS),
            "all three distinct original profile groups are required")
    first = records[0]
    for row in records:
        route = row["route"]
        require(row.get("schema") == (LOCAL_SCHEMA if local else SCHEMA)
                and row.get("status") == ("PASS_LOCAL_GROUP" if local else "PASS") and row.get("error") is None,
                "an original profile group did not pass")
        require((row.get("runtime_commit"), row.get("hepta_commit"), row.get("run_id"), row.get("run_attempt"))
                == (runtime_sha, hepta_sha, run_id, attempt), "source/run/attempt mixing refused")
        require(row.get("budgets") == BUDGETS and row.get("native_flags") == GROUPS[route]["flags"],
                "group flags or original budgets changed")
        require(row.get("sources") == first.get("sources")
                and row.get("catalog_sha256") == first.get("catalog_sha256"),
                "source trees or catalog differ across groups")
        require(re.fullmatch(r"[0-9a-f]{64}", row.get("catalog_sha256", "")) is not None,
                "complete catalog identity absent")
        for role, expected in (("runtime", runtime_sha), ("hepta", hepta_sha)):
            source = row["sources"].get(role, {})
            require(source.get("commit") == expected
                    and re.fullmatch(r"[0-9a-f]{40}", source.get("tree", "")) is not None,
                    "complete original source identity absent")
        omitted = {"integration"} if route == "complete-pipeline" else {
            "complete_pipeline_mcp", "complete_pipeline_object_consumer"}
        require(set(row.get("stages", {})) == set(STAGES)
                and all(v == ("skipped" if k in omitted else "success") for k, v in row["stages"].items()),
                "original stage prerequisite missing")
        reports = row.get("reports", [])
        wanted = ["hia-complete-pipeline-mcp/report.json", "hia-complete-pipeline-object-consumer/report.json"] \
            if route == "complete-pipeline" else ["hia-common-native/report.json"]
        require([r.get("path") for r in reports] == wanted
                and all(type(r.get("bytes")) is int and r["bytes"] > 0
                        and re.fullmatch(r"[0-9a-f]{64}", r.get("sha256", "")) is not None
                        and r.get("status") == "PASS" for r in reports), "original report identity absent")
        if route != "complete-pipeline":
            require(reports[0].get("checks") == selected_checks(route, environment_contract=environment_contract),
                    "native checks omitted")
        else:
            require(reports[0].get("checks") == selected_checks(route, environment_contract=environment_contract)
                    and reports[1].get("checks") == selected_checks(route, True, environment_contract=environment_contract),
                    "complete pipeline checks omitted")
        if local:
            validate_local_record(row, local_invocation, invocation_value,
                                  environment_contract=environment_contract)
        stage_pin = row.get("stage_report", {})
        require(type(stage_pin.get("bytes")) is int and stage_pin["bytes"] > 0
                and re.fullmatch(r"[0-9a-f]{64}", stage_pin.get("sha256", "")) is not None,
                "original stage report identity absent")
        require(row.get("single_original_native_sequence_qualified") is False
                and row.get("whole_worker_native") is False and row.get("production_activated") is False,
                "qualification scope was widened")
    result = {"schema": "hepta.runtime.audited-profile-groups.v1", "status": "PASS",
            "runtime_commit": runtime_sha, "hepta_commit": hepta_sha, "run_id": run_id,
            "run_attempt": attempt, "sources": first["sources"], "catalog_sha256": first["catalog_sha256"],
            "groups": sorted(GROUPS), "original_native_flags": sorted(set(
                GROUPS["native-scalar"]["flags"] + GROUPS["native-arm64"]["flags"])),
            "original_native_checks": len(set(GROUPS["native-scalar"]["checks"]
                                             + GROUPS["native-arm64"]["checks"])),
            "budgets": BUDGETS, "single_original_native_sequence_qualified": False,
            "whole_worker_native": False, "production_activated": False}
    if local:
        result.update(schema="hepta.runtime.audited-local-profile-groups.v1", status="PASS_LOCAL_GROUPS",
                      environment_contract=environment_contract, local_invocation=local_invocation,
                      hosted_qualified=False, resource_enforcement_proved=False,
                      github_qualification_inherited=False)
    return result

def read_records(root, run_id, attempt, *, environment_contract=HOSTED_ENVIRONMENT, read_input=read):
    require(environment_contract in ENVIRONMENT_CONTRACTS, "unknown environment contract")
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(),
            "canonical artifact directory required")
    names = {"hia-audited-group-" + route + "-" + run_id + "-" + attempt
             for route in GROUPS}
    require({path.name for path in root.iterdir()} == names,
            "exactly the three current-run artifacts are required")
    result = []
    for name in sorted(names):
        directory = root / name
        require(not directory.is_symlink() and directory.is_dir()
                and directory.resolve(strict=True) == directory,
                "ordinary artifact directory required")
        require({path.name for path in directory.iterdir()} == {"profile-group.json"},
                "unexpected artifact entries")
        maximum = (4 << 20) if environment_contract in LOCAL_ENVIRONMENTS else 65536
        result.append(decode(read_input(directory / "profile-group.json", maximum)))
    return result

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    flags = sub.add_parser("flags")
    flags.add_argument("--route", required=True)
    flags.add_argument("--output", type=Path, required=True)
    record = sub.add_parser("record")
    record.add_argument("--route", required=True)
    record.add_argument("--stage-dir", type=Path, required=True)
    record.add_argument("--runtime-source", type=Path, required=True)
    record.add_argument("--output", type=Path)
    verify = sub.add_parser("verify")
    verify.add_argument("--records", type=Path, required=True)
    verify.add_argument("--output", type=Path, required=True)
    for command in (record, verify):
        command.add_argument("--environment-contract", choices=ENVIRONMENT_CONTRACTS,
                             default=HOSTED_ENVIRONMENT)
        command.add_argument("--local-invocation", type=Path)
        command.add_argument("--local-invocation-sha256")
        command.add_argument("--runtime-sha", required=True)
        command.add_argument("--hepta-sha", required=True)
        command.add_argument("--run-id", required=True)
        command.add_argument("--attempt", required=True)
    args = parser.parse_args(argv)
    if args.command == "flags":
        assert_harness(ROOT)
        raw = "".join(flag + "\n" for flag in native_flags(args.route)).encode()
        descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            require(stream.write(raw) == len(raw), "short argument file")
            stream.flush()
            os.fsync(stream.fileno())
        return 0
    if args.command == "record":
        return record_group(args)
    local_inputs = LocalInputs() if args.environment_contract in LOCAL_ENVIRONMENTS else None
    invocation, invocation_value = None, None
    try:
        if local_inputs is not None:
            invocation_value, invocation = load_local_invocation(args, local_inputs)
        else:
            require(args.local_invocation is None and args.local_invocation_sha256 is None,
                    "local fields require the explicit local contract")
        records = read_records(args.records, args.run_id, args.attempt,
                               environment_contract=args.environment_contract,
                               read_input=local_inputs.read if local_inputs is not None else read)
        result = validate_records(records, args.runtime_sha, args.hepta_sha, args.run_id, args.attempt,
                                  environment_contract=args.environment_contract, local_invocation=invocation,
                                  invocation_value=invocation_value)
    finally:
        if local_inputs is not None:
            local_inputs.close()
    write(args.output.resolve(), result)
    print(json.dumps(result, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
