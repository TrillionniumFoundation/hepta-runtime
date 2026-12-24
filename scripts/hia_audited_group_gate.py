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
                 524220, "88b69351863824405cc2155577afea0ec8e66d9687447915ffcf93a079a7dec9")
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

def validate_report(report, sources, route, *, consumer=False):
    require(type(report) is dict and report.get("status") == "PASS"
            and report.get("cleanup_errors") == [], "report is incomplete or cleanup failed")
    require(report.get("sources") == sources and report.get("sources_after") == sources,
            "report source pair or final source check differs")
    checks = report.get("checks")
    require(type(checks) is dict and checks and all(value is True for value in checks.values()),
            "report has missing or failed checks")
    if route != "complete-pipeline":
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

def source_identity(stage_dir, expected_runtime, expected_core):
    result = {}
    for role, prefix, expected in (("runtime", "runtime", expected_runtime), ("hepta", "hepta", expected_core)):
        row = {}
        for field in ("commit", "tree"):
            raw = read(stage_dir / (prefix + "-" + field + ".txt"), 41)
            require(re.fullmatch(rb"[0-9a-f]{40}\n", raw) is not None, "exact Git identity required")
            row[field] = raw.decode().strip()
        require(row["commit"] == expected, "original checkout commit differs")
        result[role] = row
    return result

def positive_decimal(value):
    return type(value) is str and re.fullmatch(r"[1-9][0-9]*", value) is not None

def record_group(args):
    stage_dir, root = args.stage_dir.resolve(), args.runtime_source.resolve()
    result = {"schema": SCHEMA, "status": "HOLD", "route": args.route,
              "run_id": args.run_id, "run_attempt": args.attempt,
              "runtime_commit": args.runtime_sha, "hepta_commit": args.hepta_sha,
              "budgets": BUDGETS, "native_flags": [], "sources": {},
              "catalog_sha256": None, "stages": {}, "reports": [], "error": None,
              "single_original_native_sequence_qualified": False,
              "whole_worker_native": False, "production_activated": False}
    try:
        require(re.fullmatch(r"[0-9a-f]{40}", args.runtime_sha) is not None
                and re.fullmatch(r"[0-9a-f]{40}", args.hepta_sha) is not None,
                "exact source commit required")
        require(args.route in GROUPS and positive_decimal(args.run_id) and positive_decimal(args.attempt),
                "profile group or original run identity differs")
        assert_harness(root)
        result["sources"] = source_identity(stage_dir, args.runtime_sha, args.hepta_sha)
        stage_raw = read(stage_dir / "stage-outcomes.json", 65536)
        stage = decode(stage_raw)
        require(stage.get("runtime_source") == args.runtime_sha and stage.get("hepta_source") == args.hepta_sha,
                "stage source identity differs")
        result["stages"] = validate_outcomes(args.route, stage)
        result["stage_report"] = pin(stage_raw)
        catalog = read(root / "src/mcp/hia_tool_catalog.json", 1 << 20)
        result["catalog_sha256"] = hashlib.sha256(catalog).hexdigest()
        base = stage_dir.parent
        paths = [("hia-complete-pipeline-mcp/report.json", False),
                 ("hia-complete-pipeline-object-consumer/report.json", True)]
        if args.route != "complete-pipeline":
            result["native_flags"] = native_flags(args.route)
            require(read(stage_dir / "native-profile-arguments.txt", 8192).decode()
                    == "".join(flag + "\n" for flag in result["native_flags"]),
                    "actual original argument file differs")
            paths = [("hia-common-native/report.json", False)]
        for relative, consumer in paths:
            raw = read(base / relative)
            report = decode(raw)
            checks = validate_report(report, result["sources"], args.route, consumer=consumer)
            require(report["installation"]["catalog_sha256"] == result["catalog_sha256"],
                    "actual installed catalog differs")
            result["reports"].append({"path": relative, **pin(raw), "checks": checks, "status": "PASS"})
        result["status"] = "PASS"
    except Exception as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
    output = stage_dir / "profile-group.json"
    digest = write(output, result)
    print(json.dumps({"status": result["status"], "report": {"path": str(output), **digest}}, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1

def validate_records(records, runtime_sha, hepta_sha, run_id, attempt):
    require(re.fullmatch(r"[0-9a-f]{40}", runtime_sha) is not None
            and re.fullmatch(r"[0-9a-f]{40}", hepta_sha) is not None, "exact source commit required")
    require(positive_decimal(run_id) and positive_decimal(attempt), "invalid original run identity")
    require(len(records) == 3 and {row.get("route") for row in records} == set(GROUPS),
            "all three distinct original profile groups are required")
    first = records[0]
    for row in records:
        route = row["route"]
        require(row.get("schema") == SCHEMA and row.get("status") == "PASS" and row.get("error") is None,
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
            require(reports[0].get("checks") == GROUPS[route]["checks"], "native checks omitted")
        else:
            require(reports[0].get("checks") == PIPELINE_CHECKS["mcp"]
                    and reports[1].get("checks") == PIPELINE_CHECKS["consumer"],
                    "complete pipeline checks omitted")
        stage_pin = row.get("stage_report", {})
        require(type(stage_pin.get("bytes")) is int and stage_pin["bytes"] > 0
                and re.fullmatch(r"[0-9a-f]{64}", stage_pin.get("sha256", "")) is not None,
                "original stage report identity absent")
        require(row.get("single_original_native_sequence_qualified") is False
                and row.get("whole_worker_native") is False and row.get("production_activated") is False,
                "qualification scope was widened")
    return {"schema": "hepta.runtime.audited-profile-groups.v1", "status": "PASS",
            "runtime_commit": runtime_sha, "hepta_commit": hepta_sha, "run_id": run_id,
            "run_attempt": attempt, "sources": first["sources"], "catalog_sha256": first["catalog_sha256"],
            "groups": sorted(GROUPS), "original_native_flags": sorted(set(
                GROUPS["native-scalar"]["flags"] + GROUPS["native-arm64"]["flags"])),
            "original_native_checks": len(set(GROUPS["native-scalar"]["checks"]
                                             + GROUPS["native-arm64"]["checks"])),
            "budgets": BUDGETS, "single_original_native_sequence_qualified": False,
            "whole_worker_native": False, "production_activated": False}

def read_records(root, run_id, attempt):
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
        result.append(decode(read(directory / "profile-group.json", 65536)))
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
    verify = sub.add_parser("verify")
    verify.add_argument("--records", type=Path, required=True)
    verify.add_argument("--output", type=Path, required=True)
    for command in (record, verify):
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
    records = read_records(args.records, args.run_id, args.attempt)
    result = validate_records(records, args.runtime_sha, args.hepta_sha, args.run_id, args.attempt)
    write(args.output.resolve(), result)
    print(json.dumps(result, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
