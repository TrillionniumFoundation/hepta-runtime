# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Draft v5 origin adapter. Metadata only; no model, NumPy, native or scientific imports.

The original v5 execution failed. This module never rewrites that outcome.
It cannot admit anything without the exact original full archive and a new
independent post-execution admission covering that archive and its failures.
"""
from fractions import Fraction
import math
from pathlib import PurePosixPath
from original import shadow_contract as O
import composite_common as P

AUDIT_ID = "bd719729-saved-numeric-audit-v5-LOCAL-once"
V2_ID = "bd719729-fresh-positive-continuation-v2-LOCAL-once"
V5_FREEZE_SHA = "3947da6722acbf65733c8dfa67eb088590f3b39448e948511452df292c5c74d0"
V5_SOURCE_REVIEW_SHA = "623607fd98391979f01aa6c9026f52b12edd5aa983e69b8a44c230a0165a24dc"
FIXED_EXTERNAL = {
    "audit_artifact": (6018759, "7f47d249975ab4e3c8dd8b043dc7fa8fb4298e205cbfedac9c0b561bb00c81f3"),
    "audit_owner_terminal": (603, "69c2b0fd6c2c2af68d2b1abbcb970eebc20b6f171920f32b74dfc20635cc433f"),
    "audit_transport_result": (1081, "46ac59adc9b2812174c26a19c0dc3b88a349793cda56c3c67802fcbd5442e9e5"),
    "numeric_evidence_review": (14479, "a030ca784ad741cac1f7a2eab70c7275bc4a6f776b3f43db066eb544ed4b359a"),
    "full_archive_independent_review": (6385, "37a33fa06e3a3bdcddbb4272420a4273c9cfe9a5339212dfadd70714781e0161"),
}
FIXED_ACTUAL = {
    "ACTUAL_EXECUTION.json": (5237, "2e1ac3cb9be6dd1cad5a3dbbe87c2cd2e3e4adbab4d30281c5485c64adb70dfc"),
    "NUMERIC_COMPLETION.json": (2524, "de1697a65d19d23a5ac169de3ddd83a7a6a50a8a39284de14163a0c875ebe332"),
    "NUMERIC_STAGE_RESULT.json": (1090, "b51054cd9ed2a8e8c384293e521c042352b693c1659bb78927d688fd4ca260be"),
    "ORIGINAL_RULES_NEW_EXECUTION_REPORT.json": (9267, "8b66ddbb6467619ea9654f552173469a5a97785b4848cb7352262325a307bb60"),
}
# Indices identify members of the exact, already frozen 92-item list. No file
# at a reconstructed historical path is opened by this adapter.
BOUND_ROLES = {
    "original_failed_zip": 0,
    "fresh_predeclared_protocol": 15, "fresh_protocol": 16,
    "original_seed_schedule": 17, "fresh_source_freeze": 18,
    "continuation_source_freeze": 32, "continuation_transport_result": 34,
    "continuation_source_review": 35, "continuation_actual": 37,
    "checker_stage_intent": 39, "checker_stage_result": 40,
    "cold_stage_intent": 41, "cold_stage_result": 42,
    "prior_checker": 43, "main_actual": 44, "main_stage_intent": 45,
    "main_stage_result": 46, "continuation_outer_intent": 47,
    "continuation_owner_terminal": 49, "continuation_run_intent": 50,
    "panel_cold_expected": 65, "original_cold_inputs": 66,
    "panel_cold_result": 67, "fresh_episodes": 68, "fresh_results": 69,
    "panel_source_freeze": 70, "fresh_admission": 71,
    "ewma_qualification": 72, "hcsn_qualification": 73,
    "candidate_independent_review": 74, "ewma_fields": 75,
    "hcsn_fields": 76, "old_fields": 77, "prior_observations": 78,
}
COMPOSITE_ROLES = frozenset(FIXED_EXTERNAL)
BINARY_ROLES = frozenset({"audit_artifact", "original_failed_zip", "fresh_episodes",
    "prefix1472", "suffix64", "original_cold_inputs", "old_fields", "hcsn_fields", "ewma_fields"})
ARCHIVED_EVIDENCE_ROLES = frozenset(BOUND_ROLES) | {
    "audit_source_freeze", "audit_source_review", "audit_actual",
    "audit_numeric_failed", "fresh_check", "audit_stage_result",
    "audit_artifact_manifest", "original_failed_execution", "original_failed_results",
}
EXPECTED_REFERENCE = dict(reference_histories_completed=1536, reference_event_updates=122880,
    reference_hypothesis_updates=1474560, deterministic_generator_replays=1536)

def j(raw, role):
    return O.strict_json(raw[role])

def finite(x):
    return type(x) in (int, float) and math.isfinite(x)

def check_bytes(data, descriptor, label):
    size, sha = descriptor
    O.need(type(data) is bytes and len(data) == size and O.digest(data) == sha,
           "Exact original bytes required: " + label)

def fraction_hex(obj):
    O.need(type(obj) is dict and set(obj) == {"numerator", "denominator"},
           "Exact hexadecimal fraction descriptor required")
    for x in obj.values():
        O.need(type(x) is str and x.startswith("0x") and 2 < len(x) <= 20000
               and all(c in "0123456789abcdef" for c in x[2:]),
               "Bounded nonnegative canonical hexadecimal integer required")
    n, d = int(obj["numerator"], 16), int(obj["denominator"], 16)
    O.need(d > 0, "Positive exact denominator required")
    return Fraction(n, d)

def read_archive(raw):
    for role, descriptor in FIXED_EXTERNAL.items():
        check_bytes(raw[role], descriptor, role)
    result = dict(raw)
    with P.open_archive(raw["audit_artifact"]) as z:
        names = set(z.namelist())
        O.need(len(names) == 1647, "Exact full v5 member count required")
        for info in z.infolist():
            O.need(not info.is_dir() and not (info.flag_bits & 1),
                   "Only unencrypted regular archive entries are admitted")
        freeze_raw = P.bounded_member(z, "metadata/AUDIT_FREEZE.json")
        review_raw = P.bounded_member(z, "metadata/INDEPENDENT_SOURCE_REVIEW.json")
        O.need(O.digest(freeze_raw) == V5_FREEZE_SHA
               and O.digest(review_raw) == V5_SOURCE_REVIEW_SHA,
               "Exact v5 source freeze and source review required")
        result.update(audit_source_freeze=freeze_raw, audit_source_review=review_raw)
        f, review = O.strict_json(freeze_raw), O.strict_json(review_raw)
        O.need(f["schema"] == "hepta.saved-data-audit-freeze.bd7197.v5"
               and f["execution_id"] == AUDIT_ID and len(f["bound_files"]) == 92
               and review["review_pass"] is True and review["freeze_sha256"] == V5_FREEZE_SHA,
               "The independently reviewed 92-input v5 identity changed")
        expected = {"metadata/AUDIT_FREEZE.json", "metadata/INDEPENDENT_SOURCE_REVIEW.json"}
        bound = []
        paths = set()
        for i, item in enumerate(f["bound_files"]):
            O.need(type(item) is dict and set(item) == {"path", "bytes", "sha256", "roles"}
                   and type(item["roles"]) is list and bool(item["roles"])
                   and all(type(role) is str and bool(role) for role in item["roles"])
                   and len(set(item["roles"])) == len(item["roles"])
                   and type(item["bytes"]) is int and 0 <= item["bytes"] <= O.MAX_FILE
                   and O.sha_string(item["sha256"]) and item["path"] not in paths,
                   "Unique bounded source descriptors required")
            paths.add(item["path"])
            path = PurePosixPath(item["path"])
            O.need(path.is_absolute() and ".." not in path.parts, "Absolute original source path required")
            member = "bound_inputs/" + format(i, "04d") + "/" + path.name
            expected.add(member)
            data = P.bounded_member(z, member)
            check_bytes(data, (item["bytes"], item["sha256"]), member)
            bound.append(data)
        for role, index in BOUND_ROLES.items():
            result[role] = bound[index]
        manifest_raw = P.bounded_member(z, "actual/ARTIFACT_MANIFEST.json")
        result["audit_artifact_manifest"] = manifest_raw
        manifest = O.strict_json(manifest_raw)
        O.need(manifest["schema"] == "hepta.saved-audit-artifact-manifest.v5"
               and manifest["external_terminal_and_owner_terminal_are_retained_separately"] is True,
               "Original artifact manifest schema changed")
        O.need(len(manifest["files"]) == 1552, "Exact original actual-manifest size required")
        expected.add("actual/ARTIFACT_MANIFEST.json")
        actual = {}
        for item in manifest["files"]:
            O.need(type(item) is dict and set(item) == {"path", "bytes", "sha256"}
                   and type(item["bytes"]) is int and 0 <= item["bytes"] <= O.MAX_FILE
                   and O.sha_string(item["sha256"]), "Exact actual artifact descriptor required")
            member = "actual/" + item["path"]
            O.need(member not in expected, "Duplicate actual artifact descriptor")
            expected.add(member)
            data = P.bounded_member(z, member)
            check_bytes(data, (item["bytes"], item["sha256"]), member)
            actual[item["path"]] = data
        O.need(names == expected, "Missing or undeclared archive member")
        for name, descriptor in FIXED_ACTUAL.items():
            check_bytes(actual[name], descriptor, name)
        result.update(audit_actual=actual["ACTUAL_EXECUTION.json"],
            audit_numeric_failed=actual["NUMERIC_COMPLETION.json"],
            audit_stage_result=actual["NUMERIC_STAGE_RESULT.json"],
            fresh_check=actual["ORIGINAL_RULES_NEW_EXECUTION_REPORT.json"])
        result["_v5_actual_members"] = actual
        result["_v5_bound_members"] = bound
    return result, f

def validate_original_and_panel(raw, f):
    check_bytes(raw["original_failed_zip"], (1574159, P.FAILED_ZIP_SHA), "original failed ZIP")
    O.need(raw["fresh_source_freeze"] == raw["panel_source_freeze"]
           and O.digest(raw["fresh_source_freeze"]) == P.ORIGINAL_FREEZE_SHA,
           "Original scientific freeze changed")
    original_freeze = j(raw, "fresh_source_freeze")
    bound = {item["path"]: data for item, data in zip(f["bound_files"], raw["_v5_bound_members"])}
    with P.open_archive(raw["original_failed_zip"]) as old:
        for role, member in O.ZIP_MEMBERS.items():
            if role not in ("fresh_results", "fresh_episodes", "fresh_check", "fresh_execution"):
                O.need(P.bounded_member(old, member) == raw[role],
                       "Scientific field or rule differs from the original failed archive: " + role)
        execution = P.bounded_member(old, "results/EXECUTION_IDENTITY.json")
        result = P.bounded_member(old, "results/science/RESULTS.json")
        check_bytes(execution, (9990, P.FAILED_EXECUTION_SHA), "original failed execution")
        check_bytes(result, (529598, P.FAILED_RESULT_SHA), "original incomplete result")
        raw.update(original_failed_execution=execution, original_failed_results=result)
        old_gzip = P.bounded_member(old, "results/science/EPISODES.jsonl.gz")
        prefix = P.gzip_plain(old_gzip, completed=False)
        check_bytes(prefix, (6549448, P.PREFIX_SHA), "1472-row original prefix")
        O.need(prefix.endswith(b"\n") and prefix.count(b"\n") == 1472,
               "Original complete-pair prefix changed")
        raw["prefix1472"] = prefix
        O.need(len(original_freeze["source_sha256"]) == 30, "Original 30 scientific files required")
        for relative, expected in original_freeze["source_sha256"].items():
            path = PurePosixPath(relative)
            O.need(not path.is_absolute() and ".." not in path.parts and O.sha_string(expected),
                   "Original relative source name required")
            data = P.bounded_member(old, "sources/" + relative)
            O.need(O.digest(data) == expected
                   and bound[str(PurePosixPath(f["original_source_root"]) / path)] == data,
                   "Frozen original scientific source differs between archives")
        O.need(P.bounded_member(old, "results/science/COLD_INPUTS.npy") == raw["original_cold_inputs"],
               "Original cold input changed")
    e, old_result = j(raw, "original_failed_execution"), j(raw, "original_failed_results")
    O.need(e["status"] == "failed" and e["main_timed_out"] is True
           and "main_exit_code" not in e and e["counts_finalized"] is False
           and old_result["status"] == "running",
           "Original failure must retain its absent main-exit field and unfinalized counts")
    for role, expected in O.FIXED_ASSET_SHA.items():
        O.need(O.digest(raw[role]) == expected, "Original frozen field or protocol changed: " + role)
    plain = P.gzip_plain(raw["fresh_episodes"], completed=True)
    check_bytes(plain, (6836165, "2aa75fc5305f33a7f99ddfa67d92d0ee107488ac8df5a46ee9b5955e1b5fc55f"), "complete unique panel")
    O.need(plain.startswith(raw["prefix1472"]) and plain.endswith(b"\n")
           and plain.count(b"\n") == 1536, "The 1536-row panel must preserve all original prefix bytes")
    raw["suffix64"] = plain[len(raw["prefix1472"]):]
    O.need(raw["suffix64"].count(b"\n") == 64, "Only the fixed 64 continuation rows may be appended")
    r, n = j(raw, "fresh_results"), j(raw, "fresh_check")
    O.need(r["record_kind"] == "LOGICAL_UNIQUE_PANEL_PROJECTION_NOT_PHYSICAL_EXECUTION_RECEIPT"
           and r["projection_schema"] == "hepta.logical-unique-panel.bd7197.v2"
           and r["execution_id"] == V2_ID + "-logical-unique-panel"
           and r["physical_execution_id"] == V2_ID
           and r["status"] == "completed" and r["completed_episodes"] == 1536
           and r["seed_pairs_started"] == 768
           and r["input_generation_attempts"] == r["inputs_generated"] == 1536
           and r["elapsed_seconds"] is None and r["maximum_rss_bytes"] is None
           and all(v is None for k, v in r["ledger"].items() if k.endswith("_seconds")),
           "Logical unique-panel projection cannot become a successful physical receipt")
    for key, role in (("original_failed_result_sha256", "original_failed_results"),
                      ("original_failed_execution_sha256", "original_failed_execution"),
                      ("prefix_sha256", "prefix1472"), ("suffix_sha256", "suffix64")):
        O.need(r[key] == O.digest(raw[role]), "Logical panel provenance changed")
    O.need(n["schema"] == "hepta.hcsn.posterior-nonnegative-validation-independent.bd7197.v1"
           and n["status"] == "completed" and n["mechanical_checks_pass"] is True
           and n["science_execution_id"] == r["execution_id"]
           and n["result_sha256"] == O.digest(raw["fresh_results"])
           and n["source_freeze_sha256"] == r["source_freeze_sha256"] == P.ORIGINAL_FREEZE_SHA
           and n["source_identity"] == r["source_identity"]
           and n["admission_identity"] == r["admission_identity"] == original_freeze["admission_identity"]
           and r["source_sha256"] == original_freeze["source_sha256"],
           "The original-rule new execution report must bind the exact logical panel")
    O.need(all(r[k] == 0 for k in ("lp_calls", "optimizer_calls", "calibration_calls", "new_candidate_materializations"))
           and r["field_selection"] is False
           and all(r[k] is True for k in ("source_unchanged", "field_unchanged", "freeze_unchanged")),
           "The original candidate/scientific selection contract changed")
    O.need(n["q_reference_tolerance_pass"] is True
           and n["ideal_q_decision_ambiguous"] == {"hcsn": 0, "ewma": 0}
           and n["exact_bank_vs_float_decision_changes"] == 0
           and finite(n["maximum_q_error_upper"])
           and 0 <= n["maximum_q_error_upper"] <= 1e-12
           and fraction_hex(n["maximum_q_error_exact_hex"]) <= Fraction.from_float(1e-12)
           and all(n["reference_counters"][k] == v for k, v in EXPECTED_REFERENCE.items())
           and n["total_core_calls_verified"] == 252034
           and all(n[k] == 0 for k in ("core_calls", "lp_calls", "new_independent_seeds")),
           "The complete final numerical report failed its exact reference/decision checks")
    task = r["task_admission"]
    O.need(set(task) == set(O.REPRESENTATIONS), "Both original task gate groups required")
    for rep in O.REPRESENTATIONS:
        gate, qual = task[rep], n["field_qualification"][rep]
        O.need(set(gate["gates"]) == set(O.FAMILIES)
               and all(type(v) is bool for v in gate["gates"].values())
               and gate["finite_panel_budget_pass"] is all(gate["gates"].values())
               and gate["deployment_adopted"] is gate["population_noninferiority_claimed"] is False
               and qual["ideal_q_decision_stability_pass"] is True
               and qual["finite_panel_budget_pass"] is gate["finite_panel_budget_pass"]
               and qual["combined_finite_panel_and_numeric_pass"] is gate["finite_panel_budget_pass"],
               "Every original finite-panel quality gate must be retained")
        q = j(raw, rep + "_qualification")
        O.need(q["status"] == "completed" and q["accepted"] is q["guard_completed"] is True
               and q["head_readout_rows_completed"] == 354
               and q["candidate_array_sha256"] == O.ARRAYS[rep + "_nonnegative_residual"][2],
               "Original 354-row stored-field qualification changed")
    O.need(j(raw, "candidate_independent_review")["review_pass"] is True,
           "Original candidate independent review missing")
    return original_freeze

def verify_stage(receipt, stage, intent, name, exit_code, deadline_pass):
    O.need(stage == receipt["stages"][name] and stage["name"] == name
           and type(stage["returncode"]) is int and stage["returncode"] == exit_code
           and stage["status"] == ("completed" if exit_code == 0 else "failed")
           and stage["leaf_reaped"] is True and stage["deadline_pass"] is deadline_pass
           and stage["same_payload_group_required"] is True
           and stage["pgid"] == stage["owner_pgid"] == receipt["payload_pgid"]
           and intent["status"] == "intent"
           and all(stage[k] == v for k, v in intent.items() if k != "status"),
           "Physical stage identity or once-only intent changed")
    for key in ("entry_monotonic", "after_intent_fsync_monotonic", "spawn_return_monotonic",
                "exit_monotonic", "absolute_deadline_monotonic", "elapsed_seconds"):
        O.need(finite(stage[key]), "Finite physical timing required")
    O.need(stage["entry_monotonic"] <= stage["after_intent_fsync_monotonic"]
           <= stage["spawn_return_monotonic"] <= stage["exit_monotonic"]
           and stage["elapsed_seconds"] == stage["exit_monotonic"] - stage["entry_monotonic"]
           and stage["deadline_pass"] is (stage["exit_monotonic"] <= stage["absolute_deadline_monotonic"]),
           "Physical timing or deadline outcome changed")

def verify_preserved_v2(raw):
    v2 = j(raw, "continuation_actual")
    O.need(v2["schema"] == "hepta.fresh-continuation-physical-execution.bd7197.v2"
           and v2["execution_id"] == V2_ID and v2["status"] == "failed"
           and v2["counts_finalized"] is False
           and v2["new_scientific_seconds_to_failure_including_cleanup"] == 75.852725168
           and v2["original_outer_receipt_original_bytes_restored"] is False
           and v2["original_main_exit_code_recorded"] is False,
           "The v2 physical failure or missing original evidence was changed")
    O.need(O.digest(raw["continuation_source_freeze"]) == "f10b772a21fa3dcabae41c7d4d2192d2896565bb9d5ad8f2caa9d80d6906f40d"
           and O.digest(raw["continuation_source_review"]) == "4c719babda7e588373db3b637f651b641b2cb198fafaf2fead93c930091b5dcd",
           "The original v2 source identity changed")
    terminal = j(raw, "continuation_owner_terminal")
    observation = j(raw, "continuation_transport_result")["terminal_observation"]
    O.need(type(observation["exit_code"]) is int and observation["exit_code"] == 1
           and observation.get("session_id") is None
           and O.strict_json(observation["output"].strip()) == terminal
           and terminal["returncode"] == 1 and terminal["status"] == "failed"
           and terminal["actual_execution_sha256"] == O.digest(raw["continuation_actual"])
           and terminal["absolute_outer_deadline_pass"] is True,
           "Preserved external v2 failure does not match its actual receipt")
    for name, code, deadline_pass in (("main", 0, True), ("cold", 0, True), ("checker", -15, False)):
        verify_stage(v2, j(raw, name + "_stage_result"), j(raw, name + "_stage_intent"),
                     name, code, deadline_pass)
    prior = j(raw, "prior_checker")
    O.need(prior["status"] == "running" and prior["mechanical_checks_pass"] is False
           and prior["reference_counters"]["reference_histories_completed"] == 1024
           and "maximum_q_error_upper" not in prior,
           "Original partial checker must remain partial")
    m, cold = j(raw, "main_actual"), j(raw, "panel_cold_result")
    O.need(m["status"] == "completed" and m["execution_id"] == V2_ID
           and m["completed_histories"] == m["input_generation_attempts"] == m["inputs_generated"] == 64
           and m["reused_rows"] == 1472 and m["scheduled_pair_batches"] == 32
           and m["outside_frozen_schedule_seed_identities"] == 0
           and m["original_failed_execution_preserved"] is True and m["field_selection"] is False
           and m["ledger"]["core_calls_completed"] == m["ledger"]["core_call_attempts"] == 12544
           and m["ledger"]["bayes_updates_completed"] == 6144
           and m["ledger"]["hypothesis_updates_completed"] == 73728
           and cold["ledger"]["core_calls_completed"] == cold["ledger"]["core_call_attempts"] == 130
           and cold["ledger"]["bayes_updates_completed"] == 64
           and cold["ledger"]["hypothesis_updates_completed"] == 768
           and cold["prediction"] == j(raw, "panel_cold_expected"),
           "The only continuation model work must remain its original 64 rows and cold replay")
    for key, role in (("prefix_sha256", "prefix1472"), ("suffix_sha256", "suffix64"),
                      ("unique_panel_result_sha256", "fresh_results"), ("unique_panel_episodes_sha256", "fresh_episodes")):
        O.need(m[key] == O.digest(raw[role]), "Original actual main artifact binding differs")
    r = j(raw, "fresh_results")
    O.need(r["ledger"]["core_calls_completed"] == r["ledger"]["core_call_attempts"] == 251904
           and r["ledger"]["bayes_updates_completed"] == 122880
           and r["ledger"]["hypothesis_updates_completed"] == 1474560
           and m["source_identity"] == cold["source_identity"] == r["source_identity"]
           and m["admission_identity"] == cold["admission_identity"] == r["admission_identity"]
           and all(r["summaries"][family] == j(raw, "original_failed_results")["summaries"][family]
                   for family in O.FAMILIES[:5]),
           "Unique logical counts or inherited original summaries changed")
    return v2

def verify_failed_v5(raw, f):
    actual = raw["_v5_actual_members"]
    a, n = j(raw, "audit_actual"), j(raw, "audit_numeric_failed")
    terminal, external = j(raw, "audit_owner_terminal"), j(raw, "audit_transport_result")
    observation = external["terminal_tool_return"]
    O.need(external["schema"] == "hepta.v5.external-terminal-observation.v1"
           and type(observation["exit_code"]) is int and observation["exit_code"] == 1
           and observation.get("session_id") is None
           and O.strict_json(observation["output"].strip()) == terminal
           and terminal["returncode"] == 1 and terminal["status"] == terminal["numeric_phase_status"] == "failed"
           and terminal["execution_id"] == AUDIT_ID
           and terminal["actual_execution_sha256"] == O.digest(raw["audit_actual"])
           and terminal["artifact_sha256"] == O.digest(raw["audit_artifact"])
           and terminal["artifact_bytes"] == len(raw["audit_artifact"])
           and terminal["absolute_outer_deadline_pass"] is True and terminal["production_writes"] == 0,
           "True external exit1/owner failure must match this exact archive")
    O.need(a["schema"] == "hepta.saved-audit-physical-execution.v5"
           and a["execution_id"] == AUDIT_ID and a["status"] == "failed"
           and a["counts_finalized"] is False
           and a["freeze_sha256"] == V5_FREEZE_SHA and a["review_sha256"] == V5_SOURCE_REVIEW_SHA
           and a["environment"] == f["environment"] and a["budget"] == f["budget"]
           and a["scientific_dispatches"] == 1 and a["scientific_retries"] == 0
           and all(a[k] == 0 for k in ("main_replays", "cold_replays", "core_calls", "model_forwards", "production_writes"))
           and a["original_360_second_contract_status"] == "CLOSED_FAILED"
           and a["historical_v4_exit0_observation_retained"] is True
           and a["historical_v4_inner_numeric_certificate_bytes_recovered"] is False,
           "The failed v5 execution cannot become an old or new successful physical execution")
    O.need(n["schema"] == "hepta.saved-data-full-numeric-audit.bd7197.v5"
           and n["execution_id"] == AUDIT_ID and n["status"] == "failed"
           and n["counts_finalized"] is False
           and "full_panel_numeric_qualification_pass" not in n
           and n["error"] == "ValueError: Task input guard recorded a refused I/O attempt"
           and n["freeze_sha256"] == V5_FREEZE_SHA
           and n["source_result_sha256"] == O.digest(raw["fresh_results"])
           and n["source_episodes_gzip_sha256"] == O.digest(raw["fresh_episodes"])
           and all(n[k] == 0 for k in ("core_calls", "model_forwards", "cold_replays", "main_replays",
               "lp_calls", "optimizer_calls", "new_independent_seeds", "new_sample_generation",
               "new_private_business_label_reads", "scientific_retries", "production_writes",
               "inherited_numeric_certificates", "inherited_mechanical_rows", "inherited_statistic_families"))
           and n["progress_counters"] == dict(readout_attempts=24576, readout_completed=24576,
                                              pair_checkpoints=768, family_checkpoints=6)
           and n["last_durable_pair"] == 767,
           "Typed v5 failure or its complete-work progress evidence changed")
    guard = n["runtime_task_input_read_guard"]
    O.need(guard["unbound_task_file_read_attempts"] == 4
           and guard["immutable_task_file_write_attempts"] == 0
           and a["runtime_task_input_read_guard"]["unbound_task_file_read_attempts"] == 0
           and a["runtime_task_input_read_guard"]["immutable_task_file_write_attempts"] == 0,
           "Four refused leaf opens and their failed strict guard must remain visible")
    s = j(raw, "audit_stage_result")
    verify_stage(a, s, O.strict_json(actual["NUMERIC_INTENT.json"]), "numeric", 1, True)
    run_intent = O.strict_json(actual["RUN_INTENT.json"])
    outer = O.strict_json(actual["OUTER_INTENT.json"])
    O.need(run_intent["status"] == "preparing" and run_intent["stages"] == {}
           and run_intent["counts_finalized"] is False and run_intent["execution_id"] == AUDIT_ID
           and a["run_intent_sha256"] == O.digest(actual["RUN_INTENT.json"])
           and outer["execution_id"] == AUDIT_ID and outer["freeze_sha256"] == V5_FREEZE_SHA
           and outer["review_sha256"] == V5_SOURCE_REVIEW_SHA
           and outer["absolute_outer_deadline_monotonic"] == a["absolute_outer_deadline_monotonic"],
           "v5 unique intents differ from the actual failed dispatch")
    command, template = a["actual_outer_command"], outer["command_template"]
    O.need(command[:3] == template[:3] == ["/usr/bin/timeout", "--signal=TERM", "--kill-after=2s"]
           and command[4:] == template[4:] and template[3] == "COMPUTE_AFTER_FSYNC"
           and command[3].endswith("s") and finite(float(command[3][:-1]))
           and 0 < float(command[3][:-1]) <= 180,
           "Real bounded outer command differs from its unique intent")
    seconds = a["new_scientific_seconds_to_failure_including_cleanup"]
    start = a["science_start_monotonic"]
    O.need(finite(seconds) and 0 < seconds <= 120
           and start <= s["entry_monotonic"] <= s["exit_monotonic"] <= start + seconds
           and a["leaf_absolute_deadline_monotonic"] ==
               min(start + 117, a["absolute_outer_deadline_monotonic"] - 15)
           and s["absolute_deadline_monotonic"] == a["leaf_absolute_deadline_monotonic"],
           "Separate v5 deadline must include spawn/import/reap and keep its failed outcome")
    return a

def verify_complete_certificates(raw):
    actual = raw["_v5_actual_members"]
    report = j(raw, "fresh_check")
    expected_pairs = {"verified_pairs/PAIR_" + format(i, "04d") + ".json" for i in range(768)}
    expected_intents = {"pair_intents/PAIR_" + format(i, "04d") + ".json" for i in range(768)}
    expected_families = {"verified_families/FAMILY_" + str(i) + ".json" for i in range(6)}
    O.need({x for x in actual if x.startswith("verified_pairs/")} == expected_pairs
           and {x for x in actual if x.startswith("pair_intents/")} == expected_intents
           and {x for x in actual if x.startswith("verified_families/")} == expected_families,
           "All original 768 pair/intents and six family certificate bytes must actually be present")
    q_previous = Fraction(0)
    readout_previous = Fraction(0)
    event_previous = 0
    pair_hashes = []
    for index in range(768):
        name = "PAIR_" + format(index, "04d") + ".json"
        cert_raw = actual["verified_pairs/" + name]
        cert = O.strict_json(cert_raw)
        intent = O.strict_json(actual["pair_intents/" + name])
        g, pair = divmod(index, 128)
        counter = cert["actual_reference_counters"]
        rows = 2 * (index + 1)
        O.need(cert["schema"] == "hepta.saved-audit-verified-pair.v5"
               and intent["schema"] == "hepta.saved-audit-pair-intent.v5"
               and cert["execution_id"] == intent["execution_id"] == AUDIT_ID
               and cert["freeze_sha256"] == intent["freeze_sha256"] == V5_FREEZE_SHA
               and cert["pair_index"] == intent["pair_index"] == index
               and cert["scenario_index"] == intent["scenario_index"] == g
               and cert["pair"] == intent["pair"] == pair
               and cert["seed"] == intent["seed"]
               and len(cert["row_ids"]) == 2 and cert["row_ids"][0] == intent["first_row_id"]
               and cert["row_ids"][0] != cert["row_ids"][1]
               and cert["complete_rows"] == rows and cert["family_statistics_pending"] is True
               and cert["source_result_sha256"] == O.digest(raw["fresh_results"])
               and cert["source_episodes_gzip_sha256"] == O.digest(raw["fresh_episodes"])
               and counter["reference_histories_completed"] == counter["deterministic_generator_replays"] == rows
               and type(counter["reference_event_updates"]) is int
               and counter["reference_event_updates"] > event_previous
               and counter["reference_hypothesis_updates"] == 12 * counter["reference_event_updates"]
               and cert["actual_readout_attempts"] == cert["actual_readout_enclosures_completed"] == 16 * rows
               and intent["readout_attempts_before"] == intent["readout_completed_before"] == 16 * (rows - 2)
               and intent["reference_counters_before"]["reference_histories_completed"] == rows - 2
               and intent["reference_counters_before"]["reference_event_updates"] == event_previous
               and cert["ideal_q_decision_ambiguous"] == {"hcsn": 0, "ewma": 0}
               and cert["exact_bank_vs_float_decision_changes"] == 0,
               "An original durable pair certificate has a different identity or operation ledger")
        q = fraction_hex(cert["cumulative_maximum_q_error_exact_hex"])
        readout = fraction_hex(cert["cumulative_observed_maximum_readout_bound_exact_hex"])
        O.need(q >= q_previous and readout >= readout_previous
               and q <= Fraction.from_float(1e-12),
               "Cumulative exact error certificates must remain monotone and satisfy the original threshold")
        q_previous, readout_previous = q, readout
        event_previous = counter["reference_event_updates"]
        pair_hashes.append(dict(path="verified_pairs/" + name, bytes=len(cert_raw), sha256=O.digest(cert_raw)))
    O.need(cert["actual_reference_counters"] == report["reference_counters"]
           and cert["cumulative_maximum_q_error_exact_hex"] == report["maximum_q_error_exact_hex"]
           and q_previous <= Fraction.from_float(report["maximum_q_error_upper"])
           and readout_previous <= Fraction.from_float(report["maximum_readout_error_upper"]),
           "Final exact pair certificate differs from the complete original-rule numerical report")
    family_hashes = []
    for g in range(6):
        name = "verified_families/FAMILY_" + str(g) + ".json"
        data = actual[name]
        cert = O.strict_json(data)
        last_name = "verified_pairs/PAIR_" + format((g + 1) * 128 - 1, "04d") + ".json"
        last = O.strict_json(actual[last_name])
        O.need(cert["schema"] == "hepta.saved-audit-verified-family.v5"
               and cert["execution_id"] == AUDIT_ID and cert["freeze_sha256"] == V5_FREEZE_SHA
               and cert["scenario_index"] == g and cert["completed_families"] == g + 1
               and cert["completed_mechanical_rows"] == 256 * (g + 1)
               and cert["completed_bootstrap_replays"] == g + 1
               and cert["actual_reference_counters"] == last["actual_reference_counters"]
               and cert["actual_readout_enclosures_completed"] == 4096 * (g + 1)
               and cert["last_pair_certificate_sha256"] == O.digest(actual[last_name]),
               "A complete original family statistic certificate differs from its final pair")
        expected_changes = {
            family: {rep: j(raw, "fresh_results")["summaries"][family]["comparisons"]
                [rep + "_nonnegative_residual__vs__" + rep + "_parent"]["mean_accuracy_change"]
                for rep in O.REPRESENTATIONS}
            for family in O.FAMILIES[:g + 1]}
        O.need(cert["verified_summary_changes"] == expected_changes,
               "Original family statistic summary differs from the admitted logical panel")
        family_hashes.append(dict(path=name, bytes=len(data), sha256=O.digest(data)))
    return dict(pair_certificates=pair_hashes, family_certificates=family_hashes,
                original_full_archive_read=True, original_pair_certificates_read=768,
                original_pair_intents_read=768, original_family_certificates_read=6,
                exact_final_q=report["maximum_q_error_exact_hex"],
                exact_final_readout_upper=str(readout_previous))

def verify_prior_and_evidence_review(raw, f, audit):
    review = j(raw, "numeric_evidence_review")
    O.need(review["schema"] == "hepta.saved-numeric-evidence-independent-review.bd7197.v5.v1"
           and review["review_pass"] is True and review["numerical_result_evidence_pass"] is True
           and review["v5_execution_id"] == AUDIT_ID
           and review["v5_protocol_pass"] is review["v5_strict_input_guard_pass"] is False
           and review["full_archive_membership_verified"] is review["shadow_execution_admitted"] is False
           and review["quality_adoption_admitted"] is False and review["production_adoption_count"] == 0,
           "The retained limited independent review must preserve all of its original false admissions")
    n = j(raw, "fresh_check")
    findings = review["numerical_findings"]
    O.need(findings["maximum_q_error_exact_hex"] == n["maximum_q_error_exact_hex"]
           and findings["maximum_q_error_upper"] == n["maximum_q_error_upper"]
           and findings["original_field_qualification"] == n["field_qualification"]
           and findings["original_passed_gate_count"] == 10
           and findings["original_failed_gates"] == ["hcsn/markov_high_hazard", "ewma/markov_high_hazard"]
           and review["guard_failure"]["leaf_unbound_task_file_read_attempts"] == 4
           and review["guard_failure"]["recorded_refused_paths"] is None
           and review["unavailable_evidence"]["verified_pair_certificates"]["individual_original_bytes_read"] == 0
           and review["unavailable_evidence"]["verified_family_certificates"]["individual_original_bytes_read"] == 0,
           "Historical numerical findings or missing-evidence boundary changed")
    full = j(raw, "full_archive_independent_review")
    O.need(full["schema"] == "hepta.saved-audit-v5-full-archive-independent-review.v1"
           and full["review_pass"] is full["numerical_result_evidence_pass"] is True
           and full["full_archive_membership_verified"] is True
           and full["data_origin_prerequisites_for_new_shadow_contract_pass"] is True
           and full["shadow_execution_admitted"] is False
           and full["strict_v5_protocol_status"] == "FAILED"
           and full["strict_v5_zero_refusal_gate_pass"] is False
           and full["historical_refused_read_count"] == 4
           and full["historical_refused_paths"] == "UNKNOWN_NOT_RECORDED"
           and full["previous_limited_review"]["sha256"] == O.digest(raw["numeric_evidence_review"])
           and full["previous_limited_review"]["original_false_archive_and_shadow_fields_preserved"] is True
           and full["production_adoption_count"] == 0,
           "The full-archive addendum must preserve all original failures and require the new shadow contract")
    av = full["archive_and_certificate_verification"]
    O.need(av["zip_sha256"] == O.digest(raw["audit_artifact"])
           and av["zip_bytes"] == len(raw["audit_artifact"])
           and av["manifest_sha256"] == O.digest(raw["audit_artifact_manifest"])
           and av["member_count"] == 1647 and av["manifest_actual_file_count"] == 1552
           and av["pair_intents_read"] == av["pair_certificates_read"] == 768
           and av["family_certificates_read"] == 6
           and av["all_92_bound_inputs_byte_sha_match"] is True
           and av["all_manifest_actual_members_byte_sha_match"] is True
           and av["all_pair_identity_counters_q_readout_monotonicity_and_limits_pass"] is True
           and av["all_family_counters_summary_values_and_last_pair_hashes_pass"] is True,
           "Full independent archive review identity differs")
    final_pair = raw["_v5_actual_members"]["verified_pairs/PAIR_0767.json"]
    O.need(av["final_pair_bytes"] == len(final_pair) and av["final_pair_sha256"] == O.digest(final_pair)
           and full["global_readout_enclosure_maximum_exact_hex"] ==
               O.strict_json(final_pair)["cumulative_observed_maximum_readout_bound_exact_hex"],
           "Full independent final readout certificate changed")
    prior = j(raw, "prior_observations")
    O.need(prior["schema"] == "hepta.saved-audit-prior-observation-index.bd7197.v5"
           and prior["original_360_second_contract_status"] == "CLOSED_FAILED"
           and prior["v4_inner_numeric_certificate_bytes_recovered"] is False
           and prior["old_v4_owner_replayed"] is False
           and prior["retained_v4_terminal_tool_return"]["exit_code"] == 0
           and prior["new_v5_status"] == "DRAFT_NOT_FROZEN_NOT_EXECUTED",
           "The frozen historical index must not be retroactively rewritten")
    historical = prior["prior_observed_costs_not_reconstructed_artifacts"]
    accounting = review["actual_work_accounting"]
    seconds = audit["new_scientific_seconds_to_failure_including_cleanup"]
    O.need(historical["cumulative_actual_core_bounds"] == [252230, 252426]
           and historical["logical_unique_panel_core_calls"] == 252034
           and accounting["cumulative_actual_core_bounds_unchanged"] == [252230, 252426]
           and accounting["new_scientific_seconds"] == seconds
           and accounting["combined_observed_seconds"] == historical["all_prior_observed_science_seconds"] + seconds
           and accounting["explicit_rng_counts"] == f["expected_new_actual"]["explicit_rng_activity"]
           and accounting["explicit_rng_counts_are_control_flow_derived_not_raw_bit_instrumentation"] is True,
           "Current numerical work cannot overwrite historical cost intervals or masquerade as zero RNG work")
    for old_key, new_key, increment in (
        ("cumulative_integer_reference_histories_bounds", "cumulative_reference_histories_bounds", 1536),
        ("cumulative_integer_reference_events_bounds", "cumulative_reference_events_bounds", 122880),
        ("cumulative_integer_reference_hypothesis_updates_bounds", "cumulative_reference_hypothesis_updates_bounds", 1474560)):
        O.need(accounting[new_key] == [x + increment for x in historical[old_key]],
               "New completed reference work was not added to both historical interval endpoints")
    return dict(schema="hepta.shadow-origin-derived-accounting.v3",
        newly_derived_metadata_not_original_owner_receipt=True,
        v5_owner_counts_finalized=False, v5_protocol_status="FAILED",
        completed_operations_independently_reconciled_from_original_final_certificates=True,
        actual_new_completed_reference_histories=1536, actual_new_completed_reference_events=122880,
        actual_new_completed_reference_hypothesis_updates=1474560,
        actual_new_completed_generator_replays=1536, actual_new_completed_bootstrap_replays=6,
        actual_new_completed_readout_enclosures=24576, actual_new_core_calls=0,
        actual_new_model_forwards=0, actual_new_cold_replays=0, new_independent_samples=0,
        explicit_rng_counts=accounting["explicit_rng_counts"],
        raw_rng_word_draws_not_instrumented=True,
        logical_unique_panel_core_calls=252034, cumulative_actual_core_bounds=[252230, 252426],
        historical_v3_v4_original_receipts_not_reconstructed=True,
        historical_observed_costs=historical, current_independent_accounting=accounting,
        original_360_second_contract_status="CLOSED_FAILED")

def verify_new_origin_admission(admission, raw, certificates):
    """A future complete review is required; the preserved limited review is not one."""
    O.need(admission.get("schema") == "hepta.fresh-validation-composite-admission.bd7197.v3"
           and all(admission.get(k) is True for k in (
               "numeric_admitted", "identity_admitted", "provenance_admitted",
               "accounting_admitted", "shadow_execution_admitted",
               "full_original_v5_archive_membership_verified",
               "original_guard_failure_numerical_scope_reviewed"))
           and admission.get("quality_adoption_admitted") is False
           and type(admission.get("production_adoption_count")) is int
           and admission["production_adoption_count"] == 0
           and admission.get("original_v5_physical_status") == "failed"
           and admission.get("original_v5_strict_guard_pass") is False
           and admission.get("refused_open_paths_known") is False
           and admission.get("new_admission_scope") == "offline-fixed-field-shadow-alwaysrestore-only"
           and admission.get("numeric_evidence_review_sha256") == O.digest(raw["numeric_evidence_review"])
           and admission.get("original_pair_certificates_read") == certificates["original_pair_certificates_read"] == 768
           and admission.get("original_pair_intents_read") == certificates["original_pair_intents_read"] == 768
           and admission.get("original_family_certificates_read") == certificates["original_family_certificates_read"] == 6,
           "A new full-byte independent origin admission is required; old v5 guards and outcome stay failed")
    task = j(raw, "fresh_results")["task_admission"]
    gates = {rep: task[rep]["gates"] for rep in O.REPRESENTATIONS}
    O.need(admission.get("original_task_gates") == gates
           and type(admission.get("task_gates_all_pass")) is bool
           and admission["task_gates_all_pass"] is all(task[rep]["finite_panel_budget_pass"] for rep in O.REPRESENTATIONS),
           "New origin review must retain every original quality gate")
    if not admission["task_gates_all_pass"]:
        O.need(admission.get("quality_status") == "rejected", "Quality failure cannot be relabeled as adoption")

def materialize_and_validate(external_raw, admission):
    """Read exact archive bytes and return the original runner's payload contract.

    No certificate or receipt is generated here. All returned historical
    payload bytes originate in the admitted original archive or fixed external
    evidence. Derived metadata is explicitly distinguished from owner receipts.
    """
    raw, freeze = read_archive(external_raw)
    original_freeze = validate_original_and_panel(raw, freeze)
    verify_preserved_v2(raw)
    audit = verify_failed_v5(raw, freeze)
    certificates = verify_complete_certificates(raw)
    accounting = verify_prior_and_evidence_review(raw, freeze, audit)
    verify_new_origin_admission(admission, raw, certificates)
    r = j(raw, "fresh_results")
    meta = dict(original_task_gates={rep: r["task_admission"][rep]["gates"] for rep in O.REPRESENTATIONS},
        all_original_task_gates=all(r["task_admission"][rep]["finite_panel_budget_pass"] for rep in O.REPRESENTATIONS),
        composite_numeric_qualification=True, science_execution_id=r["execution_id"],
        original_fresh_provider=r["provider"], fresh_source_freeze_sha256=P.ORIGINAL_FREEZE_SHA,
        fresh_protocol_sha256=O.FRESH_PROTOCOL_SHA, fresh_raw_record_sha256=O.digest(raw["fresh_episodes"]),
        source_identity=original_freeze["source_sha256"], summaries=r["summaries"],
        cumulative_accounting=accounting, certificate_membership=certificates,
        origin_kind="preserved-physical-failures-plus-new-independent-full-v5-numeric-origin-admission",
        numerical_record_schema=j(raw, "fresh_check")["schema"],
        numeric_record_is_original_checker_completion=False,
        episode_records_decoded_by_origin_adapter=0,
        physical_continuation=dict(execution_id=AUDIT_ID, status="failed",
            source_freeze_sha256=V5_FREEZE_SHA, actual_execution_sha256=O.digest(raw["audit_actual"]),
            original_failed_execution_sha256=O.digest(raw["original_failed_execution"]),
            continuation_v2_status="failed", original_360_second_contract_status="CLOSED_FAILED",
            numerical_audit_v4_exit0_historical_observation_only=True,
            numerical_audit_v4_inner_certificate_original_bytes_recovered=False,
            numerical_audit_v5_status="failed", numerical_audit_v5_owner_counts_finalized=False,
            numerical_audit_v5_strict_input_guard_pass=False, refused_unbound_open_attempts=4,
            refused_open_paths="UNKNOWN_NOT_RECORDED",
            separate_new_origin_admission_does_not_change_original_guard_or_protocol=True,
            new_audit_separate_budget_seconds=120,
            new_scientific_seconds=audit["new_scientific_seconds_to_failure_including_cleanup"],
            historical_v3_v4_costs_are_retained_observations_not_reconstructed_receipts=True,
            original_outer_receipt_original_bytes_restored=False))
    del raw["_v5_actual_members"]
    del raw["_v5_bound_members"]
    return raw, meta
