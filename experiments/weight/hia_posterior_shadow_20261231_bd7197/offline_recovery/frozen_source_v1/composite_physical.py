# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Validate actual continuation-v2 ownership, accounting and archived source bytes."""
import math
from pathlib import Path
from original import shadow_contract as O
import composite_common as P

EXECUTION_ID = "bd719729-fresh-positive-continuation-v2-LOCAL-once"
ADAPTER_FILES = {"common.py", "prepare.py", "continuation.py", "owner.py", "launcher.py", "PROTOCOL_ZH.md"}
RECOVERY_SHA = "af46271564ba9d63397218ecb41ebc0eedd2b26defb082a1183e5c9046883c0d"
TIMEOUT_SHA = "6ca1891dfc0b05d7680770c2884c0391b92467c7bb6500a5c84677e6481739f1"
ARCHIVE_ROLES = {
    "fresh_results": "actual/unique_panel/RESULTS.json",
    "fresh_episodes": "actual/unique_panel/EPISODES.jsonl.gz",
    "fresh_check": "actual/INDEPENDENT_CHECK.json",
    "panel_cold_result": "actual/unique_panel/COLD_RESULT.json",
    "panel_cold_expected": "actual/unique_panel/COLD_EXPECTED.json",
    "suffix64": "actual/SUFFIX_64.jsonl",
    "main_actual": "actual/MAIN_ACTUAL.json",
    "continuation_actual": "actual/ACTUAL_EXECUTION.json",
    "cumulative_counters": "actual/CUMULATIVE_COUNTERS.json",
    "continuation_run_intent": "actual/RUN_INTENT.json",
    "continuation_outer_intent": "actual/OUTER_INTENT.json",
    "main_stage_result": "actual/MAIN_STAGE_RESULT.json",
    "cold_stage_result": "actual/COLD_STAGE_RESULT.json",
    "checker_stage_result": "actual/CHECKER_STAGE_RESULT.json",
    "main_stage_intent": "actual/MAIN_INTENT.json",
    "cold_stage_intent": "actual/COLD_INTENT.json",
    "checker_stage_intent": "actual/CHECKER_INTENT.json",
    "continuation_source_freeze": "metadata/CONTINUATION_FREEZE.json",
    "continuation_source_review": "metadata/INDEPENDENT_SOURCE_REVIEW.json",
    "recovery_inputs": "original_inputs/original_metadata/RECOVERY_INPUTS.LOCAL.json",
    "original_failed_zip": "original_inputs/original_failed/FRESH_POSITIVE_VALIDATION_V1.zip",
    "original_failed_results": "original_inputs/inputs/FROZEN_RESULTS.json",
    "original_failed_execution": "original_inputs/inputs/FROZEN_EXECUTION_IDENTITY.json",
    "prefix1472": "original_inputs/inputs/PREFIX_1472.jsonl",
    "prefix_admission": "original_inputs/inputs/PREFIX_ADMISSION.json",
    "original_cold_inputs": "original_inputs/inputs/COLD_INPUTS.npy",
    "fresh_source_freeze": "original_inputs/source/" + O.FRESH_MODULE_PATH + "SOURCE_FREEZE.json",
    "fresh_protocol": "original_inputs/source/" + O.FRESH_MODULE_PATH + "PROTOCOL_ZH.md",
    "fresh_predeclared_protocol": "original_inputs/source/" + O.FRESH_MODULE_PATH + "PREDECLARED_PROTOCOL_ZH.md",
    "fresh_admission": "original_inputs/inputs/ADMISSION.json",
    "old_fields": "original_inputs/inputs/fields/POSTERIOR_FIELDS.npz",
    "hcsn_fields": "original_inputs/inputs/fields/HCSN_FIELDS.npz",
    "ewma_fields": "original_inputs/inputs/fields/EWMA_FIELDS.npz",
    "hcsn_qualification": "original_inputs/inputs/evidence/HCSN_QUALIFICATION.json",
    "ewma_qualification": "original_inputs/inputs/evidence/EWMA_QUALIFICATION.json",
    "candidate_independent_review": "original_inputs/inputs/evidence/INDEPENDENT_RECOVERY_REVIEW.json",
}
BUDGETS = dict(main_and_cold_seconds=60, checker_seconds=59, new_scientific_seconds=119,
               original_scientific_seconds=240.11971519999497,
               total_original_scientific_seconds_maximum=360, outer_seconds=170,
               finalization_reserve_seconds=10, cpu_count=1,
               wrapper_address_space_bytes=67108864, worker_address_space_bytes=1006632960,
               artifact_bytes_maximum=33554432)
UNIQUE = dict(core_calls=252034, float_bank_updates=122944, float_hypothesis_updates=1475328,
              episodes=1536, independent_pairs=768)
CORE_BOUNDS = dict(lower=252230, upper=252426)

def finite(value):
    return type(value) in (int, float) and math.isfinite(value)

def verify_archive_and_freeze(raw):
    f = O.strict_json(raw["continuation_source_freeze"])
    review = O.strict_json(raw["continuation_source_review"])
    O.need(f["schema"] == "hepta.fresh-continuation-freeze.bd7197.v2"
           and f["execution_id"] == EXECUTION_ID
           and f["original_source_freeze_sha256"] == P.ORIGINAL_FREEZE_SHA
           and f["budgets"] == BUDGETS and f["expected_unique_panel"] == UNIQUE
           and f["cumulative_core_bounds"] == CORE_BOUNDS
           and f["suffix"] == dict(scenario_index=5,pair_start=96,pair_stop=128,mirrors=[1,-1],episodes=64)
           and f["original_scientific_source_files_unchanged"] == 29
           and f["original_transport_source_also_retained"] is True
           and f["original_failure_preserved"] is True
           and f["projection_is_not_physical_receipt"] is True
           and f["scientific_dispatches_at_freeze"] == f["new_candidates"] == f["production_writes"] == 0
           and f["field_selection"] is False,
           "Continuation source freeze/schedule/budgets changed")
    O.need(review["review_pass"] is True
           and review["freeze_sha256"] == O.digest(raw["continuation_source_freeze"]),
           "The continuation source/ownership review was not bound to the real freeze")
    recovery = O.strict_json(raw["recovery_inputs"])
    O.need(O.digest(raw["recovery_inputs"]) == RECOVERY_SHA,
           "Historical recovery metadata changed")
    source = O.strict_json(raw["fresh_source_freeze"])
    O.need(recovery["original_source_sha256"] == source["source_sha256"],
           "Recovered original scientific source inventory changed")
    expected = {"source/" + k:v for k,v in recovery["original_source_sha256"].items()}
    expected["source/" + O.FRESH_MODULE_PATH + "SOURCE_FREEZE.json"] = P.ORIGINAL_FREEZE_SHA
    expected.update({"inputs/" + k:v for k,v in recovery["original_field_asset_sha256"].items()})
    for role, item in recovery["assets"].items():
        name = ("original_failed/FRESH_POSITIVE_VALIDATION_V1.zip" if role == "failed_artifact"
                else "inputs/" + Path(item["path"]).name)
        expected[name] = item["sha256"]
    expected["original_metadata/RECOVERY_INPUTS.LOCAL.json"] = RECOVERY_SHA
    roots = [Path(f["original_root"]), Path(f["adapter_root"])]
    O.need(all(p.is_absolute() and ".." not in p.parts for p in roots), "Frozen absolute source roots required")
    bound = f["bound_files"]
    O.need(type(bound) is list and len(bound) == len(expected) + len(ADAPTER_FILES) + 1,
           "Complete original/adapter/timeout source inventory required")
    names, seen_old, seen_adapter = set(), set(), set()
    with P.open_archive(raw["continuation_artifact"]) as z:
        for role, member in ARCHIVE_ROLES.items():
            O.need(P.bounded_member(z, member) == raw[role],
                   "Composite archive/extracted role mismatch: " + role)
        for item in bound:
            O.need(type(item) is dict and set(item) == {"path","bytes","sha256"}
                   and type(item["bytes"]) is int and 0 < item["bytes"] <= O.MAX_FILE
                   and O.sha_string(item["sha256"]) and item["path"] not in names,
                   "Unique exact bound source descriptors required")
            names.add(item["path"])
            path = Path(item["path"])
            if path.is_relative_to(roots[0]):
                rel = path.relative_to(roots[0]).as_posix()
                O.need(rel in expected and item["sha256"] == expected[rel], "Original bound source differs")
                seen_old.add(rel)
                data = P.bounded_member(z, "original_inputs/" + rel)
            elif path.is_relative_to(roots[1]):
                rel = path.relative_to(roots[1]).as_posix()
                O.need(rel in ADAPTER_FILES, "Unexpected continuation source member")
                seen_adapter.add(rel)
                data = P.bounded_member(z, "adapter_sources/" + rel)
            else:
                O.need(path == Path("/usr/bin/timeout") and item["sha256"] == TIMEOUT_SHA,
                       "Unexpected external bound executable")
                continue
            O.need(len(data) == item["bytes"] and O.digest(data) == item["sha256"],
                   "Actual archived source bytes differ from continuation freeze")
        O.need(seen_old == set(expected) and seen_adapter == ADAPTER_FILES,
               "A required original or adapter source was omitted")
    return f

def verify_owner_and_phases(raw, f):
    e = O.strict_json(raw["continuation_actual"])
    ri = O.strict_json(raw["continuation_run_intent"])
    oi = O.strict_json(raw["continuation_outer_intent"])
    terminal = O.strict_json(raw["continuation_owner_terminal"])
    transport = O.strict_json(raw["continuation_transport_result"])
    freeze_sha = O.digest(raw["continuation_source_freeze"])
    review_sha = O.digest(raw["continuation_source_review"])
    O.need(e["schema"] == "hepta.fresh-continuation-physical-execution.bd7197.v2"
           and e["execution_id"] == EXECUTION_ID and e["status"] == "completed"
           and e["counts_finalized"] is True and e["scientific_stage_attempted"] is True
           and e["unique_continuation_dispatch"] is True and e["original_failed_run_restarted"] is False
           and e["continuation_retries"] == 0
           and e["adapter_freeze_sha256"] == freeze_sha
           and e["independent_review_sha256"] == review_sha
           and e["original_source_freeze_sha256"] == P.ORIGINAL_FREEZE_SHA
           and e["budgets"] == BUDGETS and e["environment"] == f["environment"]
           and e["original_owner_status"] == "failed"
           and e["original_main_exit_code_recorded"] is False
           and e["original_outer_receipt_original_bytes_restored"] is False
           and e["field_selection"] is False
           and e["new_candidate_materializations"] == e["optimizer_calls"] == e["production_writes"] == 0,
           "Actual continuation did not complete under its separately frozen identity")
    for key, role in (
        ("original_failed_artifact_sha256","original_failed_zip"),
        ("original_failed_execution_sha256","original_failed_execution"),
        ("original_failed_result_sha256","original_failed_results"),
        ("prefix_sha256","prefix1472"),("prefix_review_sha256","prefix_admission"),
        ("run_intent_sha256","continuation_run_intent"),
        ("cumulative_counters_sha256","cumulative_counters"),
        ("unique_panel_result_sha256","fresh_results"),("independent_check_sha256","fresh_check"),
        ("main_actual_sha256","main_actual"),("cold_result_sha256","panel_cold_result")):
        O.need(e[key] == O.digest(raw[role]), "Physical receipt SHA binding differs: " + key)
    O.need(ri["schema"] == e["schema"] and ri["execution_id"] == EXECUTION_ID
           and ri["status"] == "preparing" and ri["counts_finalized"] is False
           and ri["scientific_stage_attempted"] is False and ri["stages"] == {}
           and ri["adapter_freeze_sha256"] == freeze_sha
           and ri["independent_review_sha256"] == review_sha
           and ri["payload_pgid"] == e["payload_pgid"],
           "The original new physical dispatch intent differs")
    O.need(oi["schema"] == "hepta.continuation-outer-intent.v2" and oi["execution_id"] == EXECUTION_ID
           and oi["freeze_sha256"] == freeze_sha and oi["review_sha256"] == review_sha
           and oi["external_timeout_seconds"] == 170 and oi["scientific_dispatches_before_exec"] == 0
           and oi["absolute_outer_deadline_monotonic"] == e["outer_deadline_monotonic"]
           and oi["absolute_outer_deadline_monotonic"] == oi["entry_monotonic"] + 170,
           "Actual outer intent/deadline differs")
    command, template = e["actual_outer_command"], oi["command_template"]
    O.need(type(command) is list and type(template) is list
           and command[:3] == template[:3] == ["/usr/bin/timeout","--signal=TERM","--kill-after=5s"]
           and command[4:] == template[4:]
           and template[3] == "RECOMPUTED_AFTER_INTENT_FSYNC"
           and type(command[3]) is str and command[3].endswith("s")
           and finite(float(command[3][:-1])) and 0 < float(command[3][:-1]) <= 170
           and command[4:7] == [f["environment"]["python_executable"],"-B",str(Path(f["adapter_root"])/"owner.py")]
           and command[command.index("--freeze-sha256")+1] == freeze_sha
           and command[command.index("--review-sha256")+1] == review_sha
           and ri["actual_outer_command"] == command,
           "The observed outer dispatch used a different executable/source binding")
    stages = e["stages"]
    O.need(set(stages) == {"main","cold","checker"}
           and e["worker_process_group_policy"] == "INHERIT_OWNER_PAYLOAD_GROUP_LEAF_V1"
           and type(e["payload_pgid"]) is int and e["payload_pgid"] > 0,
           "Complete shared-group physical stages required")
    for name in ("main","cold","checker"):
        s = O.strict_json(raw[name + "_stage_result"])
        intent = O.strict_json(raw[name + "_stage_intent"])
        O.need(s == stages[name] and s["name"] == name and s["status"] == "completed"
               and type(s["returncode"]) is int and s["returncode"] == 0
               and s["deadline_pass"] is True and s["leaf_reaped"] is True
               and s["same_payload_group_required"] is True
               and s["owner_pgid"] == s["pgid"] == e["payload_pgid"]
               and type(s["pid"]) is int and s["pid"] > 0
               and intent["status"] == "intent"
               and all(s[k] == v for k,v in intent.items() if k != "status"),
               "A real physical stage failed, escaped its group or changed its intent")
        for k in ("entry_monotonic","after_intent_fsync_monotonic","spawn_return_monotonic",
                  "exit_monotonic","absolute_deadline_monotonic","elapsed_seconds"):
            O.need(finite(s[k]), "Finite actual monotonic stage measurements required")
        O.need(s["entry_monotonic"] <= s["after_intent_fsync_monotonic"] <= s["spawn_return_monotonic"] <= s["exit_monotonic"] <= s["absolute_deadline_monotonic"]
               and s["elapsed_seconds"] == s["exit_monotonic"] - s["entry_monotonic"],
               "Actual stage elapsed/deadline arithmetic is inconsistent")
    for key in ("owner_entry_monotonic","pipeline_start_monotonic","pipeline_end_monotonic",
                "main_and_cold_deadline_monotonic","checker_start_monotonic","checker_deadline_monotonic",
                "outer_deadline_monotonic","main_and_cold_seconds","checker_seconds","new_scientific_seconds",
                "original_scientific_seconds","total_old_and_new_scientific_seconds","owner_seconds"):
        O.need(finite(e[key]), "Finite actual owner time measurement required")
    ps, end, cs, outer = (e[k] for k in ("pipeline_start_monotonic","pipeline_end_monotonic","checker_start_monotonic","outer_deadline_monotonic"))
    O.need(oi["entry_monotonic"] <= e["owner_entry_monotonic"] <= ps <= stages["main"]["entry_monotonic"]
           and stages["main"]["exit_monotonic"] <= stages["cold"]["entry_monotonic"]
           and stages["cold"]["exit_monotonic"] <= cs <= stages["checker"]["entry_monotonic"]
           and stages["checker"]["exit_monotonic"] <= end <= outer,
           "Physical stage chronology differs from one sequential continuation")
    O.need(e["main_and_cold_deadline_monotonic"] == min(ps+60,outer-10)
           and stages["main"]["absolute_deadline_monotonic"] == stages["cold"]["absolute_deadline_monotonic"] == e["main_and_cold_deadline_monotonic"]
           and e["checker_deadline_monotonic"] == min(cs+59,ps+119,outer-10)
           and stages["checker"]["absolute_deadline_monotonic"] == e["checker_deadline_monotonic"]
           and stages["cold"]["exit_monotonic"]-ps <= e["main_and_cold_seconds"] <= 60
           and e["checker_seconds"] == end-cs <= 59
           and e["new_scientific_seconds"] == end-ps <= 119
           and e["original_scientific_seconds"] == O.strict_json(raw["original_failed_execution"])["wrapper_seconds"]
           and e["total_old_and_new_scientific_seconds"] == e["original_scientific_seconds"] + e["new_scientific_seconds"] <= 360,
           "Original cumulative or separately bounded stage time budget failed")
    O.need(terminal["schema"] == "hepta.continuation-owner-terminal.v2"
           and terminal["execution_id"] == EXECUTION_ID and terminal["status"] == "completed"
           and type(terminal["returncode"]) is int and terminal["returncode"] == 0
           and terminal["actual_execution_sha256"] == O.digest(raw["continuation_actual"])
           and terminal["artifact_sha256"] == O.digest(raw["continuation_artifact"])
           and terminal["artifact_bytes"] == len(raw["continuation_artifact"]) <= O.MAX_FILE
           and terminal["original_failed_run_status"] == "failed" and terminal["production_writes"] == 0
           and terminal["absolute_outer_deadline_pass"] is True,
           "Actual owner terminal does not seal the completed composite artifact")
    O.need(type(transport.get("exit_code")) is int and transport["exit_code"] == 0
           and transport.get("session_id") is None and type(transport.get("output")) is str
           and O.strict_json(transport["output"].strip()) == terminal,
           "Completed external tool result must contain the exact real owner terminal")
    return e

def verify_accounting_and_projection(raw, f, e):
    m = O.strict_json(raw["main_actual"])
    c = O.strict_json(raw["panel_cold_result"])
    q = O.strict_json(raw["fresh_check"])
    r = O.strict_json(raw["fresh_results"])
    a = O.strict_json(raw["cumulative_counters"])
    original = O.strict_json(raw["original_failed_results"])
    freeze_sha = O.digest(raw["continuation_source_freeze"])
    O.need(m["schema"] == "hepta.fresh-continuation-main-actual.bd7197.v2"
           and m["execution_id"] == EXECUTION_ID and m["status"] == "completed"
           and m["adapter_freeze_sha256"] == freeze_sha
           and m["original_source_freeze_sha256"] == P.ORIGINAL_FREEZE_SHA
           and m["source_identity"] == r["source_identity"] == c["source_identity"]
           and m["source_sha256"] == r["source_sha256"] == c["source_sha256"]
           and m["admission_identity"] == r["admission_identity"] == c["admission_identity"]
           and m["core_binding"] == r["core_binding"] == original["core_binding"]
           and m["environment"] == f["environment"]
           and m["completed_histories"] == m["input_generation_attempts"] == m["inputs_generated"] == 64
           and m["scheduled_pair_batches"] == 32 and m["reused_rows"] == 1472
           and m["outside_frozen_schedule_seed_identities"] == 0
           and m["field_selection"] is False and m["original_failed_execution_preserved"] is True
           and m["new_candidate_materializations"] == m["optimizer_calls"] == m["lp_calls"] == m["calibration_calls"] == m["production_writes"] == 0
           and m["source_unchanged"] is True
           and m["additional_bootstrap_invocations"] == 1
           and m["first_five_summaries_reused_exactly"] is True,
           "Actual suffix worker identity/counts/source contract differs")
    O.need(m["ledger"]["core_call_attempts"] == m["ledger"]["core_calls_completed"] == 12544
           and m["ledger"]["bayes_forecast_attempts"] == m["ledger"]["bayes_update_attempts"] == m["ledger"]["bayes_updates_completed"] == 6144
           and m["ledger"]["hypothesis_updates_completed"] == 73728
           and c["ledger"]["core_call_attempts"] == c["ledger"]["core_calls_completed"] == 130
           and c["ledger"]["bayes_update_attempts"] == c["ledger"]["bayes_updates_completed"] == 64
           and c["ledger"]["hypothesis_updates_completed"] == 768
           and c["prediction"] == O.strict_json(raw["panel_cold_expected"])
           and c["source_unchanged"] is True,
           "Actual main/cold ledgers or original cold replay do not match")
    for key, role in (("prefix_sha256","prefix1472"),("suffix_sha256","suffix64"),
                      ("unique_panel_result_sha256","fresh_results"),("unique_panel_episodes_sha256","fresh_episodes")):
        O.need(m[key] == O.digest(raw[role]), "Actual suffix result bytes differ")
    O.need(r["record_kind"] == "LOGICAL_UNIQUE_PANEL_PROJECTION_NOT_PHYSICAL_EXECUTION_RECEIPT"
           and r["projection_schema"] == "hepta.logical-unique-panel.bd7197.v2"
           and r["physical_execution_id"] == EXECUTION_ID
           and r["execution_id"] == EXECUTION_ID + "-logical-unique-panel"
           and r["original_failed_science_execution_id"] == original["execution_id"]
           and r["adapter_freeze_sha256"] == freeze_sha
           and r["original_failed_result_sha256"] == O.digest(raw["original_failed_results"])
           and r["original_failed_execution_sha256"] == O.digest(raw["original_failed_execution"])
           and r["prefix_sha256"] == O.digest(raw["prefix1472"])
           and r["suffix_sha256"] == O.digest(raw["suffix64"])
           and r["elapsed_seconds"] is None and r["maximum_rss_bytes"] is None
           and all(v is None for k,v in r["ledger"].items() if k.endswith("_seconds")),
           "Logical unique-panel projection must be separately typed and never report invented timings")
    O.need(r["ledger"]["core_call_attempts"] == r["ledger"]["core_calls_completed"] == 251904
           and r["ledger"]["bayes_forecast_attempts"] == r["ledger"]["bayes_update_attempts"] == r["ledger"]["bayes_updates_completed"] == 122880
           and r["ledger"]["hypothesis_updates_completed"] == 1474560
           and all(r["summaries"][family] == original["summaries"][family] for family in O.FAMILIES[:5]),
           "Original saved summaries or unique-panel logical ledger changed")
    O.need(P.gzip_plain(raw["fresh_episodes"], completed=True) == raw["prefix1472"] + raw["suffix64"]
           and raw["suffix64"].endswith(b"\n") and raw["suffix64"].count(b"\n") == 64,
           "Actual panel bytes differ from original prefix plus exact recorded suffix")
    counts = q["reference_counters"]
    O.need(q["core_calls"] == 0 and q["new_independent_seeds"] == 0
           and counts["deterministic_generator_replays"] == counts["reference_histories_completed"] == 1536
           and counts["reference_event_updates"] == 122880
           and counts["reference_hypothesis_updates"] == 1474560
           and q["total_core_calls_verified"] == UNIQUE["core_calls"]
           and q["total_float_bank_updates_verified"] == UNIQUE["float_bank_updates"]
           and q["total_float_hypothesis_updates_verified"] == UNIQUE["float_hypothesis_updates"],
           "Original checker work or logical counts differ")
    expected_additional = dict(core_calls=12674,float_bank_updates=6208,float_hypothesis_updates=74496,
        main_input_generation_attempts=64,main_histories=64,cold_histories=1,
        checker_deterministic_generator_replays=1536,checker_integer_reference_updates=122880,
        checker_integer_reference_hypothesis_updates=1474560,
        checker_bootstrap_invocations=6,main_summary_bootstrap_invocations=1)
    O.need(a["schema"] == "hepta.fresh-continuation-cumulative-accounting.bd7197.v2"
           and a["execution_id"] == EXECUTION_ID and a["actual_additional"] == expected_additional
           and a["original_actual_core_bounds"] == O.strict_json(raw["prefix_admission"])["actual_core_bound"]
           and a["cumulative_actual_core_bounds"] == CORE_BOUNDS
           and a["cumulative_actual_float_bank_bounds"] == dict(lower=123040,upper=123136)
           and a["cumulative_actual_float_hypothesis_bounds"] == dict(lower=1476480,upper=1477632)
           and a["logical_unique_panel"] == UNIQUE
           and a["logical_unique_panel_is_not_actual_cumulative_receipt"] is True
           and a["original_counts_finalized"] is False
           and a["original_failed_run_restarted"] is False and a["original_failure_preserved"] is True
           and e["actual_additional_core_calls"] == 12674
           and e["cumulative_actual_core_bounds"] == CORE_BOUNDS
           and e["logical_unique_panel_core_calls"] == 252034
           and e["logical_unique_panel_is_not_physical_receipt"] is True,
           "Actual cumulative intervals must not be replaced by unique logical counts")
    O.need(a["timing"] == dict(original_scientific_seconds=e["original_scientific_seconds"],
        new_main_and_cold_seconds=e["main_and_cold_seconds"],new_checker_seconds=e["checker_seconds"],
        new_scientific_seconds=e["new_scientific_seconds"],total_seconds=e["total_old_and_new_scientific_seconds"]),
        "Cumulative time ledger differs from actual physical receipt")
    O.need(e["numerical_qualification"] == dict(mechanical_checks_pass=q["mechanical_checks_pass"],
        q_reference_tolerance_pass=q["q_reference_tolerance_pass"],ideal_q_decision_ambiguous=q["ideal_q_decision_ambiguous"])
        and e["field_qualification"] == q["field_qualification"],
        "Physical receipt's numeric summary differs from actual checker")
    return a

def validate_composite_chain(raw):
    f = verify_archive_and_freeze(raw)
    e = verify_owner_and_phases(raw, f)
    a = verify_accounting_and_projection(raw, f, e)
    original_freeze = P.validate_original(raw)
    meta = P.validate_numeric_panel(raw, original_freeze)
    meta.update(origin_kind="original-failed-prefix-plus-fixed-suffix-continuation-v2",
        physical_continuation=dict(execution_id=EXECUTION_ID,status=e["status"],
            source_freeze_sha256=O.digest(raw["continuation_source_freeze"]),
            actual_execution_sha256=O.digest(raw["continuation_actual"]),
            original_failed_execution_sha256=O.digest(raw["original_failed_execution"]),
            new_scientific_seconds=e["new_scientific_seconds"],
            original_outer_receipt_original_bytes_restored=False),
        cumulative_accounting=a)
    return meta
