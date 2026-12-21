"""Authenticate retained all147 and fixed48 originals without target evaluation."""
import hashlib
import json

OLD_KEY = "wsp601614-hia-inverse-add64-48-no-build-20261221-v2"
OLD_PROTOCOL = "0e958f58377b2f7459e52281670e2baf693f902aa00460b8d7df2bbdd7c9294d"
ELF_SHA = "ec92e22245338bfbed1837743bebb6ea8ab7b412e11458a252d9bdfcf20d4fa4"
PROFILE = "hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1"
TARGET = "wsp_inverse_add64"

def need(ok, why):
    if not ok:
        raise ValueError(why)

def pin_of(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def same_pin(raw, pin):
    need(pin_of(raw) == {"bytes": pin["bytes"], "sha256": pin["sha256"]},
         "complete original length and SHA")

def inspect_qualification(raw, original_files, image, io):
    need(set(raw) == {"protocol", "request", "result", "launch", "completion",
                     "output_manifest", "root_tool", "build"},
         "all fixed qualification roles")
    old, request, result, launch, completion, manifest, tool, build = (
        io.decode(raw[k]) for k in ("protocol", "request", "result", "launch",
                                   "completion", "output_manifest", "root_tool", "build"))
    need(io.digest(raw["protocol"]) == OLD_PROTOCOL and
         old["scientific_key"] == request["scientific_key"] == result["scientific_key"] ==
         launch["scientific_key"] == completion["scientific_key"] == OLD_KEY,
         "actual original fixed48 identity")
    counts = result["counts"]
    need(result["passed"] is True and result["error"] is None and
         result["poisoned_outputs"] == [] and result["input_preflight_completed"] == 204 and
         result["bounded_inverse_add64_finite_cases_qualified"] is True and
         result["all_domain_machine_refinement_proved"] is False and
         counts["reference_intents"] == counts["reference_returns"] ==
         counts["target_intents"] == counts["target_returns"] == 48 and
         counts["target_libraries_loaded"] == 1 and counts["private_helper_calls"] == 0 and
         all(counts[n] == 0 for n in ("assembly_intents", "assembly_returns",
             "verify_intents", "verify_returns", "emit_intents", "emit_returns",
             "compile_intents", "compile_returns", "linker_process_intents")) and
         counts["reference_bisection_comparisons"] == 2042 and
         counts["reference_workspace_bookkeeping_divmod"] == 32,
         "retained first actual48 finite qualification, no repeat")
    need(result["host_buffer_counts"] == {"allocations":144, "readonly_intents":48,
         "readonly_returns":48, "closed_mappings":144, "close_errors":[]},
         "retained complete readonly/canary qualification")
    need(launch["passed"] is True and launch["exit_code"] == launch["raw_wait_status"] == 0 and
         launch["protocol_sha256"] == OLD_PROTOCOL and launch["worker_started"] is True and
         launch["error"] is launch["collection_error"] is launch["budget_violation"] is None and
         launch["ordinary_cleanup_signals"] == launch["observed_live_descendants_after_wait"] == [] and
         launch["unknown_execution_prefix"] is False and launch["automatic_retry"] is False and
         launch["saved_case_review"]["passed"] is True and
         launch["saved_case_review"]["complete_saved_cases"] == 48 and
         launch["saved_case_review"]["complete_frames"] == 144 and
         launch["saved_case_review"]["new_reference_or_target_calls"] == 0,
         "complete actual fixed48 parent terminal")
    need(completion["passed"] is completion["collection_complete"] is True and
         completion["actual_files"] == 15 and completion["actual_bytes"] == 2124795 and
         manifest["all_bytes_verified"] is True and manifest["file_errors"] == {} and
         set(original_files) == set(manifest["files"]) and len(original_files) == 15,
         "whole original fixed48 collection")
    for name, pin in manifest["files"].items():
        same_pin(original_files[name], pin)
    for name, pin in result["evidence_before_result"].items():
        same_pin(original_files["scientific/" + name], pin)
    same_pin(raw["result"], manifest["files"]["scientific/RESULT.json"])
    same_pin(raw["launch"], completion["launch_result"])
    same_pin(raw["output_manifest"], completion["output_manifest"])
    need(original_files["scientific/NATIVE_FRAMES.bin"] ==
         original_files["scientific/REFERENCE_FRAMES.bin"] and
         len(original_files["scientific/NATIVE_FRAMES.bin"]) == 592896,
         "retained original full frames equal without invoking reference")
    need(tool["initial_tool"]["chunk_id"] == "46c2c2" and
         tool["initial_tool"]["session_id"] == 24076 and
         tool["terminal_tool"]["chunk_id"] == "198f50" and
         tool["terminal_tool"]["exit_code"] == 0 and
         tool["request"] == request["tool_request"] and
         request["protocol_sha256"] == OLD_PROTOCOL,
         "original external request and actual normal tool terminal")
    observed = io.decode(tool["terminal_tool"]["output"].encode())
    need(observed["passed"] is True and observed["root"] == old["execution_root"],
         "actual external original output location")
    same_pin(raw["completion"], observed["completion"])
    same_pin(image, {"bytes":46952, "sha256":ELF_SHA})
    need(image == original_files["scientific/INVERSE_ADD64.so"] and
         build["ok"] is True and build["artifact_bytes"] == 46952 and
         build["artifact_sha256"] == ELF_SHA and build["profile"] == PROFILE and
         build["exports"] == ["ip_bitlen64", TARGET] and
         build["foreign_buffer_exports"] == [[TARGET, 832]] and
         build["binary_inventory"]["dynamic_exports"] == ["ip_bitlen64", TARGET] and
         build["binary_inventory"]["unresolved_imports"] == ["abort", "memset"] and
         build["binary_inventory"]["format"] == "ELF64" and
         build["binary_inventory"]["machine"] == 62 and
         build["binary_inventory"]["kind"] == "ET_DYN",
         "same original complete ELF and ABI")
    prior = result["retained_prior_attempt_binding"]
    need(prior["prior_collection_complete"] is False and
         prior["prior_unknown_execution_prefix_preserved"] is True and
         prior["pre_target_failure_proved_from_exact_source_events_terminal"] is True and
         prior["prior_observed_counts"]["target_returns"] == 0 and
         prior["prior_observed_counts"]["reference_returns"] == 0,
         "preserve original factory failure and both attempts")
    return {"qualified48_key": OLD_KEY, "qualified48_protocol_sha256": OLD_PROTOCOL,
            "qualified48_result": pin_of(raw["result"]), "original_tool": pin_of(raw["root_tool"]),
            "original_complete_files": 15, "prior_failure_preserved": True,
            "retained_elf": pin_of(image), "profile": PROFILE,
            "all_exports": ["ip_bitlen64", TARGET], "externally_called_exports": [TARGET],
            "repeated_original_reference_or_target_calls": 0,
            "full_domain_machine_refinement_claimed": False}


def inspect_controller(raw, data_pins, physical_pins):
    # These are authentic frozen tool records, never booleans fabricated by a caller.
    tool = json.loads(raw["outer_tool"])
    need(tool["initial"]["chunk_id"] == "90ed58" and tool["initial"]["session_id"] == 7030 and
         tool["terminal"]["chunk_id"] == "e6f17b" and tool["terminal"]["exit_code"] == 0,
         "exact completed original normal local tool identity")
    out = json.loads(tool["terminal"]["output"])
    need(out["overall_passed"] is True and out["child_returncode"] == 0 and
         out["new_child_launch_attempts"] == 1 and out["parent_direct_target_calls"] == 0 and
         out["unknown_launch_or_terminal_outcome"] is False and
         out["outer_execution_key"] == "wsp601614-all147-local-fallback-20261221-v1" and
         out["retained_files"] == 36 and out["physical_raw_bytes"] == 19619955,
         "original external terminal and complete physical collection")
    same_pin(raw["physical_manifest"], out["manifest"])
    manifest = json.loads(raw["physical_manifest"])
    need(manifest["schema"] == "hepta.shared147.local-physical-evidence-manifest.v1" and
         manifest["new_scientific_calls_by_retention"] == 0 and
         manifest["total_bytes"] == 19619955, "original whole-collection manifest")
    rows = manifest["files"]
    need(len(rows) == len(physical_pins) == 36 and
         len({r["path"] for r in rows}) == 36, "all original physical members")
    for row in rows:
        p = physical_pins[row["path"]]
        need((p["bytes"], p["sha256"]) == (row["bytes"], row["sha256"]),
             "frozen restored physical member equals original terminal manifest")
    index = json.loads(raw["collection_index"])
    need(index["schema"] == "hepta.shared147.complete-four-part-raw-retention.v1" and
         index["raw_bytes"] == 9786531 and len(index["files"]) == 23 and
         len(index["parts"]) == 4 and index["no_raw_data_discarded_or_recomputed"] is True,
         "original complete four-part collection")
    for row in index["files"] + index["parts"]:
        p = physical_pins[row["path"]]
        need((p["bytes"], p["sha256"]) == (row["bytes"], row["sha256"]),
             "all original archive/member mappings")
    role_path = {
        "result":"scientific/RESULT.json", "process":"PROCESS_RECEIPT.json",
        "compatibility_completion":"CLOUD_SOURCE_RESULT.json",
        "entry":"entry/ENTRY_RECEIPT.json", "entry_collection":"ENTRY_COLLECTION_RECEIPT.json",
        "geometry":"scientific/GEOMETRY_DOMAINS.json",
        "state_index":"scientific/STATE_PAGE_INDEX.json", "events":"scientific/EVENTS.bin",
        "admission":"scientific/ADMISSION.json", "evidence_manifest":"scientific/EVIDENCE_MANIFEST.json",
        **{"state_%02d" % i:"scientific/STATE_%02d.bin" % i for i in range(10)}}
    need(set(role_path) == set(data_pins), "exact twenty direct data roles")
    for role, original in role_path.items():
        p, q = data_pins[role], physical_pins[original]
        need((p["bytes"], p["sha256"]) == (q["bytes"], q["sha256"]),
             "actual data roles belong to exact original outer collection")
    need(hashlib.sha256(raw["protocol"]).hexdigest() ==
         "a798958e46a4b4e0c3bbfdbb51c8279a933e4fffa6733d3007a445e45d7eb2d7" and
         hashlib.sha256(raw["envelope"]).hexdigest() ==
         "33ecc5f1ed6100e939129e51a3b2f50a6ddd2b762c984bdf73251f6811eef9c0",
         "original source/venue contracts")
    return {"original_external_tool_exit": 0, "physical_members_bound": 36,
            "archive_members_bound": 23, "archive_parts_bound": 4,
            "is_cloud_attestation": False, "original_cloud_UNKNOWN_unchanged": True,
            "new_original_producer_calls": 0}
