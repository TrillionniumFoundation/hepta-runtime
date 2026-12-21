"""Bind the immutable first attempt's built ELF without importing its compiler."""
OLD_KEY = "wsp601614-hia-inverse-add64-48-20261221-v1"
ELF_SHA = "ec92e22245338bfbed1837743bebb6ea8ab7b412e11458a252d9bdfcf20d4fa4"
CORE_SHA = "f168dfe3d4c7d70753ba0d6238700848ec10fa6edbcb447058212603070415e3"
OLD_COUNTS = {
    "assembly_intents":1,"assembly_returns":1,"compile_intents":1,"compile_returns":1,
    "emit_intents":2,"emit_returns":2,"fixture_factory_intents":1,"fixture_factory_returns":0,
    "linker_process_intents":2,"private_helper_calls":0,
    "reference_bisection_comparisons":0,"reference_intents":0,"reference_returns":0,
    "reference_workspace_bookkeeping_divmod":0,"target_intents":0,
    "target_libraries_loaded":0,"target_returns":0,"verify_intents":3,"verify_returns":3,
}
OLD_EVENTS = [
    "before_assembly","before_core_verify","before_machine_emit","before_core_verify",
    "before_shared_compile","before_machine_emit","before_core_verify",
    "before_linker_process","before_linker_process","restrict_own_artifact_mode",
    "before_fixture_factory",
]

def verify(protocol, io):
    need=io.need
    retained=protocol["retained_attempt"]
    pins=retained["roles"]
    raw={name:io.read_pin(pin) for name,pin in pins.items()}
    old=io.decode(raw["protocol"])
    old_request=io.decode(raw["request"])
    result=io.decode(raw["result"])
    launch=io.decode(raw["launch"])
    completion=io.decode(raw["completion"])
    manifest=io.decode(raw["output_manifest"])
    build=io.decode(raw["build"])
    tool=io.decode(raw["root_tool"])
    need(old["scientific_key"]==result["scientific_key"]==launch["scientific_key"]==
         completion["scientific_key"]==OLD_KEY,"immutable prior attempt key")
    need(io.digest(raw["protocol"])=="89ba6ac7d84fc07c4508fe15f474fb17fff98419be6f3dce905fae36753cc662",
         "original executed protocol")
    need(result["passed"] is False and result["counts"]==OLD_COUNTS and
         result["host_buffer_counts"] is None and result["input_preflight_completed"]==165 and
         result["poisoned_outputs"]==[],"complete original pre-target failure")
    need(result["error"]["type"]=="error" and
         result["error"]["message"]=="pack expected 8 items for packing (got 7)" and
         "case_factory.py" in result["error"]["traceback"],
         "original tuple-arity defect, not a numerical failure")
    need(launch["exit_code"]==1 and launch["raw_wait_status"]==256 and
         launch["worker_started"] is True and launch["error"] is None and
         launch["budget_violation"] is None and launch["ordinary_cleanup_signals"]==[] and
         launch["observed_live_descendants_after_wait"]==[],
         "known original process terminal")
    need(launch["unknown_execution_prefix"] is True and
         launch["collection_error"]["type"]=="FileNotFoundError" and
         "CASE_INPUTS.json" in launch["collection_error"]["message"] and
         completion["collection_complete"] is False and completion["passed"] is False,
         "preserve original incomplete collection and unknown flag")
    need(manifest["all_bytes_verified"] is False and manifest["file_errors"]=={},
         "original manifest status is not rewritten")
    for name,pin in manifest["files"].items():
        need(name in retained["original_files"],"complete original manifest membership")
        current=io.read_pin(retained["original_files"][name])
        need(len(current)==pin["bytes"] and io.digest(current)==pin["sha256"],
             "all original recorded bytes unchanged")
    need(len(manifest["files"])==12 and
         set(retained["original_files"])==set(manifest["files"]),
         "twelve original manifest members")
    need(io.digest(raw["launch"])==completion["launch_result"]["sha256"] and
         len(raw["launch"])==completion["launch_result"]["bytes"] and
         io.digest(raw["output_manifest"])==completion["output_manifest"]["sha256"] and
         len(raw["output_manifest"])==completion["output_manifest"]["bytes"],
         "original completion-to-launch/manifest bytes")
    events=[io.decode(line) for line in raw["events"].splitlines()]
    need(raw["events"].endswith(b"\n") and len(events)==11 and
         [e["event_ordinal"] for e in events]==list(range(11)) and
         [e["kind"] for e in events]==OLD_EVENTS,
         "complete original events ending before factory return")
    need(events[0]["source_sha256"]==old["target_source"]["sha256"]==
         "4eb0629903bf662c1d856b0fe7bed84b8df1fd78f802e3c16a2242ebe811da46",
         "original generated HIA identity")
    links=io.decode(raw["link_commands"])
    need(len(links)==2 and all(x["status"]=="completed" and x["returncode"]==0 for x in links),
         "original successful linker observations")
    elf=raw["elf"]
    need(len(elf)==46952 and io.digest(elf)==ELF_SHA and
         build["artifact_bytes"]==46952 and build["artifact_sha256"]==ELF_SHA and
         result["evidence_before_result"]["INVERSE_ADD64.so"]==
         {"bytes":46952,"sha256":ELF_SHA},"retained full ELF word identity")
    need(build["core_sha256"]==build["input_sha256"]==CORE_SHA and
         io.digest(raw["core"])==CORE_SHA and
         build["object_sha256"]==io.digest(raw["object"]) and
         build["machine_text_sha256"]==io.digest(raw["text"]) and
         build["machine_text_bytes"]==len(raw["text"]),"original emitted source closure")
    need(build["ok"] is True and build["status"]=="native_emitted_not_executed" and
         build["exports"]==["ip_bitlen64","wsp_inverse_add64"] and
         build["foreign_buffer_exports"]==[["wsp_inverse_add64",832]] and
         build["profile"]=="hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1",
         "retained build ABI")
    inventory=build["binary_inventory"]
    need(inventory["dynamic_exports"]==build["exports"] and
         inventory["unresolved_imports"]==["abort","memset"] and
         inventory["machine"]==62 and inventory["format"]=="ELF64" and
         inventory["kind"]=="ET_DYN","complete saved ELF inventory")
    need(build["claims"]["native_execution_qualified"] is False and
         build["claims"]["backend_refinement_proved"] is False,
         "built ELF is not prior native qualification")
    need(raw["claim"]==io.read_pin(retained["claim_pin"]),"original claim unchanged")
    claim=io.decode(raw["claim"])
    need(claim["scientific_key"]==OLD_KEY and
         claim["protocol_sha256"]==io.digest(raw["protocol"]) and
         claim["state"]=="intent_only" and claim["automatic_retry"] is False,
         "original immutable claim identity")
    # The external tool schema is frozen separately and read without inferring
    # its exit status from the worker's own generated result.
    observation=tool[retained["tool_observation_field"]]
    need(observation["exit_code"]==1 and observation["chunk_id"]=="6ad1ea",
         "actual original outer terminal")
    need(tool["request"]==old_request["tool_request"] and
         old_request["scientific_key"]==OLD_KEY and
         old_request["protocol_sha256"]==io.digest(raw["protocol"]),
         "original actual request equals frozen request")
    observed_output=io.decode(observation["output"].encode())
    need(observed_output["passed"] is False and
         observed_output["root"]==old["execution_root"] and
         observed_output["completion"]==
         {"bytes":len(raw["completion"]),"sha256":io.digest(raw["completion"])},
         "actual tool output binds exact saved completion")
    return elf, {
        "prior_scientific_key":OLD_KEY,
        "prior_protocol_sha256":io.digest(raw["protocol"]),
        "prior_result_sha256":io.digest(raw["result"]),
        "prior_launch_sha256":io.digest(raw["launch"]),
        "prior_complete_tool_sha256":io.digest(raw["root_tool"]),
        "prior_observed_counts":OLD_COUNTS,
        "prior_collection_complete":False,
        "prior_unknown_execution_prefix_preserved":True,
        "pre_target_failure_proved_from_exact_source_events_terminal":True,
        "retained_elf_bytes":len(elf),"retained_elf_sha256":ELF_SHA,
        "new_assembly_verify_emit_link_calls":0,
        "not_a_reexecution_of_prior_native_calls":True,
    }
