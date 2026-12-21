"""Independent saved-byte accounting for the completed real18117 pass.

This reader does not import the original inverse/STATE decoder, any numerical
reference, ctypes or the ELF. It reconstructs retained full pages from raw bytes.
"""
import hashlib
import json
from pathlib import Path
import struct

KEY = "wsp601614-hia-inverse-add64-real18117-20261221-v1"
TOTAL, PART_RECORDS, COMPACT, PAGE, OFFSET = 18117, 4095, 1024, 4096, 32
FRAME_BYTES = 12352
ELF_SHA = "ec92e22245338bfbed1837743bebb6ea8ab7b412e11458a252d9bdfcf20d4fa4"

def check(out, protocol, io, protocol_sha):
    need = io.need
    out = Path(out)
    def read(name):
        need(name in protocol["output_limits"], "declared saved artifact")
        return io.read_file(out/name, protocol["output_limits"][name], private=True)
    def parsed(name):
        return io.decode(read(name))
    result = parsed("RESULT.json")
    counts = parsed("COUNTS.json")
    pack = parsed("PACK_MANIFEST.json")
    need(result["schema"] == "hepta.wsp.inverse18117.actual.v1" and
         result["scientific_key"] == pack["scientific_key"] == KEY and
         result["protocol_sha256"] == pack["protocol_sha256"] == protocol_sha and
         result["passed"] is True and result["error"] is None and
         result["final_evidence_errors"] == result["poisoned_outputs"] == [] and
         result["counts"] == counts and
         result["all147_planner_fully_native"] is False and
         result["all_domain_machine_refinement_proved"] is False and
         result["production_eligible"] is False and result["live_provider_activated"] is False and
         result["new_quality_or_ndu_improvement_claimed"] is False and
         result["independent_workspace_numeric_reference"] is False,
         "complete saved outcome with limited numerical scope")
    expected = {
        "retained_qualification_checks":1, "original_controller_checks":1,
        "complete_dataset_bind_intents":1, "complete_dataset_bind_returns":1,
        "complete_catalog_decode_intents":1, "complete_catalog_decode_returns":1,
        "original_states_decoded":319, "original_family_records_decoded":30305,
        "exact_parent_bias_storage_lifts":3, "target_library_load_intents":1,
        "target_libraries_loaded":1, "batch_intents_durable":567,
        "target_intents":18117, "target_invocation_attempts":18117, "target_returns":18117,
        "suffix_returns":9216, "prefix_returns":8901,
        "complete_page_roundtrips_retained":18117, "saved_thresholds_matched":18117,
        "actual_suffix_dependency_inputs":17925, "raw_readback_records":18117,
        "rejected_subprocess_attempts":0, "new_inverse_reference_or_midpoint_calls":0,
        "new_F32_projection_calls":0, "new_compiler_verify_emit_link_calls":0,
        "private_helper_calls":0, "repeated_old48_old56_real9093_all147_calls":0,
        "new_model_body_head_actor_dp_bfs_training_calls":0, "new_candidate_selection":0}
    need(all(type(counts[n]) is int and counts[n] == v for n,v in expected.items()),
         "all fixed actual counts and explicit zero extra scientific work")
    need(result["host_buffer_counts"] == {"allocations":54351, "readonly_intents":18117,
         "readonly_returns":18117, "closed_mappings":54351, "close_errors":[]},
         "complete original buffer lifecycle")
    chain = result["chain_receipt"]
    need(chain == pack["chain_receipt"] and chain["completed"] == TOTAL and
         chain["suffix_returns"] == 9216 and chain["prefix_returns"] == 8901 and
         chain["native_suffix_returns_used_as_later_inputs"] is True and
         chain["new_host_inverse_calls"] == 0 and
         chain["whole147_planner_or_model_body_native"] is False and
         result["pending_actual_dependency"] is None, "completed original dependency chain")
    raw_receipt = result["raw_evidence_receipt"]
    need(raw_receipt == pack["raw_receipt"] and
         raw_receipt["all_raw_objects_complete"] is True and
         raw_receipt["records_written"] == raw_receipt["records_fsynced"] ==
         raw_receipt["records_readback"] == TOTAL and
         raw_receipt["future_or_pending_batch_is_unknown"] is None and
         raw_receipt["poison"] is None and raw_receipt["close_errors"] ==
         raw_receipt["unindexed_partial_tails"] == [] and
         raw_receipt["observed_bytes"] == 18624768 and
         raw_receipt["new_inverse_reference_native_calls_by_readback"] == 0,
         "whole actual compact records, not only intended axis")
    need(pack["raw_retained_compact_part_bytes_if_complete"] == 18552128 and
         pack["logical_original_input_and_native_frame_bytes_if_complete"] == 447562368 and
         pack["compression_ratio_used"] is False and
         pack["full_workspace_independent_reference"] is False,
         "physical and logical retained widths remain distinct")
    raw_index = {r["file"]:r for r in raw_receipt["files"]}
    expected_raw = {"CALLS_%02d.bin" % i for i in range(5)} | {"EVENTS.bin","FALLBACK.bin"}
    need(set(raw_index) == expected_raw and len(raw_receipt["files"]) == 7,
         "all seven raw physical objects")
    for name,pin in result["evidence_before_result"].items():
        value = read(name)
        need(len(value) == pin["bytes"] and io.digest(value) == pin["sha256"],
             "all recorded metadata/raw bytes unchanged")

    binding = parsed("INPUT_BINDING.json")
    need(binding["original_data_pins"] == protocol["data_pins"] and
         binding["original_controller_pins"] == protocol["upstream_controller_pins"] and
         binding["original_archive"] == protocol["upstream_archive"] and
         binding["new_numeric_reference_calls"] == 0 and
         binding["fixed48_qualification"]["retained_elf"] ==
             {"bytes":46952,"sha256":ELF_SHA} and
         binding["fixed48_qualification"]["repeated_original_reference_or_target_calls"] == 0 and
         binding["original_all147_controller"]["new_original_producer_calls"] == 0,
         "same actual qualification, original saved input and source identity")
    need(binding["extraction"] == {
        "requests":18117, "suffix":9216, "prefix":8901, "exact_parent_bias_storage_lifts":3,
        "states":319, "family_records":30305, "inverse_midpoint_projection_or_float_calls":0,
        "native_calls_by_adapter":0, "full_workspace_numerical_reference_supplied":False},
         "exact completed byte extraction scope")
    preflight = parsed("PREFLIGHT.json")
    need(preflight["protocol_sha256"] == protocol_sha and preflight["limits"] == protocol["limits"] and
         len(preflight["pins"]) == len(protocol["all_input_pins"]) and
         preflight["source_target_imports_before_preflight"] == 0,
         "original complete preflight")
    for row,pin in zip(preflight["pins"], protocol["all_input_pins"]):
        need(row == {"path":pin["path"], "bytes":pin["bytes"], "sha256":pin["sha256"]},
             "ordered complete preflight identity")
    closure = parsed("IMPORTED_SOURCE_CLOSURE.json")
    need(len(closure) == len(protocol["executing_module_pins"]) and
         {r["module"] for r in closure} == set(protocol["executing_module_pins"]),
         "complete exact scientific source import closure")
    for row in closure:
        pin = protocol["executing_module_pins"][row["module"]]
        need(row == {"module":row["module"], "path":pin["resolved"],
                     "bytes":pin["bytes"], "sha256":pin["sha256"]}, "source import pin")
    elf = read("INVERSE_ADD64.so")
    need(len(elf) == 46952 and io.digest(elf) == ELF_SHA, "same full saved qualified ELF")

    state_raw = read("STATE_DECODING.jsonl")
    need(state_raw.endswith(b"\n"), "complete saved state metadata")
    states = [io.decode(line) for line in state_raw.splitlines()]
    old_index = io.decode(io.read_pin(protocol["data_pins"]["state_index"]))
    need(len(states) == len(old_index["locations"]) == 319, "whole original state axis metadata")
    source_shas = {}
    first = 0
    for i,(state,original) in enumerate(zip(states,old_index["locations"])):
        need(state["state"] == original["state"] == i and
             state["source_state_sha256"] == original["sha256"] and
             type(state["request_count"]) is int and 0 <= state["request_count"] <= 288 and
             state["request_count"] == state["suffix"] + state["prefix"] and
             state["suffix"] == state["suffix_rows"] * 48 and
             len(state["family_kind_counts"]) == 5 and
             all(type(n) is int and n >= 0 for n in state["family_kind_counts"]) and
             sum(state["family_kind_counts"]) == 95 and
             state["first_ordinal"] == (first if state["request_count"] else None),
             "full saved state index and bounded original call ranges")
        source_shas[i] = original["sha256"]
        first += state["request_count"]
    need(first == TOTAL and sum(s["suffix"] for s in states) == 9216 and
         sum(s["prefix"] for s in states) == 8901 and
         sum(s["suffix_rows"] for s in states) == 192, "complete retained per-state counts")

    ordinal = 0
    suffix = {}
    observed_states = [{"count":0,"suffix":0,"prefix":0} for _ in range(319)]
    previous_key = None
    remaining_suffix = None
    last_prefix = -1
    row_groups = 0
    suffix_count = prefix_count = dependency_count = 0
    complete_part_bytes = 0
    aggregate_full_frames = hashlib.sha256()
    aggregate_wires = hashlib.sha256()
    for part in range(5):
        name = "CALLS_%02d.bin" % part
        raw = read(name)
        n = min(PART_RECORDS,TOTAL-part*PART_RECORDS)
        head = struct.pack("<8s5Q16x",b"I64PART1",1,part,part*PART_RECORDS,n,COMPACT)
        need(raw[:64] == head and len(raw) == 64 + n*COMPACT and len(raw) < 4*1024*1024 and
             raw_index[name]["complete_records"] == n and
             len(raw) == raw_index[name]["bytes"] and io.digest(raw) == raw_index[name]["sha256"],
             "complete fixed physical part and exact original bytes")
        complete_part_bytes += len(raw)
        for within in range(n):
            record = raw[64+within*COMPACT:64+(within+1)*COMPACT]
            magic,version,index,state,row,phase,feature,t,c,want,returned,width = \
                struct.unpack_from("<8s11Q",record)
            need((magic,version,index,width) == (b"I64CMP01",1,ordinal,FRAME_BYTES) and
                 state in source_shas and 0 <= row < 3 and phase in (0,1,2) and
                 (t & ((1<<63)-1)) < (1531<<52) and
                 (c & ((1<<63)-1)) < (1531<<52) and
                 ((want>>52)&2047) != 2047 and want != 1<<63,
                 "whole fixed record metadata and actual supported integer domain")
            key = (state,row)
            if key != previous_key:
                need(previous_key is None or (key > previous_key and remaining_suffix == 0 and last_prefix >= 0),
                     "strict original state/row groups, completed suffix before next row")
                need(phase == 0 and feature == 48, "each original active inverse row begins at bias")
                previous_key = key
                remaining_suffix = 47
                last_prefix = -1
                row_groups += 1
            elif phase == 1:
                need(feature == remaining_suffix and 1 <= feature <= 47 and last_prefix < 0,
                     "original descending full suffix order")
                remaining_suffix -= 1
            else:
                need(phase == 2 and remaining_suffix == 0 and
                     0 <= feature < 48 and feature > last_prefix,
                     "original ascending prefix family order")
                last_prefix = feature
            wire = struct.pack("<8Q",0x0031563436414948,1,64,t,c,0,0,0)
            output, work = record[128:192], record[192:]
            pages = [bytearray(b"\xcc"*PAGE) for _ in range(3)]
            for page,body in zip(pages,(wire,output,work)):
                page[OFFSET:OFFSET+len(body)] = body
            frame_head = struct.pack("<8Q",0x0031463436414948,ordinal,64,64,832,PAGE,OFFSET,0)
            full = frame_head+b"".join(pages)
            need(len(full) == FRAME_BYTES and hashlib.sha256(full).digest() == record[96:128],
                 "independently reconstruct complete actual input/output/work pages")
            omagic,oversion,done,q,predecessor,flags,bits,quotient = struct.unpack("<8Q",output)
            need(returned == 0 and omagic == 0x0031523436414948 and oversion == done == 1 and q == want,
                 "complete actual u64 status and independently retained threshold equality")
            if phase != 0:
                need((state,row,feature) in suffix and suffix[(state,row,feature)] == t,
                     "actual previous native suffix output is the later wire input")
                dependency_count += 1
            if phase in (0,1):
                slot = 47 if phase == 0 else feature-1
                need((state,row,slot) not in suffix, "one actual suffix per original slot")
                suffix[(state,row,slot)] = q
                suffix_count += 1
                observed_states[state]["suffix"] += 1
            else:
                prefix_count += 1
                observed_states[state]["prefix"] += 1
            observed_states[state]["count"] += 1
            aggregate_full_frames.update(full)
            aggregate_wires.update(wire)
            ordinal += 1
    need(ordinal == TOTAL and complete_part_bytes == 18552128 and row_groups == 192 and
         remaining_suffix == 0 and last_prefix >= 0 and
         suffix_count == len(suffix) == 9216 and prefix_count == 8901 and dependency_count == 17925,
         "all original18117 raw calls and real chain links")
    need(all(a == {"count":s["request_count"],"suffix":s["suffix"],"prefix":s["prefix"]}
             for a,s in zip(observed_states,states)), "raw stream agrees with every saved state range")

    events = read("EVENTS.bin")
    need(len(events) == 72640 and events[:64] ==
         struct.pack("<8s3Q32x",b"I64EVT01",1,64,32), "whole fixed batch event stream")
    event_ordinal = 0
    for first in range(0,TOTAL,32):
        n = min(32,TOTAL-first)
        for tag,completed in ((1,first),(2,first+n)):
            actual = struct.unpack_from("<8Q",events,64+event_ordinal*64)
            need(actual == (event_ordinal,tag,first,n,completed,completed,0,0),
                 "each durable intent and commit covers exactly its original batch")
            event_ordinal += 1
    need(event_ordinal == 1134 and read("FALLBACK.bin") == b"", "no partial or failure raw pair on success")
    for name in ("EVENTS.bin","FALLBACK.bin"):
        value=read(name)
        need(len(value) == raw_index[name]["bytes"] and io.digest(value) == raw_index[name]["sha256"],
             "all remaining raw objects byte-bound")
    return {"passed":True, "complete_raw_records":TOTAL, "complete_native_pages":3*TOTAL,
            "physical_compact_part_bytes":complete_part_bytes,
            "logical_before_and_native_frames_bytes":2*TOTAL*FRAME_BYTES,
            "all_output64_and_workspace832_retained":True,
            "complete_native_frame_stream_sha256":aggregate_full_frames.hexdigest(),
            "complete_actual_wire_stream_sha256":aggregate_wires.hexdigest(),
            "actual_suffix_dependencies":dependency_count, "state_metadata_rows":319,
            "durable_batch_intents":567, "durable_batch_commits":567,
            "new_original_STATE_decodes":0, "new_reference_inverse_projection_native_calls":0,
            "independent_workspace_numeric_reference":False,
            "expectations_origin":"same immutable worker's one original saved-STATE decoding, not a new arithmetic oracle"}

