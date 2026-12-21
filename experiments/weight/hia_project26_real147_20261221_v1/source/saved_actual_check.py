"""Independent parent-only comparison of saved original bytes.

No target, reference, original inverse, shared mathematical decoder, or ELF is
imported or called. This second N/D word decode is explicitly charged to parent.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import struct

M = 0xFEFFFFFE
EMPTY = 0xFFFFFFFF
COUNTS = (2048, 2048, 2048, 2048, 901)

def need(ok, why):
    if not ok:
        raise ValueError(why)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def metadata(raw):
    return json.loads(raw, parse_float=str)

def check(output, protocol, io, protocol_sha256):
    output = Path(output)
    limits = protocol["output_limits"]
    files = {p.name for p in output.iterdir() if p.is_file()}
    expected_files = set(limits) - {"FULL_FAILURE.bin", "FULL_FAILURE.json"}
    need(files == expected_files, "exact complete success file set, no invented partial completion")
    saved = {name:io.read_file(output/name, limits[name], private=True) for name in files}
    result = metadata(saved["RESULT.json"])
    need(result["schema"] == "hepta.wsp.h26-real147.projection-result.v1" and
         result["scientific_key"] == protocol["scientific_key"] and
         result["protocol_sha256"] == protocol_sha256 and result["passed"] is True and
         result["error"] is None and result["ending_error"] is None and
         result["all9093_saved_intervals_match"] is True and
         result["original_cloud_UNKNOWN_unchanged"] is True and
         result["automatic_retry"] is False, "actual worker result and immutable scope")
    c = result["counts"]
    expected_counts = {
        "complete_dataset_binds":1, "complete_catalog_decode_intents":1,
        "complete_catalog_decode_returns":1, "original_states_decoded":319,
        "original_family_records_decoded":30305, "product_denominator_decodes":8901,
        "bias_denominator_decodes":192, "constant_records_checked":21212,
        "target_library_load_intents":1, "target_libraries_loaded":1,
        "target_intents":9093, "target_invocation_attempts":9093, "target_returns":9093,
        "actual_frame_roundtrips":9093, "actual_frames_retained":9093,
        "saved_intervals_matched":9093, "rejected_subprocess_attempts":0,
        "new_reference_or_projection_oracle_calls":0, "new_inverse_calls":0,
        "new_compiler_or_linker_calls":0, "private_helper_calls":0,
        "old56_or_all147_reexecutions":0, "new_model_head_actor_dp_bfs_training_calls":0,
        "new_candidates":0}
    need(all(type(c[k]) is int and c[k] == v for k,v in expected_counts.items()),
         "all actual source operation counters")
    for name in ("entire147_planner_native", "universal_machine_refinement_proved",
                 "new_model_quality_or_NDU_claim", "production_eligible"):
        need(result[name] is False, "do not upgrade the narrow result")
    bc = result["host_buffers"]
    need(bc == {"allocations":27279,"readonly_intents":9093,"readonly_returns":9093,
                "closed_mappings":27279,"close_errors":[]}, "all three-page lifetimes")

    manifest = metadata(saved["EVIDENCE_MANIFEST.json"])
    need(manifest["poisoned_streams"] == {} and manifest["open_failures"] == {} and
         manifest["close_errors"] == [] and manifest["unsealed_actual_prefixes"] == {} and
         manifest["complete_frames"] == 9093 and manifest["event_rows"] == 18189 and
         manifest["full_failure_intents"] == 0 and manifest["full_failure_written"] is False,
         "complete unpoisoned raw evidence, no discarded fallback")
    objects = manifest["objects"]
    need(set(objects) == files - {"EVIDENCE_MANIFEST.json"}, "all actual objects except self")
    for name,pin in objects.items():
        need(len(saved[name]) == pin["bytes"] and sha(saved[name]) == pin["sha256"],
             "all complete original output bytes")
    need(manifest["actual_written_bytes"] == sum(len(saved[n]) for n in objects),
         "actual byte accounting includes every retained object")
    frozen = [{"path":p["path"],"bytes":p["bytes"],"sha256":p["sha256"]}
              for p in protocol["all_input_pins"]]
    need(metadata(saved["PREFLIGHT.json"])["pins"] == frozen and
         metadata(saved["FINAL_INPUT_READBACK.json"]) == {"all_unchanged":True,"pins":frozen},
         "complete beginning and ending input identity")

    # Decode only original integer/IEEE word fields. No midpoint, inverse,
    # division, rank bisection, or projection function is called here.
    raw = {role:io.read_pin(pin) for role,pin in protocol["data_pins"].items()}
    geometry = metadata(raw["geometry"])
    families = geometry["families"]
    active = [x["coordinate"] for x in families if x["original_rank_interval"] is not None]
    need(len(families) == 147 and len(active) == 95, "complete original family geometry")
    index = metadata(raw["state_index"])
    expected = []
    product = bias = constants = 0
    for state, loc in enumerate(index["locations"]):
        need(state < 319 and loc["state"] == state, "fixed original state order")
        page, within = divmod(state, 32)
        whole = raw["state_%02d" % page]
        block = whole[64 + within*28416:64 + (within+1)*28416]
        need(len(block) == 28416 and sha(block) == loc["sha256"],
             "whole original STATE word identity")
        for family_index, coordinate in enumerate(active):
            record = block[4096+family_index*256:4096+(family_index+1)*256]
            actual_coordinate, kind, flags = struct.unpack_from("<HBB", record)
            need(actual_coordinate == coordinate and kind in (1,2,3,4,5),
                 "fixed retained family identity")
            if kind not in (1,3):
                constants += 1
                continue
            numerator_words = record[44:247] + bytes(5)
            n = int.from_bytes(numerator_words, "little")
            sign = record[247]
            need(sign in (0,1) and (n != 0 or sign == 0), "canonical stored signed magnitude")
            if kind == 1:
                feature = coordinate % 49
                need(feature < 48, "product feature axis")
                h = struct.unpack_from("<Q", block, 112 + feature*8)[0]
                exponent, fraction = (h >> 52) & 2047, h & ((1<<52)-1)
                need(exponent != 2047 and (h & ((1<<63)-1)) != 0,
                     "nonzero finite saved H word")
                integer_grid = fraction if exponent == 0 else ((1<<52)+fraction) * (1<<(exponent-1))
                d = 2*integer_grid
                product += 1
            else:
                need(coordinate % 49 == 48, "bias axis")
                d = 1<<1075
                bias += 1
            control = sign | ((flags & 1)<<1) | ((flags & 2)<<1)
            low, high = families[coordinate]["original_rank_interval"]
            wire = struct.pack("<8Q",0x0031563632504648,1,480,26,control,low,high,0)
            wire += numerator_words + d.to_bytes(208,"little")
            winning = struct.unpack_from("<II",record,4)
            packed = 1 if winning == (EMPTY,EMPTY) else (winning[1]<<32)|winning[0]
            catalog = struct.pack("<HHHBBIIHHI32s32s8x",state,coordinate,family_index,kind,
                control,*winning,n.bit_length(),d.bit_length(),0,
                hashlib.sha256(record).digest(),hashlib.sha256(wire).digest())
            expected.append((state,coordinate,kind,control,loc["sha256"],wire,packed,
                             n.bit_length(),d.bit_length(),(low,high),catalog))
    need(len(index["locations"]) == 319 and len(expected) == 9093 and
         (product,bias,constants) == (8901,192,21212), "complete parent-only second word decode")
    catalog = saved["CATALOG.bin"]
    header = struct.pack("<8sIIII32s8x",b"H26CAT01",1,96,9093,319,
                          bytes.fromhex(protocol["data_pins"]["result"]["sha256"]))
    need(len(catalog) == 872992 and catalog[:64] == header, "complete catalog header")
    for ordinal, item in enumerate(expected):
        need(catalog[64+ordinal*96:64+(ordinal+1)*96] == item[10],
             "all9093 original-family to wire catalog mappings")

    ordinal = 0
    for part,count in enumerate(COUNTS):
        data = saved["FRAMES%02d.bin" % part]
        header = struct.pack("<8sIIII32s8x",b"H26PRT01",1,1648,part*2048,count,
                             bytes.fromhex(protocol_sha256))
        need(len(data) == 64+count*1648 and data[:64] == header,
             "complete fixed raw frame part, no tail")
        for within in range(count):
            frame = data[64+within*1648:64+(within+1)*1648]
            state,coord,kind,control,state_sha,wire,packed,nb,db,domain,_ = expected[ordinal]
            need(frame[:64] == struct.pack("<8sQHHBBHQ32s",b"H26R1471",ordinal,state,coord,
                                          kind,control,0,0,bytes.fromhex(state_sha)),
                 "complete real frame identity and fullu64 success return")
            need(frame[64:544] == wire, "all actual input bytes match original saved words")
            out = struct.unpack("<8Q",frame[544:608])
            need(out[:4] == (0x0031523632504648,1,1,packed) and
                 out[5:] == (nb,db,0) and 0 <= out[4] <= M+1,
                 "complete output matches saved interval and input bit lengths")
            low,high = domain
            if control & 4:
                high = min(high,M-out[4])
            else:
                low = max(low,out[4])
            need(out[3] == (1 if low > high else (high<<32)|low),
                 "stored boundary bookkeeping is internally consistent")
            need(frame[608:1024] == wire[64:], "full actual N/D workspace copies")
            # All remaining workspace words are retained, not recomputed here.
            need(len(frame[1024:]) == 624, "full actual T/U/R workspace retained")
            ordinal += 1
    need(ordinal == 9093, "all complete raw projection frames")

    events = saved["EVENTS.bin"]
    need(len(events) == 582080 and events[:32] == struct.pack("<8sIIQQ",b"H26EVR01",1,32,0,0),
         "complete actual event bytes")
    last_wall = last_cpu = 0
    for j in range(18189):
        tag,reserved,o,s,c,w,t = struct.unpack_from("<HHIIIQQ",events,32+j*32)
        if j < 3:
            need((tag,reserved,o,s,c) == ((5,1,2)[j],0,EMPTY,EMPTY,EMPTY),
                 "catalog then library intent/return original sequence")
        else:
            call,phase = divmod(j-3,2)
            state,coord = expected[call][:2]
            need((tag,reserved,o,s,c) == ((3,4)[phase],0,call,state,coord),
                 "one intent and retained-return event for every fixed call")
        need(w >= last_wall and t >= last_cpu, "nondecreasing observed integer clocks")
        last_wall,last_cpu = w,t
    return {"passed":True,"complete_projection_frames":9093,"complete_event_records":18189,
            "complete_original_state_decodes":319,"complete_original_family_decodes":30305,
            "second_product_denominator_word_decodes":8901,"second_bias_denominator_word_decodes":192,
            "constant_records_counted":21212,"actual_output_files":len(files),
            "new_native_or_reference_or_inverse_calls":0,
            "canary_full_pages_observed_by_child_then_losslessly_reconstructed":True,
            "parent_does_not_claim_independent_hardware_canary_observation":True,
            "actual_workspace_scratch_retained_without_new_bigint_reference":True}

