"""After-only full-byte review. No decoder/reference/native/math import."""
from pathlib import Path
import struct
from io_support import need, read_file, read_pin, decode, digest

PHASES=("all_inputs_checked","before_history_binding","history_bound",
        "before_saved_row_decode","saved_row_decode_returned","before_ELF_load",
        "ELF_load_returned","before_target","after_target",
        "before_saved_native_join","saved_native_join_returned","worker_complete")
FRAME_MAGIC=0x3146525746494148
LENGTHS=(134136,256,832016)
SIZES=(135168,4096,835584)
FRAME_BYTES=974912

def unpack_frame(raw):
    need(len(raw) == FRAME_BYTES and struct.unpack_from("<8Q",raw) ==
         (FRAME_MAGIC,0,*LENGTHS,*SIZES),"full fixed real319 frame header")
    parts=[]
    off=64
    for size in SIZES:
        parts.append(raw[off:off+size])
        off+=size
    return tuple(parts)

def check(p,root):
    root=Path(root)
    def load(name):
        need(name in p["worker_file_limits"],"declared output")
        return read_file(root/name,p["worker_file_limits"][name],private=True)
    result_raw,pack_raw=load("RESULT.json"),load("PACK_MANIFEST.json")
    result,pack=decode(result_raw),decode(pack_raw)
    need(result["passed"] is True and result["scientific_key"] == p["key"] and
         result["protocol_sha256"] == digest(read_file(Path(p["preparation_root"])/
             "PROTOCOL_FROZEN.json",1<<20,private=True)),"actual result identity")
    need(result["counts"] == p["expected_counts"] and result["pending"] is None,
         "complete exact source/target/zero-old count vector")
    need(result["fenv_counts"] == {"fegetenv_intents":6,"fegetenv_returns":6,
         "fesetenv_intents":2,"fesetenv_returns":2} and
         result["buffer_counts"] == {"allocations":3,"readonly_intents":2,
         "readonly_returns":2,"closed":3,"close_errors":[]},"actual host operation counts")
    need(result["new_target_calls"] == 1 and result["state_count"] == 319 and
         result["all_constructor_output_bytes_match"] is True and
         result["all_historical_byte_joins_passed"] is True and
         result["old_scientific_calls_reexecuted"] == 0,"complete finite scope")
    expected_names=set(p["worker_file_limits"])
    actual_names={x.name for x in root.iterdir()}
    need(actual_names == expected_names and set(pack["objects"]) ==
         expected_names-{"PACK_MANIFEST.json"},"all declared complete files, no extras")
    need(pack["result_passed"] is True and pack["poisoned"] == [] and pack["event_rows"] == 12,
         "raw and metadata both complete")
    before=result["evidence_before_terminal"]
    need(before["poisoned"] == [] and before["event_rows"] == 12 and
         set(before["objects"]) == expected_names-{"PACK_MANIFEST.json","RESULT.json"},
         "full preterminal object set")
    object_rows=[]
    for name in sorted(expected_names):
        raw=load(name)
        pin={"bytes":len(raw),"sha256":digest(raw)}
        if name != "PACK_MANIFEST.json":
            need(pack["objects"][name] == pin,"complete packed file identity")
        if name in before["objects"]:
            need(before["objects"][name] == pin,"complete preterminal file identity")
        object_rows.append(dict(path=name,**pin))
    need(sum(v["bytes"] for v in before["objects"].values()) == before["total_actual_written"] and
         sum(v["bytes"] for v in pack["objects"].values()) == pack["total_actual_written"],
         "actual write accounting, no compression inference")
    events=[decode(line) for line in load("EVENTS.jsonl").splitlines()]
    need(len(events) == 12 and tuple(v["phase"] for v in events) == PHASES and
         [v["event_ordinal"] for v in events] == list(range(12)) and
         events[7]["next_target_intent"] == events[8]["target_returns"] == 1 and
         events[8]["passed"] is True,"one durable target intent and return")
    calls=[decode(line) for line in load("CALL_RESULTS.jsonl").splitlines()]
    need(len(calls) == 1,"one actual call record")
    call=calls[0]
    need(call["ordinal"] == 0 and call["state_count"] == 319 and
         call["return_u64"] == call["high32"] == call["expected_return"] == 0 and
         call["passed"] is True and call["whole_three_mappings_equal"] is True and
         call["mxcsr_before"] == call["mxcsr_after"] == 0x1F80 and
         call["mxcsr_original"] == call["mxcsr_restored"],"whole return/MXCSR acceptance")
    for field in ("original","before","after","restored"):
        raw=bytes.fromhex(call["fenv_"+field+"_hex"])
        need(len(raw) == 32 and struct.unpack_from("<I",raw,28)[0] ==
             call["mxcsr_"+field],"fenv observations contain reported complete MXCSR")
    frames={n:load("00."+n+".frame") for n in ("input","expected","actual")}
    for n in frames:
        need(call[n+"_frame"] == {"bytes":len(frames[n]),"sha256":digest(frames[n])},
             "actual full frame identity")
    need(frames["actual"] == frames["expected"],"whole actual/expected pages equal")
    initial=unpack_frame(frames["input"])
    expected=unpack_frame(frames["expected"])
    actual=unpack_frame(frames["actual"])
    need(initial[:2] == expected[:2] == actual[:2],"read-only whole inputs unchanged")
    for i,(length,size) in enumerate(zip(LENGTHS,SIZES)):
        need(initial[i][:32] == bytes([0xCC])*32 and
             initial[i][32+length:] == bytes([0xCC])*(size-32-length),
             "initial complete guard/padding bytes")
    need(initial[2][32:32+832016] == bytes([0xA5])*832016 and
         expected[2][:32] == initial[2][:32] and
         expected[2][32+832016:] == initial[2][32+832016:],
         "output only changed within declared body")
    wire=initial[0][32:32+134136]
    trusted=initial[1][32:32+256]
    need(wire[:256] == trusted and
         struct.unpack_from("<8Q",trusted) ==
         (0x3130575258494648,1,319,416,147,8,0,319) and
         trusted[64:224] == b"".join(bytes.fromhex(v) for v in
             p["first_four_commitments"]+[result["protocol_sha256"]]) and
         struct.unpack_from("<4Q",trusted,224) == (0,1,0,0),"all five real commitments")
    output=actual[2][32:32+832016]
    need(struct.unpack_from("<8Q",output) ==
         (0x3154554F57524648,1,319,2608,64,0,319,1),"complete actual target output")
    def row_offset(s,row):
        need(0 <= s < 319 and 0 <= row < 3,"actual byte axis")
        return 64+s*2608+64+row*848
    def word(off):
        return struct.unpack_from("<Q",output,off)[0]
    state_index=decode(load("SOURCE_STATE_INDEX.json"))
    old_index=decode(read_pin(p["row_data"]["state_index"]))
    need(len(state_index) == len(old_index["locations"]) == 319,"whole state axis")
    for s,entry in enumerate(state_index):
        need(entry == {"state":s,"sha256":old_index["locations"][s]["sha256"],
             "mask":word(64+s*2608+8),"saved_cache_rows":3,"saved_family_records":95},
             "same complete immutable original state identity")

    inv=load("JOIN_INVERSE18117.bin")
    inv_sha=p["evidence_groups"]["inverse18117"]["protocol"]["sha256"]
    need(len(inv) == 2319040 and inv[:64] ==
         struct.pack("<8s3Q32s",b"ROWI1811",1,18117,128,bytes.fromhex(inv_sha)),
         "complete inverse join file")
    suffix={}
    n=0
    phases=[0,0,0]
    dependencies=0
    for part in range(5):
        raw=read_pin(p["evidence_groups"]["inverse18117"]["part_%02d"%part])
        count=min(4095,18117-part*4095)
        need(len(raw) == 64+count*1024,"prior complete inverse part")
        for j in range(count):
            old=raw[64+j*1024:64+(j+1)*1024]
            rec=inv[64+n*128:64+(n+1)*128]
            ordinal,s,row,phase,feature,t,c,q,state_sha,record_sha=struct.unpack("<8Q32s32s",rec)
            fields=struct.unpack_from("<8s11Q",old)
            need(fields[:2] == (b"I64CMP01",1) and fields[2:10] ==
                 (ordinal,s,row,phase,feature,t,c,q) and fields[10:] == (0,12352) and
                 ordinal == n and state_sha.hex() == state_index[s]["sha256"] and
                 record_sha.hex() == digest(old) and
                 struct.unpack_from("<4Q",old,128) == (0x0031523436414948,1,1,q),
                 "each join equals complete old actual native record")
            rb=row_offset(s,row)
            need(phase in (0,1,2),"one original inverse phase")
            if phase == 0:
                need(feature == 48 and t == word(rb+40) and c == word(rb+840),
                     "actual row cut and bias")
                suffix[(s,row,47)]=q
            else:
                need(suffix[(s,row,feature)] == t,"actual retained suffix dependency")
                dependencies+=1
                if phase == 1:
                    need(1 <= feature <= 47 and c == word(rb+64+feature*8),
                         "actual row product")
                    suffix[(s,row,feature-1)]=q
                else:
                    need(0 <= feature < 48 and c == word(rb+448+feature*8),
                         "actual row prefix")
            phases[phase]+=1
            n+=1
    need(n == 18117 and phases == [192,9024,8901] and dependencies == 17925,
         "whole fixed18117 saved dependency chain")

    project=load("JOIN_PROJECTION9093.bin")
    psha=p["evidence_groups"]["project9093"]["protocol"]["sha256"]
    need(len(project) == 1163968 and project[:64] ==
         struct.pack("<8s3Q32s",b"ROWP9091",1,9093,128,bytes.fromhex(psha)),
         "complete original projection join")
    geometry=decode(read_pin(p["row_data"]["geometry"]))
    active={v["coordinate"]:i for i,v in enumerate(
        f for f in geometry["families"] if f["original_rank_interval"] is not None)}
    pages=[read_pin(p["row_data"]["state_%02d"%i]) for i in range(10)]
    n=0
    kinds={1:0,3:0}
    for part in range(5):
        raw=read_pin(p["evidence_groups"]["project9093"]["part_%02d"%part])
        count=min(2048,9093-part*2048)
        need(len(raw) == 64+count*1648,"complete old H26 physical frames")
        for j in range(count):
            frame=raw[64+j*1648:64+(j+1)*1648]
            rec=project[64+n*128:64+(n+1)*128]
            ordinal,s,coord,kind,control,packed,lo,hi,fr_sha,frame_sha=struct.unpack("<8Q32s32s",rec)
            need(ordinal == n and kind in (1,3) and frame[:64] ==
                 struct.pack("<8sQHHBBHQ32s",b"H26R1471",n,s,coord,kind,control,0,0,
                             bytes.fromhex(state_index[s]["sha256"])) and
                 frame_sha.hex() == digest(frame),"same exact actual H26 frame")
            page,within=divmod(s,32)
            offset=64+within*28416+4096+active[coord]*256
            family=pages[page][offset:offset+256]
            need(fr_sha.hex() == digest(family) and frame[128:336] ==
                 family[44:247]+bytes(5),"literal old numerator, no midpoint regeneration")
            need(struct.unpack_from("<8Q",frame,64) ==
                 (0x0031563632504648,1,480,26,control,lo,hi,0) and
                 struct.unpack_from("<4Q",frame,544) ==
                 (0x0031523632504648,1,1,packed),"full old input/header and interval")
            row,feature=divmod(coord,49)
            need(struct.unpack_from("<Q",family,28)[0] == word(row_offset(s,row)+448+feature*8),
                 "same actual fixed prefix")
            kinds[kind]+=1
            n+=1
    need(n == 9093 and kinds == {1:8901,3:192},"complete product/bias old projection axis")
    need(len(read_file(root/"fixed_rows.so",38432,private=True)) == 38432 and
         digest(load("fixed_rows.so")) == p["row_elf"]["sha256"],"unchanged qualified ELF")
    return {"passed":True,"new_numerical_calls":0,"new_reference_calls":0,
            "complete_three_frames_byte_equal":True,"complete_frame_bytes":FRAME_BYTES*3,
            "actual_target_returns":1,"durable_events":12,"inverse_records":18117,
            "actual_suffix_dependencies":17925,"projection_records":9093,
            "all_complete_files":object_rows,"N_midpoint_math_reexecuted":False,
            "historic_evidence_composition_only":True,"full_planner_native":False}
