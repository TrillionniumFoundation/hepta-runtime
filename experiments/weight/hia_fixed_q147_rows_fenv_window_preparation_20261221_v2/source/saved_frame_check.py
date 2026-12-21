"""After-only byte acceptance. No target/fixture/reference/assembler imports."""
from pathlib import Path
import struct
from io_support import need, read_file, decode, digest

FRAME_MAGIC = 0x3146525746494148
PAGE = 4096
OFFSET = 32


def frame(raw, ordinal):
    need(len(raw)>=64, "complete retained header")
    magic,index,a,b,c,x,y,z = struct.unpack_from("<8Q",raw)
    need((magic,index)==(FRAME_MAGIC,ordinal), "fixed frame identity")
    sizes=(x,y,z)
    lengths=(a,b,c)
    need(all(n<=1<<20 for n in lengths) and
         sizes==tuple(((n+64+4095)//4096)*4096 for n in lengths) and
         len(raw)==64+sum(sizes), "full three retained mappings")
    parts=[]
    start=64
    for size,n in zip(sizes,lengths):
        page=raw[start:start+size]
        need(page[:OFFSET]==b"\xcc"*OFFSET and page[OFFSET+n:]==b"\xcc"*(size-OFFSET-n),
             "all retained canary bytes")
        parts.append(page)
        start+=size
    return lengths,tuple(parts)


def check(p, root):
    root=Path(root)
    raw=read_file(root/"RESULT.json",262144,private=True)
    result=decode(raw)
    need(result["passed"] is True and result["key"]==p["key"],
         "successful actual worker result")
    manifest=decode(read_file(root/"PACK_MANIFEST.json",262144,private=True))
    need(not manifest["poisoned"] and manifest["result_passed"] is True,
         "full unpoisoned final manifest")
    actual={}
    for path in sorted(root.iterdir()):
        need(path.is_file() and not path.is_symlink(), "flat complete worker publication")
        need(path.name in p["worker_file_limits"], "declared worker file")
        data=read_file(path,p["worker_file_limits"][path.name],private=True)
        actual[path.name]={"bytes":len(data),"sha256":digest(data)}
    need(set(actual)==set(p["worker_file_limits"]), "complete fixed worker file set")
    need(manifest["objects"]=={k:v for k,v in actual.items() if k!="PACK_MANIFEST.json"},
         "whole manifest exact files")
    need(sum(x["bytes"] for x in actual.values())<=p["worker_output_cap"],
         "complete actual worker byte bound")
    axis=decode(read_file(root/"CASE_AXIS.json",131072,private=True))
    lines=read_file(root/"CALL_RESULTS.jsonl",262144,private=True).splitlines()
    calls=[decode(x) for x in lines]
    events=[decode(x) for x in read_file(root/"EVENTS.jsonl",262144,private=True).splitlines()]
    need(len(axis)==len(calls)==36 and len(events)==151 and
         [x["event_ordinal"] for x in events]==list(range(151)), "complete fixed records")
    for phase in ("before_expected_output","expected_output_complete","before_target","after_target"):
        need([x["ordinal"] for x in events if x["phase"]==phase]==list(range(36)),
             "one ordered durable intent/return per new case")
    total=0
    for ordinal,(spec,call) in enumerate(zip(axis,calls)):
        need(spec["ordinal"]==call["ordinal"]==ordinal and
             spec["name"]==call["name"]==p["case_names"][ordinal] and
             spec["status"]==call["return_u64"]==call["expected_return"] and
             call["passed"] is True and call["high32"]==0, "case return and axis")
        raws=[]
        for label in ("input","expected","actual"):
            name="%02d.%s.frame"%(ordinal,label)
            data=read_file(root/name,p["worker_file_limits"][name],private=True)
            need(call[label+"_frame"]==actual[name], "frame pin in actual call record")
            raws.append(data)
            total+=len(data)
        a,initial=frame(raws[0],ordinal)
        b,expected=frame(raws[1],ordinal)
        c,native=frame(raws[2],ordinal)
        need(a==b==c==(spec["wire_bytes"],spec["trusted_bytes"],spec["out_bytes"]),
             "same full lengths")
        need(raws[1]==raws[2] and initial[:2]==expected[:2],
             "actual full native/reference equality and immutable inputs")
        need(initial[2][OFFSET:OFFSET+a[2]]==b"\xa5"*a[2], "full initial output sentinel")
        if spec["status"]!=0:
            need(raws[0]==raws[2], "preflight refusal has no output write")
        body=expected[2][OFFSET:OFFSET+a[2]]
        for offset,value in spec["literal_output_words"]:
            need(struct.unpack_from("<Q",body,offset)[0]==value, "literal expected word")
        if spec["status"]==0:
            n=struct.unpack_from("<Q",initial[0],OFFSET+16)[0]
            need(struct.unpack_from("<8Q",body)==
                 (0x3154554F57524648,1,n,2608,64,0,n,1), "complete done header")
        before=bytes.fromhex(call["fenv_before_hex"])
        after=bytes.fromhex(call["fenv_after_hex"])
        original=bytes.fromhex(call["fenv_original_hex"])
        restored=bytes.fromhex(call["fenv_restored_hex"])
        need(all(len(x)==32 for x in (before,after,original,restored)),
             "full raw fenv records")
        need(struct.unpack_from("<I",before,28)[0]==call["mxcsr_before"]==
             call["mxcsr_after"]==struct.unpack_from("<I",after,28)[0] and
             struct.unpack_from("<I",original,28)[0]==call["mxcsr_original"]==
             call["mxcsr_restored"]==struct.unpack_from("<I",restored,28)[0],
             "complete MXCSR preservation and independent caller restoration")
        need((call["mxcsr_before"]&0xFFC0)==(0x1F80|((ordinal%4)<<13)),
             "all four valid caller rounding modes")
    need(total==4233984, "complete108 frame bytes")
    counts=result["counters"]
    need(counts["factory_intents"]==counts["factory_returns"]==1 and
         counts["ELF_load_intents"]==counts["ELF_load_returns"]==1 and
         counts["reference_intents"]==counts["reference_returns"]==35 and
         counts["target_intents"]==counts["target_returns"]==36 and
         counts["saved_reference_reuses"]==1, "all actual entry counts")
    need(result["compiler_entries"]=={"assemble":0,"verify":0,"emit":0,"compile":0},
         "actual original compiler entries")
    need(result["buffer_counts"]=={"allocations":108,"readonly_intents":72,
         "readonly_returns":72,"closed":108,"close_errors":[]}, "full mapping lifecycle")
    need(result["fenv_counts"]=={"fegetenv_intents":146,"fegetenv_returns":146,
         "fesetenv_intents":72,"fesetenv_returns":72}, "complete fenv calls")
    need(result["reference_operations"]["software_RN64_mul_completed"]==48240 and
         result["reference_operations"]["software_RN64_add_completed"]==49245 and
         result["reference_total"]<=391950, "complete exact software reference budget")
    build=decode(read_file(root/"RETAINED_BUILD_RESULT.json",262144,private=True))
    reuse=decode(read_file(root/"ELF_REUSE_RECEIPT.json",65536,private=True))
    elf=actual["fixed_rows.so"]
    need(build["artifact_bytes"]==elf["bytes"]==38432 and
         build["artifact_sha256"]==result["ELF_sha256"]==elf["sha256"]==
         reuse["original_ELF_sha256"]==
         "02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739" and
         build["exports"]==["hia_fixed_q147_rows_v1"] and
         build["implementation_sha256"]==p["compiler_implementation_sha256"],
         "same actual original ELF; zero new compile")
    need(reuse["new_compiler_calls"]==0 and reuse["original_qualification_passed"] is False and
         result["cumulative_target_returns"]==37 and result["cumulative_reference_returns"]==36,
         "original failed native call and original reference remain charged")
    need(calls[0]["expected_output_kind"]=="retained_p00_reference" and
         all(c["expected_output_kind"]=="new_independent_reference" for c in calls[1:]),
         "one retained reference,35 new references")
    old_expected=read_file(p["retained"]["expected_frame"]["resolved"],12352,
                           expected=p["retained"]["expected_frame"])
    need(read_file(root/"00.expected.frame",12352,private=True)==old_expected,
         "p00 reference reused whole without recalculation")
    return {"passed":True,"qualification":"saved complete byte equality; no new numerical work",
            "worker_files":actual,"files":len(actual),"bytes":sum(x["bytes"] for x in actual.values()),
            "complete_frames":108,"complete_frame_bytes":total,"call_records":36,
            "events":151,"actual_native_and_reference_reexecuted":0,
            "ELF":elf,"only_fixed36_new_cases":True}

