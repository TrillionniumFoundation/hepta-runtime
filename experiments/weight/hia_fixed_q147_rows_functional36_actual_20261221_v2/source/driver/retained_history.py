"""Bind completed failed-prefix bytes; no numerical/reference/ELF execution."""
import struct
from io_support import need, read_pin, decode, digest

OLD_KEY="wsp601614-fixed-q147-rows-functional36-20261221-v1"
OLD_PROTOCOL="8673e20dbad609e0f9644c9e84de55d18c57c460e705b3372194540425c6ec6f"
ELF_SHA="02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739"
FRAME_SHA="383bba85417d1e3af08a397ce6eb1b34f1e4b9ff8794676078098be61ee9deb1"


def bind(p, ev):
    values={key:read_pin(pin) for key,pin in p["retained"].items()}
    old=decode(values["protocol"])
    result=decode(values["result"])
    launch=decode(values["launch"])
    build=decode(values["build"])
    claim=decode(values["claim"])
    terminal=decode(values["terminal"])
    calls=[decode(x) for x in values["calls"].splitlines()]
    events=[decode(x) for x in values["events"].splitlines()]
    need(digest(values["protocol"])==OLD_PROTOCOL and old["key"]==OLD_KEY and
         result["key"]==launch["key"]==claim["key"]==terminal["key"]==OLD_KEY,
         "same completed original failed scientific identity")
    need(result["protocol_sha256"]==launch["protocol_sha256"]==
         claim["protocol_sha256"]==OLD_PROTOCOL and
         terminal["launch_result"]["sha256"]==digest(values["launch"]) and
         terminal["launch_result"]["bytes"]==len(values["launch"]) and
         terminal["passed"] is False,
         "old result, launcher and durable claim are one bound terminal")
    need(not result["passed"] and not launch["passed"] and launch["child_returncode"]==1 and
         launch["full_collection"] is True and launch["unknown_execution_prefix"] is False and
         launch["cleanup_actions"]==[], "known ordinary failed terminal, never an unknown replay")
    need(result["counters"]["reference_intents"]==result["counters"]["reference_returns"]==
         result["counters"]["target_intents"]==result["counters"]["target_returns"]==1 and
         result["compiler_entries"]=={"assemble":1,"verify":3,"emit":2,"compile":1},
         "prior consumed computation remains charged")
    need(len(calls)==1 and len(events)==12 and
         [x["event_ordinal"] for x in events]==list(range(12)), "complete prior prefix")
    call=calls[0]
    need(call["ordinal"]==0 and call["name"]==p["case_names"][0] and
         call["return_u64"]==0 and call["high32"]==0 and call["passed"] is False and
         call["whole_three_mappings_equal"] is True, "only failed measurement, same actual words")
    need((call["mxcsr_before"],call["mxcsr_after"],call["mxcsr_original"],call["mxcsr_restored"])==
         (0x1f80,0x1fa0,0x1fa0,0x1fa0), "original sticky-bit failure preserved verbatim")
    need(values["expected_frame"]==values["actual_frame"] and
         len(values["expected_frame"])==12352 and digest(values["expected_frame"])==FRAME_SHA,
         "whole retained p00 reference equals actual; not recalculated")
    frame=struct.unpack_from("<8Q",values["expected_frame"])
    need(frame==(0x3146525746494148,0,1848,256,2672,4096,4096,4096) and
         struct.unpack_from("<8Q",values["input_frame"])==frame, "fixed complete prior p00 frame")
    need(values["expected_frame"][:8288]==values["input_frame"][:8288] and
         values["expected_frame"][10960:]==values["input_frame"][10960:] and
         values["input_frame"][8288:10960]==b"\xa5"*2672,
         "immutable inputs, canaries and original output sentinel")
    need(len(values["ELF"])==38432 and digest(values["ELF"])==ELF_SHA,
         "exact original actual ELF")
    if "ELF_sha256" in result:
        need(result["ELF_sha256"]==ELF_SHA, "optional original success-only field")
    need(build["artifact_sha256"]==ELF_SHA and build["artifact_bytes"]==38432 and
         build["exports"]==["hia_fixed_q147_rows_v1"] and
         build["implementation_sha256"]==p["compiler_implementation_sha256"],
         "old actually compiled kernel, not a new build")
    original_inputs={x["resolved"]:(x["bytes"],x["sha256"]) for x in old["inputs"]}
    for pin in p["inputs"]:
        if pin["role"] in ("source","compiler","generated_hia"):
            need(original_inputs.get(pin["resolved"])==(pin["bytes"],pin["sha256"]),
                 "target/source/compiler unchanged from failed round")
    ev.put("fixed_rows.so",values["ELF"])
    ev.put("RETAINED_BUILD_RESULT.json",values["build"])
    ev.json("ELF_REUSE_RECEIPT.json",
        {"original_key":OLD_KEY,"original_protocol_sha256":OLD_PROTOCOL,
         "original_ELF_sha256":ELF_SHA,"new_compiler_calls":0,
         "prior_target_returns":1,"prior_reference_returns":1,
         "original_qualification_passed":False,"new_p00_reference_reused":True,
         "complete_originals_library":p["original_failure_library"]})
    ev.event({"phase":"retained_ELF_and_p00_reference_bound","original_key":OLD_KEY,
              "ELF_sha256":ELF_SHA})
    return {"input_frame":values["input_frame"],"expected_frame":values["expected_frame"],
            "expected_body":values["expected_frame"][8288:10960],"ELF_sha256":ELF_SHA}

