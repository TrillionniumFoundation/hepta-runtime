"""Saved-byte acceptance only. Does not import or invoke numerical producers."""
from __future__ import annotations
from collections import Counter
import hashlib
import struct

PAGE = 4096
OFFSET = 32
FRAME_BYTES = 12352
FRAME_MAGIC = 0x0031463632504648
OUTPUT_MAGIC = 0x0031523632504648


def check(cases, actual, reference, frames, events, result, need):
    need(len(cases) == len(actual) == len(reference) == 56, "56 complete saved records")
    need(set(frames) == {"input", "reference", "native"} and
         all(type(raw) is bytes and len(raw) == 56 * FRAME_BYTES for raw in frames.values()),
         "complete three original frame streams")
    groups = Counter(c["kind"] for c in cases)
    need(groups == {"semantic":40, "preflight_refusal":16}, "fixed group counts")
    need([c["id"] for c in cases[:16]] ==
         ["below_one_borrow_" + str(i) for i in range(1,17)], "wide-borrow case identities")
    need(len({c["id"] for c in cases}) == 56, "unique fixed case identities")
    comparison_sum = division_sum = 0
    for i, (case, got, ref) in enumerate(zip(cases, actual, reference)):
        need(got["ordinal"] == ref["ordinal"] == i and got["name"] == ref["name"] == case["id"]
             and got["group"] == case["kind"] and got["entry"] == "wsp_f32_project26",
             "complete ordered case identity")
        raw = bytes.fromhex(case["wire_hex"])
        lengths = (len(raw), case["output_bytes"], case["work_bytes"])
        need(all(type(v) is int for v in lengths) and 0 < lengths[0] <= 481 and
             0 < lengths[1] <= 64 and 0 < lengths[2] <= 1040, "saved bounded lengths")
        header = struct.pack("<8Q", FRAME_MAGIC, i, *lengths, PAGE, OFFSET, 0)
        pages = [bytearray(b"\xcc" * PAGE) for _ in range(3)]
        for j, body in enumerate((raw, b"\xa5"*lengths[1], b"\x5a"*lengths[2])):
            pages[j][OFFSET:OFFSET+len(body)] = body
        original = header + b"".join(pages)
        lo, hi = i*FRAME_BYTES, (i+1)*FRAME_BYTES
        saved_input, saved_reference, saved_native = (frames[k][lo:hi]
                                                    for k in ("input","reference","native"))
        need(saved_input == original, "all input frame and initial page bytes")
        need(type(got["actual_u64"]) is int and
             got["actual_u64"] == got["core_status"] == ref["core_status"] ==
             case["expected_core_status"] == got["expected_core_status"] and
             got["wrapper_status"] == 0 and
             got["actual_u64_hex"] == f'{got["actual_u64"]:016x}',
             "full u64 wrapper/Core/literal/reference equality")
        if case["kind"] == "semantic":
            out = bytes.fromhex(ref["output_hex"])
            work = bytes.fromhex(ref["workspace_hex"])
            need(len(out) == 64 and len(work) == 1040, "whole reference bodies")
            h = struct.unpack("<8Q", out)
            lower, upper = case["expected_interval"]
            need(h[:3] == (OUTPUT_MAGIC,1,1) and h[3] == ((upper << 32) | lower) and h[7] == 0,
                 "saved reference header and frozen interval")
            pages[1][OFFSET:OFFSET+64] = out
            pages[2][OFFSET:OFFSET+1040] = work
        else:
            need(ref["output_hex"] is None and ref["workspace_hex"] is None and
                 case["expected_interval"] is None and ref["bisection_comparisons"] == 0 and
                 ref["workspace_bigint_divmod"] == 0, "no-write refusal reference")
        expected = header + b"".join(pages)
        need(saved_reference == expected and saved_native == expected,
             "all saved expected/native pages, including guards and input")
        for field, value in (("input_frame_sha256",saved_input),
                             ("reference_frame_sha256",saved_reference),
                             ("native_frame_sha256",saved_native)):
            need(got[field] == hashlib.sha256(value).hexdigest(), "whole saved frame hash")
        need(got["frame_offset"] == lo and got["frame_bytes"] == FRAME_BYTES and
             got["all_pages_equal"] is True and got["input_unchanged"] is True,
             "recorded and actual page identity")
        argv = got["ffi_argument_words"]
        need(type(argv) is list and len(argv) == 6 and
             tuple(int(argv[j],16) for j in (1,3,5)) == lengths,
             "recorded six-word native ABI")
        need(all(type(ref[k]) is int and 0 <= ref[k] <= cap for k,cap in
                 (("bisection_comparisons",32),("workspace_bigint_divmod",1))),
             "bounded saved reference counters")
        comparison_sum += ref["bisection_comparisons"]
        division_sum += ref["workspace_bigint_divmod"]
    need(comparison_sum <= 1280 and division_sum <= 40, "full bounded reference totals")
    expected_events = {"before_core_verify":3,"before_machine_emit":2,"before_assembly":1,
        "before_shared_compile":1,"before_linker_process":2,"restrict_own_artifact_mode":1,
        "before_fixture_factory":1,"before_target_library_load":1,
        "before_reference":56,"before_target":56,"target_verified":56}
    need(Counter(e["kind"] for e in events) == expected_events and
         all(e["event_ordinal"] == i for i,e in enumerate(events)),
         "complete durable event counters")
    for kind in ("before_reference","before_target","target_verified"):
        need([e["ordinal"] for e in events if e["kind"] == kind] == list(range(56)),
             "complete ordered per-call events")
    calls = result["counts"]
    expected_calls = {"assembly_intents":1,"assembly_returns":1,
        "verify_intents":3,"verify_returns":3,"emit_intents":2,"emit_returns":2,
        "compile_intents":1,"compile_returns":1,"linker_process_intents":2,
        "reference_intents":56,"reference_returns":56,"target_intents":56,"target_returns":56,
        "private_helper_calls":0,"target_libraries_loaded":1,
        "fixture_factory_intents":1,"fixture_factory_returns":1,
        "reference_bisection_comparisons":comparison_sum,
        "reference_workspace_bigint_divmod":division_sum}
    need(calls == expected_calls and result["host_buffer_counts"] == {
        "allocations":168,"readonly_intents":56,"readonly_returns":56,
        "closed_mappings":168,"close_errors":[]}, "actual complete operation counts")
    need(result["passed"] is True and result["poisoned_outputs"] == [] and
         result["bounded_26_limb_finite_cases_qualified"] is True and
         result["all_domain_machine_refinement_proved"] is False,
         "finite functional result with unchanged proof scope")
    return {"passed":True,"complete_saved_cases":56,"complete_frames":168,
            "complete_saved_page_bytes":56*3*PAGE*3,
            "reference_bisection_comparisons":comparison_sum,
            "reference_workspace_bigint_divmod":division_sum,
            "durable_event_rows":len(events),"new_reference_or_target_calls":0}
