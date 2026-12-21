"""One bounded fixed-row constructor gate; imports execute no fixtures or targets.
The compiler observer counts only assembly/verification/emission/link preparation.
The later reference is the independent preserved integer/Fraction implementation.
"""
from pathlib import Path
import ctypes
import json
import os
import resource
import struct
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
from io_support import Evidence, need, decode, read_file, read_pin, digest
from closure_binding import KEY, check_inputs, check_imports, require_host
from host_buffers import HostBuffers
from float_environment import FloatEnvironment

TARGET = "hia_fixed_q147_rows_v1"
START_CPU = time.process_time_ns()
START_WALL = time.monotonic_ns()
COUNTS = {"source_text_calls":0, "factory_intents":0, "factory_returns":0,
          "reference_intents":0, "reference_returns":0,
          "ELF_load_intents":0, "ELF_load_returns":0,
          "target_intents":0, "target_returns":0,
          "libc_handle_acquisitions":0,
          "old48_calls":0, "old9093_calls":0, "old18117_calls":0,
          "actual_checkpoint_calls":0, "Actor_calls":0, "DP_calls":0}
ENTRIES = {"assemble":0, "verify":0, "emit":0, "compile":0}
ENTRY_CAPS = {"assemble":1, "verify":3, "emit":2, "compile":1}
TIMES = {"compile_cpu_ns":0, "compile_wall_ns":0, "factory_cpu_ns":0,
         "factory_wall_ns":0, "reference_cpu_ns":0, "reference_wall_ns":0,
         "target_cpu_ns":0, "target_wall_ns":0}
RUNTIME = {}
PENDING = None


def compiler_observer(p):
    need(sys.getprofile() is None, "no inherited profiler")
    base = Path(p["compiler_root"]) / "hepta"
    mapping = {(str(base/"hia_agent_assembly.py"),"assemble_program"):"assemble",
               (str(base/"hia_program.py"),"verify_program"):"verify",
               (str(base/"hia_program_native.py"),"emit_program_machine"):"emit",
               (str(base/"hia_program_native.py"),"compile_program_machine"):"compile"}
    def observe(frame, event, arg):
        if event == "call":
            key = mapping.get((frame.f_code.co_filename, frame.f_code.co_name))
            if key is not None:
                ENTRIES[key] += 1
                need(ENTRIES[key] <= ENTRY_CAPS[key], "compiler entry cap: " + key)
    sys.setprofile(observe)
    return observe


def compile_once(p, ev):
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    text = read_pin(p["generated_hia"])
    need(text.startswith(b"hia-asm.v1 hepta.hia.program.fp64_words_research.v1 "),
         "frozen research word-FP source")
    commands = []
    start_c, start_w = time.process_time_ns(), time.monotonic_ns()
    observer = compiler_observer(p)
    build = None
    try:
        ev.event({"phase":"before_one_assembly", "entries":dict(ENTRIES)})
        program = assemble_program(text)
        ev.put("CORE_PROGRAM.json", program.canonical_bytes)
        image = emit_program_machine(program, foreign_buffer_exports=((TARGET,1<<20),))
        need(list(image.exports) == [TARGET], "complete public export table")
        need(image.implementation_sha256 == p["compiler_implementation_sha256"],
             "original compiler implementation")
        ev.put("MACHINE_TEXT.bin", image.text_bytes)
        ev.put("MACHINE_OBJECT.o", image.object_bytes)
        ev.json("EMISSION_RECEIPT.json",
                {"exports":list(image.exports), "implementation_sha256":image.implementation_sha256,
                 "generated_hia_sha256":digest(text), "entries":dict(ENTRIES)})
        ev.event({"phase":"before_one_compile", "entries":dict(ENTRIES)})
        build = compile_program_machine(image, program=program, output=ev.root/"fixed_rows.so",
                    linker=p["host"]["linker"], timeout_seconds=20, command_log=commands,
                    parent_death_guard=True)
        ev.json("BUILD_RESULT.json", build)
    finally:
        need(sys.getprofile() is observer, "compiler observer identity")
        sys.setprofile(None)
        TIMES["compile_cpu_ns"] = time.process_time_ns()-start_c
        TIMES["compile_wall_ns"] = time.monotonic_ns()-start_w
        ev.json("COMMAND_LOG.json", commands)
    need(ENTRIES == ENTRY_CAPS, "one assembly, three checks, two emits, one wrapper")
    need(build["implementation_sha256"] == p["compiler_implementation_sha256"] and
         list(build["exports"]) == [TARGET], "complete built export and compiler identity")
    need(len(commands) == 2 and commands[0]["argv"][-1] == "--version" and
         "-shared" in commands[1]["argv"] and
         all(x["status"] == "completed" and x["returncode"] == 0 for x in commands),
         "one successful linker identity and one actual link")
    need(set(build["binary_inventory"]["unresolved_imports"]) <= {"abort"},
         "only explicit trap import; no general math/host callbacks")
    os.chmod(ev.root/"fixed_rows.so", 0o600)
    raw = ev.adopt("fixed_rows.so")
    ev.event({"phase":"build_complete", "ELF_sha256":digest(raw), "entries":dict(ENTRIES)})
    return digest(raw)


def qualify(p, ev, protocol_sha):
    global PENDING
    from exact_rounding import Arithmetic
    from row_cases import make_cases, NAMES
    from row_reference import reference
    need(tuple(p["case_names"]) == NAMES, "fixed36 case names")
    ev.event({"phase":"before_factory", "next_factory_intent":1})
    need(COUNTS["factory_intents"] == 0, "one fixture factory")
    COUNTS["factory_intents"] += 1
    start_c, start_w = time.process_time_ns(), time.monotonic_ns()
    cases = make_cases()
    COUNTS["factory_returns"] += 1
    TIMES["factory_cpu_ns"] = time.process_time_ns()-start_c
    TIMES["factory_wall_ns"] = time.monotonic_ns()-start_w
    need(len(cases) == 36 and tuple(c["name"] for c in cases) == NAMES and
         sum(c["status"] == 0 for c in cases) == 18, "18 semantic +18 refusals")
    axis = [{"ordinal":i,"name":c["name"],"status":c["status"],
             "wire_bytes":len(c["wire"]),"trusted_bytes":len(c["trusted"]),
             "out_bytes":c["out_bytes"],"literal_output_words":list(c["literal_output_words"])}
            for i,c in enumerate(cases)]
    ev.json("CASE_AXIS.json", axis)
    ev.event({"phase":"factory_complete", "cases":36})
    need(COUNTS["ELF_load_intents"] == 0, "one new ELF handle")
    ev.event({"phase":"before_ELF_load"})
    COUNTS["ELF_load_intents"] += 1
    library = ctypes.CDLL(str(ev.root/"fixed_rows.so"), mode=os.RTLD_NOW|os.RTLD_LOCAL)
    COUNTS["ELF_load_returns"] += 1
    function = getattr(library, TARGET)
    function.argtypes = [ctypes.c_void_p,ctypes.c_uint64]*3
    function.restype = ctypes.c_uint64
    ev.event({"phase":"ELF_load_returned", "full_u64_return":True})
    libc = RUNTIME["libc"]
    host, environment = HostBuffers(need, libc), RUNTIME["fenv"]
    RUNTIME["buffers"] = host
    def budget():
        need(time.monotonic_ns()-START_WALL <= 55_000_000_000, "bounded worker wall")
    arithmetic = Arithmetic(393120, budget)
    RUNTIME["arithmetic"] = arithmetic
    for ordinal, case in enumerate(cases):
        with host.case(ordinal, case["wire"], case["trusted"], case["out_bytes"]) as buffers:
            input_pin = ev.put("%02d.input.frame"%ordinal, buffers.initial_frame())
            ev.event({"phase":"before_reference","ordinal":ordinal,
                      "next_reference_intent":COUNTS["reference_intents"]+1})
            need(COUNTS["reference_intents"] < 36, "36 independent references")
            COUNTS["reference_intents"] += 1
            start_c,start_w = time.process_time_ns(),time.monotonic_ns()
            status, expected = reference(case["wire"], case["trusted"],
                                        b"\xa5"*case["out_bytes"], arithmetic)
            TIMES["reference_cpu_ns"] += time.process_time_ns()-start_c
            TIMES["reference_wall_ns"] += time.monotonic_ns()-start_w
            COUNTS["reference_returns"] += 1
            expected_frame = buffers.expected_frame(expected)
            expected_pin = ev.put("%02d.expected.frame"%ordinal, expected_frame)
            need(status == case["status"], "reference refusal/semantic status")
            need(all(struct.unpack_from("<Q",expected,offset)[0] == value
                     for offset,value in case["literal_output_words"]),
                 "predeclared literal expected words")
            ev.event({"phase":"reference_complete","ordinal":ordinal,
                      "expected_frame":expected_pin, "reference_status":status})
            original, original_mxcsr = environment.get()
            configured, mode, requested_mxcsr = environment.case_environment(original,ordinal)
            report = {"ordinal":ordinal,"name":case["name"],"expected_return":status,
                      "input_frame":input_pin,"expected_frame":expected_pin,
                      "valid_caller_rounding_mode":mode,"passed":False}
            call_error = None
            try:
                environment.set(configured)
                before,before_mxcsr = environment.get()
                need(before_mxcsr == requested_mxcsr, "configured valid caller mode")
                PENDING = {"ordinal":ordinal,"name":case["name"],
                           "native_may_have_started":True,"returned":False}
                ev.event({"phase":"before_target","ordinal":ordinal,
                          "next_target_intent":COUNTS["target_intents"]+1,
                          "full_u64_return":True})
                need(COUNTS["target_intents"] < 36, "36 new target cap")
                COUNTS["target_intents"] += 1
                start_c,start_w = time.process_time_ns(),time.monotonic_ns()
                returned = int(function(*buffers.argv))
                TIMES["target_cpu_ns"] += time.process_time_ns()-start_c
                TIMES["target_wall_ns"] += time.monotonic_ns()-start_w
                COUNTS["target_returns"] += 1
                PENDING["returned"] = True
                after,after_mxcsr = environment.get()
                report.update(return_u64=returned, high32=returned>>32,
                    fenv_before_hex=before.hex(), fenv_after_hex=after.hex(),
                    mxcsr_before=before_mxcsr,mxcsr_after=after_mxcsr)
            except BaseException as error:
                call_error = error
                report["call_error"] = repr(error)
            finally:
                try:
                    environment.set(original)
                    restored,restored_mxcsr = environment.get()
                    report.update(fenv_original_hex=original.hex(),
                        fenv_restored_hex=restored.hex(), mxcsr_original=original_mxcsr,
                        mxcsr_restored=restored_mxcsr)
                except BaseException as error:
                    report["restore_error"] = repr(error)
                    if call_error is None:
                        call_error = error
                # Preserve every actual page before any semantic equality decision.
                actual_frame = buffers.actual_frame()
                report["actual_frame"] = ev.put("%02d.actual.frame"%ordinal, actual_frame)
                report["whole_three_mappings_equal"] = actual_frame == expected_frame
                report["passed"] = bool(call_error is None and
                    report.get("return_u64") == status and report.get("high32") == 0 and
                    report["whole_three_mappings_equal"] and
                    report.get("mxcsr_before") == report.get("mxcsr_after") and
                    report.get("mxcsr_restored") == original_mxcsr)
                ev.lines("CALL_RESULTS.jsonl", report)
                ev.event({"phase":"after_target","ordinal":ordinal,"passed":report["passed"],
                          "returned":COUNTS["target_returns"]})
            need(report["passed"], "full reference/page/return/fenv case: "+case["name"])
            PENDING = None
    need(COUNTS["reference_intents"] == COUNTS["reference_returns"] ==
         COUNTS["target_intents"] == COUNTS["target_returns"] == 36, "complete36 counts")
    need(arithmetic.counts["software_RN64_mul_completed"] == 48384 and
         arithmetic.counts["software_RN64_add_completed"] == 49392 and
         arithmetic.total <= 393120, "exact reference operation count")
    need(host.allocations == host.closed == 108 and host.readonly_intents ==
         host.readonly_returns == 72 and not host.close_errors, "all mappings complete/closed")
    return {"semantic_success_cases":18,"refusal_cases":18,"semantic_states":336,
            "semantic_rows":1008,"reference_operation_cap":393120,
            "reference_operations":dict(arithmetic.counts),"reference_total":arithmetic.total,
            "reference_max_normalized_numerator_bits":arithmetic.max_numerator_bits,
            "reference_max_normalized_denominator_bits":arithmetic.max_denominator_bits}


def main(p, ev, protocol_sha):
    host = require_host(p, ROOT, ev.root)
    checked = check_inputs(p)
    ev.json("INPUT_BYTE_CHECK_BEFORE.json", checked)
    ev.event({"phase":"all_inputs_checked","files":len(checked)})
    sys.path[:0] = [p["source_root"],p["compiler_root"]]
    COUNTS["libc_handle_acquisitions"] += 1
    RUNTIME["libc"] = ctypes.CDLL(None)
    RUNTIME["fenv"] = FloatEnvironment(need,RUNTIME["libc"])
    before,mxcsr = RUNTIME["fenv"].get()
    RUNTIME["fenv"].require_default_controls(before,mxcsr)
    ev.json("HOST_PROFILE_BEFORE.json", dict(host, fenv_hex=before.hex(), mxcsr=mxcsr))
    elf_sha = compile_once(p,ev)
    result = qualify(p,ev,protocol_sha)
    imported = check_imports(p)
    after,after_mxcsr = RUNTIME["fenv"].get()
    RUNTIME["fenv"].require_default_controls(after,after_mxcsr)
    need((after_mxcsr & 0xFFC0) == (mxcsr & 0xFFC0),
         "default controls at host boundaries; whole target-call MXCSR checked per case")
    need(RUNTIME["fenv"].counts() == {"fegetenv_intents":146,"fegetenv_returns":146,
          "fesetenv_intents":72,"fesetenv_returns":72}, "complete fenv count")
    ev.json("HOST_PROFILE_AFTER.json", {"fenv_hex":after.hex(),"mxcsr":after_mxcsr,
                                      "claim":"MXCSR equality only; full fenv retained"})
    ev.json("IMPORTED_SOURCE_CLOSURE.json", imported)
    ev.json("INPUT_BYTE_CHECK_AFTER.json", check_inputs(p))
    need(digest(read_file(ev.root/"fixed_rows.so",2<<20,private=True)) == elf_sha,
         "same ELF after calls")
    ev.event({"phase":"worker_complete","counts":dict(COUNTS)})
    need(ev.event_rows == 153, "exact successful durable event count")
    result.update(passed=True, ELF_sha256=elf_sha, export=TARGET,
                  compiler_implementation_sha256=p["compiler_implementation_sha256"])
    return result


if __name__ == "__main__":
    need(len(sys.argv) == 4, "protocol path, complete SHA, output root")
    protocol_raw = read_file(sys.argv[1],1<<20,private=True)
    need(digest(protocol_raw) == sys.argv[2], "frozen protocol digest")
    p = decode(protocol_raw)
    need(p["key"] == KEY and sys.argv[3] == p["worker_root"], "fixed protocol key/output")
    ev = Evidence(Path(sys.argv[3]),p["worker_output_cap"]-p["terminal_reserve_bytes"],
                  p["worker_file_limits"])
    result = {"schema":"hepta.fixed-q147-rows.functional36.result.v1","passed":False,
              "key":KEY,"protocol_sha256":sys.argv[2]}
    try:
        result.update(main(p,ev,sys.argv[2]))
    except BaseException as error:
        result.update(passed=False,error=repr(error),traceback=traceback.format_exc())
    finally:
        sys.setprofile(None)
        fenv = RUNTIME.get("fenv")
        buffers = RUNTIME.get("buffers")
        arithmetic = RUNTIME.get("arithmetic")
        result.update(counters=dict(COUNTS), compiler_entries=dict(ENTRIES),
            compiler_entry_caps=ENTRY_CAPS, pending=PENDING, operation_times=dict(TIMES),
            fenv_counts=None if fenv is None else fenv.counts(),
            buffer_counts=None if buffers is None else buffers.counts(),
            partial_reference_counts=None if arithmetic is None else dict(arithmetic.counts),
            partial_reference_total=None if arithmetic is None else arithmetic.total,
            worker_own_CPU_ns=time.process_time_ns()-START_CPU,
            worker_wall_ns=time.monotonic_ns()-START_WALL,
            completed_children_CPU_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+
                resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
            costs_include_nested_reference_primitives=True,
            zero_measured_duration_means_below_clock_resolution=True,
            automatic_retry=False, full_planner_qualified=False, live_MCP_supported=False,
            quality_admission=False, production_admission=False)
        try:
            result["evidence_before_terminal"] = ev.recheck()
        except BaseException as error:
            result["passed"] = False
            result["evidence_readback_error"] = repr(error)
            result["evidence_before_terminal"] = {
                "objects":dict(ev.objects),"poisoned":sorted(ev.poisoned),
                "total_actual_written":ev.written,"event_rows":ev.event_rows}
        ev.total_cap = p["worker_output_cap"]
        try:
            ev.json("RESULT.json",result)
            snapshot = ev.recheck()
            ev.json("PACK_MANIFEST.json",dict(snapshot, result_passed=result["passed"]))
        except BaseException as error:
            print(json.dumps({"passed":False,"terminal_collection_error":repr(error),
                              "native_prefix":dict(COUNTS)},sort_keys=True),flush=True)
            raise SystemExit(1)
        print(json.dumps({"passed":result["passed"],"result":ev.objects["RESULT.json"],
                          "counts":COUNTS},sort_keys=True),flush=True)
        raise SystemExit(0 if result["passed"] else 1)

