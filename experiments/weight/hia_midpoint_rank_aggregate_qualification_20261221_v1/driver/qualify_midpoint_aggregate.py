"""One admitted normal40 gate, with no fixture/reference/target work at import."""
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
from reference_meter import ReferenceMeter

TARGETS = {"cut": "wsp_midpoint_cut26", "aggregate": "wsp_rank_aggregate"}
EXPECTED_EXPORTS = ("ip_bitlen64", "wsp_midpoint_cut26", "wsp_rank_aggregate")
START_CPU = time.process_time_ns()
START_WALL = time.monotonic_ns()
COUNTS = {"source_text_calls": 0, "factory_intents": 0, "factory_returns": 0,
          "reference_intents": 0, "reference_returns": 0,
          "ELF_load_intents": 0, "ELF_load_returns": 0,
          "target_intents": 0, "target_returns": 0,
          "cut_target_intents": 0, "cut_target_returns": 0,
          "aggregate_target_intents": 0, "aggregate_target_returns": 0,
          "libc_handle_acquisitions": 0, "external_helper_calls": 0,
          "old_qualification_calls": 0, "actual_checkpoint_calls": 0,
          "Actor_calls": 0, "DP_calls": 0, "training_steps": 0}
ENTRIES = {"assemble": 0, "verify": 0, "emit": 0, "compile": 0}
ENTRY_CAPS = {"assemble": 1, "verify": 3, "emit": 2, "compile": 1}
TIMES = {"compile_cpu_ns": 0, "compile_wall_ns": 0, "factory_cpu_ns": 0,
         "factory_wall_ns": 0, "reference_cpu_ns": 0, "reference_wall_ns": 0,
         "target_observation_envelope_cpu_ns": 0,
         "target_observation_envelope_wall_ns": 0}
RUNTIME = {}
PENDING = None


def append_frame(ev, name, frame):
    old = ev.objects.get(name)
    offset = 0 if old is None else old["bytes"]
    ev._write(name, frame, append=True)
    return {"path": name, "offset": offset, "bytes": len(frame), "sha256": digest(frame)}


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
    need(text.startswith(b"hia-asm.v1 hepta.hia.program.v9 wsp_midpoint_rank_v1\n"),
         "frozen ordinary integer HIA v9 source")
    commands = []
    start_c, start_w = time.process_time_ns(), time.monotonic_ns()
    observer = compiler_observer(p)
    build = None
    try:
        ev.event({"phase":"before_one_assembly", "entries":dict(ENTRIES)})
        program = assemble_program(text)
        need(len(program.as_dict()["functions"]) == 13, "fixed thirteen function definitions")
        ev.put("CORE_PROGRAM.json", program.canonical_bytes)
        image = emit_program_machine(program, foreign_buffer_exports=tuple(tuple(x) for x in p['foreign_buffer_exports']))
        need(list(image.exports) == list(EXPECTED_EXPORTS), "complete public export table")
        need(image.implementation_sha256 == p["compiler_implementation_sha256"],
             "original compiler implementation")
        ev.put("MACHINE_TEXT.bin", image.text_bytes)
        ev.put("MACHINE_OBJECT.o", image.object_bytes)
        ev.json("EMISSION_RECEIPT.json",
                {"exports":list(image.exports), "implementation_sha256":image.implementation_sha256,
                 "generated_hia_sha256":digest(text), "entries":dict(ENTRIES)})
        ev.event({"phase":"before_one_compile", "entries":dict(ENTRIES)})
        build = compile_program_machine(image, program=program, output=ev.root/"midpoint_aggregate.so",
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
         list(build["exports"]) == list(EXPECTED_EXPORTS), "complete built export and compiler identity")
    need(len(commands) == 2 and commands[0]["argv"][-1] == "--version" and
         "-shared" in commands[1]["argv"] and
         all(x["status"] == "completed" and x["returncode"] == 0 for x in commands),
         "one successful linker identity and one actual link")
    need(set(build["binary_inventory"]["unresolved_imports"]) <= {"abort"},
         "only explicit trap import; no general math/host callbacks")
    os.chmod(ev.root/"midpoint_aggregate.so", 0o600)
    raw = ev.adopt("midpoint_aggregate.so")
    ev.event({"phase":"build_complete", "ELF_sha256":digest(raw), "entries":dict(ENTRIES)})
    return digest(raw)


def qualify(p, ev):
    global PENDING
    from case_factory import make_cases, NAMES
    import independent_reference as reference_module
    need(tuple(p["case_names"]) == NAMES, "fixed40 names")
    ev.event({"phase": "before_factory", "next_factory_intent": 1})
    need(COUNTS["factory_intents"] == 0, "one fixture factory")
    COUNTS["factory_intents"] += 1
    start_c, start_w = time.process_time_ns(), time.monotonic_ns()
    cases = make_cases()
    COUNTS["factory_returns"] += 1
    TIMES["factory_cpu_ns"] = time.process_time_ns() - start_c
    TIMES["factory_wall_ns"] = time.monotonic_ns() - start_w
    need(len(cases) == 40 and tuple(c["name"] for c in cases) == NAMES and
         tuple(c["status"] for c in cases) == tuple(p["case_statuses"]) and
         sum(c["status"] == 0 for c in cases[:24]) == 14 and
         sum(c["status"] == 0 for c in cases[24:]) == 9, "fixed 14+10 /9+7 axis")
    axis = [dict(ordinal=i, **{k: v for k, v in c.items() if k != "wire"},
                 input_bytes=len(c["wire"]), input_sha256=digest(c["wire"]))
            for i, c in enumerate(cases)]
    ev.json("CASE_AXIS.json", axis)
    ev.event({"phase": "factory_complete", "cases": 40})
    ev.event({"phase": "before_ELF_load"})
    need(COUNTS["ELF_load_intents"] == 0, "one new ELF load")
    COUNTS["ELF_load_intents"] += 1
    library = ctypes.CDLL(str(ev.root / "midpoint_aggregate.so"),
                         mode=os.RTLD_NOW | os.RTLD_LOCAL)
    COUNTS["ELF_load_returns"] += 1
    functions = {}
    for entry, symbol in TARGETS.items():
        fn = getattr(library, symbol)
        fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        fn.restype = ctypes.c_uint64
        functions[entry] = fn
    ev.event({"phase": "ELF_load_returned", "full_u64_return": True,
              "targets": TARGETS, "external_helpers_called": 0})
    host = HostBuffers(need, RUNTIME["libc"])
    environment = RUNTIME["fenv"]
    RUNTIME["buffers"] = host
    meter = ReferenceMeter(reference_module, need, START_WALL + 40_000_000_000)
    RUNTIME["reference_meter"] = meter
    try:
        for ordinal, case in enumerate(cases):
            entry = case["entry"]
            with host.case(ordinal, entry, case["wire"],
                           case["output_bytes"], case["work_bytes"]) as buffers:
                input_frame = buffers.original_frame()
                input_pin = append_frame(ev, "INPUT_FRAMES.bin", input_frame)
                ev.event({"phase": "before_reference", "ordinal": ordinal, "entry": entry,
                          "next_reference_intent": COUNTS["reference_intents"] + 1})
                need(COUNTS["reference_intents"] < 40, "40 reference cap")
                COUNTS["reference_intents"] += 1
                start_c, start_w = time.process_time_ns(), time.monotonic_ns()
                status, expected_out, expected_work = meter.call(
                    entry, case["wire"], b"\xa5" * case["output_bytes"],
                    b"\x5a" * case["work_bytes"])
                TIMES["reference_cpu_ns"] += time.process_time_ns() - start_c
                TIMES["reference_wall_ns"] += time.monotonic_ns() - start_w
                COUNTS["reference_returns"] += 1
                expected_frame = buffers.expected_frame(expected_out, expected_work)
                expected_pin = append_frame(ev, "REFERENCE_FRAMES.bin", expected_frame)
                literal_words = all(struct.unpack_from("<Q", expected_out, off)[0] == value
                                    for off, value in case["literal_output_words"])
                literal_slots = all(expected_out[off:off + 208] == value.to_bytes(208, "little")
                                    for off, value in case["literal_output_slots208"])
                reference_report = {"ordinal": ordinal, "entry": entry, "status": status,
                                    "expected": expected_pin,
                                    "literal_words_passed": literal_words,
                                    "literal_slots_passed": literal_slots,
                                    "complete_output_bytes": len(expected_out),
                                    "complete_workspace_bytes": len(expected_work)}
                ev.lines("REFERENCE_RESULTS.jsonl", reference_report)
                ev.event({"phase": "reference_complete", "ordinal": ordinal, "status": status})
                need(status == case["status"] and literal_words and literal_slots,
                     "independent reference and fixed literal expectations")
                original, original_mxcsr = environment.get()
                configured, mode, requested_mxcsr = environment.case_environment(original, ordinal)
                report = {"ordinal": ordinal, "name": case["name"], "entry": entry,
                          "expected_return": status, "input_frame": input_pin,
                          "expected_frame": expected_pin, "rounding_mode": mode, "passed": False}
                function = functions[entry]
                call_args = tuple(kind(value) for kind, value in
                                  zip(function.argtypes, buffers.argv))
                count_prefix = "cut" if entry == "cut" else "aggregate"
                need(COUNTS["target_intents"] < 40 and
                     COUNTS[count_prefix + "_target_intents"] < (24 if entry == "cut" else 16),
                     "fixed target caps")
                ev.event({"phase": "before_target", "ordinal": ordinal, "entry": entry,
                          "next_target_intent": COUNTS["target_intents"] + 1,
                          "window": "all files, clocks and FFI parameter construction outside"})
                call_error = None
                before = after = restored = None
                before_mxcsr = after_mxcsr = restored_mxcsr = None
                returned = None
                PENDING = {"ordinal": ordinal, "entry": entry,
                           "native_may_have_started": False, "returned": False}
                start_c, start_w = time.process_time_ns(), time.monotonic_ns()
                try:
                    environment.set(configured)
                    before, before_mxcsr = environment.get()
                    need(before_mxcsr == requested_mxcsr, "configured ordinary masked caller")
                    PENDING["native_may_have_started"] = True
                    COUNTS["target_intents"] += 1
                    COUNTS[count_prefix + "_target_intents"] += 1
                    returned = int(function(*call_args))
                    COUNTS["target_returns"] += 1
                    COUNTS[count_prefix + "_target_returns"] += 1
                    PENDING["returned"] = True
                    after, after_mxcsr = environment.get()
                except BaseException as error:
                    call_error = error
                    report["call_error"] = repr(error)
                finally:
                    try:
                        environment.set(original)
                        restored, restored_mxcsr = environment.get()
                    except BaseException as error:
                        report["restore_error"] = repr(error)
                        if call_error is None:
                            call_error = error
                    TIMES["target_observation_envelope_cpu_ns"] += time.process_time_ns() - start_c
                    TIMES["target_observation_envelope_wall_ns"] += time.monotonic_ns() - start_w
                    report.update(return_u64=returned,
                        high32=None if returned is None else returned >> 32,
                        fenv_before_hex=None if before is None else before.hex(),
                        fenv_after_hex=None if after is None else after.hex(),
                        fenv_original_hex=original.hex(),
                        fenv_restored_hex=None if restored is None else restored.hex(),
                        mxcsr_before=before_mxcsr, mxcsr_after=after_mxcsr,
                        mxcsr_original=original_mxcsr, mxcsr_restored=restored_mxcsr)
                    actual_frame = buffers.actual_frame()
                    report["actual_frame"] = append_frame(ev, "NATIVE_FRAMES.bin", actual_frame)
                    report["whole_mappings_equal"] = actual_frame == expected_frame
                    report["passed"] = bool(call_error is None and returned == status and
                        report["high32"] == 0 and report["whole_mappings_equal"] and
                        before_mxcsr == after_mxcsr and restored_mxcsr == original_mxcsr)
                    ev.lines("CALL_RESULTS.jsonl", report)
                    ev.event({"phase": "after_target", "ordinal": ordinal,
                              "passed": report["passed"], "target_returns": COUNTS["target_returns"]})
                need(report["passed"], "complete pages/full return/MXCSR: " + case["name"])
                PENDING = None
    finally:
        meter.close()
    need(COUNTS["reference_intents"] == COUNTS["reference_returns"] ==
         COUNTS["target_intents"] == COUNTS["target_returns"] == 40 and
         COUNTS["cut_target_intents"] == COUNTS["cut_target_returns"] == 24 and
         COUNTS["aggregate_target_intents"] == COUNTS["aggregate_target_returns"] == 16,
         "all 24+16 actual entry counts")
    need(host.allocations == host.closed_mappings == 120 and
         host.readonly_intents == host.readonly_returns == 40 and not host.close_errors,
         "all three owned mappings closed for all40")
    for name in ("INPUT_FRAMES.bin", "REFERENCE_FRAMES.bin", "NATIVE_FRAMES.bin"):
        need(ev.objects[name]["bytes"] == 513024, "40 full frames exact stream length")
    return {"cut_success": 14, "cut_refusals": 10,
            "aggregate_success": 9, "aggregate_refusals": 7,
            "semantic_aggregate_states": 338, "reference_measurement": meter.snapshot()}


def main(p, ev, protocol_sha):
    host = require_host(p, ROOT, ev.root)
    checked = check_inputs(p)
    ev.json("INPUT_BYTE_CHECK_BEFORE.json", checked)
    ev.event({"phase": "all_inputs_checked", "files": len(checked)})
    sys.path[:0] = [p["source_root"], p["compiler_root"]]
    COUNTS["libc_handle_acquisitions"] += 1
    RUNTIME["libc"] = ctypes.CDLL(None)
    RUNTIME["fenv"] = FloatEnvironment(need, RUNTIME["libc"])
    before, mxcsr = RUNTIME["fenv"].get()
    RUNTIME["fenv"].require_default_controls(before, mxcsr)
    ev.json("HOST_PROFILE_BEFORE.json", dict(host, fenv_hex=before.hex(), mxcsr=mxcsr))
    elf_sha = compile_once(p, ev)
    result = qualify(p, ev)
    imported = check_imports(p)
    after, after_mxcsr = RUNTIME["fenv"].get()
    RUNTIME["fenv"].require_default_controls(after, after_mxcsr)
    need((after_mxcsr & 0xFFC0) == (mxcsr & 0xFFC0), "host boundary controls")
    need(RUNTIME["fenv"].counts() == {"fegetenv_intents": 162, "fegetenv_returns": 162,
          "fesetenv_intents": 80, "fesetenv_returns": 80}, "complete fenv count")
    ev.json("HOST_PROFILE_AFTER.json", {"fenv_hex": after.hex(), "mxcsr": after_mxcsr,
                                      "claim": "full target-window MXCSR; full fenv bytes retained"})
    ev.json("IMPORTED_SOURCE_CLOSURE.json", imported)
    ev.json("INPUT_BYTE_CHECK_AFTER.json", check_inputs(p))
    need(digest(read_file(ev.root / "midpoint_aggregate.so", 1 << 20, private=True)) == elf_sha,
         "same actual ELF after calls")
    ev.event({"phase": "worker_complete", "counts": dict(COUNTS)})
    need(ev.event_rows == 169, "exact complete durable event axis")
    result.update(passed=True, ELF_sha256=elf_sha, exports=list(EXPECTED_EXPORTS),
                  compiler_implementation_sha256=p["compiler_implementation_sha256"])
    return result


if __name__ == "__main__":
    need(len(sys.argv) == 4, "protocol path, complete SHA, output root")
    protocol_raw = read_file(sys.argv[1], 1 << 20, private=True)
    need(digest(protocol_raw) == sys.argv[2], "frozen protocol digest")
    p = decode(protocol_raw)
    need(p["key"] == KEY and sys.argv[3] == p["worker_root"], "fixed protocol identity")
    ev = Evidence(Path(sys.argv[3]), p["worker_output_cap"] - p["terminal_reserve_bytes"],
                  p["worker_file_limits"])
    result = {"schema": "hepta.midpoint-aggregate.functional40.result.v1", "passed": False,
              "key": KEY, "protocol_sha256": sys.argv[2]}
    try:
        result.update(main(p, ev, sys.argv[2]))
    except BaseException as error:
        result.update(passed=False, error=repr(error), traceback=traceback.format_exc())
    finally:
        sys.setprofile(None)
        fenv = RUNTIME.get("fenv")
        buffers = RUNTIME.get("buffers")
        meter = RUNTIME.get("reference_meter")
        result.update(counters=dict(COUNTS), compiler_entries=dict(ENTRIES),
            compiler_entry_caps=ENTRY_CAPS, pending=PENDING, operation_times=dict(TIMES),
            fenv_counts=None if fenv is None else fenv.counts(),
            buffer_counts=None if buffers is None else buffers.counts(),
            partial_reference_measurement=None if meter is None else meter.snapshot(),
            worker_own_CPU_ns=time.process_time_ns() - START_CPU,
            worker_wall_ns=time.monotonic_ns() - START_WALL,
            completed_children_CPU_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime +
                resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
            costs_include_nested_reference_primitives=True,
            zero_measured_duration_means_below_clock_resolution=True,
            target_timing_includes_fenv_observations_and_restoration=True,
            automatic_retry=False, complete_planner_qualified=False, live_MCP_supported=False,
            general_machine_refinement_proved=False, real9093_q_range_qualified=False,
            quality_admission=False, production_admission=False)
        try:
            result["evidence_before_terminal"] = ev.recheck()
        except BaseException as error:
            result["passed"] = False
            result["evidence_readback_error"] = repr(error)
            result["evidence_before_terminal"] = {
                "objects": dict(ev.objects), "poisoned": sorted(ev.poisoned),
                "total_actual_written": ev.written, "event_rows": ev.event_rows}
        ev.total_cap = p["worker_output_cap"]
        try:
            ev.json("RESULT.json", result)
            snapshot = ev.recheck()
            ev.json("PACK_MANIFEST.json", dict(snapshot, result_passed=result["passed"]))
        except BaseException as error:
            print(json.dumps({"passed": False, "terminal_collection_error": repr(error),
                              "native_prefix": dict(COUNTS)}, sort_keys=True), flush=True)
            raise SystemExit(1)
        print(json.dumps({"passed": result["passed"], "result": ev.objects["RESULT.json"],
                          "counts": COUNTS}, sort_keys=True), flush=True)
        raise SystemExit(0 if result["passed"] else 1)
