"""First 48-case native/reference qualification; reuse the exact prior built ELF."""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import signal
import stat
import struct
import sys
import time
import traceback

EXPECTED_KEY = "wsp601614-hia-inverse-add64-48-no-build-20261221-v2"
EXPORTS = ("ip_bitlen64", "wsp_inverse_add64")
TARGET = "wsp_inverse_add64"
FOREIGN = ((TARGET, 832),)
PROFILE = "hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1"
U64 = (1 << 64) - 1

def boot(condition, why):
    if not condition:
        raise ValueError(why)

def load_exact_module(name, pin):
    p = Path(pin["path"])
    data = p.read_bytes()
    boot(len(data) == pin["bytes"] and hashlib.sha256(data).hexdigest() == pin["sha256"],
         "import source pin")
    spec = importlib.util.spec_from_file_location(name, p)
    boot(spec is not None and spec.loader is not None, "module loader")
    module = importlib.util.module_from_spec(spec)
    boot(name not in sys.modules, "single module import")
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

def main():
    boot(len(sys.argv) == 3, "protocol and exact SHA")
    protocol_path = Path(sys.argv[1])
    protocol_raw = protocol_path.read_bytes()
    boot(hashlib.sha256(protocol_raw).hexdigest() == sys.argv[2], "protocol SHA")
    protocol = json.loads(protocol_raw)
    boot(protocol["scientific_key"] == EXPECTED_KEY, "fixed scientific key")
    io = load_exact_module("integer_gate_io", protocol["drivers"]["io"])
    protocol = io.decode(protocol_raw)
    need = io.need
    need(protocol_path.resolve() == Path(protocol["protocol_path"]), "protocol location")
    need(os.getpid() != protocol.get("forbidden_parent_pid"), "separate worker")
    need(protocol["execution_state"] == "FROZEN_READY_FOR_ROOT_ADMISSION", "source-only draft cannot execute")
    limits = protocol["limits"]
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu_soft_seconds"], limits["cpu_hard_seconds"]))
    resource.setrlimit(resource.RLIMIT_AS, (limits["address_space_bytes"],) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (limits["file_bytes"],) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    signal.alarm(limits["worker_alarm_seconds"])
    start_wall = time.monotonic_ns()
    start_cpu = time.process_time_ns()
    output = Path(protocol["execution_root"]) / "scientific"
    evidence = io.Evidence(output, limits["worker_output_bytes"], protocol["output_limits"])
    calls = {"assembly_intents":0, "assembly_returns":0,
             "verify_intents":0, "verify_returns":0,
             "emit_intents":0, "emit_returns":0,
             "compile_intents":0, "compile_returns":0,
             "linker_process_intents":0,
             "reference_intents":0, "reference_returns":0,
             "target_intents":0, "target_returns":0,
             "private_helper_calls":0, "target_libraries_loaded":0,
             "fixture_factory_intents":0, "fixture_factory_returns":0,
             "retained_build_intents":0, "retained_build_returns":0,
             "reference_bisection_comparisons":0, "reference_workspace_bookkeeping_divmod":0}
    buffers = None
    retained_binding = None
    timers = {"assembly_cpu_ns":0, "assembly_wall_ns":0,
              "explicit_emit_cpu_ns":0, "explicit_emit_wall_ns":0,
              "compile_including_internal_emit_cpu_ns":0,
              "compile_including_internal_emit_wall_ns":0,
              "fixture_factory_cpu_ns":0, "fixture_factory_wall_ns":0,
              "reference_cpu_ns":0, "reference_wall_ns":0,
              "target_cpu_ns":0, "target_wall_ns":0,
              "retained_build_cpu_ns":0, "retained_build_wall_ns":0}
    success = False
    error = None
    source_checks = []
    try:
        need(not any(k.startswith("HEPTA_HIA_") for k in os.environ),
             "unselected ordinary compiler environment required")
        need({k:os.environ[k] for k in protocol["frozen_environment_keys"] if k in os.environ}
             == protocol["frozen_environment"], "frozen loader/Python environment")
        need(sys.implementation.name == "cpython" and tuple(sys.version_info[:3]) == (3,12,16),
             "frozen Python version")
        need(sys.byteorder == "little" and os.uname().sysname == "Linux" and
             os.uname().machine == "x86_64", "frozen native host ABI")
        need(os.confstr("CS_GNU_LIBC_VERSION") == "glibc 2.41", "frozen glibc")
        need(sorted(os.sched_getaffinity(0)) == protocol["affinity"], "frozen CPU affinity")
        need(not any(n == "hepta" or n.startswith("hepta.") for n in sys.modules),
             "no prior compiler import")
        for pin in protocol["all_input_pins"]:
            data = io.read_pin(pin)
            source_checks.append({"path":pin["path"], "bytes":len(data), "sha256":io.digest(data)})
        evidence.json("PREFLIGHT.json", {"all_pins":source_checks,
            "protocol_sha256":io.digest(protocol_raw), "selectors":{},
            "limits":limits, "pid":os.getpid(), "ppid":os.getppid(),
            "source_target_imports_before_preflight":0})
        import ctypes
        need(ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_long) ==
             ctypes.sizeof(ctypes.c_size_t) == ctypes.sizeof(ctypes.c_uint64) == 8,
             "LP64 and complete u64 ABI")
        binding = load_exact_module("inverse64_retained_build", protocol["drivers"]["retained_build"])
        evidence.event({"kind":"before_retained_build_readback",
            "original_protocol_sha256":protocol["retained_attempt"]["roles"]["protocol"]["sha256"]})
        calls["retained_build_intents"] += 1
        wall,cpu=time.monotonic_ns(),time.process_time_ns()
        raw_elf,retained_binding=binding.verify(protocol,io)
        timers["retained_build_cpu_ns"]=time.process_time_ns()-cpu
        timers["retained_build_wall_ns"]=time.monotonic_ns()-wall
        calls["retained_build_returns"] += 1
        # Copy only immutable original bytes. No compiler, verifier, emitter or linker is called.
        evidence.put("INVERSE_ADD64.so",raw_elf)
        evidence.json("RETAINED_BUILD_BINDING.json",retained_binding)
        layout = load_exact_module("layout", protocol["layout_source"])
        need(tuple(layout.EXPECTED_EXPORTS) == EXPORTS and
             tuple(layout.FOREIGN_BUFFER_EXPORTS) == FOREIGN, "frozen layout export identity")
        reference = load_exact_module("inverse64_reference", protocol["reference_source"])
        literals = load_exact_module("inverse64_literals", protocol["case_source"])
        factory = load_exact_module("inverse64_case_factory", protocol["drivers"]["case_factory"])
        host = load_exact_module("inverse64_host_buffers", protocol["drivers"]["host_buffers"])
        need(host.FRAME_BYTES == 12352 and host.PAGE == 4096 and host.OFFSET == 32,
             "full raw framing contract")
        evidence.event({"kind":"before_fixture_factory", "ordinal":0})
        calls["fixture_factory_intents"] += 1
        wall, cpu = time.monotonic_ns(), time.process_time_ns()
        cases = factory.make_cases(literals.ACCEPTED, literals.REJECTED)
        timers["fixture_factory_cpu_ns"] = time.process_time_ns() - cpu
        timers["fixture_factory_wall_ns"] = time.monotonic_ns() - wall
        calls["fixture_factory_returns"] += 1
        need(len(cases) == 48 and len({c["id"] for c in cases}) == 48 and
             [sum(c["kind"] == g for c in cases) for g in ("semantic","preflight_refusal")] == [32,16],
             "new fixed48 matrix")
        need(all(c["literal_result_word"] is not None for c in cases[:16]) and
             all(c["literal_result_word"] is None for c in cases[16:]),
             "sixteen predetermined literal output words")
        public_cases = []
        for case in cases:
            need(type(case["wire"]) is bytes and 0 < len(case["wire"]) <= 65 and
                 type(case["output_bytes"]) is int and 0 < case["output_bytes"] <= 64 and
                 type(case["work_bytes"]) is int and 0 < case["work_bytes"] <= 832 and
                 type(case["expected_core_status"]) is int and 0 <= case["expected_core_status"] <= 4,
                 "bounded raw vectors and complete return expectation")
            public_cases.append({k:v for k,v in case.items() if k != "wire"} |
                                {"wire_hex":case["wire"].hex()})
        evidence.json("CASE_INPUTS.json", public_cases)
        buffers = host.HostBuffers(need)
        evidence.event({"kind":"before_target_library_load", "sha256":io.digest(raw_elf)})
        library = ctypes.CDLL(str(output / "INVERSE_ADD64.so"), mode=os.RTLD_LOCAL | os.RTLD_NOW)
        calls["target_libraries_loaded"] += 1
        fn = getattr(library, TARGET)
        fn.argtypes = [ctypes.c_void_p,ctypes.c_uint64] * 3
        fn.restype = ctypes.c_uint64
        for ordinal, case in enumerate(cases):
            need(calls["reference_intents"] == ordinal and calls["target_returns"] == ordinal,
                 "no skipped or repeated case")
            evidence.event({"kind":"before_reference", "ordinal":ordinal, "name":case["id"]})
            calls["reference_intents"] += 1
            wall, cpu = time.monotonic_ns(), time.process_time_ns()
            raw_reference = reference.evaluate(case["wire"], b"\xa5"*case["output_bytes"],
                                               b"\x5a"*case["work_bytes"])
            status, raw_output, raw_workspace, comparisons = raw_reference
            want = {"core_status":status, "output":raw_output if status == 0 else None,
                    "workspace":raw_workspace if status == 0 else None,
                    "bisection_comparisons":comparisons,
                    "workspace_bookkeeping_divmod":int(status == 0)}
            r_cpu, r_wall = time.process_time_ns()-cpu, time.monotonic_ns()-wall
            timers["reference_cpu_ns"] += r_cpu
            timers["reference_wall_ns"] += r_wall
            calls["reference_returns"] += 1
            calls["reference_bisection_comparisons"] += want["bisection_comparisons"]
            calls["reference_workspace_bookkeeping_divmod"] += want["workspace_bookkeeping_divmod"]
            # Preserve the complete independent return before any literal assertion.
            evidence.lines("REFERENCE_RESULTS.jsonl", {"ordinal":ordinal, "name":case["id"],
                "core_status":want["core_status"],
                "raw_output_hex":raw_output.hex(), "raw_workspace_hex":raw_workspace.hex(),
                "output_hex":None if want["output"] is None else want["output"].hex(),
                "workspace_hex":None if want["workspace"] is None else want["workspace"].hex(),
                "bisection_comparisons":want["bisection_comparisons"],
                "workspace_bookkeeping_divmod":want["workspace_bookkeeping_divmod"],
                "cpu_ns":r_cpu,"wall_ns":r_wall})
            need(want["core_status"] == case["expected_core_status"], "literal Core status")
            if case["kind"] == "semantic":
                need(type(want["output"]) is bytes and len(want["output"]) == 64 and
                     type(want["workspace"]) is bytes and len(want["workspace"]) == 832,
                     "complete successful reference bytes")
                h = struct.unpack("<8Q", want["output"])
                need(h[:3] == (layout.OUTPUT_MAGIC,1,1), "complete reference success header")
                if case["literal_result_word"] is not None:
                    need(h[3] == case["literal_result_word"], "reference matches predetermined literal word")
            else:
                need(want["output"] is None and want["workspace"] is None and
                     raw_output == b"\xa5"*case["output_bytes"] and
                     raw_workspace == b"\x5a"*case["work_bytes"],
                     "preflight refusal preserves all seeded bytes")
            need(calls["reference_bisection_comparisons"] <= 2048 and
                 calls["reference_workspace_bookkeeping_divmod"] <= 32, "bounded reference work")
            with buffers.case(ordinal, case["wire"], case["output_bytes"], case["work_bytes"]) as memory:
                original_frame = memory.original_frame()
                reference_frame = memory.expected_frame(want)
                evidence._write("INPUT_FRAMES.bin", original_frame, append=True)
                evidence._write("REFERENCE_FRAMES.bin", reference_frame, append=True)
                evidence.event({"kind":"before_target", "ordinal":ordinal, "entry":TARGET,
                    "ffi_argument_words":[f"{v:016x}" for v in memory.argv],
                    "input_frame_sha256":io.digest(original_frame),
                    "expected_frame_sha256":io.digest(reference_frame)})
                calls["target_intents"] += 1
                wall, cpu = time.monotonic_ns(), time.process_time_ns()
                got = fn(*memory.argv)
                n_cpu, n_wall = time.process_time_ns()-cpu, time.monotonic_ns()-wall
                timers["target_cpu_ns"] += n_cpu
                timers["target_wall_ns"] += n_wall
                calls["target_returns"] += 1
                native_frame = memory.actual_frame()
                evidence._write("NATIVE_FRAMES.bin", native_frame, append=True)
                equal = native_frame == reference_frame
                evidence.lines("CALL_RESULTS.jsonl", {"ordinal":ordinal, "name":case["id"],
                    "group":case["kind"], "entry":TARGET,
                    "ffi_argument_words":[f"{v:016x}" for v in memory.argv],
                    "actual_u64":got, "actual_u64_hex":f"{got:016x}",
                    "wrapper_status":got >> 32, "core_status":got & 0xffffffff,
                    "expected_core_status":want["core_status"],
                    "frame_offset":ordinal * host.FRAME_BYTES, "frame_bytes":host.FRAME_BYTES,
                    "input_frame_sha256":io.digest(original_frame),
                    "reference_frame_sha256":io.digest(reference_frame),
                    "native_frame_sha256":io.digest(native_frame), "all_pages_equal":equal,
                    "input_unchanged":native_frame[64:64+host.PAGE] == original_frame[64:64+host.PAGE],
                    "cpu_ns":n_cpu, "wall_ns":n_wall})
                need(got == want["core_status"] and got >> 32 == 0,
                     "complete u64: wrapper zero and exact Core status")
                need(equal, "all output/workspace bytes, input and complete surrounding pages")
            need(not buffers.close_errors, "normal release of own live mappings")
            evidence.event({"kind":"target_verified", "ordinal":ordinal})
        expected_counts = {"assembly_intents":0, "assembly_returns":0,
             "verify_intents":0, "verify_returns":0, "emit_intents":0, "emit_returns":0,
             "compile_intents":0, "compile_returns":0, "linker_process_intents":0,
             "reference_intents":48, "reference_returns":48,
             "target_intents":48, "target_returns":48,
             "private_helper_calls":0, "target_libraries_loaded":1,
             "fixture_factory_intents":1, "fixture_factory_returns":1,
             "retained_build_intents":1, "retained_build_returns":1}
        need(all(calls[k] == v for k,v in expected_counts.items()), "complete fixed invocation counts")
        need(buffers.counts() == {"allocations":144, "readonly_intents":48,
             "readonly_returns":48, "closed_mappings":144, "close_errors":[]},
             "complete host mapping and readonly counts")
        need(all(evidence.objects[name]["bytes"] == 592896 for name in
             ("INPUT_FRAMES.bin","REFERENCE_FRAMES.bin","NATIVE_FRAMES.bin")),
             "three complete fixed raw streams")
        for pin in protocol["all_input_pins"]:
            io.read_pin(pin)
        need(not any(n == "hepta" or n.startswith("hepta.") for n in sys.modules),
             "no compiler imported in no-build continuation")
        imported=[]
        for name,pin in protocol["executing_module_pins"].items():
            need(name in sys.modules,"all frozen executing helper modules present")
            module=sys.modules[name]
            path=str(Path(module.__file__).resolve(strict=True))
            need(path==pin["resolved"],"exact executing no-build source closure")
            io.read_pin(pin)
            imported.append({"module":name,"path":path,"sha256":pin["sha256"]})
        evidence.json("IMPORTED_SOURCE_CLOSURE.json", imported)
        io.read_file(output / "INVERSE_ADD64.so", 1 << 20, private=True,
                     expected=evidence.objects["INVERSE_ADD64.so"])
        need(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "no selector mutation")
        evidence.recheck()
        success = True
    except BaseException as exc:
        error = {"type":type(exc).__name__, "message":str(exc)[:4000],
                 "traceback":traceback.format_exc()[-16000:]}
    finally:
        # No further numerical work follows either success or failure.
        result = {"schema":"hepta.wsp.inverse-add64-48.functional.v2",
            "scientific_key":EXPECTED_KEY, "passed":success, "error":error, "counts":calls,
            "retained_prior_attempt_binding":retained_binding,
            "new_build_calls":0, "first_native_qualification_not_repeated":True,
            "timing":dict(timers, worker_cpu_ns=time.process_time_ns()-start_cpu,
                          worker_wall_ns=time.monotonic_ns()-start_wall),
            "timing_scope":"instrumented synchronous calls overlap worker phase; worker phase starts after bootstrap; supervisor wait4 retains whole child lifetime",
            "input_preflight_completed":len(source_checks),
            "finite_cases_only":True, "universal_machine_refinement_proved":False,
            "bounded_inverse_add64_source_implemented":True,
            "bounded_inverse_add64_finite_cases_qualified":success,
            "all_domain_machine_refinement_proved":False,
            "host_buffer_counts":None if buffers is None else buffers.counts(),
            "live_provider_activated":False, "model_or_dp_calls":0,
            "intent_without_return_is_unknown_not_a_completed_call":True,
            "evidence_before_result":dict(evidence.objects),
            "poisoned_outputs":sorted(evidence.poisoned)}
        try:
            evidence.json("RESULT.json", result)
            evidence.recheck()
        except BaseException as exc:
            success = False
            sys.stderr.write("terminal evidence failure: " + type(exc).__name__ + "\n")
        signal.alarm(0)
    print(json.dumps({"scientific_key":EXPECTED_KEY, "passed":success,
                      "target_returns":calls["target_returns"]}, sort_keys=True))
    return 0 if success else 1

if __name__ == "__main__":
    raise SystemExit(main())
