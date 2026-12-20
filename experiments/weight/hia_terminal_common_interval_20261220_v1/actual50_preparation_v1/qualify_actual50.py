"""Single retained-ELF call on immutable actual50 scores; no compiler or model.

Primary expectation is the prior exact RESULT. One separately counted F32-only
reference fills five report words before the ELF is loaded. No full solve.
"""
from pathlib import Path
import ctypes
import json
import os
import platform
import resource
import struct
import sys
import time
import traceback
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "source"))
from io_support import Guarded, canonical, need, parse, sha, stable_read, write_new
from common_layout import *
from common_codec import decode_result
from data_binding import load_inputs, primary_bytes, read_pin, retained_rows_and_reference, verify_wire_against_rows
KEY = "wsp601614-hia-common-actual50-20261220-v1"
COUNTERS = {name: 0 for name in (
    "F32_only_reference_intents", "F32_only_reference_returns", "primary_serialization_checks",
    "target_ELF_load_intents", "target_ELF_loads_returned", "process_global_handle_acquisitions",
    "target_call_intents", "target_calls_returned", "fegetenv_call_intents", "fegetenv_calls_returned",
    "fesetenv_call_intents", "fesetenv_calls_returned", "runtime_wire_encodings",
    "full_interval_reference_calls", "new_score_arithmetic", "new_argmax_calls", "assembly_calls",
    "emission_calls", "compile_calls", "link_calls", "compiler_imports", "old_24_case_replays",
    "old_59_KKT_calls", "old_684_source_builds", "checkpoint_payload_reads", "H_reads", "head_calls",
    "Actor_calls", "DP_calls", "weight_edits")}
OUT = JOURNAL_FD = None


def save_bytes(name, raw):
    write_new(OUT / name, raw)
    return {"path": name, "bytes": len(raw), "sha256": sha(raw)}


def save(name, value):
    return save_bytes(name, canonical(value) + b"\n")


def log(phase, **details):
    view = memoryview(canonical({"phase": phase, "counters": dict(COUNTERS), **details}) + b"\n")
    while view:
        n = os.write(JOURNAL_FD, view)
        need(n > 0, "complete durable journal write")
        view = view[n:]
    os.fsync(JOURNAL_FD)


def install_audit(p):
    allowed_loads = {None, p["artifacts"]["QUALIFIED_ELF"]["path"]}
    allowed_symbols = {EXPORT, "fegetenv", "fesetenv"}
    forbidden = {"hepta", "numpy", "scipy", "torch", "tensorflow", "jax", "subprocess", "socket"}

    def audit(event, args):
        if event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.posix_spawn") or event.startswith("os.exec"):
            raise RuntimeError("worker process creation prohibited")
        if event.startswith("socket."):
            raise RuntimeError("worker networking prohibited")
        if event == "import" and args[0].split(".", 1)[0] in forbidden:
            raise RuntimeError("scientific/compiler import prohibited: " + args[0])
        if event == "ctypes.dlopen":
            need(args[0] in allowed_loads, "only retained target and process-global handle")
        if event.startswith("ctypes.dlsym"):
            need(args[1] in allowed_symbols, "only approved target/fenv symbols")
    sys.addaudithook(audit)


def verify_closure(p, protocol_raw):
    need(stable_read(p["protocol_path"], 65536) == protocol_raw, "unchanged protocol")
    for group in ("source_files", "artifacts", "fixtures", "host_files"):
        for item in p[group].values():
            read_pin(item)
    load_inputs(p)
    allowed = {name[:-3]: pin for name, pin in p["source_files"].items()
               if pin["path"].startswith(str(ROOT / "source") + "/")}
    imported = []
    for name, module in sorted(sys.modules.items()):
        if name in allowed:
            item = allowed[name]
            need(str(Path(module.__file__).resolve()) == item["path"], "closed import " + name)
            read_pin(item)
            imported.append({"name": name, "sha256": item["sha256"]})
        need(name.split(".", 1)[0] not in {"hepta", "numpy", "scipy", "torch", "tensorflow", "jax"},
             "no compiler/model/scientific modules")
    return imported


def verify_host(p):
    need(sys.flags.isolated == sys.flags.no_site == 1, "isolated no-site worker")
    need(platform.system() == "Linux" and platform.machine() == "x86_64" and sys.byteorder == "little", "same ABI")
    need(platform.libc_ver() == ("glibc", "2.41"), "qualified glibc")
    need(str(Path(sys.executable).resolve()) == p["host_files"]["python"]["path"], "pinned Python")
    need(ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_long) == ctypes.sizeof(ctypes.c_size_t) == 8, "LP64")
    need(os.sched_getaffinity(0) == {8} and os.getpriority(os.PRIO_PROCESS, 0) == 15, "single CPU8 nice15")
    for name, kind in (("CPU", resource.RLIMIT_CPU), ("AS", resource.RLIMIT_AS), ("FSIZE", resource.RLIMIT_FSIZE),
                       ("NOFILE", resource.RLIMIT_NOFILE), ("CORE", resource.RLIMIT_CORE)):
        need(resource.getrlimit(kind) == tuple(p["worker_limits"][name]), "limit " + name)
    need(str(ROOT) == p["preparation_root"] and str(OUT) == p["execution_root"] + "/worker", "fixed roots")
    need(p["execution_key"] == KEY and p["automatic_retry"] is False, "single key")
    need(not any(x.startswith("HEPTA_HIA_") or x.startswith("LD_") for x in os.environ), "no overrides")


def check_qualification(p):
    old = parse(read_pin(p["artifacts"]["QUALIFIED_WORKER_RESULT"]))
    launch = parse(read_pin(p["artifacts"]["QUALIFIED_LAUNCH_RESULT"]))
    build = parse(read_pin(p["artifacts"]["QUALIFIED_BUILD_RECEIPT"]))
    elf = p["artifacts"]["QUALIFIED_ELF"]
    need(old["passed"] is True and old["target_call_intents"] == old["target_calls_returned"] == 24, "completed old gate")
    need(old["valid_semantic_cases"] == 19 and old["invalid_input_cases"] == 5, "old 19+5 scope")
    need(launch["passed"] is True and launch["child_returncode"] == 0 and launch["failure"] is None, "old normal terminal")
    need(old["kernel_sha256"] == build["artifact_sha256"] == elf["sha256"]
         and old["kernel_bytes"] == build["artifact_bytes"] == elf["bytes"] == 129576, "same actual ELF")
    need(old["protocol_sha256"] == launch["protocol_sha256"] == p["artifacts"]["QUALIFIED_PROTOCOL"]["sha256"], "old protocol")
    need(build["binary_inventory"]["dynamic_exports"] == [EXPORT]
         and build["binary_inventory"]["unresolved_imports"] == ["abort", "memset"], "old single-export ABI")
    need(old["NDU_quality_admission"] is False and old["production_admission"] is False, "old functional scope")


class FloatEnvironment:
    def __init__(self):
        COUNTERS["process_global_handle_acquisitions"] += 1
        self.handle = ctypes.CDLL(None)
        self.get_function, self.set_function = self.handle.fegetenv, self.handle.fesetenv
        self.get_function.argtypes = self.set_function.argtypes = [ctypes.c_void_p]
        self.get_function.restype = self.set_function.restype = ctypes.c_int

    def get(self):
        need(COUNTERS["fegetenv_call_intents"] < 3, "three fenv reads maximum")
        buffer = (ctypes.c_ubyte * 32)()
        COUNTERS["fegetenv_call_intents"] += 1
        status = self.get_function(ctypes.addressof(buffer))
        COUNTERS["fegetenv_calls_returned"] += 1
        need(status == 0, "fegetenv success")
        raw = bytes(buffer)
        return raw, struct.unpack_from("<I", raw, 28)[0]

    def restore(self, raw):
        need(len(raw) == 32 and COUNTERS["fesetenv_call_intents"] == 0, "single fenv restore")
        buffer = (ctypes.c_ubyte * 32).from_buffer_copy(raw)
        COUNTERS["fesetenv_call_intents"] += 1
        status = self.set_function(ctypes.addressof(buffer))
        COUNTERS["fesetenv_calls_returned"] += 1
        need(status == 0, "fesetenv success")


def run_once(p, data):
    rows, reference = retained_rows_and_reference(p, data)
    wire = read_pin(p["fixtures"]["WIRE"])
    header = read_pin(p["fixtures"]["EXPECTED_HEADER"])
    primary = read_pin(p["fixtures"]["PRIMARY_EXPECTED"])
    names = ("contract_sha256", "scores_sha256", "actions_sha256", "owner_schema_sha256", "checkpoint_sha256")
    for i, name in enumerate(names):
        need(header[64 + i * 32:96 + i * 32].hex() == p["bindings"][name], "frozen header " + name)
    need(p["bindings"]["contract_sha256"] == p["inputs"]["EXPECTED_CONTRACT"]["sha256"]
         and p["bindings"]["owner_schema_sha256"] == p["inputs"]["OWNER_DESCRIPTOR"]["sha256"], "custody descriptors")
    verify_wire_against_rows(wire, header, p["fixtures"]["WIRE"]["sha256"], rows)
    COUNTERS["primary_serialization_checks"] += 1
    need(primary_bytes(reference, header) == primary, "primary bytes from retained exact RESULT")
    log("before_F32_only_reference", old_result_sha256=p["inputs"]["PRIOR_MATH_RESULT"]["sha256"],
        dispatch_scope="one endpoint-rounding reference only; full interval reference remains zero")
    from common_reference import f32_interval
    need(COUNTERS["F32_only_reference_intents"] == 0, "one F32 reference cap")
    COUNTERS["F32_only_reference_intents"] += 1
    f32 = f32_interval(reference["lower"], reference["lower_open"], reference["upper"], reference["upper_open"])
    COUNTERS["F32_only_reference_returns"] += 1
    need(f32["nonempty"] is False, "conflicting old interval has no finite F32 value")
    expected = bytearray(primary)
    struct.pack_into("<5Q", expected, O_F32_INTERVAL_STATUS * 8, 1, 0, 0, f32["lower_rank"], f32["upper_exclusive_rank"])
    expected = bytes(expected)
    refpin = save("F32_REFERENCE.json", {"schema": "hepta.actual50-f32-only-reference.v1",
                  "old_primary_result_sha256": p["inputs"]["PRIOR_MATH_RESULT"]["sha256"],
                  "reference_source_sha256": p["source_files"]["common_reference.py"]["sha256"],
                  "values": f32, "full_interval_reference_calls": 0})
    expected_pin = save_bytes("EXPECTED_COMPLETE_NORMALIZED.bin", expected)
    frozen_pin = save("BEFORE_TARGET_BINDINGS.json", {"wire": p["fixtures"]["WIRE"],
                      "expected_header": p["fixtures"]["EXPECTED_HEADER"],
                      "primary_expected": p["fixtures"]["PRIMARY_EXPECTED"],
                      "complete_expected": expected_pin, "F32_reference": refpin,
                      "ELF": p["artifacts"]["QUALIFIED_ELF"], "counts_before_load": dict(COUNTERS)})
    need(read_pin(p["artifacts"]["QUALIFIED_ELF"])[:4] == b"\x7fELF", "pinned ELF immediately before load")
    need(COUNTERS["target_ELF_load_intents"] == 0, "one load cap")
    log("before_target_ELF_load", frozen_binding_receipt=frozen_pin,
        dispatch_scope="intent; without returned counter the loader outcome is unknown")
    COUNTERS["target_ELF_load_intents"] += 1
    library = ctypes.CDLL(p["artifacts"]["QUALIFIED_ELF"]["path"])
    COUNTERS["target_ELF_loads_returned"] += 1
    function = getattr(library, EXPORT)
    function.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
    function.restype = ctypes.c_uint64
    environment = FloatEnvironment()
    g, binding, output = Guarded(wire), Guarded(header), Guarded(b"\xa5" * OUTPUT_BYTES)
    need(COUNTERS["target_call_intents"] == 0, "one target call cap")
    log("before_target_call", next_target_intent_number=1,
        dispatch_scope="intent only; without returned receipt the target may or may not have been entered")
    before_raw, before_mxcsr = environment.get()
    status = None
    after_raw = restored_raw = None
    after_mxcsr = restored_mxcsr = None
    try:
        COUNTERS["target_call_intents"] += 1
        status = int(function(g.pointer, len(wire), binding.pointer, len(header), output.pointer, OUTPUT_BYTES))
        COUNTERS["target_calls_returned"] += 1
        after_raw, after_mxcsr = environment.get()
    finally:
        environment.restore(before_raw)
        restored_raw, restored_mxcsr = environment.get()
    raw = output.data()
    output_pin = save_bytes("NATIVE_OUTPUT.bin", raw)
    result = {"return_word": status, "expected_return_word": 0, "output": output_pin,
              "input_and_expected_unchanged": g.all() == g.before and binding.all() == binding.before,
              "all_canaries_unchanged": g.canaries() and binding.canaries() and output.canaries(),
              "fenv_before_hex": before_raw.hex(), "fenv_after_hex": after_raw.hex(),
              "fenv_restored_hex": restored_raw.hex(), "mxcsr_before": before_mxcsr,
              "mxcsr_after": after_mxcsr, "mxcsr_restored": restored_mxcsr,
              "mxcsr_unchanged_and_restored": before_mxcsr == after_mxcsr == restored_mxcsr,
              "whole_32_byte_fenv_equality_claimed": False, "F32_report_is_interval_only": True}
    if status == 0:
        decoded = decode_result(raw, header, status)
        h = decoded["header_words"]
        normalized = bytearray(raw)
        struct.pack_into("<Q", normalized, O_F32_SEARCH_STEPS * 8, 0)
        step_cap = 32 * (h[O_L_PRESENT] + h[O_U_PRESENT])
        result.update(complete_output_equal_except_step_word=bytes(normalized) == expected,
                      native_search_steps=h[O_F32_SEARCH_STEPS], native_search_step_cap=step_cap,
                      native_search_steps_bounded=0 <= h[O_F32_SEARCH_STEPS] <= step_cap,
                      native_primary_lower_state_id=h[O_L_ID_LO], native_primary_upper_state_id=h[O_U_ID_LO],
                      comparisons=h[O_COMPARISONS], real_contract_feasible=decoded["real_contract_feasible"],
                      interval_empty=bool(h[O_INTERVAL_EMPTY]), f32_interval_status=decoded["f32_interval_status"],
                      full_failure_map=list(decoded["failure_map"]))
    else:
        result.update(complete_output_equal_except_step_word=False, native_search_steps_bounded=False)
    result["passed"] = bool(status == 0 and result["complete_output_equal_except_step_word"]
                            and result["native_search_steps_bounded"] and result["input_and_expected_unchanged"]
                            and result["all_canaries_unchanged"] and result["mxcsr_unchanged_and_restored"])
    log("target_return_and_comparison_recorded", result=result)
    save("NATIVE_CALL_RESULT.json", result)
    need(result["passed"], "single result agrees with primary and one F32-only reference")
    return result


def main():
    global OUT, JOURNAL_FD
    start = time.monotonic()
    os.umask(0o077)
    need(len(sys.argv) == 3, "protocol path and SHA")
    raw = stable_read(sys.argv[1], 65536)
    need(sha(raw) == sys.argv[2], "approved protocol SHA")
    p = parse(raw)
    need(p["schema"] == "hepta.hia.actual50-common-interval-protocol.v1", "protocol schema")
    OUT = Path(p["execution_root"]) / "worker"
    need(OUT.is_dir() and not OUT.is_symlink(), "launcher-created worker root")
    JOURNAL_FD = os.open(OUT / "ATTEMPTS.jsonl", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    install_audit(p)
    failure = result = imports = None
    closure_ok = False
    try:
        verify_host(p)
        imports = verify_closure(p, raw)
        check_qualification(p)
        log("all_prechecks_passed", scientific_key=KEY)
        result = run_once(p, load_inputs(p))
    except BaseException as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)}
        traceback.print_exc()
    try:
        imports = verify_closure(p, raw)
        closure_ok = True
    except BaseException as exc:
        failure = failure or {"type": type(exc).__name__, "message": str(exc)}
    usage = resource.getrusage(resource.RUSAGE_SELF)
    cpu = usage.ru_utime + usage.ru_stime
    passed = bool(result and result["passed"] and failure is None and closure_ok and cpu <= 5)
    report = {"schema": "hepta.hia.actual50-common-interval-result.v1", "execution_key": KEY,
              "protocol_sha256": sha(raw), "passed": passed, "failure": failure,
              "all_immutable_inputs_unchanged": closure_ok, "verified_imports": imports,
              "counts": dict(COUNTERS), "native_result": result,
              "own_CPU_seconds": cpu, "own_wall_seconds": time.monotonic() - start,
              "own_maxrss_KiB": usage.ru_maxrss, "memory_scope": "worker process maximum; not cgroup peak",
              "NDU_quality_admission": False, "production_admission": False,
              "actual_FP_or_parameter_edit_infeasibility_claimed": False, "checkpoint_or_weight_created": False,
              "candidate_c_selected": False, "historical_H_platform_equivalence_admitted": False,
              "automatic_retry": False, "unknown_outcome_rule": "reconcile this same key only; no second invocation"}
    log("worker_terminal", passed=passed, failure=failure)
    save("RESULT.json", report)
    os.close(JOURNAL_FD)
    print(json.dumps({"passed": passed, "counts": COUNTERS, "failure": failure}), flush=True)
    return 0 if passed else 2


if __name__ == "__main__":
    sys.exit(main())
