"""One reviewed F64 Q147 functional gate; no actual model/Actor/DP work.

The old qualified compiler closure is imported unchanged. Python call-entry
observation counts actual reference and compiler helper entries, including the
compile wrapper's internal second emit. It does not replace any function.
"""
from pathlib import Path
import ctypes
import datetime
import json
import os
import platform
import resource
import struct
import sys
import time
import traceback

START = time.monotonic()
ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from io_support import Guarded, canonical, need, parse, pin_read, sha, stable_read, write_new

KEY = "wsp601614-f64-native-bridge-functional-20261220-v1"
HEAD_EXPORT = "hia_saved_head_f64_seq48_v1"
PATCH_EXPORT = "hia_f64_q147_patch_v1"
EXPORT_BOUND = 1 << 20
OUT = None
PROTOCOL = None
ENTRY_COUNTS = {}
ENTRY_CAPS = {}
ENTRY_KEYS = {}
COUNTERS = {
    "top_level_emit_calls": 0, "target_ELF_load_intents": 0, "target_ELF_loads_returned": 0,
    "target_call_intents": 0, "target_calls_returned": 0,
    "head_target_calls": 0, "patch_target_calls": 0,
    "valid_target_calls": 0, "refusal_target_calls": 0,
    "fegetenv_call_intents": 0, "fegetenv_calls_returned": 0,
    "fesetenv_call_intents": 0, "fesetenv_calls_returned": 0,
    "process_global_handle_acquisitions": 0,
    "source_generations": 0, "old_24_cases_repeated": 0, "old_59_cases_repeated": 0,
    "old_684_builds_repeated": 0, "actual_checkpoint_reads": 0,
    "Actor_calls": 0, "DP_calls": 0, "optimizer_calls": 0, "training_steps": 0,
    "actual_owner_publications": 0, "MCP_calls": 0, "argmax_calls": 0,
}

def save(name, value):
    raw = canonical(value) + b"\n"
    write_new(OUT / name, raw)
    return {"path": name, "bytes": len(raw), "sha256": sha(raw)}

def save_bytes(name, raw):
    write_new(OUT / name, raw)
    return {"path": name, "bytes": len(raw), "sha256": sha(raw)}

def log(value):
    with (OUT / "ATTEMPTS.jsonl").open("ab") as stream:
        stream.write(canonical(value) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())

def check_closure(p):
    for pin in p["driver_files"]:
        pin_read(ROOT, pin)
    source_root, compiler_root = Path(p["source_root"]), Path(p["compiler_root"])
    for pin in p["source_files"]:
        pin_read(source_root, pin)
    for pin in p["compiler_files"]:
        pin_read(compiler_root, pin)
    source_raw = stable_read(p["source_only_protocol"]["path"], 65536)
    need((len(source_raw), sha(source_raw)) ==
         (p["source_only_protocol"]["bytes"], p["source_only_protocol"]["sha256"]),
         "original source-only protocol identity")
    original = parse(source_raw)
    expected = {x["path"].removeprefix("source/"): (x["bytes"], x["sha256"]) for x in original["source_files"]}
    need(expected == {x["path"]: (x["bytes"], x["sha256"]) for x in p["source_files"]},
         "exact same 14 reviewed source files")
    allow = {str(source_root / x["path"]): x for x in p["source_files"]}
    allow.update({str(compiler_root / x["path"]): x for x in p["compiler_files"]})
    allowed_source_modules = {Path(x["path"]).stem for x in p["source_files"] if x["path"].endswith(".py")}
    imported = []
    for name, module in sorted(sys.modules.items()):
        need(not (name in {"numpy", "scipy", "torch", "jax", "tensorflow"}
                  or name.startswith(("numpy.", "scipy.", "torch.", "jax.", "tensorflow."))),
             "no scientific framework import")
        if not (name == "hepta" or name.startswith("hepta.") or name in allowed_source_modules):
            continue
        filename = Path(module.__file__).resolve()
        need(str(filename) in allow, "closed imported implementation: " + name)
        pin = allow[str(filename)]
        raw = stable_read(filename, pin["bytes"])
        need((len(raw), sha(raw)) == (pin["bytes"], pin["sha256"]), "loaded source bytes: " + name)
        imported.append({"module": name, "path": str(filename), "sha256": sha(raw)})
    return imported

def host_check(p):
    need(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86_64")
    need(sys.byteorder == "little" and ctypes.sizeof(ctypes.c_void_p) == 8, "LP64 little endian")
    need(ctypes.sizeof(ctypes.c_long) == ctypes.sizeof(ctypes.c_size_t) == 8, "LP64 types")
    need(sys.flags.isolated == sys.flags.no_site == 1, "isolated no-site interpreter")
    need(os.sched_getaffinity(0) == {p["cpu"]}, "one reviewed CPU")
    need(os.getpriority(os.PRIO_PROCESS, 0) == p["nice"] == 15, "reviewed nice15")
    need(resource.getrlimit(resource.RLIMIT_CPU) == (30, 30), "per-process CPU30")
    need(resource.getrlimit(resource.RLIMIT_AS) == (512 << 20, 512 << 20), "per-process AS512MiB")
    need(resource.getrlimit(resource.RLIMIT_FSIZE) == (8 << 20, 8 << 20), "per-file FSIZE8MiB")
    need(resource.getrlimit(resource.RLIMIT_CORE) == (0, 0), "no core output")
    need(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "no compiler override")
    need(str(Path(sys.executable).resolve()) == p["host_files"]["python"]["path"], "actual interpreter")
    need(str(ROOT) == p["preparation_root"] and p["execution_key"] == KEY, "frozen preparation/key")
    need(str(OUT) == str(Path(p["execution_root"]) / "worker"), "frozen output")
    need(len(p["source_files"]) == 14 and len(p["compiler_files"]) == 52, "reviewed source closure")
    for name, pin in p["host_files"].items():
        raw = stable_read(pin["path"], 32 << 20)
        need((len(raw), sha(raw)) == (pin["bytes"], pin["sha256"]), "host bytes: " + name)
    return check_closure(p)

def install_entry_observer(p):
    need(sys.getprofile() is None, "no inherited Python profiler")
    source_root, compiler_root = Path(p["source_root"]), Path(p["compiler_root"])
    specs = [
        (source_root / "functional_cases.py", "all_cases", "fixture.all_cases", 1),
        (source_root / "functional_cases.py", "budget_cases", "fixture.budget_cases", 1),
        (source_root / "transaction_fixtures.py", "artifacts_once", "fixture.artifacts_once", 1),
        (source_root / "transaction_fixtures.py", "artifact", "fixture.gzip_artifact", 2),
        (source_root / "exact_reference.py", "head_reference", "reference.head", 4),
        (source_root / "exact_reference.py", "patch_reference", "reference.patch", 2),
        (source_root / "fp_word_oracle.py", "mul", "reference.f64_mul", 864),
        (source_root / "fp_word_oracle.py", "add", "reference.f64_add", 882),
        (source_root / "fp_word_oracle.py", "widen", "forbidden.F32_widen", 0),
        (source_root / "fp_word_oracle.py", "head_row48", "forbidden.F32_head", 0),
        (source_root / "exact_f64_budget.py", "check_Q_step", "budget.exact_Q_step", 6),
        (source_root / "artifact_transaction.py", "prepare_edit", "transaction.prepare", 2),
        (source_root / "artifact_transaction.py", "accept_native_result", "transaction.accept_attempt", 7),
        (source_root / "artifact_transaction.py", "apply_owner_commit_plan", "transaction.owner_capability_call", 1),
        (source_root / "f64_codec.py", "read_model", "synthetic.gzip_model_reads", 4),
        (source_root / "f64_codec.py", "extract_head", "synthetic.head_projections", 4),
        (source_root / "qualify_transaction_core.py", "qualify", "transaction.qualifier", 1),
        (source_root / "qualify_transaction_core.py", "unavailable_atomic_owner", "transaction.owner_mock", 1),
        (compiler_root / "hepta/hia_agent_assembly.py", "assemble_program", "compiler.assembly", 1),
        (compiler_root / "hepta/hia_program_native.py", "emit_program_machine", "compiler.emit_total", 2),
        (compiler_root / "hepta/hia_program_native.py", "compile_program_machine", "compiler.compile_wrapper", 1),
    ]
    for path, function, label, cap in specs:
        key = (str(path), function)
        need(key not in ENTRY_KEYS and label not in ENTRY_COUNTS, "unique entry-observer key")
        ENTRY_KEYS[key] = label
        ENTRY_COUNTS[label] = 0
        ENTRY_CAPS[label] = cap
    def observe(frame, event, _argument):
        if event != "call":
            return
        label = ENTRY_KEYS.get((frame.f_code.co_filename, frame.f_code.co_name))
        if label is not None:
            ENTRY_COUNTS[label] += 1
            if ENTRY_COUNTS[label] > ENTRY_CAPS[label]:
                raise RuntimeError("reviewed function-entry cap exceeded: " + label)
    sys.setprofile(observe)
    return observe

def prepare_fixtures(p):
    from functional_cases import all_cases
    from exact_reference import head_reference, patch_reference
    cases, artifact_fixture = all_cases()
    need(len(cases) == 27 and len({c.name for c in cases}) == 27, "27 unique frozen cases")
    need([c.name for c in cases] == p["case_names"], "same reviewed case order")
    need(sum(c.kind == "head" for c in cases) == 13 and sum(c.kind == "patch" for c in cases) == 14,
         "13 head /14 patch")
    need(sum(c.status == 0 for c in cases) == 6, "six semantic /21 refusal cases")
    (OUT / "fixtures").mkdir(mode=0o700)
    frozen = []
    for ordinal, case in enumerate(cases):
        need(case.kind in ("head", "patch") and 0 < case.output_bytes <= EXPORT_BOUND, "bounded typed case")
        labels = ("wire", "trusted_header") if case.kind == "head" else ("snapshot", "request", "trusted_header")
        need(len(case.inputs) == len(labels), "typed input arity")
        item = {"ordinal": ordinal, "name": case.name, "kind": case.kind,
                "expected_return": case.status, "reference": case.reference,
                "output_bytes": case.output_bytes, "purpose": case.purpose, "inputs": []}
        for label, raw in zip(labels, case.inputs):
            need(type(raw) is bytes and 0 < len(raw) <= EXPORT_BOUND, "bounded immutable fixture")
            item["inputs"].append(dict(label=label, **save_bytes("fixtures/%02d.%s" % (ordinal, label), raw)))
        if case.reference == "exact_head":
            need(case.kind == "head" and case.status == 0, "head reference only valid head")
            result = head_reference(case.inputs[0])
        elif case.reference == "exact_patch":
            need(case.kind == "patch" and case.status == 0, "patch reference only valid patch")
            result = patch_reference(case.inputs[0], case.inputs[1])
        else:
            need(case.reference is None and case.status != 0, "refusal has no numeric reference")
            result = None
        if result is not None:
            need(len(result) == case.output_bytes, "full expected output length")
            item["expected_output"] = save_bytes("fixtures/%02d.expected_output" % ordinal, result)
        frozen.append(item)
    source_pin = save_bytes("fixtures/SYNTHETIC_R3_ORIGINAL.json.gz", artifact_fixture["source_gzip"])
    target_pin = save_bytes("fixtures/SYNTHETIC_Q147_FROZEN.json.gz", artifact_fixture["target_gzip"])
    need(ENTRY_COUNTS["reference.head"] == 4 and ENTRY_COUNTS["reference.patch"] == 2, "six references")
    need(ENTRY_COUNTS["reference.f64_mul"] == 864 and ENTRY_COUNTS["reference.f64_add"] == 882,
         "exact 1746 IEEE reference operations")
    receipt = save("FIXTURE_MANIFEST.json", {
        "schema": "hepta.F64-Q147.functional-fixtures.v1", "cases": frozen,
        "synthetic_R3_gzip": source_pin, "synthetic_candidate_gzip": target_pin,
        "actual_checkpoint_read": False, "source_function_entries": dict(ENTRY_COUNTS)})
    log({"phase": "fixed_fixtures_and_references_complete_before_build", "manifest": receipt,
         "entries": dict(ENTRY_COUNTS), "counters": dict(COUNTERS)})
    return frozen, artifact_fixture, receipt

def budget_checks():
    from functional_cases import budget_cases
    from exact_f64_budget import check_Q_step
    rows = []
    for name, before, after, numerator, denominator, expected, error_type in budget_cases():
        try:
            result = check_Q_step(before, after, numerator, denominator)
        except ValueError as error:
            need(error_type is ValueError, "only explicit nonfinite budget refusal")
            rows.append({"case": name, "expected_error": True, "error": str(error), "passed": True})
        else:
            need(error_type is None and result["within_budget"] is expected, "exact budget decision")
            rows.append({"case": name, "result": result, "passed": True})
    need(len(rows) == 4 and ENTRY_COUNTS["budget.exact_Q_step"] == 4, "four exact budget cases")
    return save("EXACT_BUDGET_CASE_RESULTS.json", rows)

class FloatEnvironment:
    def __init__(self):
        COUNTERS["process_global_handle_acquisitions"] += 1
        self.handle = ctypes.CDLL(None)
        self.get_function, self.set_function = self.handle.fegetenv, self.handle.fesetenv
        for function in (self.get_function, self.set_function):
            function.argtypes = [ctypes.c_void_p]
            function.restype = ctypes.c_int

    def get(self):
        need(COUNTERS["fegetenv_call_intents"] < 81, "81 fegetenv entry cap")
        raw = (ctypes.c_ubyte * 32)()
        COUNTERS["fegetenv_call_intents"] += 1
        result = self.get_function(ctypes.addressof(raw))
        COUNTERS["fegetenv_calls_returned"] += 1
        need(result == 0, "fegetenv success")
        value = bytes(raw)
        return value, struct.unpack_from("<I", value, 28)[0]

    def restore(self, value):
        need(len(value) == 32 and COUNTERS["fesetenv_call_intents"] < 27, "27 fesetenv entry cap")
        raw = (ctypes.c_ubyte * 32).from_buffer_copy(value)
        COUNTERS["fesetenv_call_intents"] += 1
        result = self.set_function(ctypes.addressof(raw))
        COUNTERS["fesetenv_calls_returned"] += 1
        need(result == 0, "fesetenv success")

def run_case(function, environment, case):
    inputs = [pin_read(OUT, row, EXPORT_BOUND) for row in case["inputs"]]
    guarded = [Guarded(raw) for raw in inputs]
    output = Guarded(b"\xa5" * case["output_bytes"])
    ranges = [(g.pointer - 32, g.pointer + g.size + 32) for g in guarded + [output]]
    need(all(a1 <= b0 or b1 <= a0 for i, (a0, a1) in enumerate(ranges)
             for b0, b1 in ranges[i + 1:]), "separate live native allocations")
    need(COUNTERS["target_call_intents"] < 27, "27 target cap")
    log({"phase": "before_target_call", "ordinal": case["ordinal"], "name": case["name"],
         "kind": case["kind"], "inputs": case["inputs"], "expected_return": case["expected_return"],
         "next_target_intent_number": COUNTERS["target_call_intents"] + 1,
         "dispatch_scope": "intent only; absent return means possibly called, never automatically repeated",
         "counters": dict(COUNTERS), "entries": dict(ENTRY_COUNTS)})
    argv = []
    for item in guarded:
        argv.extend((item.pointer, item.size))
    argv.extend((output.pointer, output.size))
    start = time.monotonic()
    before_raw, before_mxcsr = environment.get()
    COUNTERS["target_call_intents"] += 1
    COUNTERS[case["kind"] + "_target_calls"] += 1
    COUNTERS["valid_target_calls" if case["expected_return"] == 0 else "refusal_target_calls"] += 1
    status = int(function(*argv))
    COUNTERS["target_calls_returned"] += 1
    after_raw, after_mxcsr = environment.get()
    environment.restore(before_raw)
    restored_raw, restored_mxcsr = environment.get()
    raw = output.data()
    unchanged = all(g.all() == g.before for g in guarded)
    canaries = output.canaries() and all(g.canaries() for g in guarded)
    report = {
        "ordinal": case["ordinal"], "name": case["name"], "kind": case["kind"],
        "status": status, "expected_return": case["expected_return"],
        "readonly_inputs_unchanged": unchanged, "canaries_unchanged": canaries,
        "mxcsr_before": before_mxcsr, "mxcsr_after": after_mxcsr, "mxcsr_restored": restored_mxcsr,
        "mxcsr_unchanged_and_restored": before_mxcsr == after_mxcsr == restored_mxcsr,
        "fenv_before_hex": before_raw.hex(), "fenv_after_hex": after_raw.hex(),
        "fenv_restored_hex": restored_raw.hex(),
        "fenv_claim_scope": "MXCSR equality; raw full fenv retained without claiming whole-fenv equality",
        "wall_seconds": time.monotonic() - start,
        "output": save_bytes("native_outputs/%02d.bin" % case["ordinal"], raw),
        "input_readback_sha256": [sha(g.data()) for g in guarded],
    }
    if case["expected_return"] == 0:
        expected = pin_read(OUT, case["expected_output"], EXPORT_BOUND)
        report["complete_output_equal"] = raw == expected
        semantic = report["complete_output_equal"]
    else:
        report["complete_output_unchanged"] = output.all() == output.before
        semantic = report["complete_output_unchanged"]
    report["passed"] = bool(status == case["expected_return"] and semantic and unchanged
                            and canaries and report["mxcsr_unchanged_and_restored"])
    log({"phase": "after_target_call", "result": report, "counters": dict(COUNTERS)})
    actual = None
    if case["kind"] == "patch" and case["expected_return"] == 0:
        actual = {"status": status, "output": raw, "readonly_inputs_unchanged": unchanged,
                  "snapshot_sha256": sha(inputs[0]), "request_sha256": sha(inputs[1]),
                  "trusted_header_sha256": sha(inputs[2])}
    return report, actual

def main(p, protocol_raw):
    before_imports = host_check(p)
    sys.path.insert(0, p["source_root"])
    import f64_layout
    from artifact_transaction import LoadedKernelIdentity
    from qualify_transaction_core import qualify as qualify_core
    need(f64_layout.HEAD_BYTES == 1568 and f64_layout.WEIGHT_CAP == 0x5f30000000000000, "F64 typed extent")
    sys.path.insert(0, p["compiler_root"])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    imported_prework = check_closure(p)
    observer = install_entry_observer(p)
    need(observer is sys.getprofile(), "entry observer installed without replacing source functions")
    need(ENTRY_CAPS == p["source_entry_caps"], "frozen per-function entry caps")
    cases, artifact_fixture, fixture_pin = prepare_fixtures(p)
    budget_pin = budget_checks()
    source = stable_read(Path(p["source_root"]) / "q147_f64_bridge.hepta", 65536)
    need(sha(source) == p["generated_source_sha256"] and
         source.startswith(b"hia-asm.v1 hepta.hia.program.fp64_words_research.v1 "),
         "exact independent F64 generated source")
    need(b"f32.bits.widen.rne" not in source, "no F32 path in new native source")
    log({"phase": "before_one_assembly", "entries": dict(ENTRY_COUNTS)})
    program = assemble_program(source)
    COUNTERS["top_level_emit_calls"] += 1
    exports = ((HEAD_EXPORT, EXPORT_BOUND), (PATCH_EXPORT, EXPORT_BOUND))
    machine = emit_program_machine(program, foreign_buffer_exports=exports)
    need(tuple(sorted(machine.exports)) == tuple(sorted((HEAD_EXPORT, PATCH_EXPORT))), "two explicit new exports")
    need(machine.implementation_sha256 == p["compiler_implementation_sha256"], "unchanged compiler implementation")
    emission_pin = save("EMISSION_RECEIPT.json", {
        "exports": list(machine.exports), "implementation_sha256": machine.implementation_sha256,
        "generated_source_sha256": sha(source), "source_function_entries": dict(ENTRY_COUNTS)})
    library = OUT / "q147_f64_bridge.so"
    commands = []
    try:
        log({"phase": "before_unique_compile_wrapper", "entries": dict(ENTRY_COUNTS)})
        build = compile_program_machine(
            machine, program=program, output=library, linker=p["host_files"]["linker"]["path"],
            timeout_seconds=20, command_log=commands, parent_death_guard=True)
        build_pin = save("BUILD_RECEIPT.json", build)
    finally:
        save("COMMAND_LOG.json", commands)
    need(ENTRY_COUNTS["compiler.assembly"] == 1 and ENTRY_COUNTS["compiler.emit_total"] == 2
         and ENTRY_COUNTS["compiler.compile_wrapper"] == 1, "actual one assembly/two emits/one wrapper")
    need(build["implementation_sha256"] == p["compiler_implementation_sha256"], "build compiler identity")
    need(len(commands) == 2 and commands[0]["argv"][-1] == "--version"
         and "-shared" in commands[1]["argv"], "one linker identity and one actual link")
    need(all(x["returncode"] == 0 and x["status"] == "completed" for x in commands), "linker final records")
    need(set(build["exports"]) == {HEAD_EXPORT, PATCH_EXPORT} and len(build["exports"]) == 2, "two ELF exports")
    need(set(build["binary_inventory"]["unresolved_imports"]) <= {"abort", "memset", "memcpy"},
         "only frozen byte primitives; memcpy implements validated full-head copy")
    check_closure(p)
    elf = stable_read(library, 2 << 20)
    kernel_sha = sha(elf)
    profile = {
        "schema": "hepta.weight.hia-f64-Q147-patch-profile.research.v1",
        "abi": "hepta.weight.hia-f64-Q147-patch.v1",
        "head_export": HEAD_EXPORT, "patch_export": PATCH_EXPORT,
        "kernel_sha256": kernel_sha, "source_sha256": sha(source),
        "compiler_implementation_sha256": p["compiler_implementation_sha256"],
        "execution_protocol_sha256": sha(protocol_raw),
        "parameter_semantics": "literal F64 words; 48 mul +49 sequential RN64 add",
        "owner_MCP_route_installed": False, "production_eligible": False,
    }
    profile_pin = save("F64_RESEARCH_PROFILE.json", profile)
    identity = LoadedKernelIdentity(kernel_sha, profile_pin["sha256"], "hepta.weight.hia-f64-Q147-patch.v1")
    log({"phase": "before_unique_ELF_load", "kernel_sha256": kernel_sha, "counters": dict(COUNTERS)})
    COUNTERS["target_ELF_load_intents"] += 1
    handle = ctypes.CDLL(str(library), mode=os.RTLD_NOW | os.RTLD_LOCAL)
    COUNTERS["target_ELF_loads_returned"] += 1
    functions = {}
    for kind, export, buffers in (("head", HEAD_EXPORT, 3), ("patch", PATCH_EXPORT, 4)):
        function = getattr(handle, export)
        function.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * buffers
        function.restype = ctypes.c_uint32
        functions[kind] = function
    environment = FloatEnvironment()
    (OUT / "native_outputs").mkdir(mode=0o700)
    reports, receipts = [], {}
    try:
        for case in cases:
            report, receipt = run_case(functions[case["kind"]], environment, case)
            reports.append(report)
            need(report["passed"], "frozen native mismatch; no retry: " + case["name"])
            if receipt is not None:
                receipts[case["name"]] = receipt
    finally:
        calls_pin = save("CALL_RESULTS.json", reports)
    need(COUNTERS["target_call_intents"] == COUNTERS["target_calls_returned"] == 27, "all 27 return records")
    need(COUNTERS["head_target_calls"] == 13 and COUNTERS["patch_target_calls"] == 14, "typed call totals")
    need(COUNTERS["valid_target_calls"] == 6 and COUNTERS["refusal_target_calls"] == 21, "six plus21")
    need(COUNTERS["fegetenv_call_intents"] == COUNTERS["fegetenv_calls_returned"] == 81, "81 fenv reads")
    need(COUNTERS["fesetenv_call_intents"] == COUNTERS["fesetenv_calls_returned"] == 27, "27 fenv restores")
    log({"phase": "before_reusing_two_native_patch_receipts_in_transaction_core",
         "additional_native_calls_permitted": 0, "entries": dict(ENTRY_COUNTS)})
    core = qualify_core(artifact_fixture, receipts["p01_literal_F64_forward_patch"],
                        receipts["p02_exact_inverse_words_new_generation"], identity)
    core_pin = save("TRANSACTION_CORE_RESULTS.json", core)
    need(core["passed"] is True and core["functional_checks"] == 8, "eight core checks")
    need(ENTRY_COUNTS == ENTRY_CAPS, "every declared function-entry count and no extra entries")
    need(sha(stable_read(library, 2 << 20)) == kernel_sha, "executed ELF unchanged")
    final_imports = host_check(p)
    imports_pin = save("IMPORT_AND_SOURCE_CHECKS.json", {
        "before": before_imports, "prework": imported_prework, "after": final_imports})
    return {
        "schema": "hepta.hia.F64-Q147.functional-result.v1", "passed": True,
        "execution_key": p["execution_key"], "protocol_sha256": sha(protocol_raw),
        "kernel_sha256": kernel_sha, "kernel_bytes": len(elf), "profile": profile_pin,
        "fixture_manifest": fixture_pin, "exact_budget_cases": budget_pin,
        "emission": emission_pin, "build": build_pin, "calls": calls_pin,
        "transaction_core": core_pin, "source_checks": imports_pin,
        "head_cases": 13, "patch_cases": 14, "semantic_cases": 6, "refusal_cases": 21,
        "full_output_and_readonly_and_canary_equality": True,
        "native_FP_operation_count_scope": "1746 source-defined primitive operations across six valid rows, not a hardware trace",
        "source_defined_native_FP_operations_for_passed_cases": 1746,
        "source_defined_native_memcpy_calls_for_passed_cases": 2,
        "exact_original_gzip_inverse_scope": "two fixed synthetic transport artifacts, not actual positive checkpoint migration",
        "actual_13452_H_provenance_qualified_by_this_gate": False, "actual_native_action_identity_qualified": False,
        "original_66_DP_values_transferred": False, "new_F64_owner_MCP_installed": False,
        "actual_atomic_publication_qualified": False, "crash_recovery_qualified": False,
        "production_admission": False, "NDU_quality_admission": False,
        "verification_scope": "finite independent F64 primitive and transaction-core tests; no actual model quality comparison",
    }

if __name__ == "__main__":
    need(len(sys.argv) == 4, "protocol path SHA and unique worker output")
    protocol_path, protocol_sha256, output_path = sys.argv[1:]
    OUT = Path(output_path)
    OUT.mkdir(mode=0o700, exist_ok=False)
    code = 1
    try:
        protocol_raw = stable_read(protocol_path, 131072)
        need(sha(protocol_raw) == protocol_sha256, "reviewed protocol SHA")
        PROTOCOL = parse(protocol_raw)
        save("WORKER_CLAIM.json", {"execution_key": PROTOCOL["execution_key"],
                                 "protocol_sha256": protocol_sha256, "pid": os.getpid(),
                                 "ppid": os.getppid(), "argv": sys.argv, "start_monotonic": START})
        result = main(PROTOCOL, protocol_raw)
        code = 0
    except BaseException as error:
        result = {"schema": "hepta.hia.F64-Q147.functional-result.v1", "passed": False,
                  "error": repr(error), "traceback": traceback.format_exc(),
                  "protocol_sha256": protocol_sha256,
                  "production_admission": False, "NDU_quality_admission": False}
    finally:
        sys.setprofile(None)
    if PROTOCOL is not None:
        try:
            result["final_host_and_source_closure_check"] = host_check(PROTOCOL)
        except BaseException as error:
            result["passed"] = False
            result["final_source_closure_error"] = repr(error)
            code = 1
    own, children = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    result.update(counters=dict(COUNTERS), source_function_entries=dict(ENTRY_COUNTS),
                  source_function_entry_caps=dict(ENTRY_CAPS),
                  python_count_scope="function entries, including the explicitly expected nonfinite-budget exception",
                  wall_seconds=time.monotonic() - START,
                  own_CPU_seconds=own.ru_utime + own.ru_stime,
                  completed_child_CPU_seconds=children.ru_utime + children.ru_stime,
                  own_maxrss_KiB=own.ru_maxrss, completed_child_maxrss_KiB=children.ru_maxrss,
                  memory_scope="separate rusage maxima; no cgroup aggregate peak",
                  completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  automatic_retry=False, affinity=sorted(os.sched_getaffinity(0)),
                  nice=os.getpriority(os.PRIO_PROCESS, 0),
                  rlimit_cpu=resource.getrlimit(resource.RLIMIT_CPU),
                  rlimit_as=resource.getrlimit(resource.RLIMIT_AS),
                  rlimit_fsize=resource.getrlimit(resource.RLIMIT_FSIZE))
    save("RESULT.json", result)
    print(json.dumps(result, sort_keys=True), flush=True)
    raise SystemExit(code)
