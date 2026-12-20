"""Frozen 24-case native gate for the common-terminal interval contract.

This driver tests exact contract compilation, not a model, Actor, NDU, training
or a useful c selection.  Fixture/reference work and all target calls are
bounded and happen only after the separately reviewed launch request.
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
from fractions import Fraction

START = time.monotonic()
ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from io_support import (
    Guarded, canonical, need, parse, pin_read, sha, stable_read, write_new,
)

COUNTERS = {
    "fixture_constructor_calls": 0,
    "fixture_projection_row_encodings": 0,
    "fixture_wire_encoder_calls": 0,
    "positive_reference_evaluations": 0,
    "assembly_calls": 0,
    "emission_calls": 0,
    "compile_wrapper_calls": 0,
    "target_ELF_load_intents": 0,
    "target_ELF_loads_returned": 0,
    "process_global_handle_acquisitions": 0,
    "target_call_intents": 0,
    "target_calls_returned": 0,
    "valid_target_calls": 0,
    "invalid_target_calls": 0,
    "fegetenv_call_intents": 0,
    "fegetenv_calls_returned": 0,
    "fesetenv_call_intents": 0,
    "fesetenv_calls_returned": 0,
    "symbolic_source_generations": 0,
    "old_59_KKT_calls": 0,
    "old_684_source_builds": 0,
    "model_calls": 0,
    "real_checkpoint_reads": 0,
    "Actor_calls": 0,
    "DP_calls": 0,
    "optimizer_calls": 0,
    "weight_edits": 0,
}
OUT = None
PROTOCOL = None


def save(name, value):
    raw = canonical(value) + b"\n"
    write_new(OUT / name, raw)
    return {"path": name, "bytes": len(raw), "sha256": sha(raw)}


def save_bytes(name, raw):
    write_new(OUT / name, raw)
    return {"path": name, "bytes": len(raw), "sha256": sha(raw)}


def log(value):
    with (OUT / "ATTEMPTS.jsonl").open("ab") as handle:
        handle.write(canonical(value) + b"\n")
        handle.flush()
        os.fsync(handle.fileno())


def check_closure(p):
    for pin in p["driver_files"]:
        pin_read(ROOT, pin)
    for pin in p["source_files"]:
        pin_read(ROOT / "source", pin)
    for pin in p["compiler_files"]:
        pin_read(ROOT / "compiler", pin)
    allowed_compiler = {
        str(ROOT / "compiler" / x["path"]): x for x in p["compiler_files"]
    }
    allowed_source = {
        str(ROOT / "source" / x["path"]): x for x in p["source_files"]
    }
    imported = []
    for name, module in sorted(sys.modules.items()):
        selected = (
            name == "hepta" or name.startswith("hepta.")
            or name.startswith("common_")
        )
        if not selected:
            continue
        filename = Path(module.__file__).resolve()
        allowed = allowed_compiler if name == "hepta" or name.startswith("hepta.") else allowed_source
        need(str(filename) in allowed, "closed import " + name)
        pin = allowed[str(filename)]
        raw = stable_read(filename, pin["bytes"])
        need((len(raw), sha(raw)) == (pin["bytes"], pin["sha256"]), "loaded source " + name)
        imported.append({"module": name, "path": str(filename), "sha256": sha(raw)})
    return imported


def host_check(p):
    need(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86_64")
    need(sys.byteorder == "little" and ctypes.sizeof(ctypes.c_void_p) == 8, "little-endian LP64")
    need(ctypes.sizeof(ctypes.c_long) == ctypes.sizeof(ctypes.c_size_t) == 8, "LP64 word sizes")
    need(sys.flags.isolated == sys.flags.no_site == 1, "isolated no-site interpreter")
    need(os.sched_getaffinity(0) == {p["cpu"]}, "one frozen CPU")
    need(resource.getrlimit(resource.RLIMIT_CPU) == (30, 30), "per-process CPU30")
    need(resource.getrlimit(resource.RLIMIT_AS) == (1 << 30, 1 << 30), "per-process AS1GiB")
    need(resource.getrlimit(resource.RLIMIT_FSIZE) == (8 << 20, 8 << 20), "per-file FSIZE8MiB")
    need(resource.getrlimit(resource.RLIMIT_CORE) == (0, 0), "no core files")
    need(not any(name.startswith("HEPTA_HIA_") for name in os.environ), "no compiler override")
    need(str(Path(sys.executable).resolve()) == p["host_files"]["python"]["path"], "frozen interpreter")
    need(str(ROOT) == p["preparation_root"], "frozen source root")
    need(str(OUT) == str(Path(p["execution_root"]) / "worker"), "frozen worker output root")
    need(p["execution_key"] == "wsp601614-hia-terminal-common-interval-20261220-v1", "one execution key")
    need(len(p["compiler_files"]) == 52 and len(p["source_files"]) == 15, "closed file counts")
    for name, pin in p["host_files"].items():
        raw = stable_read(pin["path"], 32 << 20)
        need((len(raw), sha(raw)) == (pin["bytes"], pin["sha256"]), "host " + name)
    return check_closure(p)


def rank_word(rank):
    need(0 <= rank < F32_VALUE_COUNT, "finite F32 rank")
    return 0x80000000 | (F32_MAX_MAG_WORD - rank) if rank < F32_MAX_MAG_WORD else rank - F32_MAX_MAG_WORD


def source_fields(source):
    if source is None:
        return [NO_SOURCE, NO_SOURCE, NO_SOURCE, 0], [0, 0]
    state_id = source["state_id"]
    return [
        source["row"], source["target"], source["competitor"], source["kind"],
    ], [state_id & NO_SOURCE, state_id >> 64]


def signed_bytes(value):
    if value is None:
        value = 0
    need(abs(value).bit_length() <= 2176, "reference fits exact native representation")
    return abs(value).to_bytes(MAG_BYTES, "little") + struct.pack("<Q", int(value < 0))


def expected_output(reference, expected_header, row_count, nonnegative):
    """Build complete expected output; only the native search-step counter is normalized."""
    h = [0] * 96
    h[O_MAGIC] = SUCCESS_MAGIC
    h[O_VERSION] = 1
    h[O_STATES] = row_count
    h[O_COMPARISONS] = reference["comparisons"]
    h[O_INDEPENDENT_FAILURES] = reference["independent_failures"]
    h[O_INVALID_TARGETS] = reference["invalid_targets"]
    h[O_REAL_FEASIBLE] = int(reference["real_contract_feasible"])
    h[O_INTERVAL_EMPTY] = int(reference["interval_empty"])
    h[O_L_PRESENT] = int(reference["lower"] is not None)
    h[O_L_OPEN] = int(reference["lower_open"])
    h[O_U_PRESENT] = int(reference["upper"] is not None)
    h[O_U_OPEN] = int(reference["upper_open"])
    lower, lower_id = source_fields(reference["lower_source"])
    upper, upper_id = source_fields(reference["upper_source"])
    first, first_id = source_fields(reference["first_failure"])
    h[O_L_ROW:O_L_KIND + 1] = lower
    h[O_U_ROW:O_U_KIND + 1] = upper
    h[O_FIRST_FAILURE_ROW:O_FIRST_FAILURE_KIND + 1] = first
    h[O_L_ID_LO:O_L_ID_HI + 1] = lower_id
    h[O_U_ID_LO:O_U_ID_HI + 1] = upper_id
    h[O_FIRST_FAILURE_ID_LO:O_FIRST_FAILURE_ID_HI + 1] = first_id
    f32 = reference["f32_interval"]
    h[O_F32_INTERVAL_STATUS] = 2 if f32["nonempty"] else 1
    if f32["nonempty"]:
        h[O_F32_MIN_WORD] = rank_word(f32["lower_rank"])
        h[O_F32_MAX_WORD] = rank_word(f32["upper_exclusive_rank"] - 1)
    h[O_F32_LOWER_RANK] = f32["lower_rank"]
    h[O_F32_UPPER_EXCLUSIVE_RANK] = f32["upper_exclusive_rank"]
    h[O_EXACT_DYADIC] = 1
    h[O_FLAGS] = int(nonnegative)
    h[64:96] = struct.unpack("<32Q", expected_header)
    output = bytearray(OUTPUT_BYTES)
    struct.pack_into("<96Q", output, 0, *h)
    output[slot(L_SLOT):slot(L_SLOT) + SIGNED_BYTES] = signed_bytes(reference["lower"])
    output[slot(U_SLOT):slot(U_SLOT) + SIGNED_BYTES] = signed_bytes(reference["upper"])
    need(len(reference["failure_map"]) == row_count, "complete failure-map oracle")
    for i, bitmap in enumerate(reference["failure_map"]):
        struct.pack_into("<Q", output, FAILMAP_AT + 8 * i, bitmap)
    return bytes(output)


def check_manual(spec, reference):
    checks = []
    for name, expected in spec["manual"].items():
        if name in ("L", "U"):
            actual = reference["lower" if name == "L" else "upper"]
            if expected is None:
                ok = actual is None
            else:
                exact = Fraction(expected)
                ok = actual is not None and actual * exact.denominator == exact.numerator * (1 << 1074)
        elif name in ("Lopen", "Uopen"):
            actual = reference["lower_open" if name == "Lopen" else "upper_open"]
            ok = actual == expected
        elif name == "real_feasible":
            ok = reference["real_contract_feasible"] == expected
        elif name == "f32_nonempty":
            ok = reference["f32_interval"]["nonempty"] == expected
        elif name in ("f32_min_word", "f32_max_word"):
            f32 = reference["f32_interval"]
            rank = f32["lower_rank"] if name == "f32_min_word" else f32["upper_exclusive_rank"] - 1
            ok = f32["nonempty"] and rank_word(rank) == expected
        elif name == "Lkind":
            source = reference["lower_source"]
            ok = source is not None and source["kind"] == expected
        elif name == "native_return":
            ok = spec["expected_return"] == expected
        else:
            need(name in ("independent_failures", "invalid_targets", "failure_map", "comparisons"), "known manual fact")
            ok = reference[name] == expected
        checks.append({"fact": name, "passed": bool(ok)})
        need(ok, "independent hand fact " + spec["name"] + ":" + name)
    return checks


def prepare_fixtures(p, protocol_raw):
    """One constructor; 24 wires; 19 exact reference evaluations, all before HIA assembly."""
    from common_cases import fixture_specs
    from common_codec import pack_rows, projection_sha256, pack_wire, verify_frozen_wire
    from common_reference import compile_reference

    COUNTERS["fixture_constructor_calls"] += 1
    specs = fixture_specs()
    need(len(specs) == 24 and len({x["name"] for x in specs}) == 24, "fixed unique case count")
    need(sum(x["expected_return"] == 0 for x in specs) == 19, "19 semantic cases")
    total_rows = sum(len(x["rows"]) for x in specs)
    need(total_rows == 26 and total_rows <= 32, "fixed rows within proposed cap")
    need(all(len(x["rows"]) <= 2 for x in specs), "two-row per-case cap")
    save("FIXTURE_SPECS.json", specs)
    fixture_dir = OUT / "fixtures"
    fixture_dir.mkdir(mode=0o700)
    owner_schema = sha(canonical({
        "scope": "synthetic exact-contract functional cases only",
        "source_commit": p["source_commit"],
        "source_manifest_sha256": p["source_manifest_sha256"],
        "protocol_sha256": sha(protocol_raw),
    }))
    checkpoint = sha(b"NO_REAL_CHECKPOINT:SYNTHETIC_COMMON_INTERVAL:" + sha(protocol_raw).encode())
    frozen = []
    comparisons = 0
    for ordinal, spec in enumerate(specs):
        # The projection helper serialization and the wire encoder serialization
        # are both explicit; only the latter is counted as one completed wire.
        COUNTERS["fixture_projection_row_encodings"] += 1
        body = pack_rows(spec["rows"])
        bindings = {
            "contract_sha256": sha(canonical({
                "protocol_sha256": sha(protocol_raw), "ordinal": ordinal,
                "name": spec["name"], "mutation": spec["mutation"],
                "expected_return": spec["expected_return"],
            })),
            **projection_sha256(body),
            "owner_schema_sha256": owner_schema,
            "checkpoint_sha256": checkpoint,
        }
        COUNTERS["fixture_wire_encoder_calls"] += 1
        wire, expected, _ = pack_wire(spec["rows"], bindings, spec["nonnegative"])
        need(wire[HEADER_BYTES:] == body, "two serialized row bodies identical")
        verify_frozen_wire(wire, expected, sha(wire))
        mutation = spec["mutation"]
        if mutation == "set-row0-rank-word-to-zero-and-refreeze":
            body = bytearray(body)
            struct.pack_into("<Q", body, 5 * 8, 0)
            body = bytes(body)
            header = bytearray(wire[:HEADER_BYTES])
            projection = projection_sha256(body)
            header[96:128] = bytes.fromhex(projection["scores_sha256"])
            header[128:160] = bytes.fromhex(projection["actions_sha256"])
            header[224:256] = bytes.fromhex(sha(body))
            expected = bytes(header)
            wire = expected + body
        elif mutation == "toggle-expected-contract-commitment-bit":
            different = bytearray(expected)
            different[64] ^= 1
            expected = bytes(different)
        elif mutation == "set-header-state-count-2289-and-refreeze":
            header = bytearray(wire[:HEADER_BYTES])
            need(not body, "budget refusal has no row bytes to read")
            struct.pack_into("<Q", header, 16, 2289)
            expected = bytes(header)
            wire = expected
        else:
            need(mutation is None, "no adaptive fixture mutations")
        # One deliberately inconsistent expected header is frozen separately.
        # Its full wire/body/projection checks still use the wire's own header.
        verify_frozen_wire(wire, wire[:HEADER_BYTES], sha(wire))
        if mutation != "toggle-expected-contract-commitment-bit":
            need(wire[:HEADER_BYTES] == expected, "ordinary expected header equality")
        else:
            witness = bytearray(wire[:HEADER_BYTES])
            witness[64] ^= 1
            need(expected == bytes(witness), "only the reviewed negative binding bit")
        item = {
            "ordinal": ordinal, "name": spec["name"],
            "rows": len(spec["rows"]), "nonnegative": spec["nonnegative"],
            "expected_return": spec["expected_return"], "mutation": mutation,
            "wire": save_bytes("fixtures/%02d.wire" % ordinal, wire),
            "expected_header": save_bytes("fixtures/%02d.expected" % ordinal, expected),
            "synthetic_checkpoint_commitment": checkpoint,
        }
        if spec["expected_return"] == 0:
            need(mutation is None, "valid oracle cases are never mutated")
            COUNTERS["positive_reference_evaluations"] += 1
            reference = compile_reference(spec["rows"], spec["nonnegative"])
            comparisons += reference["comparisons"]
            need(comparisons <= 160, "aggregate reference comparison cap")
            item["manual_checks"] = check_manual(spec, reference)
            item["reference"] = save("fixtures/%02d.reference.json" % ordinal, reference)
            normalized = expected_output(reference, expected, len(spec["rows"]), spec["nonnegative"])
            item["normalized_expected_output"] = save_bytes("fixtures/%02d.expected-output" % ordinal, normalized)
        else:
            need(spec["manual"] == {"output_unchanged": True}, "five structural refusals")
        frozen.append(item)
    need(COUNTERS["fixture_wire_encoder_calls"] == 24, "24 wire encodings only")
    need(COUNTERS["positive_reference_evaluations"] == 19, "19 references only")
    manifest = {
        "schema": "hepta-common-functional-fixtures-v1",
        "fixture_count": 24, "valid_cases": 19, "invalid_cases": 5,
        "total_physical_rows": total_rows, "valid_reference_comparisons": comparisons,
        "fixture_constructor_calls": 1, "top_level_wire_encoder_calls": 24,
        "extra_projection_row_encodings": 24,
        "checkpoint_commitments_are_synthetic": True,
        "source_manifest_sha256": p["source_manifest_sha256"],
        "cases": frozen,
    }
    pin = save("FROZEN_FIXTURE_MANIFEST.json", manifest)
    log({"phase": "all_fixtures_frozen_before_assembly", "manifest": pin, **COUNTERS})
    return frozen, pin


class FloatEnvironment:
    """Observe the pinned glibc x86_64 fenv_t; no custom native probe is built."""
    def __init__(self):
        COUNTERS["process_global_handle_acquisitions"] += 1
        self.handle = ctypes.CDLL(None)
        self.get_function = self.handle.fegetenv
        self.set_function = self.handle.fesetenv
        self.get_function.argtypes = [ctypes.c_void_p]
        self.set_function.argtypes = [ctypes.c_void_p]
        self.get_function.restype = ctypes.c_int
        self.set_function.restype = ctypes.c_int

    def get(self):
        need(COUNTERS["fegetenv_call_intents"] < 72, "three fenv reads per case")
        value = (ctypes.c_ubyte * 32)()
        COUNTERS["fegetenv_call_intents"] += 1
        status = self.get_function(ctypes.addressof(value))
        COUNTERS["fegetenv_calls_returned"] += 1
        need(status == 0, "fegetenv returned success")
        raw = bytes(value)
        return raw, struct.unpack_from("<I", raw, 28)[0]

    def restore(self, raw):
        need(len(raw) == 32 and COUNTERS["fesetenv_call_intents"] < 24, "one exact fenv restore per case")
        value = (ctypes.c_ubyte * 32).from_buffer_copy(raw)
        COUNTERS["fesetenv_call_intents"] += 1
        status = self.set_function(ctypes.addressof(value))
        COUNTERS["fesetenv_calls_returned"] += 1
        need(status == 0, "fesetenv returned success")


def run_case(function, environment, case):
    from common_codec import decode_result, verify_frozen_wire

    wire = pin_read(OUT, case["wire"], EXPORT_BOUND)
    expected = pin_read(OUT, case["expected_header"], HEADER_BYTES)
    verify_frozen_wire(wire, wire[:HEADER_BYTES], case["wire"]["sha256"])
    if case["mutation"] != "toggle-expected-contract-commitment-bit":
        need(expected == wire[:HEADER_BYTES], "bound ordinary native invocation")
    else:
        changed = bytearray(wire[:HEADER_BYTES])
        changed[64] ^= 1
        need(expected == bytes(changed), "reviewed binding-refusal invocation only")
    g = Guarded(wire)
    binding = Guarded(expected)
    output = Guarded(b"\xa5" * OUTPUT_BYTES)
    need(COUNTERS["target_call_intents"] < 24, "24 target-call cap")
    log({"phase": "before_target_call", "ordinal": case["ordinal"], "name": case["name"],
         "wire_sha256": case["wire"]["sha256"], "expected_header_sha256": case["expected_header"]["sha256"],
         "expected_return": case["expected_return"],
         "next_target_intent_number": COUNTERS["target_call_intents"] + 1,
         "dispatch_scope": "intent only; without a return record the target may or may not have been entered",
         **COUNTERS})
    began = time.monotonic()
    before_raw, before_mxcsr = environment.get()
    COUNTERS["target_call_intents"] += 1
    COUNTERS["valid_target_calls" if case["expected_return"] == 0 else "invalid_target_calls"] += 1
    status = int(function(g.pointer, len(wire), binding.pointer, len(expected), output.pointer, OUTPUT_BYTES))
    COUNTERS["target_calls_returned"] += 1
    after_raw, after_mxcsr = environment.get()
    environment.restore(before_raw)
    restored_raw, restored_mxcsr = environment.get()
    elapsed = time.monotonic() - began
    log({"phase": "target_return_and_fenv_recorded", "ordinal": case["ordinal"],
         "name": case["name"], "return_word": status,
         "mxcsr_before": before_mxcsr, "mxcsr_after": after_mxcsr,
         "mxcsr_restored": restored_mxcsr, **COUNTERS})
    raw = output.data()
    result = {
        "ordinal": case["ordinal"], "name": case["name"], "return_word": status,
        "expected_return": case["expected_return"],
        "input_and_expected_unchanged": g.all() == g.before and binding.all() == binding.before,
        "canaries_unchanged": g.canaries() and binding.canaries() and output.canaries(),
        "mxcsr_before": before_mxcsr, "mxcsr_after": after_mxcsr,
        "mxcsr_restored": restored_mxcsr,
        "mxcsr_unchanged_and_restored": before_mxcsr == after_mxcsr == restored_mxcsr,
        "fenv_before_hex": before_raw.hex(), "fenv_after_hex": after_raw.hex(),
        "fenv_restored_hex": restored_raw.hex(),
        "wall_seconds": elapsed,
        "output": save_bytes("native_outputs/%02d.bin" % case["ordinal"], raw),
    }
    if case["expected_return"] == 0 and status == 0:
        decoded = decode_result(raw, expected, status)
        h = decoded["header_words"]
        target = pin_read(OUT, case["normalized_expected_output"], OUTPUT_BYTES)
        normalized = bytearray(raw)
        struct.pack_into("<Q", normalized, O_F32_SEARCH_STEPS * 8, 0)
        steps = h[O_F32_SEARCH_STEPS]
        step_cap = 32 * (h[O_L_PRESENT] + h[O_U_PRESENT])
        result.update(
            complete_normalized_output_equal=bytes(normalized) == target,
            native_search_steps=steps, source_defined_step_cap=step_cap,
            search_counter_bounded=0 <= steps <= step_cap,
            real_contract_feasible=decoded["real_contract_feasible"],
            f32_interval_status=decoded["f32_interval_status"],
            F32_report_is_interval_only=True,
        )
        semantic_pass = result["complete_normalized_output_equal"] and result["search_counter_bounded"]
    elif case["expected_return"] != 0:
        result["complete_output_unchanged"] = output.all() == output.before
        semantic_pass = result["complete_output_unchanged"]
    else:
        semantic_pass = False
    result["passed"] = bool(
        status == case["expected_return"] and semantic_pass
        and result["input_and_expected_unchanged"] and result["canaries_unchanged"]
        and result["mxcsr_unchanged_and_restored"]
    )
    log({"phase": "after_target_call", **result, "counters": dict(COUNTERS)})
    return result


def main(p, protocol_raw):
    before_imports = host_check(p)
    sys.path.insert(0, str(ROOT / "source"))
    import common_layout
    globals().update({
        name: value for name, value in vars(common_layout).items()
        if name.isupper() or name == "slot"
    })
    need(EXPORT == p["native_export"] and OUTPUT_BYTES == 21312, "exact new ABI")
    cases, fixture_pin = prepare_fixtures(p, protocol_raw)
    sys.path.insert(0, str(ROOT / "compiler"))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    imported_before_assembly = check_closure(p)
    source = stable_read(ROOT / "source/terminal_common_interval.hepta", 262144)
    need(sha(source) == p["generated_source_sha256"], "existing generated source")
    need(source.startswith(b"hia-asm.v1 hepta.hia.program.v9 "), "integer v9 source")
    need(b"f64.bits.add.rne" not in source and b"f64.bits.mul.rne" not in source
         and b"f32.bits.widen.rne" not in source, "no floating arithmetic opcode")
    log({"phase": "before_assembly", **COUNTERS})
    COUNTERS["assembly_calls"] += 1
    program = assemble_program(source)
    COUNTERS["emission_calls"] += 1
    machine = emit_program_machine(program, foreign_buffer_exports=((EXPORT, EXPORT_BOUND),))
    emission_pin = save("EMISSION_RECEIPT.json", {
        "exports": list(machine.exports),
        "implementation_sha256": machine.implementation_sha256,
        "generated_source_sha256": sha(source),
    })
    need(machine.exports == (EXPORT,), "one new borrowed-buffer export")
    need(machine.implementation_sha256 == p["compiler_implementation_sha256"], "retained compiler implementation")
    library = OUT / "terminal_common_interval.so"
    commands = []
    try:
        COUNTERS["compile_wrapper_calls"] += 1
        build = compile_program_machine(
            machine, program=program, output=library,
            linker=p["host_files"]["linker"]["path"], timeout_seconds=20,
            command_log=commands, parent_death_guard=True,
        )
        build_pin = save("BUILD_RECEIPT.json", build)
    finally:
        save("COMMAND_LOG.json", commands)
    need(build["implementation_sha256"] == p["compiler_implementation_sha256"], "build implementation")
    need(len(commands) == 2 and commands[0]["argv"][-1] == "--version"
         and "-shared" in commands[1]["argv"], "one version query and one actual link")
    need(all(x["returncode"] == 0 and x["status"] == "completed" for x in commands), "complete link terminal")
    need(build["exports"] == [EXPORT], "one ELF export")
    need(set(build["binary_inventory"]["unresolved_imports"]) <= {"abort", "memset"}, "integer-buffer kernel imports")
    check_closure(p)
    kernel = stable_read(library, 2 << 20)
    kernel_sha = sha(kernel)
    log({"phase": "before_target_ELF_load", "kernel_sha256": kernel_sha, **COUNTERS})
    COUNTERS["target_ELF_load_intents"] += 1
    handle = ctypes.CDLL(str(library), mode=os.RTLD_NOW | os.RTLD_LOCAL)
    COUNTERS["target_ELF_loads_returned"] += 1
    function = getattr(handle, EXPORT)
    function.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
    function.restype = ctypes.c_uint64
    environment = FloatEnvironment()
    (OUT / "native_outputs").mkdir(mode=0o700)
    reports = []
    try:
        for case in cases:
            report = run_case(function, environment, case)
            reports.append(report)
            need(report["passed"], "frozen functional mismatch; no retry: " + case["name"])
    finally:
        call_pin = save("CALL_RESULTS.json", reports)
    need(COUNTERS["target_call_intents"] == COUNTERS["target_calls_returned"] == 24, "all 24 target calls")
    need(COUNTERS["valid_target_calls"] == 19 and COUNTERS["invalid_target_calls"] == 5, "19 plus five")
    need(COUNTERS["fegetenv_call_intents"] == COUNTERS["fegetenv_calls_returned"] == 72, "72 diagnostic reads")
    need(COUNTERS["fesetenv_call_intents"] == COUNTERS["fesetenv_calls_returned"] == 24, "24 diagnostic restores")
    need(sha(stable_read(library, 2 << 20)) == kernel_sha, "unchanged executed ELF")
    after_imports = host_check(p)
    imports_pin = save("IMPORT_AND_SOURCE_CHECKS.json", {
        "before": before_imports, "before_assembly": imported_before_assembly, "after": after_imports,
    })
    return {
        "schema": "hepta.hia.common-terminal-interval.functional-result.v1",
        "passed": True, "execution_key": p["execution_key"],
        "protocol_sha256": sha(protocol_raw), "fixture_manifest": fixture_pin,
        "emission": emission_pin, "build": build_pin, "calls": call_pin,
        "imports_and_source_checks": imports_pin, "kernel_sha256": kernel_sha,
        "kernel_bytes": len(kernel), "generated_source_sha256": sha(source),
        "valid_semantic_cases": 19, "invalid_input_cases": 5,
        "verification_scope": "24 fixed synthetic exact-contract cases, not all inputs or backend refinement",
        "full_output_equality_except_bounded_search_counter": True,
        "f32_representability_does_not_certify_FP_score_replay": True,
        "actual_STOP_with_both_terminals_legal_rows_in_original_2288_set": 0,
        "actual_STOP_defect_fixed": False,
        "NDU_quality_admission": False, "production_admission": False,
        "new_parameter_created": False, **COUNTERS,
    }


if __name__ == "__main__":
    need(len(sys.argv) == 4, "protocol path, protocol SHA, unique worker output")
    protocol_path, protocol_sha256, output_path = sys.argv[1:]
    OUT = Path(output_path)
    OUT.mkdir(mode=0o700, exist_ok=False)
    code = 1
    try:
        protocol_raw = stable_read(protocol_path, 131072)
        need(sha(protocol_raw) == protocol_sha256, "frozen protocol bytes")
        PROTOCOL = parse(protocol_raw)
        save("WORKER_CLAIM.json", {
            "protocol_sha256": protocol_sha256, "execution_key": PROTOCOL["execution_key"],
            "pid": os.getpid(), "ppid": os.getppid(),
            "argv": sys.argv, "start_monotonic": START,
        })
        result = main(PROTOCOL, protocol_raw)
        code = 0
    except BaseException as error:
        result = {
            "schema": "hepta.hia.common-terminal-interval.functional-result.v1",
            "passed": False, "error": repr(error), "traceback": traceback.format_exc(),
            "protocol_sha256": protocol_sha256,
            "NDU_quality_admission": False, "production_admission": False,
            **COUNTERS,
        }
    # Preserve identity failures as failures; never replace the original result
    # or rerun a partially completed fixture cohort.
    if PROTOCOL is not None:
        try:
            result["final_host_and_source_closure_check"] = host_check(PROTOCOL)
        except BaseException as error:
            result["passed"] = False
            result["final_source_closure_error"] = repr(error)
            code = 1
    own = resource.getrusage(resource.RUSAGE_SELF)
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    result.update(
        wall_seconds=time.monotonic() - START,
        completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        own_CPU_seconds=own.ru_utime + own.ru_stime,
        completed_child_CPU_seconds=children.ru_utime + children.ru_stime,
        own_maxrss_KiB=own.ru_maxrss,
        completed_child_maxrss_KiB=children.ru_maxrss,
        memory_measurement_scope="separate per-process rusage maxima, not a cgroup aggregate peak",
        affinity=sorted(os.sched_getaffinity(0)),
        rlimit_cpu=resource.getrlimit(resource.RLIMIT_CPU),
        rlimit_as=resource.getrlimit(resource.RLIMIT_AS),
        rlimit_fsize=resource.getrlimit(resource.RLIMIT_FSIZE),
        isolated=sys.flags.isolated, no_site=sys.flags.no_site,
        target_FFI_scope="24 contract entry calls; glibc fenv diagnostics counted separately",
        automatic_retry=False,
    )
    save("RESULT.json", result)
    print(json.dumps(result, sort_keys=True), flush=True)
    raise SystemExit(code)
