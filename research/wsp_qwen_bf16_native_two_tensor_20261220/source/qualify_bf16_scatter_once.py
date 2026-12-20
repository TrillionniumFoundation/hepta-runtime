"""Single artificial qualification for a new HIA BF16 ABI, never a model run.
Disabled until complete source/compiler/runtime pins and separate release.
No fallback, tuning or retry. The owner supplies its own worker process group
and parent-death guards; no cgroup isolation is claimed.
"""
from pathlib import Path
import argparse, ctypes, hashlib, json, os, platform, resource, signal, sys, time, traceback

EXPORT = "hia_bf16_scatter_undo_v1"
COUNTS = {key:0 for key in (
    "assembly_entries", "emission_entries", "compile_wrapper_entries",
    "ELF_load_intents", "ELF_loads_returned", "native_call_intents", "native_calls_returned",
    "reference_evaluate_entries", "fixture_bundle_entries", "fenv_reads_started", "fenv_reads_returned",
    "runtime_handle_acquisitions", "parent_guard_calls",
    "actual_Qwen_tensor_reads", "actual_checkpoint_edits", "model_forwards", "Actor_calls",
    "DP_calls", "optimizer_calls", "production_publications")}

def need(ok, reason):
    if not ok: raise ValueError(reason)

def sha(raw): return hashlib.sha256(raw).hexdigest()

def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode()

def save(path, raw):
    need(len(raw) <= 8 << 20, "bounded evidence member")
    with path.open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())

def jsave(path, obj): save(path, canonical(obj))

def log(out, obj):
    with (out / "ATTEMPTS.jsonl").open("ab") as stream:
        stream.write(canonical(obj)); stream.flush(); os.fsync(stream.fileno())

def pin(path, spec):
    path = Path(path); st = path.lstat()
    need(path.is_file() and not path.is_symlink() and st.st_nlink == 1, "regular unique input")
    need(st.st_size == spec["bytes"] and st.st_size <= 32 << 20, "exact input extent")
    raw = path.read_bytes()
    need((len(raw), sha(raw)) == (spec["bytes"], spec["sha256"]), "exact input bytes")
    need(path.stat().st_ino == st.st_ino and path.stat().st_mtime_ns == st.st_mtime_ns,
         "stable input identity")
    return raw

def check_inputs(p):
    for row in p["source_files"]: pin(Path(p["source_root"]) / row["path"], row)
    for row in p["compiler_files"]: pin(Path(p["compiler_root"]) / row["path"], row)
    for row in p["host_files"].values(): pin(row["path"], row)
    need(len(p["compiler_files"]) == 52, "retained complete compiler closure")

def observer(p):
    need(sys.getprofile() is None, "no inherited Python observer")
    source = Path(p["source_root"]); compiler = Path(p["compiler_root"]) / "hepta"
    targets = {
        (str(compiler / "hia_agent_assembly.py"), "assemble_program"): ("assembly_entries", 1),
        (str(compiler / "hia_program_native.py"), "emit_program_machine"): ("emission_entries", 2),
        (str(compiler / "hia_program_native.py"), "compile_program_machine"): ("compile_wrapper_entries", 1),
        (str(source / "bf16_reference.py"), "evaluate"): ("reference_evaluate_entries", 17),
        (str(source / "bf16_reference.py"), "cases"): ("fixture_bundle_entries", 1),
    }
    def watch(frame, event, arg):
        if event != "call": return
        item = targets.get((frame.f_code.co_filename, frame.f_code.co_name))
        if item is not None:
            key, cap = item; COUNTS[key] += 1
            need(COUNTS[key] <= cap, "frozen call budget " + key)
    sys.setprofile(watch)

class Guarded:
    def __init__(self, raw):
        self.n = len(raw); self.array = (ctypes.c_ubyte * (len(raw)+64))()
        self.array[:32] = bytes([0x69])*32
        self.array[32:32+len(raw)] = raw
        self.array[32+len(raw):] = bytes([0x96])*32
        self.pointer = ctypes.cast(ctypes.byref(self.array, 32), ctypes.c_void_p)
    def bytes(self): return bytes(self.array[32:32+self.n])
    def valid(self):
        return bytes(self.array[:32]) == bytes([0x69])*32 and bytes(self.array[32+self.n:]) == bytes([0x96])*32

def owned_setup(p, parent):
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "isolated no-site no-pycache")
    need(os.getppid() == parent, "owned parent before guard")
    COUNTS["runtime_handle_acquisitions"] += 1
    libc = ctypes.CDLL(p["host_files"]["libc"]["path"], use_errno=True)
    COUNTS["parent_guard_calls"] += 1
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0, "parent-death guard")
    need(os.getppid() == parent, "same parent after guard")
    need(platform.system() == "Linux" and platform.machine() == "x86_64"
        and sys.byteorder == "little" and ctypes.sizeof(ctypes.c_void_p) == 8,
        "frozen Linux x86_64 LP64 ABI")
    need(str(Path(sys.executable).resolve()) == p["host_files"]["python"]["path"], "frozen interpreter")
    need(os.sched_getaffinity(0) == {p["cpu"]}, "single pinned CPU")
    for kind, expected in (("CPU", (60, 61)), ("AS", (512 << 20, 512 << 20)),
                           ("FSIZE", (8 << 20, 8 << 20)), ("CORE", (0, 0))):
        need(resource.getrlimit(getattr(resource, "RLIMIT_"+kind)) == expected, "outer resource limit " + kind)
    need(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "no compiler override")
    def timeout(signum, frame): raise TimeoutError("fixed BF16 worker wall90")
    signal.signal(signal.SIGALRM, timeout); signal.alarm(90)

def core(p, out):
    sys.path.insert(0, p["compiler_root"]); sys.path.insert(0, p["source_root"])
    observer(p)
    import bf16_reference
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    source = pin(Path(p["source_root"]) / "bf16_sparse_scatter_undo.hepta", p["generated_source"])
    need(source.startswith(b"hia-asm.v1 hepta.hia.program.v9 "), "integer-only v9 program")
    need(b"f32.bits." not in source and b"f64.bits." not in source, "literal integer byte edits")
    log(out, {"phase": "assembly_intent", "counts": dict(COUNTS)})
    program = assemble_program(source)
    machine = emit_program_machine(program, foreign_buffer_exports=((EXPORT, 1 << 20),))
    need(machine.implementation_sha256 == p["compiler_implementation_sha256"], "retained compiler identity")
    need(set(machine.exports) == {EXPORT}, "one new ABI export")
    commands = []; library = out / "bf16_sparse_scatter_undo.so"
    try:
        build = compile_program_machine(machine, program=program, output=library,
            linker=p["host_files"]["linker"]["path"], timeout_seconds=20,
            command_log=commands, parent_death_guard=True)
        jsave(out / "BUILD_RESULT.json", build)
    finally:
        jsave(out / "COMMAND_LOG.json", commands)
    need(COUNTS["assembly_entries"] == 1 and COUNTS["emission_entries"] == 2
        and COUNTS["compile_wrapper_entries"] == 1, "exact assembly/emission/build counts")
    need(len(commands) == 2 and all(row["returncode"] == 0 and row["status"] == "completed" for row in commands),
        "one linker version and one shared link with terminal receipts")
    need(set(build["binary_inventory"]["unresolved_imports"]) <= {"abort", "memset", "memcpy"},
        "byte-runtime imports only")
    check_inputs(p)
    elf = library.read_bytes()
    log(out, {"phase": "ELF_load_intent", "bytes": len(elf), "sha256": sha(elf)})
    COUNTS["ELF_load_intents"] += 1
    loaded = ctypes.CDLL(str(library), mode=os.RTLD_NOW | os.RTLD_LOCAL)
    COUNTS["ELF_loads_returned"] += 1
    function = getattr(loaded, EXPORT)
    function.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
    # The existing borrowed-byte wrapper returns u64: ABI status in high32,
    # Core u32 status in low32. Truncating this to u32 could hide ABI refusal.
    function.restype = ctypes.c_uint64
    COUNTS["runtime_handle_acquisitions"] += 1
    libm = ctypes.CDLL(p["host_files"]["libm"]["path"], mode=os.RTLD_NOW | os.RTLD_LOCAL)
    get_env = libm.fegetenv
    get_env.argtypes = [ctypes.c_void_p]; get_env.restype = ctypes.c_int
    def environment():
        value = (ctypes.c_ubyte * p["fenv_bytes"])()
        COUNTS["fenv_reads_started"] += 1
        need(get_env(ctypes.byref(value)) == 0, "fenv read")
        COUNTS["fenv_reads_returned"] += 1
        return bytes(value)
    fixtures = bf16_reference.cases()
    need(len(fixtures) == 17, "unique fixed 17-case bundle")
    receipts = []
    for ordinal, case in enumerate(fixtures):
        name = f"{ordinal:02d}_{case['name']}"
        expected_status, expected_output = bf16_reference.evaluate(case["packet"], case["output"])
        need(expected_status == case["expected_status"], "frozen reference refusal class")
        save(out / (name+".packet.bin"), case["packet"])
        save(out / (name+".expected.bin"), expected_output)
        input_buffer, output_buffer = Guarded(case["packet"]), Guarded(case["output"])
        log(out, {"phase": "native_intent", "case": name, "expected_status": expected_status,
            "input_sha256": sha(case["packet"]), "counts": dict(COUNTS)})
        COUNTS["native_call_intents"] += 1
        before = environment()
        packed_status = function(input_buffer.pointer, input_buffer.n, output_buffer.pointer, output_buffer.n)
        COUNTS["native_calls_returned"] += 1
        after = environment()
        actual = output_buffer.bytes(); save(out / (name+".actual.bin"), actual)
        abi_status, status = packed_status >> 32, packed_status & 0xffffffff
        row = {"case": name, "ABI_status": abi_status, "packed_status": packed_status,
            "status": status, "expected_status": expected_status,
            "input_unchanged": input_buffer.bytes() == case["packet"],
            "input_guard_intact": input_buffer.valid(), "output_guard_intact": output_buffer.valid(),
            "output_exact": actual == expected_output, "fenv_unchanged": before == after,
            "rejection_output_unchanged": None if status == 0 else actual == case["output"],
            "output_sha256": sha(actual), "counts": dict(COUNTS)}
        row["passed"] = (abi_status == 0 and status == expected_status and row["input_unchanged"]
            and row["input_guard_intact"] and row["output_guard_intact"]
            and row["output_exact"] and row["fenv_unchanged"]
            and row["rejection_output_unchanged"] is not False)
        receipts.append(row); jsave(out / (name+".RESULT.json"), row)
        log(out, {"phase": "native_return", "case": name, "passed": row["passed"], "counts": dict(COUNTS)})
        need(row["passed"], "first failed native fixture stops execution")
    need(COUNTS["reference_evaluate_entries"] == COUNTS["native_calls_returned"] == 17
        and COUNTS["fixture_bundle_entries"] == 1 and COUNTS["fenv_reads_returned"] == 34,
        "complete exact qualification counts")
    check_inputs(p)
    approved_modules = {str(Path(p["compiler_root"]) / row["path"]) for row in p["compiler_files"]}
    approved_modules |= {str(Path(p["source_root"]) / row["path"]) for row in p["source_files"]}
    for name, module in sys.modules.items():
        need(name.split(".")[0] not in {"numpy", "scipy", "torch", "jax", "tensorflow"}, "no model framework")
        if name == "hepta" or name.startswith("hepta.") or name == "bf16_reference":
            need(str(Path(module.__file__).resolve()) in approved_modules, "closed imported source")
    return {"cases": receipts, "kernel_bytes": len(elf), "kernel_sha256": sha(elf),
        "ABI": "hepta.weight.bf16.literal-scatter-undo.v1", "export": EXPORT,
        "source_sha256": sha(source), "compiler_implementation_sha256": p["compiler_implementation_sha256"],
        "actual_Qwen_qualified": False, "owner_route_installed": False,
        "full_model_atomic_transaction_qualified": False, "quality_admission": False,
        "production_eligible": False}

def main(protocol, expected, release, parent):
    raw = Path(protocol).read_bytes(); need(sha(raw) == expected, "protocol SHA")
    p = json.loads(raw); r = json.loads(Path(release).read_bytes())
    need(p["status"] == "FROZEN_REQUIRES_SEPARATE_RELEASE"
        and r["approved"] is True and r["protocol_sha256"] == expected
        and r["event_key"] == p["event_key"], "separate explicit release required")
    need(p["event_key"] == "wsp4e1f-bf16-scatter-undo-artificial-20261220-r1", "fixed event identity")
    need(str(Path(__file__).resolve().parent) == p["source_root"], "fixed source root")
    check_inputs(p)
    out = Path(p["output_root"]); out.mkdir(mode=0o700, exist_ok=False)
    wall, cpu = time.monotonic(), time.process_time()
    result = {"schema": "hepta.bf16.scatter-undo.artificial-qualification.v1",
        "event_key": p["event_key"], "protocol_sha256": expected, "status": "INCOMPLETE",
        "automatic_retry": False, "actual_model_work": False}
    jsave(out / "RUN_STARTED.json", {"event_key": p["event_key"], "protocol_sha256": expected,
        "source_file_sha256": sha(Path(__file__).read_bytes()), "counts": dict(COUNTS)})
    try:
        owned_setup(p, parent); result["functional"] = core(p, out)
        result["status"] = "COMPLETE_ARTIFICIAL_ABI_ONLY"
    except BaseException as error:
        result["status"] = "FAILED_PRESERVED_NO_RETRY"
        result["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    finally:
        sys.setprofile(None); signal.alarm(0); ru = resource.getrusage(resource.RUSAGE_SELF)
        result.update(counts=dict(COUNTS), worker_wall_before_receipt=time.monotonic()-wall,
            worker_CPU_before_receipt=time.process_time()-cpu, max_RSS_bytes=ru.ru_maxrss*1024)
        jsave(out / "RESULT.json", result)
    print(json.dumps({"status": result["status"], "counts": COUNTS}), flush=True)
    return 0 if result["status"] == "COMPLETE_ARTIFICIAL_ABI_ONLY" else 2

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    for name in ["protocol", "expected", "release"]: ap.add_argument("--"+name, required=True)
    ap.add_argument("--parent", type=int, required=True)
    a = ap.parse_args()
    sys.exit(main(a.protocol, a.expected, a.release, a.parent))
