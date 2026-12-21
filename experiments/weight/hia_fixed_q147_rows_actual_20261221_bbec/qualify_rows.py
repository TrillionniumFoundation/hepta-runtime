"""Build the retained research HIA row constructor and qualify its exact bytes.

The compiler and constructor sources are immutable inputs. This driver adds
execution evidence; it neither changes a training checkpoint nor a live profile.
"""
import argparse
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import platform
import resource
import signal
import struct
import sys
import time
import traceback


def need(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def save_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


class Pages:
    """Disjoint mmap regions, read-only inputs and complete surrounding bytes."""

    def __init__(self, wire, trusted, initial):
        self.maps, self.addresses, self.lengths, self.original = [], [], [], []
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.libc.mprotect.restype = ctypes.c_int
        for index, raw in enumerate((wire, trusted, initial)):
            extent = ((len(raw) + 64 + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE
            region = mmap.mmap(-1, extent, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            region[:] = b"\xcc" * extent
            region[32:32 + len(raw)] = raw
            address = ctypes.addressof(ctypes.c_ubyte.from_buffer(region))
            self.maps.append(region)
            self.addresses.append(address)
            self.lengths.append(len(raw))
            self.original.append(bytes(region))
            if index < 2:
                need(self.libc.mprotect(address, extent, mmap.PROT_READ) == 0,
                     "read-only input mprotect")
        ranges = [(a, a + len(m)) for a, m in zip(self.addresses, self.maps)]
        need(all(b <= c or d <= a for i, (a, b) in enumerate(ranges)
                 for c, d in ranges[i + 1:]), "disjoint foreign buffers")
        self.args = tuple(v for a, n in zip(self.addresses, self.lengths) for v in (a + 32, n))

    def read(self):
        return tuple(bytes(region) for region in self.maps)

    def close(self):
        for region in self.maps:
            region.close()


class Fenv:
    """glibc x86_64 fenv_t; retain all bytes, qualify MXCSR preservation only."""

    def __init__(self):
        self.lib = ctypes.CDLL(None)
        self.get_fn, self.set_fn = self.lib.fegetenv, self.lib.fesetenv
        for fn in (self.get_fn, self.set_fn):
            fn.argtypes, fn.restype = [ctypes.c_void_p], ctypes.c_int

    def get(self):
        buf = (ctypes.c_ubyte * 32)()
        need(self.get_fn(ctypes.addressof(buf)) == 0, "fegetenv")
        return bytes(buf)

    def set(self, raw):
        buf = (ctypes.c_ubyte * 32).from_buffer_copy(raw)
        need(self.set_fn(ctypes.addressof(buf)) == 0, "fesetenv")


def execute_case(fn, case, expected_status, expected_output, out, ordinal, fenv):
    initial = b"\xa5" * case["out_bytes"]
    memory = Pages(case["wire"], case["trusted"], initial)
    original_env = fenv.get()
    configured = bytearray(original_env)
    # Alternate default RNE and non-default rounding + FTZ/DAZ. Every HIA
    # arithmetic primitive must use its own RNE environment and restore ours.
    requested_mxcsr = 0x1F80 if ordinal % 2 == 0 else 0xFFC0
    struct.pack_into("<I", configured, 28, requested_mxcsr)
    fenv.set(bytes(configured))
    before_env = fenv.get()
    directory = out / ("case_%02d" % ordinal)
    directory.mkdir()
    for index, raw in enumerate(memory.original):
        (directory / ("before_%d.bin" % index)).write_bytes(raw)
    result = {"ordinal": ordinal, "name": case["name"], "intent": True,
              "expected_status": expected_status, "native_returned": False}
    save_json(directory / "CALL.json", result)
    try:
        start_wall, start_cpu = time.perf_counter_ns(), time.process_time_ns()
        actual = fn(*memory.args)
        cpu_ns = time.process_time_ns() - start_cpu
        wall_ns = time.perf_counter_ns() - start_wall
        after_env = fenv.get()
        pages = memory.read()
        output = pages[2][32:32 + case["out_bytes"]]
        expected_page = memory.original[2][:32] + expected_output + memory.original[2][32 + len(expected_output):]
        result.update(native_returned=True, actual_u64=actual,
                      native_cpu_ns=cpu_ns, native_wall_ns=wall_ns,
                      mxcsr_requested=requested_mxcsr,
                      mxcsr_before=struct.unpack_from("<I", before_env, 28)[0],
                      mxcsr_after=struct.unpack_from("<I", after_env, 28)[0],
                      fenv_before=before_env.hex(), fenv_after=after_env.hex(),
                      input_unchanged=pages[:2] == tuple(memory.original[:2]),
                      complete_output_page_equal=pages[2] == expected_page,
                      expected_output_sha256=sha(expected_output), output_sha256=sha(output))
        for index, raw in enumerate(pages):
            (directory / ("after_%d.bin" % index)).write_bytes(raw)
        (directory / "expected_output.bin").write_bytes(expected_output)
        need(actual == expected_status and actual >> 32 == 0, "full u64 ABI return")
        need(result["input_unchanged"] and result["complete_output_page_equal"], "all full page bytes")
        need(result["mxcsr_before"] == result["mxcsr_after"] == requested_mxcsr, "MXCSR preserved")
        for offset, word in case.get("literal_output_words", ()):
            need(struct.unpack_from("<Q", output, offset)[0] == word, "handwritten literal output")
        result["passed"] = True
        return result, output
    finally:
        fenv.set(original_env)
        restored = fenv.get()
        result["mxcsr_restored"] = struct.unpack_from("<I", restored, 28)[0]
        result["restored_to_original"] = restored[28:32] == original_env[28:32]
        save_json(directory / "CALL.json", result)
        memory.close()


def main(args):
    start_wall, start_cpu = time.perf_counter_ns(), time.process_time_ns()
    out = Path(args.output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = Path(args.source).resolve()
    compiler = Path(args.compiler).resolve()
    need(sys.byteorder == "little" and platform.machine() == "x86_64"
         and platform.system() == "Linux", "Linux x86_64 little endian")
    need(ctypes.sizeof(ctypes.c_void_p) == 8 and mmap.PAGESIZE == 4096, "LP64 page ABI")
    need(os.confstr("CS_GNU_LIBC_VERSION") == "glibc 2.41", "reviewed fenv layout")
    need(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "ordinary compiler environment")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (45, 46))
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    signal.alarm(55)
    reuse = json.loads((source / "REUSE_SOURCE_MAP.json").read_text())
    compiler_pins = reuse["compiler"]["compiler_files"]
    for pin in compiler_pins:
        raw = (compiler / pin["path"]).read_bytes()
        need(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"], "immutable compiler source")
    source_pins = json.loads((source / "SOURCE_READY.json").read_text())["files"]
    for pin in source_pins:
        raw = (source / pin["path"]).read_bytes()
        need(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"], "immutable constructor source")
    host = {"python": sys.version, "executable": sys.executable,
            "platform": platform.platform(), "glibc": os.confstr("CS_GNU_LIBC_VERSION"),
            "source_commit": "c9267703b692a9cfdf3ca4a5069b9c8d2a4aa85f",
            "constructor_source_files": source_pins, "compiler_files": compiler_pins,
            "live_profile_modified": False, "training_checkpoint_modified": False}
    save_json(out / "INPUTS.json", host)
    sys.path[:0] = [str(source / "source"), str(compiler)]
    from generate_rows import source_text
    from row_cases import make_cases
    from row_reference import reference
    from exact_rounding import Arithmetic
    from row_layout import TARGET, FOREIGN_BUFFER_CAP
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    generated = source_text().encode()
    (out / "fixed_q147_rows.hepta").write_bytes(generated)
    counts = {"source_text": 1, "assembly": 0, "emission": 0, "compile": 0,
              "fixture_factory": 0, "reference": 0, "native": 0}
    result = {"passed": False, "counts": counts, "source_sha256": sha(generated), "cases": []}
    try:
        build_start = time.perf_counter_ns()
        program = assemble_program(generated)
        counts["assembly"] += 1
        machine = emit_program_machine(program, foreign_buffer_exports=((TARGET, FOREIGN_BUFFER_CAP),))
        counts["emission"] += 1
        need(machine.implementation_sha256 == reuse["compiler"]["compiler_implementation_sha256"],
             "original research compiler implementation")
        need(machine.exports == (TARGET,), "one public buffer export; helpers remain internal")
        commands = []
        library = out / "fixed_q147_rows.so"
        build = compile_program_machine(machine, program=program, output=library,
                                        linker="/usr/bin/ld", timeout_seconds=20,
                                        command_log=commands, parent_death_guard=True)
        counts["compile"] += 1
        counts["emission"] += 1  # compile wrapper's independently checked second emission
        save_json(out / "BUILD.json", build)
        save_json(out / "LINK_COMMANDS.json", commands)
        need(set(build["binary_inventory"]["unresolved_imports"]) <= {"abort", "memset"},
             "no floating helper or external model evaluator")
        result["build_wall_ns"] = time.perf_counter_ns() - build_start
        result["artifact_sha256"] = sha(library.read_bytes())
        result["artifact_bytes"] = library.stat().st_size
        (out / "fixed_q147_rows.o").write_bytes(machine.object_bytes)
        (out / "fixed_q147_rows.core.json").write_bytes(program.canonical_bytes)
        handle = ctypes.CDLL(str(library), mode=os.RTLD_NOW | os.RTLD_LOCAL)
        fn = getattr(handle, TARGET)
        fn.argtypes, fn.restype = [ctypes.c_void_p, ctypes.c_uint64] * 3, ctypes.c_uint64
        cases = make_cases()
        counts["fixture_factory"] += 1
        need(len(cases) == 36, "fixed 36 original source cases")
        arithmetic = Arithmetic(393120, lambda: None)
        fenv = Fenv()
        for ordinal, case in enumerate(cases):
            reference_start = time.perf_counter_ns()
            status, expected = reference(case["wire"], case["trusted"],
                                         b"\xa5" * case["out_bytes"], arithmetic)
            reference_ns = time.perf_counter_ns() - reference_start
            counts["reference"] += 1
            need(status == case["status"], "original literal reference status")
            record, _ = execute_case(fn, case, status, expected, out, ordinal, fenv)
            counts["native"] += 1
            record["reference_wall_ns"] = reference_ns
            result["cases"].append(record)
        result["arithmetic_counts"] = dict(arithmetic.counts)
        need(arithmetic.counts["software_RN64_mul_completed"] == 48384 and
             arithmetic.counts["software_RN64_add_completed"] == 49392, "original operation counts")
        need(counts["reference"] == counts["native"] == 36, "all fixed cases returned")
        result["passed"] = True
    except BaseException as error:
        result["error"] = {"type": type(error).__name__, "message": str(error),
                           "traceback": traceback.format_exc()}
        raise
    finally:
        result["total_cpu_ns"] = time.process_time_ns() - start_cpu
        result["total_wall_ns"] = time.perf_counter_ns() - start_wall
        save_json(out / "RESULT.json", result)
        print(json.dumps({k: v for k, v in result.items() if k != "cases"}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--output", required=True)
    main(parser.parse_args())
