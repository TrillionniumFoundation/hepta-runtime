"""Finite Core-VM/native qualification of the prepared checkpoint-window helper."""
from __future__ import annotations
import time
START = time.monotonic()
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import struct
import sys

BUILD_SHA = "360067c14a692e7ca412f1a15396e0578dbd986213908db26a210f60167862c8"
REQUEST = int.from_bytes(b"HCWPA002", "little")
RESPONSE = int.from_bytes(b"HCWPR002", "little")
NONE = (1 << 64) - 1
INVALID = (1 << 32) - 1
SHORT = INVALID - 1

def reference(plan, window, capacity):
    original, output = bytes(window), bytes([0xa5]) * capacity
    if capacity < 64:
        return SHORT, original, output
    if len(plan) < 64:
        return INVALID, original, output
    magic, size, start, extent, count, stride, zero1, zero2 = struct.unpack_from("<8Q", plan)
    if (magic != REQUEST or stride != 32 or zero1 or zero2 or not 0 < size <= 1 << 31
            or extent != len(window) or extent > 1 << 20 or start > size
            or extent > size - start or not 1 <= count <= 1024 or len(plan) != 64 + 32 * count):
        return INVALID, original, output
    records = list(struct.iter_unpack("<4Q", plan[64:]))
    if any(width != 8 or at > size or width > size-at
           or before >= 1 << (width*8) or after >= 1 << (width*8)
           for at, width, before, after in records):
        return INVALID, original, output
    if any(left[0]+left[1] > right[0] for left, right in zip(records, records[1:])):
        return INVALID, original, output
    for ordinal, (at, width, before, _after) in enumerate(records):
        lo, hi = max(start, at), min(start+extent, at+width)
        if lo < hi and original[lo-start:hi-start] != before.to_bytes(width, "little")[lo-at:hi-at]:
            receipt = struct.pack("<8Q", RESPONSE, 3, 0, ordinal, start, extent, count, 0)
            return 64, original, receipt + output[64:]
    changed = bytearray(original)
    for at, width, _before, after in records:
        lo, hi = max(start, at), min(start+extent, at+width)
        if lo < hi:
            changed[lo-start:hi-start] = after.to_bytes(width, "little")[lo-at:hi-at]
    number = sum(a != b for a, b in zip(original, changed))
    receipt = struct.pack("<8Q", RESPONSE, 0, number, NONE, start, extent, count, 0)
    return 64, bytes(changed), receipt + output[64:]

def frame(size, start, extent, records):
    return struct.pack("<8Q", REQUEST, size, start, extent, len(records), 32, 0, 0) + b"".join(
        struct.pack("<4Q", *row) for row in records)

def frozen_cases():
    cases = []
    def add(name, plan, window, capacity=80):
        cases.append((name, plan, bytes(window), capacity))
    add("f64-exact-noop", frame(8, 0, 8, [(0, 8, 0, 0)]), bytes(8))
    add("negative-zero-to-subnormal", frame(8, 0, 8, [(0, 8, 1 << 63, 1)]),
        (1 << 63).to_bytes(8, "little"))
    add("whole-u64-bit-payload", frame(8, 0, 8, [(0, 8, NONE, 0)]),
        NONE.to_bytes(8, "little"))
    add("upper-32-only-change", frame(8, 0, 8, [(0, 8, 0, 1 << 56)]), bytes(8))
    # Original native HCSN words are offset6 modulo8, not file-aligned u64s.
    source = bytearray(1526)
    add("hcsn-real-unaligned-readout-span", frame(1526, 806, 720,
        [(806 + 8*i, 8, 0, 0x3ff0000000000000) for i in range(90)]), source[806:])
    for split in range(1, 8):
        raw = bytearray([0x3c] * 64)
        at = 32-split
        before, after = bytes(range(1, 9)), bytes(range(17, 25))
        raw[at:at+8] = before
        records = [(at, 8, int.from_bytes(before, "little"), int.from_bytes(after, "little"))]
        for start in (0, 32):
            add(f"width-8-split-{split}-window-{start}", frame(64, start, 32, records), raw[start:start+32])
    records = [(i*8, 8, 0, 0x3ff0000000000000) for i in range(1024)]
    maximum = frame(8192, 0, 8192, records)
    add("1024-exact-elements", maximum, bytes(8192))
    for ordinal in (0, 511, 1023):
        for mismatch in (1, 1 << 56):
            wrong = list(records)
            wrong[ordinal] = (ordinal*8, 8, mismatch, 0x3ff0000000000000)
            add(f"mismatch-{ordinal}-bits-{mismatch}", frame(8192, 0, 8192, wrong), bytes(8192))
    for name, offset, value in (("reserved", 48, 1), ("count-overflow", 32, 1025),
            ("stride", 40, 24), ("window-wrap", 16, NONE), ("zero-source", 8, 0),
            ("span-overlap", 96, 1), ("width-zero", 72, 0), ("width-two", 72, 2),
            ("width-four", 72, 4), ("width-nine", 72, 9), ("span-outside", 64, NONE),
            ("old-v1-magic", 0, int.from_bytes(b"HCWPA001", "little"))):
        mutated = bytearray(maximum)
        struct.pack_into("<Q", mutated, offset, value)
        add(name, bytes(mutated), bytes(8192))
    add("trailing-request", maximum+b"\0", bytes(8192))
    add("truncated-request", maximum[:-1], bytes(8192))
    add("short-header", maximum[:63], bytes(8192))
    add("short-receipt", maximum, bytes(8192), 63)
    add("empty-window", frame(8, 8, 0, [(0, 8, 0, 1)]), b"")
    return cases

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--builder", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--closure", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--profile-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CPU, (119, 120))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, max(0.001, 175-(time.monotonic()-START)))
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise ValueError("-I -S -B required")
    if any(name.startswith("HEPTA_HIA_") for name in os.environ):
        raise ValueError("unbound selected HIA owner")
    if any(os.environ.get(name) for name in ("PYTHONPATH", "PYTHONHOME", "LD_PRELOAD", "LD_LIBRARY_PATH")):
        raise ValueError("unbound native/Python loader")
    builder_raw = args.builder.read_bytes()
    if hashlib.sha256(builder_raw).hexdigest() != BUILD_SHA:
        raise ValueError("pinned builder support changed")
    helper = {"__name__": "wsp_window_build_support", "__file__": str(args.builder)}
    exec(compile(builder_raw, str(args.builder), "exec"), helper)
    need, read, unique, pin, save = (helper[name] for name in ("need", "read", "unique", "pin", "save"))
    root = args.hepta.resolve(strict=True)
    closure = unique(read(args.closure, helper["CLOSURE_SHA"]))
    before = helper["source_tree"](root, closure)
    profile = unique(read(args.profile, args.profile_sha256))
    need(profile["ready"] is True and list(sys.version_info[:3]) == profile["python_version"],
         "qualified host profile differs")
    for row in profile["binary_pins"].values():
        need(len(read(Path(row["path"]), row["sha256"])) == row["bytes"], "qualified host changed")
    source_dir = args.candidate.resolve(strict=True)
    manifest = unique(read(source_dir / "manifest.json", args.manifest_sha256))
    need(manifest["schema"] == "hepta.weight.hia-window-qualification-image.v2"
         and manifest["entry"] == "f0" and manifest["foreign_extent"] == 1 << 20,
         "candidate ABI differs")
    binding = manifest["binding"]
    need(binding["abi"] == "hepta.weight.hia-window-transform.v2", "window ABI version differs")
    source = read(source_dir / "window.hepta", binding["source_sha256"])
    object_bytes = read(source_dir / "window.o", binding["object_sha256"])
    final = read(Path(manifest["image_path"]), binding["image_sha256"], maximum=8 << 20)
    need(Path(manifest["image_path"]) == source_dir / "window.so", "candidate image escaped its root")
    out = args.output
    need(out.is_absolute() and out.parent.resolve(strict=True) == out.parent
         and not out.exists() and not out.is_symlink()
         and not out.is_relative_to(root) and not out.is_relative_to(source_dir), "fresh qualification root")
    out.mkdir(mode=0o700)
    sys.path.insert(0, str(root))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine, _Owner, _View
    from hepta.hia_native_differential import _pin_native_artifact
    checked = assemble_program(source)
    need(checked.sha256 == binding["core_sha256"], "candidate Core differs")
    need(read(source_dir / "window.core.json") == checked.canonical_bytes, "canonical Core differs")
    fn = next(row for row in checked.as_dict()["functions"] if row["name"] == "f0")
    cases = frozen_cases()
    workload = [{"name": name, "plan_hex": plan.hex(), "window_hex": window.hex(), "receipt_bytes": capacity}
                for name, plan, window, capacity in cases]
    save(out, "WORKLOAD.json", workload)
    vm_rows = []
    for name, plan, window, capacity in cases:
        owners = [_Owner(i, bytearray(raw)) for i, raw in enumerate(
            (plan, window, bytes([0xa5])*capacity))]
        values = [_View(owner, i != 0) for i, owner in enumerate(owners)]
        machine = _Machine(checked, 10_000_000, 8 << 20, None, 32)
        returned = machine.invoke(fn, values)
        expected, expected_window, expected_receipt = reference(plan, window, capacity)
        need(returned == [expected] and bytes(owners[1].data) == expected_window
             and bytes(owners[2].data) == expected_receipt and bytes(owners[0].data) == plan,
             "Core VM differs from independent byte-slice oracle: "+name)
        vm_rows.append({"name": name, "returned": returned[0], "steps": machine.steps,
            "window": pin(expected_window), "receipt": pin(expected_receipt), "matches": True})
    save(out, "VM_RESULTS.json", vm_rows)
    import ctypes
    import _ctypes
    pinned, identity, fd = _pin_native_artifact(source_dir / "window.so", maximum_bytes=8 << 20)
    need(pinned == final, "sealed actual ELF differs from manifest")
    library = ctypes.CDLL("/proc/self/fd/"+str(fd))
    entry = library.f0
    entry.argtypes = [ctypes.c_void_p, ctypes.c_uint64]*3
    entry.restype = ctypes.c_uint64
    save(out, "NATIVE_START.json", {"planned_finite_cases": len(cases), "extra_ABI_cases": 2,
        "original_deadline_seconds": 175, "immutable_image": pin(final),
        "all_input_refinement_proved": False})
    rows = []
    try:
        for name, plan, window, capacity in cases:
            inputs = ctypes.create_string_buffer(plan, max(1, len(plan)))
            state = ctypes.create_string_buffer(window, max(1, len(window)))
            result = ctypes.create_string_buffer(bytes([0xa5])*capacity, max(1, capacity))
            returned = int(entry(inputs, len(plan), state, len(window), result, capacity))
            expected, expected_window, expected_receipt = reference(plan, window, capacity)
            actual_window, actual_receipt = bytes(state.raw[:len(window)]), bytes(result.raw[:capacity])
            need(returned == expected and actual_window == expected_window
                 and actual_receipt == expected_receipt and bytes(inputs.raw[:len(plan)]) == plan,
                 "actual native bytes differ: "+name)
            rows.append({"name": name, "packed_return": returned, "window": pin(actual_window),
                         "receipt": pin(actual_receipt), "matches": True})
        plan = frame(8, 0, 8, [(0, 8, 0, 1)])
        inputs = ctypes.create_string_buffer(plan, len(plan))
        overlap = ctypes.create_string_buffer(bytes([0xa5])*80, 80)
        unchanged = overlap.raw
        refused = int(entry(inputs, len(plan), overlap, 8, overlap, 80))
        need(refused == 4 << 32 and overlap.raw == unchanged, "native alias guard differs")
        rows.append({"name": "ABI-mutbuf-alias", "packed_return": refused, "matches": True})
        output = ctypes.create_string_buffer(bytes([0xa5])*80, 80)
        refused = int(entry(inputs, len(plan), None, 8, output, 80))
        need(refused == 2 << 32 and output.raw == bytes([0xa5])*80, "native null guard differs")
        rows.append({"name": "ABI-nonempty-null", "packed_return": refused, "matches": True})
        save(out, "NATIVE_RESULTS.json", rows)
        need(os.pread(fd, len(final), 0) == final, "sealed loaded image changed")
    finally:
        _ctypes.dlclose(library._handle)
        os.close(fd)
    after = helper["source_tree"](root, closure)
    need(before == after, "original Hepta source changed")
    need(read(source_dir / "window.so", binding["image_sha256"]) == final
         and read(source_dir / "window.o", binding["object_sha256"]) == object_bytes
         and read(source_dir / "window.hepta", binding["source_sha256"]) == source,
         "candidate bytes changed across qualification")
    for row in profile["binary_pins"].values():
        read(Path(row["path"]), row["sha256"])
    result = {"schema": "hepta.weight.hia-window-finite-qualification.v84",
        "status": "FINITE_CORE_VM_AND_NATIVE_MATCH", "binding": binding,
        "Core_VM_cases": len(vm_rows), "native_calls": len(rows),
        "all_cases_match": True, "checkpoint_reads": 0, "checkpoint_edits": 0,
        "SMT_queries": 0, "all_input_refinement_proved": False,
        "wordpair_safe_core_proof_transferred": False, "Rust_cohort_tests_run": False,
        "production_selected": False, "wall_seconds_since_entry": time.monotonic()-START,
        "self_CPU_seconds": resource.getrusage(resource.RUSAGE_SELF).ru_utime +
                            resource.getrusage(resource.RUSAGE_SELF).ru_stime,
        "child_and_wrapper_cost_not_complete": True}
    save(out, "RESULT.json", result)
    save(out, "OUTPUT_MANIFEST.json", {"schema": "hepta.weight.hia-window-qualification-output.v84",
        "files": [{"path": p.name, **pin(read(p))} for p in sorted(out.iterdir())]})
    print(json.dumps(result, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
