# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze cases, build direct HIA, and verify complete read-only/canary buffers."""
from __future__ import annotations
import argparse
import ctypes
from fractions import Fraction
import hashlib
import json
import mmap
import platform
from pathlib import Path
import random
import struct
import subprocess
import sys
import time
from generate import source_text
from preflight import (MAX_ROWS, MAX_WORDS, MAX_TERM, OUT_BYTES, TARGET,
                       conservative_terms, decode_output, pack_group, reference)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, value):
    raw = value if isinstance(value, bytes) else (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
    if path.read_bytes() != raw:
        raise RuntimeError("output readback mismatch")


def row(state, optimal, terms=None, words=None, legal=3, support=0):
    return {"state_id": state, "optimal_mask": optimal, "legal_mask": legal,
            "representation_words": [0x3FF0000000000000] if words is None else words,
            "regret_lower_terms": [0] * 8 if terms is None else terms,
            "support_flags": support}


def frozen_cases(alias_path):
    cases = []
    def add(name, wire, kind="functional", output_length=OUT_BYTES):
        status, expected = reference(wire, output_length)
        cases.append({"name": name, "kind": kind, "wire": wire, "status": status, "expected": expected})
    valid = pack_group([row(1, 1, [0, 5, 0, 0, 0, 0, 0, 0], support=1),
                        row(2, 2, [7, 0, 0, 0, 0, 0, 0, 0], support=2)], scale=1)
    add("positive_fixed_weight_conflict", valid)
    add("shared_optimum", pack_group([row(1, 3), row(2, 2)]))
    add("unreachable_exact_conflict", pack_group([row(1, 1), row(2, 2)]))
    q = conservative_terms([Fraction(0), Fraction(1, 1 << 60)], Fraction(1), legal_mask=3)
    add("below_quantization_conflict", pack_group([row(1, 1, q), row(2, 2, [q[1], 0, 0, 0, 0, 0, 0, 0])]))
    boundary = [row(i, 1 if i % 2 == 0 else 128,
        [0 if (1 if i % 2 == 0 else 128) & (1 << a) else MAX_TERM for a in range(8)],
        words=[0] * MAX_WORDS, legal=255, support=15) for i in range(MAX_ROWS)]
    add("maximum_admitted_rows_words_terms", pack_group(boundary))
    mutations = [("bad_magic", 0, 0), ("bad_version", 8, 2), ("zero_rows", 16, 0),
        ("too_many_rows", 16, MAX_ROWS + 1), ("too_many_words", 24, MAX_WORDS + 1),
        ("bad_stride", 32, 1), ("zero_scale", 40, 0), ("oversized_scale", 40, (1 << 32) + 1),
        ("reserved_header", 56, 1), ("zero_legal", 64, 0), ("outside_action_mask", 64, 256),
        ("zero_optimum", 72, 0), ("optimum_outside_legal", 72, 4), ("support_overflow", 80, 16),
        ("nonzero_optimal_regret", 104, 1), ("term_overflow", 112, MAX_TERM + 1)]
    for name, offset, word in mutations:
        changed = bytearray(valid)
        struct.pack_into("<Q", changed, offset, word)
        add(name, bytes(changed), "refusal")
    for name, wire in [("short_header", valid[:63]), ("short_body", valid[:-1]), ("long_body", valid + b"\0")]:
        add(name, wire, "refusal")
    add("short_output", valid, "refusal", OUT_BYTES - 1)
    add("different_representation", pack_group([row(1, 1), row(2, 2, words=[1])]), "refusal")
    add("different_legal_mask", pack_group([row(1, 1), row(2, 2, legal=7)]), "refusal")
    for name, offset, word in [("last_row_bad_representation", 64 + 104 + 32, 1),
                              ("last_row_term_overflow", 64 + 104 + 40, MAX_TERM + 1)]:
        changed = bytearray(valid)
        struct.pack_into("<Q", changed, offset, word)
        add(name, bytes(changed), "refusal")
    rng = random.Random(46720261221)
    for index in range(256):
        width, count = rng.randint(1, 8), rng.randint(1, 12)
        words, mask = [rng.getrandbits(64) for _ in range(width)], rng.randint(1, 255)
        actions = [a for a in range(8) if (mask >> a) & 1]
        rows = []
        for state in range(count):
            best = sum(1 << a for a in rng.sample(actions, rng.randint(1, len(actions))))
            terms = [rng.randint(0, 1000000) if (mask >> a) & 1 and not (best >> a) & 1 else 0 for a in range(8)]
            rows.append(row(state, best, terms, words, mask, rng.randint(0, 15)))
        add("random_%03d" % index, pack_group(rows, rng.randint(1, 1 << 32)), "random_functional")
    alias_identity = None
    if alias_path is not None:
        raw = alias_path.read_bytes()
        observed = json.loads(raw)
        alias_identity = {"sha256": digest(raw), "bytes": len(raw), "group_count": len(observed["groups"])}
        for group in observed["groups"]:
            if group["representation_dtype"] != "f64le" or group["representation_words"] != 48:
                raise ValueError("unsupported actual representation")
            words = list(struct.unpack("<48Q", bytes.fromhex(group["representation_hex"])))
            rows = []
            for member in group["members"]:
                masses = [Fraction(p) for laws in member["occupancies"].values() for p in laws.values()]
                if not masses or any(p != 0 for p in masses):
                    raise ValueError("actual negative-control occupancy is not uniformly zero")
                # Actual zero mass makes every finite weighted regret zero.
                rows.append(row(member["state"], member["optimal_mask"], words=words, legal=group["mask_bits"]))
            add("actual_alias_%02d" % group["id"], pack_group(rows), "saved_actual_research_negative_control")
    return cases, alias_identity


def invoke(function, libc, wire, expected):
    mappings, addresses, before = [], [], []
    try:
        for body in (wire, b"\xa5" * len(expected)):
            size = ((len(body) + 64 + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE
            region = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            region[:] = b"\xcc" * size
            region[32:32 + len(body)] = body
            addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(region)))
            mappings.append(region)
            before.append(region[:])
        if not (addresses[0] + len(mappings[0]) <= addresses[1] or addresses[1] + len(mappings[1]) <= addresses[0]):
            raise RuntimeError("overlapping foreign buffers")
        if libc.mprotect(addresses[0], len(mappings[0]), mmap.PROT_READ) != 0:
            raise RuntimeError("failed to make input read-only")
        start = time.monotonic_ns()
        result = int(function(addresses[0] + 32, len(wire), addresses[1] + 32, len(expected)))
        duration = time.monotonic_ns() - start
        target = before[1][:32] + expected + before[1][32 + len(expected):]
        return {"return_u64": result, "ABI_high_word": result >> 32,
                "input_unchanged": mappings[0][:] == before[0], "output_and_canaries_match": mappings[1][:] == target,
                "call_wall_ns": duration, "actual_output_sha256": digest(mappings[1][32:32 + len(expected)])}
    finally:
        for region in reversed(mappings):
            region.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--alias-inputs", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    start_wall, start_cpu = time.monotonic_ns(), time.process_time_ns()
    cases, alias_identity = frozen_cases(args.alias_inputs)
    manifest = []
    for index, case in enumerate(cases):
        save(output / ("%03d.input.bin" % index), case["wire"])
        save(output / ("%03d.expected.bin" % index), case["expected"])
        manifest.append({k: v for k, v in case.items() if k not in ("wire", "expected")} |
                        {"input_sha256": digest(case["wire"]), "input_bytes": len(case["wire"]),
                         "expected_sha256": digest(case["expected"]), "output_bytes": len(case["expected"])})
    save(output / "FROZEN_CASES.json", {"cases": manifest, "actual_alias_input": alias_identity})
    source = source_text().encode()
    if source != Path(__file__).with_name("readout_preflight.hepta").read_bytes():
        raise ValueError("checked-in HIA does not match its generator")
    save(output / "SOURCE.hepta", source)
    own_root = Path(__file__).resolve().parent
    source_pins = {name: digest((own_root / name).read_bytes()) for name in
                   ("preflight.py", "generate.py", "qualify_native.py", "readout_preflight.hepta")}
    builder_path = own_root.parent / "hia_support_edit_reachability_20261221_0b80/source/hia_builder.py"
    source_pins["../hia_support_edit_reachability_20261221_0b80/source/hia_builder.py"] = digest(builder_path.read_bytes())
    save(output / "SOURCE_MANIFEST.json", source_pins)
    sys.path.insert(0, str(args.compiler.resolve(strict=True)))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    program = assemble_program(source)
    image = emit_program_machine(program, foreign_buffer_exports=((TARGET, 1 << 20),))
    save(output / "CORE.json", program.canonical_bytes)
    save(output / "MACHINE.o", image.object_bytes)
    commands = []
    build = compile_program_machine(image, program=program, output=output / "preflight.so", linker="/usr/bin/ld", timeout_seconds=30, command_log=commands)
    save(output / "BUILD.json", build)
    save(output / "LINK_COMMANDS.json", commands)
    if set(build["binary_inventory"]["unresolved_imports"]) - {"abort"}:
        raise RuntimeError("unexpected native import")
    library = ctypes.CDLL(str(output / "preflight.so"))
    function = getattr(library, TARGET)
    function.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
    function.restype = ctypes.c_uint64
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    libc.mprotect.restype = ctypes.c_int
    records = []
    for case in cases:
        actual = invoke(function, libc, case["wire"], case["expected"])
        record = {"name": case["name"], "kind": case["kind"], "expected_status": case["status"], **actual}
        record["passed"] = (actual["return_u64"] == case["status"] and actual["input_unchanged"] and actual["output_and_canaries_match"] and actual["ABI_high_word"] == 0)
        if case["status"] == 0:
            record["result"] = decode_output(case["expected"])
        records.append(record)
        if not record["passed"]:
            save(output / "FAILED_CALLS.json", records)
            raise RuntimeError("native/reference mismatch: " + case["name"])
    save(output / "CALLS.json", records)
    loaded = {}
    compiler_root = args.compiler.resolve()
    for name, module in tuple(sys.modules.items()):
        path = getattr(module, "__file__", None)
        if path and (name == "hepta" or name.startswith("hepta.")):
            path = Path(path).resolve()
            loaded[str(path.relative_to(compiler_root))] = digest(path.read_bytes())
    head = subprocess.run(["git", "-C", str(compiler_root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    result = {"schema": "hepta.wsp.readout-preflight.qualification.v1", "passed": True,
              "case_count": len(records), "actual_research_cases": sum(r["kind"].startswith("saved_actual") for r in records),
              "refusal_cases": sum(r["expected_status"] != 0 for r in records),
              "source_sha256": digest(source), "artifact_sha256": build["artifact_sha256"], "artifact_bytes": build["artifact_bytes"],
              "compiler_commit_observed": head, "compiler_loaded_source_sha256": loaded, "alias_input": alias_identity,
              "research_source_sha256": source_pins,
              "host": {"platform": platform.platform(), "machine": platform.machine(), "python": sys.version},
              "wall_ns": time.monotonic_ns() - start_wall, "driver_cpu_ns": time.process_time_ns() - start_cpu,
              "native_call_wall_ns": sum(r["call_wall_ns"] for r in records), "model_forward_calls": 0,
              "gradient_steps": 0, "weight_edits": 0, "production_adoption": False, "live_MCP_deployment": False,
              "build_hosting": "Python frontend/direct HIA backend/GNU ld linkage",
              "claims": "Bounded functional qualification and frozen research-state negative controls; no quality improvement claim."}
    save(output / "RESULT.json", result)
    print(json.dumps({k: result[k] for k in ("passed", "case_count", "actual_research_cases", "refusal_cases", "artifact_sha256", "artifact_bytes", "wall_ns")}))


if __name__ == "__main__":
    main()
