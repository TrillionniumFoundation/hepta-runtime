#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify an HIA first-exit mass kernel against Rust and F64 reference arithmetic.

The optional Rust comparison compiles the actual runtime helper and sibling
tests, without extracting or duplicating the function. This is a component
qualification; full runtime tests remain a separate gate. A retained native
bundle can be transferred to another Linux x86-64 host for the same comparison.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import itertools
import json
import math
from pathlib import Path
import random
import re
import struct
import subprocess
import sys


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def number(word):
    return struct.unpack("<d", struct.pack("<Q", word))[0]


def reference(words):
    upper, lower, survival, tolerance = map(number, words)
    if not math.isfinite(tolerance) or not 0.0 <= tolerance < 1.0:
        return 2
    if any(not math.isfinite(value) or not 0.0 <= value <= 1.0
           for value in (upper, lower, survival)):
        return 0
    return int(abs(((upper + lower) + survival) - 1.0) <= tolerance)


def cases():
    controls = [0.0, -0.0, number(1), -number(1), 0.125, 0.25, 0.5, 0.625,
                0.75, 1.0, math.nextafter(1.0, math.inf), -1.0,
                math.inf, -math.inf, math.nan]
    for row in itertools.product(controls, repeat=3):
        for tolerance in (0.0, -0.0, 1e-8, 0.99, 1.0, math.nan):
            yield tuple(map(bits, (*row, tolerance)))
    # Check inclusive exact residual boundaries and adjacent floating numbers.
    rng = random.Random(0xC07220261229)
    for _ in range(5000):
        upper = rng.random()
        lower = rng.random() * (1.0 - upper)
        survival = (1.0 - upper) - lower
        for shift in (0.0, 2.0 ** -24, -(2.0 ** -24)):
            row = (upper, lower, survival + shift)
            residual = abs(((row[0] + row[1]) + row[2]) - 1.0)
            for tolerance in (residual, math.nextafter(residual, 0.0)):
                yield tuple(map(bits, (*row, tolerance)))
    for _ in range(10000):
        yield tuple(rng.getrandbits(64) for _ in range(4))


def bind_function(path, export):
    library = ctypes.CDLL(str(path))
    function = getattr(library, export)
    function.argtypes = [ctypes.c_uint64] * 4
    function.restype = ctypes.c_uint64
    return library, function


def verify_shared_arithmetic(root, source):
    parent = (root / "hia/native/finite_binary64.hepta").read_text()
    for name in ("f6", "f7", "f8", "f9"):
        original = re.search(r"^fn " + name + r"\(.*?^end\n", parent, re.M | re.S)
        if original is None:
            raise ValueError("finite_binary64 helper missing: " + name)
        expected = original.group(0)
        for callee in ("f6", "f7", "f8", "f9"):
            expected = re.sub(r"\b" + callee + r"\b", "fp_s" + callee, expected)
        if expected not in source:
            raise ValueError("HIA arithmetic differs from retained helper " + name)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--hepta", type=Path)
    source.add_argument("--native-bundle", type=Path)
    parser.add_argument("--rustc", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    hia_path = root / "hia/native/weight_first_passage_mass.hepta"
    hia_raw = hia_path.read_bytes()
    verify_shared_arithmetic(root, hia_raw.decode())
    if args.hepta:
        sys.path.insert(0, str(args.hepta.resolve(strict=True)))
        sys.dont_write_bytecode = True
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import compile_program_machine, emit_program_machine
        core = assemble_program(hia_raw)
        receipt = compile_program_machine(emit_program_machine(core), program=core,
            output=output / "first_passage.so", linker="ld", timeout_seconds=30)
        manifest = {"schema": "hepta.first-passage-native-bundle.v1",
            "source_sha256": sha(hia_raw), "artifact_sha256": receipt["artifact_sha256"],
            "build_receipt": receipt}
        (output / "native_bundle.json").write_text(json.dumps(manifest, indent=2) + "\n")
        native = output / "first_passage.so"
    else:
        manifest = json.loads((args.native_bundle / "native_bundle.json").read_text())
        native = args.native_bundle / "first_passage.so"
        if manifest.get("schema") != "hepta.first-passage-native-bundle.v1":
            raise ValueError("unsupported retained native bundle")
    if manifest["source_sha256"] != sha(hia_raw) or manifest["artifact_sha256"] != sha(native.read_bytes()):
        raise ValueError("native bundle does not match actual source and artifact")
    native_library, native_function = bind_function(native, "first_passage_mass")
    rust_function = None
    rust_version = None
    rust_tests = None
    if args.rustc:
        helper = root / "src/mcp/weight_first_passage.rs"
        harness = output / "rust_reference.rs"
        harness.write_text('#[path = ' + json.dumps(str(helper)) + ']\nmod weight_first_passage;\n'
            '#[no_mangle]\npub extern "C" fn rust_mass_status(a:u64,b:u64,c:u64,t:u64)->u64 {\n'
            'weight_first_passage::mass_status(f64::from_bits(a),f64::from_bits(b),'
            'f64::from_bits(c),f64::from_bits(t))\n}\n')
        rust_version = subprocess.check_output([str(args.rustc), "--version"], text=True).strip()
        subprocess.run([str(args.rustc), "--edition=2021", "--crate-type=cdylib", "-O",
                        str(harness), "-o", str(output / "rust_reference.so")], check=True)
        subprocess.run([str(args.rustc), "--edition=2021", "--test", str(harness),
                        "-o", str(output / "rust_tests")], check=True)
        result = subprocess.run([str(output / "rust_tests")], check=True, capture_output=True, text=True)
        rust_tests = result.stdout
        (output / "rust_tests.log").write_text(result.stdout + result.stderr)
        rust_library, rust_function = bind_function(output / "rust_reference.so", "rust_mass_status")
    rows_hash = hashlib.sha256()
    counts = {0: 0, 1: 0, 2: 0}
    count = 0
    for words in cases():
        expected = reference(words)
        actual = int(native_function(*words))
        rust_actual = int(rust_function(*words)) if rust_function else None
        if actual != expected or (rust_function and rust_actual != expected):
            raise AssertionError({"bits": [f"{word:016x}" for word in words],
                "expected": expected, "native": actual, "rust": rust_actual})
        counts[actual] += 1
        count += 1
        rows_hash.update(struct.pack("<QQQQB", *words, expected))
    if manifest["artifact_sha256"] != sha(native.read_bytes()):
        raise ValueError("native artifact changed during qualification")
    report = {"schema": "hepta.first-passage-mass-qualification.v1", "passed": True,
        "cases": count, "outcome_counts": counts, "case_stream_sha256": rows_hash.hexdigest(),
        "source_sha256": sha(hia_raw), "artifact_sha256": manifest["artifact_sha256"],
        "rust_helper_sha256": sha((root / "src/mcp/weight_first_passage.rs").read_bytes()),
        "driver_sha256": sha(Path(__file__).read_bytes()), "rust_version": rust_version,
        "rust_tests": rust_tests, "native_hia_executed": True,
        "actual_rust_helper_executed": rust_function is not None,
        "complete_runtime_gate_passed": False, "real_checkpoint_quality_tested": False,
        "native_public_mcp_route_implemented": False, "latent_reset_implemented": False}
    (output / "qualification.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
