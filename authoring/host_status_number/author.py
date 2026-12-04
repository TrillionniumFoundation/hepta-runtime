#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author exact binary64 parsing/scaling/formatting as independent integer HIA."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import types

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SEED = "native/host_processes_linux.hepta"
SEED_SHA = "8d9d1f0497b62a7cfe4140153f3bf168394051d251156e15e1e3a26c0c9db5b7"
SUPPORT = "authoring/public_publication_v1/source_support.py"
SUPPORT_SHA = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def constants():
    word = lambda value: int.from_bytes(value.encode(), "little")
    return {"REQUEST": word("HNFQ0001"), "RESPONSE": word("HNFR0001"),
        "INVALID": 0xffffffff, "SHORT": 0xfffffffe, "BAD_UTF8": (1 << 64) - 1,
        "BITS": 8, "SIGN": 16, "FRACTION": 24, "SIGNIFICANT": 32,
        "STICKY": 40, "EXP_POS": 48, "EXP_NEG": 56, "TEXT_START": 64,
        "TEXT_END": 72, "FMT_Q": 512, "FMT_POWER": 520, "FMT_SCALE": 528,
        "FMT_SIZE": 536, "BIG_N": 1024, "BIG_D": 2432, "BIG_TMP": 3840,
        "BIG_SHIFT": 5248, "EXACT_DIGITS": 8192}

def digit_source(document):
    if document["unidata_version"] != "16.0.0":
        raise ValueError("the admitted Python reference Unicode database differs")
    ranges = document["zero_ranges"]
    if any(size != 10 or start < 0 or start + size > 0x110000 for start, size in ranges):
        raise ValueError("invalid decimal range")
    if ranges != sorted(ranges) or len({start for start, _ in ranges}) != len(ranges):
        raise ValueError("decimal ranges are not uniquely ordered")
    lines = ["def decimal_digit(code:u64) -> u64:"]
    for start, size in ranges:
        lines += [f"    if code>={start} and code<{start + size}:",
                  f"        return code-{start}"]
    return "\n".join(lines + ["    return 10", ""])

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    seed = (ROOT / SEED).read_bytes()
    source_support = (ROOT / SUPPORT).read_bytes()
    if identity(seed)["sha256"] != SEED_SHA or identity(source_support)["sha256"] != SUPPORT_SHA:
        raise ValueError("original scalar source or source author differs")
    support = types.ModuleType("host_number_original_source_support")
    support.__file__ = str(ROOT / SUPPORT)
    exec(compile(source_support, support.__file__, "exec", dont_inherit=True), support.__dict__)
    unicode_path = HERE / "unicode-decimal-16.0.0.json"
    document = json.loads(unicode_path.read_bytes())
    pseudo = (HERE / "number.pseudo").read_text()
    pseudo += "\n" + digit_source(document)
    roots = {"read64": "f27", "get": "f28", "put": "f29", "decode": "f18", "unicode_space": "f19"}
    program, names, proof = support.compile_new(support.tools(args.hepta), seed, roots,
        pseudo, constants(), "runtime_host_binary64_number")
    inputs = [ROOT / SEED, ROOT / SUPPORT, HERE / "number.pseudo", unicode_path,
              Path(__file__), HERE / "kernel.S"]
    report = {"schema": "hepta.runtime.host-binary64.number-author.v1", "names": names,
        **proof, "constants": constants(),
        "source_inputs": {str(path.relative_to(ROOT)): identity(path.read_bytes()) for path in inputs},
        "reference_unicode_version": document["unidata_version"],
        "arithmetic": "integer-only; binary64 round-to-nearest ties-to-even",
        "decimal_significant_prefix": 1200, "decimal_omission_nonzero_sticky": True,
        "bigint_limbs": 160, "bigint_limb_bits": 32,
        "source_interpreter_qualified": False, "native_executed": False,
        "runtime_python_required": False, "runtime_rust_required": False,
        "runtime_libc_required": False, "public_route_qualified": False, "whole_qualified": False}
    args.output.mkdir(parents=False, exist_ok=False, mode=0o700)
    (args.output / "host_binary64_number.hepta").write_bytes(program)
    (args.output / "AUTHOR.json").write_bytes(support.ENCODE(report))
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}, sort_keys=True))

if __name__ == "__main__":
    main()
