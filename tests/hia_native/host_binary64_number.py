#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the admitted HIA number image against the unchanged reference number function.

This component test does not qualify the complete hardware renderer or public route.
"""
from __future__ import annotations
import argparse
import ast
import decimal
import hashlib
import json
import math
import os
from pathlib import Path
import random
import struct
import sys
import time
import types
import unicodedata

OBSERVER_SHA = "b27256b0c28707afcf2708a9496d999768a05e8affbe9b68e98af0b629cc76a7"
ORIGINAL_RUST_SHA = "be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"
ORIGINAL_BLOCK_SHA = "0ca7f23a1305d9dc5f186cdc2a170f4b3d35bfb2c9fc6cd7ec8c752b73551fc0"

def admit(args):
    inventory = {}
    def read(path, expected):
        path = Path(path).absolute()
        raw = ordinary(path)
        if identity(raw) != expected:
            raise ValueError("producer identity differs: " + str(path))
        if str(path) in inventory and inventory[str(path)] != expected:
            raise ValueError("conflicting producer binding")
        inventory[str(path)] = expected
        return raw
    raw = ordinary(args.build_receipt)
    if hashlib.sha256(raw).hexdigest() != args.build_sha256:
        raise ValueError("whole original build receipt differs")
    inventory[str(args.build_receipt.absolute())] = identity(raw)
    build = json.loads(raw)
    if (build.get("schema") != "hepta.runtime.host-binary64.component-build.v1"
            or build.get("new_cold_executed") is not False
            or build.get("source_before_after_equal") is not True
            or build.get("source_head") != "2c5b3f5dce7a574dfe31ee892c8f4cf87fb205b7"
            or build.get("source_tree") != "8f854cd421a2159e9a73a0b6938bbedeaa67712c"):
        raise ValueError("requires the original admitted D2c component build")
    for path, expected in {**build["source_inputs"], **build["existing_compiler"]}.items():
        read(path, expected)
    area = args.build_receipt.parent
    author = json.loads(read(area / "authored/AUTHOR.json", build["author"]))
    if author["schema"] != "hepta.runtime.host-binary64.number-author.v1":
        raise ValueError("author schema differs")
    for path, expected in author["source_inputs"].items():
        read(args.source_root / path, expected)
    source = read(area / "authored/host_binary64_number.hepta", build["source"])
    if author["source"] != identity(source):
        raise ValueError("author source binding differs")
    manifest_info = build["compiler_manifest"]
    manifest_path = Path(manifest_info["path"])
    manifest = json.loads(read(manifest_path, {k: manifest_info[k] for k in ("bytes", "sha256")}))
    expected = ("hepta.runtime.native-module.v1", "hepta.runtime.borrowed-bytes.linux-x86_64.v1",
                "history.v1", "original_native_cold_admission", "linux-x86_64", "module.image.bin", None)
    if tuple(manifest.get(k) for k in ("schema", "abi", "buffer_profile", "qualification", "target", "image", "standalone")) != expected:
        raise ValueError("original native module admission differs")
    if manifest["source_sha256"] != identity(source)["sha256"]:
        raise ValueError("compiler source differs from the whole authored source")
    source_name = manifest["source"]
    if not isinstance(source_name, str) or Path(source_name).name != source_name:
        raise ValueError("compiler source must be an ordinary sibling")
    read(manifest_path.parent / source_name, identity(source))
    image = build["image"]
    if Path(image["path"]) != manifest_path.parent / manifest["image"] or image["sha256"] != manifest["image_sha256"]:
        raise ValueError("compiler image differs from component image")
    read(image["path"], {k: image[k] for k in ("bytes", "sha256")})
    read(area / "compiler/COMPILER_ADMISSION.json", build["compiler_admission"])
    binary = Path(build["binary"]["path"])
    expected_elf = {k: build["binary"][k] for k in ("bytes", "sha256")}
    if expected_elf["sha256"] != args.elf_sha256:
        raise ValueError("supplied ELF identity differs from the original producer")
    elf = read(binary, expected_elf)
    if elf[:7] != b"\x7fELF\x02\x01\x01" or struct.unpack_from("<HH", elf, 16) != (2, 62):
        raise ValueError("Linux x86-64 executable required")
    off = struct.unpack_from("<Q", elf, 32)[0]
    step, count = struct.unpack_from("<HH", elf, 54)
    if step != 56 or not count or off + step * count > len(elf):
        raise ValueError("invalid ELF program table")
    for i in range(count):
        kind, flags = struct.unpack_from("<II", elf, off + i * step)
        if kind in (2, 3) or (kind == 1 and flags & 3 == 3):
            raise ValueError("interpreter, dynamic loader or writable executable mapping refused")
    return binary, expected_elf, inventory

def load_observer(path):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != OBSERVER_SHA:
        raise ValueError("original owned-child observer source differs")
    module = types.ModuleType("host_binary64_owned_native_observer")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    if module.ordinary(path) != raw:
        raise ValueError("observer changed while its exact source was loaded")
    return module

def original_number(path, observer):
    raw = observer.ordinary(path)
    if hashlib.sha256(raw).hexdigest() != ORIGINAL_RUST_SHA:
        raise ValueError("frozen original hardware source differs")
    anchor = b'const HARDWARE_CODE: &str = r#"\n'
    if raw.count(anchor) != 1:
        raise ValueError("original hardware source anchor differs")
    code = raw.split(anchor, 1)[1].split(b'\n"#;', 1)[0] + b"\n"
    if hashlib.sha256(code).hexdigest() != ORIGINAL_BLOCK_SHA:
        raise ValueError("original hardware block differs")
    tree = ast.parse(code)
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in {"read", "number"}]
    if [node.name for node in nodes] != ["read", "number"]:
        raise ValueError("original read/number functions differ")
    # Execute those two unchanged original function bodies against real private
    # files. This is an explicitly limited reference, not a full-helper pass.
    import pathlib
    namespace = {"pathlib": pathlib}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "original_inspect_rs_read_and_number", "exec", dont_inherit=True), namespace)
    return namespace["number"], {"source": observer.identity(raw), "hardware_block": observer.identity(code),
        "reference_scope": "unchanged read and number functions only; real private input files",
        "function_sources": {node.name: observer.identity(ast.get_source_segment(code.decode(), node).encode()) for node in nodes}}

def cases():
    basic = [b"", b" ", b"0", b"-0", b"-0.0", b".0", b"1", b"1000", b"1e16", b"1e15",
        b"1e-4", b"1e-5", b"9999999999999999", b"1e+17", b"-1e-8", b"1_0.0_0e+1_0", b"1._0",
        b"_1", b"1_", b"1__0", b"1e", b"1e_2", b"1e2_", b".", b"-.", b"0x1p0", b"1 2",
        b"1e9999999999999", b"-1e-9999999999999", b"0e999999999999999", b"nan", b"-NaN", b"-INF",
        b"InfInItY", b"42.001", b"1e-324", b"2.4703282292062327e-324", b"2.4703282292062328e-324",
        b"5e-324", b"2.2250738585072014e-308", b"1.7976931348623157e308", b"1.7976931348623159e308",
        b"0.99999999999999999999999999999999999999999", b"1.00000000000000011102230246251565404236316680908203125",
        b"\xff1", b"1\x00", b"\xc2\xa01\xe2\x80\x83", b"\x1c1\x1f", b"\r\n-1.25\r\n"]
    result = [("syntax-" + str(i), raw) for i, raw in enumerate(basic)]
    bits_set = {0, 1, 2, 3, 0x000ffffffffffffe, 0x000fffffffffffff, 0x0010000000000000,
        0x0010000000000001, 0x3fefffffffffffff, 0x3ff0000000000000, 0x3ff0000000000001,
        0x7feffffffffffffe, 0x7fefffffffffffff}
    for exponent in (1, 2, 3, 10, 511, 1000, 1022, 1023, 1024, 1500, 2045, 2046):
        for fraction in (0, 1, 0x8000000000000, 0xffffffffffffe, 0xfffffffffffff):
            bits_set.add((exponent << 52) | fraction)
    for bits in sorted(bits_set):
        for sign in (0, 1 << 63):
            value = struct.unpack("<d", struct.pack("<Q", bits | sign))[0]
            result.append(("binary-boundary-" + format(bits | sign, "016x"), repr(value).encode()))
    rng = random.Random(746)
    for i in range(200):
        bits = rng.getrandbits(64)
        value = struct.unpack("<d", struct.pack("<Q", bits))[0]
        result.append(("binary-random-" + str(i), repr(value).encode()))
    for code in range(0x110000):
        if unicodedata.category(chr(code)) == "Nd" and unicodedata.decimal(chr(code)) == 0:
            raw = (chr(code + 1) + "_" + chr(code + 2) + "." + chr(code + 5) + "e" + chr(code + 1)).encode()
            result.append(("unicode-decimal-" + format(code, "x"), raw))
    with decimal.localcontext() as ctx:
        ctx.prec = 3000
        two = decimal.Decimal(2)
        for name, half in (("half-one", decimal.Decimal(1) + two ** -53),
                           ("half-subnormal", two ** -1075),
                           ("half-min-normal", two ** -1022 - two ** -1075)):
            raw = format(half, "f").encode()
            result.append((name, raw))
            result.append((name + "-long-exact", raw + b"0" * 1600))
            result.append((name + "-long-above", raw + b"0" * 1600 + b"1"))
            result.append((name + "-long-negative-above", b"-" + raw + b"0" * 1600 + b"1"))
    result.extend([("long-leading-zero", b"0" * 2000 + b"1.25"),
        ("long-balanced-exponent", b"1" + b"0" * 2000 + b"e-2000"),
        ("long-sticky-general", b"1." + b"234567890" * 200 + b"1"),
        ("huge-integer", b"9" * 2000)])
    return [(name + "-scale-" + str(scale), raw, scale) for name, raw in result for scale in (1, 1000, 1000000)]

def observed_number(raw):
    if len(raw) < 32 or raw[:8] != b"HNFR0001":
        raise ValueError("numeric response header differs")
    status, bits, size = struct.unpack_from("<3Q", raw, 8)
    if status > 2 or size != len(raw) - 32:
        raise ValueError("numeric response status or full extent differs")
    if status != 1 and size:
        raise ValueError("nonfinite or unavailable number has fabricated JSON text")
    if status == 0 and bits:
        raise ValueError("unavailable number has fabricated bits")
    if status == 2 and (bits >> 52) & 2047 != 2047:
        raise ValueError("nonfinite classification lacks a nonfinite bit pattern")
    return status, bits, raw[32:].decode("ascii")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-observer", type=Path, required=True)
    parser.add_argument("--reference-source", type=Path, required=True)
    parser.add_argument("--build-receipt", type=Path, required=True)
    parser.add_argument("--build-sha256", required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--elf-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if sys.version_info[:3] != (3, 14, 4) or unicodedata.unidata_version != "16.0.0":
        raise ValueError("requires the measured original CPython 3.14.4 / Unicode 16.0.0 reference")
    if sys.flags.optimize or sys.platform != "linux" or os.uname().machine != "x86_64":
        raise ValueError("Linux x86-64 with enabled assertions required")
    observer = load_observer(args.native_observer)
    global ordinary, identity, pin
    ordinary, identity, pin = observer.ordinary, observer.identity, observer.pin
    binary, expected_elf, inventory = admit(args)
    number, reference_proof = original_number(args.reference_source, observer)
    inventory[str(args.native_observer.absolute())] = pin(args.native_observer)
    inventory[str(args.reference_source.absolute())] = pin(args.reference_source)
    os.umask(0o077)
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    rows = []
    selected = cases()
    started = time.monotonic()
    for index, (label, raw, scale) in enumerate(selected):
        input_path = args.output / (label + ".original-input")
        input_path.write_bytes(raw)
        value = number(input_path, float(scale))
        if value is None:
            expected = (0, 0, "")
        elif math.isfinite(value):
            expected = (1, struct.unpack("<Q", struct.pack("<d", value))[0], json.dumps(value))
        else:
            expected = (2, struct.unpack("<Q", struct.pack("<d", value))[0], "")
        request = b"HNFQ0001" + struct.pack("<3Q", scale, len(raw), 0) + raw
        stdout, row = observer.invoke(binary, expected_elf, request, args.output, label)
        actual = observed_number(stdout)
        row.update(case=label, input=pin(input_path), scale=scale, expected=expected, actual=actual,
            passed=actual == expected and row["returncode"] == 0 and row["stderr"]["bytes"] == 0
                and all(event["syscall"] in (0, 1, 60) for event in row["syscalls"]))
        rows.append(row)
        if index % 25 == 0 or not row["passed"]:
            print(json.dumps({"completed": len(rows), "expected_cases": len(selected),
                "passed": sum(item["passed"] for item in rows), "last_case": label,
                "last_passed": row["passed"]}, sort_keys=True), flush=True)
            (args.output / "progress.json").write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n")
    valid = b"HNFQ0001" + struct.pack("<3Q", 1, 1, 0) + b"1"
    malformed = {"empty-request": b"", "short-header": valid[:31], "wrong-magic": b"X" + valid[1:],
        "trailing-byte": valid + b"x", "missing-byte": valid[:-1], "unapproved-scale": valid[:8] + struct.pack("<Q", 2) + valid[16:],
        "reserved-word": valid[:24] + struct.pack("<Q", 1) + valid[32:]}
    for label, body in malformed.items():
        stdout, row = observer.invoke(binary, expected_elf, body, args.output, label)
        row.update(case=label, passed=row["returncode"] == 65 and not stdout and row["stderr"]["bytes"] == 0
            and all(event["syscall"] in (0, 60) for event in row["syscalls"]))
        rows.append(row)
    for path, expected in inventory.items():
        if pin(path) != expected:
            raise ValueError("admitted original input changed during native controls: " + path)
    report = {"schema": "hepta.runtime.host-binary64.actual-native-controls.v1",
        "driver": pin(Path(__file__)), "observer": pin(args.native_observer),
        "reference": reference_proof, "python": {"version": sys.version, "unicode": unicodedata.unidata_version,
            "binary": pin(Path(sys.executable).resolve(strict=True))}, "inventory": inventory,
        "source_terminal_readback": True, "controls": rows, "expected_total": len(selected) + len(malformed),
        "passed": sum(row["passed"] for row in rows), "total": len(rows), "seconds": time.monotonic() - started,
        "actual_native_execution": True, "source_interpreter_qualification": False,
        "public_json_renderer_qualified": False, "public_route_qualified": False, "whole_qualified": False}
    (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: report[key] for key in ("passed", "total", "expected_total", "seconds", "actual_native_execution", "public_route_qualified")}, sort_keys=True))
    return 0 if report["passed"] == report["expected_total"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
