#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the admitted HIA renderer and number images against original full helper fixtures."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import types

OBSERVER_SHA="b27256b0c28707afcf2708a9496d999768a05e8affbe9b68e98af0b629cc76a7"
FIXTURE_REPORT_SHA="f59e72e2d1290465ca399c4bb6d22c26d657abb3a959cc107826b6157de78cc7"
COLLECTOR_SHA="296be8402156afb873404b4e662efb78d77a94acd41d85c1fe600aeaaec1ebda"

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
    if (build.get("schema") != "hepta.runtime.host-hardware-linux.renderer-build.v1"
            or build.get("new_cold_executed") is not False
            or build.get("source_before_after_equal") is not True
            or build.get("source_head") != "2c5b3f5dce7a574dfe31ee892c8f4cf87fb205b7"
            or build.get("source_tree") != "8f854cd421a2159e9a73a0b6938bbedeaa67712c"):
        raise ValueError("requires the original admitted D2c component build")
    for path, expected in {**build["source_inputs"], **build["existing_compiler"]}.items():
        read(path, expected)
    for path, expected in build["number_inventory"].items():
        read(path, expected)
    number = build["number_dependency"]
    if number["qualified_cases"] != 1426:
        raise ValueError("original complete numeric qualification differs")
    area = args.build_receipt.parent
    author = json.loads(read(area / "authored/AUTHOR.json", build["author"]))
    if author["schema"] != "hepta.runtime.host-hardware-linux.renderer-author.v1":
        raise ValueError("author schema differs")
    for path, expected in author["source_inputs"].items():
        read(args.source_root / path, expected)
    source = read(area / "authored/host_hardware_linux_render.hepta", build["source"])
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
    module = types.ModuleType("host_renderer_owned_native_observer")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    if module.ordinary(path) != raw:
        raise ValueError("observer changed during captured source load")
    return module

def reject_constant(text):
    raise ValueError("nonfinite JSON token: " + text)

def original_clock(reference, observer, inventory):
    path = Path(__file__).with_name("host_hardware_timestamp_reference.py").absolute()
    raw = observer.ordinary(path)
    inventory[str(path)] = observer.identity(raw)
    module = types.ModuleType("host_renderer_original_timestamp_reference")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    if observer.ordinary(path) != raw:
        raise ValueError("captured original clock reader changed")
    return module.OriginalClock(reference, observer.ordinary, observer.identity, inventory)

def original_fixtures(path, observer, inventory):
    raw = observer.ordinary(path)
    if hashlib.sha256(raw).hexdigest() != FIXTURE_REPORT_SHA:
        raise ValueError("original actual ten-case fixture receipt differs")
    inventory[str(path.absolute())] = observer.identity(raw)
    document = json.loads(raw)
    expected_cases = ["empty", "scalars", "hwmon-order-and-errors", "gpu-glob-and-gate",
        "power-and-firmware", "accel-and-thunderbolt", "complete", "multiple-read-chunks",
        "multiple-directory-chunks", "symlink-file-and-broken"]
    if (document["total"] != 10 or document["passed"] != 10 or document["case_count_expected"] != 10
            or document["actual_native_execution"] is not True
            or [row["case"] for row in document["cases"]] != expected_cases):
        raise ValueError("original acquisition fixture coverage differs")
    result = []
    for row in document["cases"]:
        area = path.parent / row["case"] / "run"
        receipt_path = area / "result.json"
        receipt_raw = observer.ordinary(receipt_path)
        if observer.identity(receipt_raw) != row["report"]:
            raise ValueError("original per-case acquisition receipt differs")
        receipt = json.loads(receipt_raw)
        if (row["passed"] is not True or receipt["passed"] is not True
                or receipt["actual_executed_elf"]["sha256"] != COLLECTOR_SHA
                or receipt["actual_executed_elf"]["matches_producer"] is not True
                or receipt["source_terminal_readback"] is not True):
            raise ValueError("fixture was not observed from the corrected original collector")
        facts_path = area / "native-acquisition.stdout"
        reference_path = area / "original-reference.stdout"
        facts = observer.ordinary(facts_path)
        reference = observer.ordinary(reference_path)
        if observer.identity(facts) != receipt["stdout"] or observer.identity(reference) != receipt["original_reference"]["stdout"]:
            raise ValueError("complete original facts or reference stdout differs")
        observer.facts(facts)
        json.loads(reference, parse_constant=reject_constant)
        for item, data in ((receipt_path, receipt_raw), (facts_path, facts), (reference_path, reference)):
            inventory[str(item.absolute())] = observer.identity(data)
        result.append((row["case"], facts, reference, receipt))
    return result

def record_offsets(raw):
    at, rows = 64, []
    while at < len(raw):
        size = struct.unpack_from("<Q", raw, at)[0]
        rows.append((at, size, struct.unpack_from("<Q", raw, at + 8)[0]))
        at += size
    return rows

def set_word(raw, at, value):
    result = bytearray(raw)
    struct.pack_into("<Q", result, at, value)
    return bytes(result)

def malformed_cases(empty, complete):
    rows = record_offsets(empty)
    cases = {
        "no-facts": b"", "short-header": empty[:63], "wrong-magic": b"X" + empty[1:],
        "wrong-total": set_word(empty, 8, len(empty) + 1),
        "wrong-count": set_word(empty, 16, len(rows) + 1),
        "invalid-nanoseconds": set_word(empty, 32, 1000000000),
        "reserved-header": set_word(empty, 40, 1),
        "partial-record-header": empty + b"\0" * 31,
        "wrong-first-record": set_word(empty, 72, 2),
        "wrong-first-extent": set_word(empty, 64, 47),
        "failed-read-with-data": set_word(complete, 80, 1),
    }
    at, size, _ = rows[-1]
    missing = empty[:at]
    missing = set_word(set_word(missing, 8, len(missing)), 16, len(rows) - 1)
    cases["missing-last-required-legacy"] = missing
    first, second = rows[7], rows[8]
    reordered = empty[:first[0]] + empty[second[0]:second[0] + second[1]] + empty[first[0]:first[0] + first[1]] + empty[second[0] + second[1]:]
    cases["reordered-required-legacy"] = reordered
    for at, size, kind in record_offsets(complete):
        if kind == 199:
            changed = bytearray(complete)
            changed[at + 48] ^= 1
            cases["mismatched-group-end-path"] = bytes(changed)
            break
    return cases

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-observer", type=Path, required=True)
    parser.add_argument("--original-fixture-receipt", type=Path, required=True)
    parser.add_argument("--timestamp-reference", type=Path, required=True)
    parser.add_argument("--build-receipt", type=Path, required=True)
    parser.add_argument("--build-sha256", required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--elf-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if sys.flags.optimize or sys.platform != "linux" or os.uname().machine != "x86_64":
        raise ValueError("requires Linux x86-64 and enabled assertions")
    observer = load_observer(args.native_observer)
    global ordinary, identity, pin
    ordinary, identity, pin = observer.ordinary, observer.identity, observer.pin
    binary, expected, inventory = admit(args)
    fixtures = original_fixtures(args.original_fixture_receipt, observer, inventory)
    clock = original_clock(args.timestamp_reference, observer, inventory)
    inventory[str(args.native_observer.absolute())] = pin(args.native_observer)
    os.umask(0o077)
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    rows = []
    for label, facts, reference, original in fixtures:
        stdout, row = observer.invoke(binary, expected, facts, args.output, label)
        actual = json.loads(stdout, parse_constant=reject_constant)
        wanted = json.loads(reference, parse_constant=reject_constant)
        words = struct.unpack_from("<8Q", facts)
        ms = clock.milliseconds(words[3], words[4])
        wanted["sampled_at_unix_ms"] = ms
        exact = (json.dumps(wanted, sort_keys=True) + "\n").encode()
        row.update(case=label, original_complete_reference=identity(reference), original_complete_facts=identity(facts),
            recorded_clock_ms=ms, timestamp_rule="Original CPython C API conversion of the captured signed timespec; all other original helper bytes must match",
            expected_json=identity(exact), original_helper_json_equal=stdout == exact,
            passed=row["returncode"] == 0 and row["stderr"]["bytes"] == 0 and actual == wanted and stdout == exact
                and all(event["syscall"] in (0, 1, 60) for event in row["syscalls"]))
        rows.append(row)
        print(json.dumps({"case": label, "passed": row["passed"], "original_helper_json_equal": row["original_helper_json_equal"]}), flush=True)
        (args.output / "progress.json").write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n")
    table = {label: facts for label, facts, _, _ in fixtures}
    bad = malformed_cases(table["empty"], table["complete"])
    for label, facts in bad.items():
        stdout, row = observer.invoke(binary, expected, facts, args.output, label)
        row.update(case=label, passed=row["returncode"] == 65 and not stdout and row["stderr"]["bytes"] == 0
            and all(event["syscall"] in (0, 60) for event in row["syscalls"]))
        rows.append(row)
        print(json.dumps({"case": label, "passed": row["passed"]}), flush=True)
    clock.check()
    for path, expected in inventory.items():
        if pin(path) != expected:
            raise ValueError("original producer or reference bytes changed during renderer controls: " + path)
    report = {"schema": "hepta.runtime.host-hardware-linux.actual-native-renderer-controls.v1",
        "driver": pin(Path(__file__)), "observer": pin(args.native_observer), "inventory": inventory,
        "timestamp_reference": clock.evidence(),
        "source_terminal_readback": True, "controls": rows, "original_fixture_count": len(fixtures),
        "malformed_facts_count": len(bad), "total": len(rows), "passed": sum(row["passed"] for row in rows),
        "actual_native_execution": True, "source_interpreter_qualification": False,
        "scope": "Complete Linux helper JSON over retained actual native facts; renderer and number HIA images in one executable",
        "live_collector_composition_qualified": False, "configured_host_bridge_qualified": False,
        "public_route_qualified": False, "whole_qualified": False}
    (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: report[k] for k in ("passed", "total", "original_fixture_count", "malformed_facts_count", "actual_native_execution", "public_route_qualified")}, sort_keys=True))
    return 0 if report["passed"] == report["total"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
