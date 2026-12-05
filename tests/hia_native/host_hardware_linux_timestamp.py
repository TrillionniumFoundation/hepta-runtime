#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run all fixed original C API clock vectors through the actual HIA renderer.

The same driver runs against old and corrected producer identities. A failed
old executable remains a failed gate; there is no legacy-success mode.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import struct
import sys
import types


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
    reader_path = Path(__file__).with_name("host_hardware_linux_render.py").absolute()
    reader_raw = reader_path.read_bytes()
    reader = types.ModuleType("hardware_timestamp_original_renderer_admission")
    reader.__file__ = str(reader_path)
    sys.modules[reader.__name__] = reader
    exec(compile(reader_raw, str(reader_path), "exec", dont_inherit=True), reader.__dict__)
    observer = reader.load_observer(args.native_observer)
    if observer.ordinary(reader_path) != reader_raw:
        raise ValueError("captured renderer admission changed")
    reader.ordinary, reader.identity, reader.pin = observer.ordinary, observer.identity, observer.pin
    binary, expected, inventory = reader.admit(args)
    fixtures = reader.original_fixtures(args.original_fixture_receipt, observer, inventory)
    clock = reader.original_clock(args.timestamp_reference, observer, inventory)
    for path in (Path(__file__).absolute(), reader_path, args.native_observer.absolute()):
        inventory[str(path)] = observer.pin(path)
    empty, reference = next((facts, raw) for label, facts, raw, _ in fixtures if label == "empty")
    original = json.loads(reference, parse_constant=reader.reject_constant)
    os.umask(0o077)
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    rows = []
    for index, vector in enumerate(clock.cases):
        label = "clock-%03d" % index
        facts = reader.set_word(empty, 24, vector["seconds"] & ((1 << 64) - 1))
        facts = reader.set_word(facts, 32, vector["nanosecond_remainder"])
        observer.facts(facts)
        stdout, row = observer.invoke(binary, expected, facts, args.output, label)
        wanted = dict(original)
        wanted["sampled_at_unix_ms"] = vector["original_milliseconds"]
        exact = (json.dumps(wanted, sort_keys=True) + "\n").encode()
        row.update(case=label, nanoseconds=vector["nanoseconds"], sample_seconds=vector["seconds"],
            nanos=vector["nanosecond_remainder"], original_c_api_bits=vector["original_seconds_bits"],
            original_milliseconds=vector["original_milliseconds"], input_facts=observer.identity(facts),
            expected_complete_json=observer.identity(exact), original_complete_json_equal=stdout == exact,
            passed=row["returncode"] == 0 and row["stderr"]["bytes"] == 0 and stdout == exact
                and all(event["syscall"] in (0, 1, 60) for event in row["syscalls"]))
        rows.append(row)
        (args.output / "progress.json").write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n")
    outside = ((9223372036, 854775808), (-9223372037, 145224191), (9223372037, 0),
               (-9223372038, 999999999), ((1 << 63) - 1, 0), (-(1 << 63), 0))
    for index, (seconds, nanos) in enumerate(outside):
        label = "outside-original-PyTime-%d" % index
        facts = reader.set_word(reader.set_word(empty, 24, seconds & ((1 << 64) - 1)), 32, nanos)
        stdout, row = observer.invoke(binary, expected, facts, args.output, label)
        row.update(case=label, sample_seconds=seconds, nanos=nanos, input_facts=observer.identity(facts),
            passed=row["returncode"] == 65 and not stdout and row["stderr"]["bytes"] == 0
                and all(event["syscall"] in (0, 60) for event in row["syscalls"]))
        rows.append(row)
    clock.check()
    for path, expected in inventory.items():
        if observer.pin(path) != expected:
            raise ValueError("timestamp producer, observer or original reference changed: " + path)
    report = {"schema": "hepta.runtime.host-hardware-linux.actual-native-timestamp-controls.v1",
        "scope": "235 original CPython C API timestamp vectors and six signed PyTime domain refusals through the whole actual renderer ELF",
        "driver": observer.pin(Path(__file__)), "observer": observer.pin(args.native_observer),
        "inventory": inventory, "source_terminal_readback": True, "timestamp_reference": clock.evidence(),
        "controls": rows, "original_c_api_count": len(clock.cases), "outside_domain_count": len(outside),
        "total": len(rows), "passed": sum(row["passed"] for row in rows),
        "actual_native_execution": True, "source_interpreter_qualification": False,
        "live_collector_composition_qualified": False, "configured_host_bridge_qualified": False,
        "public_route_qualified": False, "whole_qualified": False}
    (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: report[key] for key in ("passed", "total", "original_c_api_count",
        "outside_domain_count", "actual_native_execution", "public_route_qualified")}, sort_keys=True))
    return 0 if report["passed"] == report["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
