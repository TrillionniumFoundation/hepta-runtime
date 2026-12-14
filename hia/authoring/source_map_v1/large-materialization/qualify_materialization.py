#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Materialize original Rust full-row fixtures through the frozen native HIA image.

The reference rows are replayed from the already published original Rust trace.
This is a new native observation, not a new execution of Rust or an old-run
reconstruction. The expanded diagnostic output/work buffers do not alter any
compiler guard, source-map semantic quota, or production qualification.
"""
import argparse
import gzip
import hashlib
import json
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

def require(value, message):
    if not value:
        raise AssertionError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def q(*values):
    return struct.pack("<" + "Q" * len(values), *values)

def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
            "isolated Python without disabled assertions required")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--package", type=Path, required=True)
    p.add_argument("--probe", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    a.package = a.package.resolve(strict=True)
    a.probe = a.probe.resolve(strict=True)
    a.output.mkdir(parents=True, exist_ok=False)
    captured = {}
    def read(path):
        raw = path.read_bytes()
        require(path not in captured or captured[path] == raw, "input changed")
        captured[path] = raw
        return raw
    trace_path = a.package / "qualification-rebuilt-v1/original-rust.jsonl.gz"
    trace = read(trace_path)
    require(pin(trace) == {"bytes": 94956, "sha256":
        "ff575a781762ae140434ddf4554054f1e5f3e38f45665f28a92428a7266b2f3b"},
        "published original Rust full trace differs")
    image = a.package / "native-v1/source-map-mappings.image.bin"
    image_id = pin(read(image))
    require(image_id == {"bytes": 69733, "sha256":
        "d4a71029516d08371c2833ede5c3b3208c7f4b3b6b94116b9948c0d662989604"},
        "qualified mappings image differs")
    observer_id = pin(read(a.probe))
    require(observer_id["sha256"] ==
        "816058f0d05f81b82ff8fec3c547831efad8789f2f5d7a2601b6c232ed7003f8",
        "expanded guarded diagnostic observer differs")
    read(Path(__file__).resolve())
    selected = {}
    for index, line in enumerate(gzip.decompress(trace).splitlines()):
        if index in (204, 205, 213):
            record = json.loads(line)
            request, response = json.loads(record["request"]), json.loads(record["response"])
            require(request["op"] == "decode_leaf" and response["ok"], "reference is not a successful leaf")
            selected[index] = (request, response, pin(line))
    require(len(selected) == 3, "missing full-row reference")
    results = []
    for reference_index, (reference_request, reference_response, record_id) in selected.items():
        mapping = reference_request["map"]["mappings"].encode("utf-8")
        count = len(reference_response["rows"])
        require(count == reference_response["total_new_rows"], "reference count differs")
        for mode in (1, 2):
            label = "rust-%03d-mode-%d-rows-%d" % (reference_index, mode, count)
            d = a.output / label
            d.mkdir()
            frame = b"SMAPIN01" + q(1, mode,
                len(reference_request["map"].get("sources", [])),
                len(reference_request["map"].get("names", [])),
                reference_request.get("source_start", 0), reference_request.get("name_start", 0),
                reference_request.get("offset_line", 0), reference_request.get("offset_column", 0),
                reference_request.get("prior_mapping_count", 0), len(mapping), 0) + mapping
            extent = 32 + 48 * count
            # Exercise exact boundaries and untouched tails at both near/full limits.
            tail = 17 if (reference_index + mode) % 2 else 0
            capacity = extent + tail
            workspace = 256 + (48 * count if mode == 2 else 0)
            rows = reference_response["sorted_rows" if mode == 2 else "rows"]
            expected = bytearray(b"SMAPOUT1" + q(0, count, 0))
            for row in rows:
                require(len(row) == 6, "reference row width differs")
                expected.extend(q(*(2**64-1 if value is None else value for value in row)))
            expected.extend(bytes([0xa5]) * tail)
            require(len(expected) == capacity, "expected complete output differs")
            (d/"input.bin").write_bytes(frame)
            (d/"expected.bin").write_bytes(expected)
            request = {
                "format": "flat-x86-64-application-v1",
                "source": str(d/"input.bin"), "source_sha256": pin(frame)["sha256"],
                "image": str(image), "image_sha256": image_id["sha256"],
                "capacity": capacity, "workspace_size": workspace,
                "output": str(d/"output.bin"), "workspace": str(d/"workspace.bin")}
            (d/"request.json").write_text(json.dumps(request, sort_keys=True, indent=2)+"\n")
            child = subprocess.run([sys.executable, "-I", "-B", str(a.probe), str(d/"request.json")],
                                   capture_output=True, timeout=30)
            (d/"stdout.log").write_bytes(child.stdout)
            (d/"stderr.log").write_bytes(child.stderr)
            require(child.returncode == 0,
                    (label, "native process", child.returncode, child.stderr.decode(errors="replace")))
            receipt = json.loads(child.stdout)
            output, work = (d/"output.bin").read_bytes(), (d/"workspace.bin").read_bytes()
            require(receipt["result_u64"] == extent and receipt["core_u32"] == extent,
                    (label, "returned extent", receipt))
            require(output == bytes(expected), (label, "full original Rust row bytes differ"))
            require(receipt["source_unchanged"] and receipt["readonly_source"] and
                    receipt["sealed_read_execute_image"] and receipt["inaccessible_buffer_boundary_pages"],
                    (label, "original guards"))
            require(receipt["runner_sha256"] == observer_id["sha256"] and
                    receipt["artifact_sha256"] == image_id["sha256"] and
                    receipt["profile"]["cpu_seconds"] == 10 and
                    receipt["profile"]["address_bytes"] == 256 << 20 and
                    not receipt["compiler_qualification_granted"] and
                    not receipt["production_loader_admitted"],
                    (label, "observer limits or scope differ"))
            row = {"label": label, "original_trace_record": reference_index,
                   "original_record": record_id, "rows": count, "mode": mode,
                   "input": pin(frame), "output": pin(output), "workspace": pin(work),
                   "expected": pin(expected), "native_receipt": pin(child.stdout),
                   "native_elapsed_ns": receipt["native_elapsed_ns"],
                   "full_output_exact": True, "output_tail_unchanged": True,
                   "new_original_rust_execution": False}
            results.append(row)
            print(json.dumps(row, sort_keys=True), flush=True)
    for path, raw in captured.items():
        require(path.read_bytes() == raw, "terminal input changed: "+str(path))
    archive = a.output / "native-materialization-cases.tar.gz"
    with tarfile.open(archive, "w:gz", compresslevel=6) as t:
        for directory in sorted(a.output.iterdir()):
            if directory.is_dir():
                t.add(directory, arcname=directory.name)
    report = {"schema": "hepta.runtime.source-map-mappings.large-materialization.v1",
              "status": "PASS", "reference_kind": "replay-of-published-original-Rust-full-trace",
              "reference": pin(trace), "image": image_id, "observer": observer_id,
              "native_calls": len(results), "new_original_rust_calls": 0,
              "largest_materialized_rows": max(r["rows"] for r in results),
              "native_materialized_rows": sum(r["rows"] for r in results),
              "cases_archive": pin(archive.read_bytes()), "rows": results,
              "terminal_inputs_rechecked": True, "compiler_guards_changed": False,
              "public_route_registered": False, "production_qualified": False,
              "whole_runtime_replaced": False, "old_stack_removal_qualified": False}
    (a.output/"RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2)+"\n")
    print(json.dumps({k: report[k] for k in ("status", "native_calls",
        "largest_materialized_rows", "native_materialized_rows", "cases_archive")}, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()

