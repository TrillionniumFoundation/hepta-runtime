#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the actual native parameter image with the original Rust oracle."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

REQUEST = int.from_bytes(b"HPPRQ001", "little")
RESPONSE = int.from_bytes(b"HPPRR001", "little")
INVALID = 0xffffffff
CAPACITY = 0xfffffffe
GUARD = 32


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def wire(raw):
    return struct.pack("<3Q", REQUEST, len(raw), 1) + raw


class Image:
    def __init__(self, path, expected):
        raw = path.read_bytes()
        if sha(raw) != expected:
            raise ValueError("native parameter image differs")
        self.library = ctypes.CDLL(None, use_errno=True)
        self.library.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                                     ctypes.c_int, ctypes.c_int, ctypes.c_long]
        self.library.mmap.restype = ctypes.c_void_p
        self.library.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        descriptor = os.open(path, os.O_RDONLY)
        try:
            self.address = self.library.mmap(None, len(raw), 5, 2, descriptor, 0)
        finally:
            os.close(descriptor)
        assert self.address not in (None, ctypes.c_void_p(-1).value)
        self.size = len(raw)
        self.entry = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64,
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64)(self.address)

    def close(self):
        assert self.library.munmap(self.address, self.size) == 0

    def call(self, request, output=65536, workspace=None):
        if workspace is None:
            workspace = 65536 + max(512, len(request))
        source = ctypes.create_string_buffer(request)
        buffers = []
        for size, mark in ((output, 0xa5), (workspace, 0x5a)):
            buffer = ctypes.create_string_buffer(size + GUARD * 2)
            ctypes.memset(buffer, mark, size + GUARD * 2)
            buffers.append((buffer, size, mark))
        out, work = buffers[0][0], buffers[1][0]
        result = self.entry(source, len(request), ctypes.addressof(out) + GUARD,
            output, ctypes.addressof(work) + GUARD, workspace)
        assert source.raw == request + b"\0", "native changed request"
        for buffer, size, mark in buffers:
            assert buffer.raw[:GUARD] == bytes([mark]) * GUARD, "native underflow"
            assert buffer.raw[GUARD + size:] == bytes([mark]) * GUARD, "native overflow"
        raw = out.raw[GUARD:GUARD + output]
        if result in (INVALID, CAPACITY):
            assert raw == b"\xa5" * output, "refused transport wrote output"
            return dict(returned=result)
        assert result == 256 and output >= 256, (result, output)
        words = struct.unpack("<32Q", raw[:256])
        assert words[0] == RESPONSE and words[2] == 1, words[:11]
        assert all(value == 0 for i, value in enumerate(words)
                   if i not in (0, 1, 2, 3, 4, 7, 9, 10)), words
        status = words[1]
        if status == 0:
            assert words[9] == words[10] == 0 and words[7] <= output - 256
            return dict(status=0, value=dict(after_pid=words[3], limit=words[4],
                host=raw[256:256 + words[7]].decode("utf-8")), body_bytes=words[7])
        assert words[3] == words[4] == words[7] == 0
        if status == 1:
            assert words[10] == 0 and words[9] <= output - 256
            return dict(status=1, error=raw[256:256 + words[9]].decode("utf-8"),
                body_bytes=words[9])
        assert status in (2, 3, 4) and words[9] == 0
        return dict(status=status, needed=words[10])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "cases", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    build_path = args.build.resolve(strict=True) / "build.json"
    build_bytes = build_path.read_bytes()
    build = json.loads(build_bytes)
    manifest_path = Path(build["manifest"])
    manifest_bytes = manifest_path.read_bytes()
    assert sha(manifest_bytes) == build["manifest_sha256"]
    manifest = json.loads(manifest_bytes)
    source = Path(build["source"])
    source_bytes = source.read_bytes()
    assert sha(source_bytes) == build["source_sha256"] == manifest["source_sha256"]
    composition_path = Path(build["composition"])
    composition_bytes = composition_path.read_bytes()
    assert sha(composition_bytes) == build["composition_sha256"]
    composition = json.loads(composition_bytes)
    cases_path = args.cases.resolve(strict=True)
    cases_bytes = cases_path.read_bytes()
    corpus = json.loads(cases_bytes)
    assert corpus["oracle_status"] == "PASS"
    assert corpus["source"]["original_sha256"] == composition["original_operator"]["sha256"]
    oracle_root = cases_path.parent / "oracle"
    oracle_files = {name: (oracle_root / name).read_bytes()
                    for name in ("inputs.jsonl", "observations.jsonl", "qualification.json")}
    oracle = json.loads(oracle_files["qualification.json"])
    assert oracle["status"] == "PASS" and oracle["original"] == corpus["source"]
    assert sha(oracle_files["inputs.jsonl"]) == oracle["input_sha256"] == corpus["oracle_execution"]["input_sha256"]
    assert sha(oracle_files["observations.jsonl"]) == oracle["output_sha256"] == corpus["oracle_execution"]["output_sha256"]
    input_lines = oracle_files["inputs.jsonl"].split(b"\n")
    observation_lines = oracle_files["observations.jsonl"].split(b"\n")
    assert input_lines[-1] == observation_lines[-1] == b""
    inputs = [line.decode() for line in input_lines[:-1]]
    observations = [json.loads(line) for line in observation_lines[:-1]]
    assert len(corpus["cases"]) == len(inputs) == len(observations) == oracle["case_count"]
    for case, raw_input, observation in zip(corpus["cases"], inputs, observations, strict=True):
        assert case["input"] == raw_input and case["expected"] == observation, case["id"]
    image_path = manifest_path.parent / manifest["image"]
    assert manifest["image_sha256"] == build["image_sha256"]
    image = Image(image_path, manifest["image_sha256"])
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    rows, failures, controls = [], [], []
    try:
        for case in corpus["cases"]:
            if case["domain"] != "canonical_mcp_map":
                continue
            expected = case["expected"]
            assert expected["input_is_map"] is True
            request = wire(expected["canonical_json"].encode())
            observed = image.call(request)
            passed = (observed.get("status") == (0 if expected["ok"] else 1)
                and (observed.get("value") == expected["value"] if expected["ok"]
                     else observed.get("error") == expected["error"]))
            record = dict(id=case["id"], passed=passed, observed=observed, expected=expected)
            rows.append(record)
            if not passed:
                failures.append(record)
                continue
            exact_capacity = 256 + observed["body_bytes"]
            assert image.call(request, output=exact_capacity) == observed, case["id"]
            if exact_capacity > 256:
                growth = image.call(request, output=exact_capacity - 1)
                assert growth == dict(status=3, needed=exact_capacity), (case["id"], growth)
            needed_workspace = 65536 + max(512, len(request))
            growth = image.call(request, output=256, workspace=needed_workspace - 1)
            assert growth == dict(status=2, needed=needed_workspace), (case["id"], growth)
        basic = wire(b'{"host":"rog"}')
        for size in (0, 1, 127, 255):
            result = image.call(basic, output=size)
            assert result == dict(returned=CAPACITY)
            controls.append(dict(id="output-capacity-" + str(size), result=result))
        invalid = {
            "empty": b"", "short-header": basic[:23], "short-map": wire(b"{"),
            "wrong-magic": b"X" + basic[1:],
            "wrong-length": basic[:8] + struct.pack("<Q", len(basic)) + basic[16:],
            "wrong-kind": basic[:16] + struct.pack("<Q", 2) + basic[24:],
            "suffix": basic + b"\n", "array-root": wire(b'["rog"]'),
            "null-root": wire(b"null"), "unclosed-map": wire(b'{"host":"rog"'),
        }
        for name, request in invalid.items():
            result = image.call(request)
            assert result == dict(returned=INVALID), (name, result)
            controls.append(dict(id=name, result=result))
        for path, raw in ((build_path, build_bytes), (manifest_path, manifest_bytes),
                          (source, source_bytes), (composition_path, composition_bytes),
                          (cases_path, cases_bytes)):
            assert path.read_bytes() == raw, "qualification input changed: " + str(path)
        assert sha(image_path.read_bytes()) == manifest["image_sha256"]
        assert all((oracle_root / name).read_bytes() == raw for name, raw in oracle_files.items())
        report = dict(schema="hepta.runtime.host-processes-params.qualification.v1",
            status="FAIL" if failures else "PASS_NATIVE_CANONICAL_MAP_PARAMS",
            source_sha256=sha(source_bytes), image_sha256=manifest["image_sha256"],
            build_receipt_sha256=sha(build_bytes), composition_sha256=sha(composition_bytes),
            oracle_receipt_sha256=sha(oracle_files["qualification.json"]),
            oracle_raw_output_sha256=sha(oracle_files["observations.jsonl"]),
            exact_original_oracle_observations_bound=True,
            cases_sha256=sha(cases_bytes), case_count=len(rows), failure_count=len(failures),
            corpus_rows=rows, controls=controls,
            exact_capacity_and_growth_per_matching_case=True,
            input_output_workspace_guards=True, qualification_inputs_rechecked=True,
            whole_original_parser_inverse_exact=composition["whole_original_parser_inverse_exact"],
            canonical_map_input=True, configuration_authority=False, public_registered=False,
            runtime_python_required=False, runtime_rust_required=False)
        (output / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        print(json.dumps({k: report[k] for k in ("status", "case_count", "failure_count", "image_sha256")}, sort_keys=True))
        if failures:
            print(json.dumps(failures, ensure_ascii=False, indent=2))
            raise SystemExit(1)
    finally:
        image.close()


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
