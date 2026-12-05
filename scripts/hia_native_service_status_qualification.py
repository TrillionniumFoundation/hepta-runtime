#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare real HIA native observation parsing with the unchanged service helper.

The reference runs its original probe/resolve functions. Only subprocess captures,
time, and the user-environment boundary are supplied by the test. The candidate is
one sealed native HIA image; there is no candidate Python semantic implementation.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

MAGIC = b"SVCOBS01"
PROPERTIES = ("LoadState", "ActiveState", "SubState", "UnitFileState", "Result",
              "MainPID", "ExecMainStatus", "Description", "InvocationID")
STATES = ("stub", "loaded", "not-found", "bad-setting", "error", "merged", "masked")
SHA = lambda data: hashlib.sha256(data).hexdigest()
ENCODE = lambda value: (json.dumps(value, ensure_ascii=False, sort_keys=True,
                                   separators=(",", ":")) + "\n").encode()


def capture(stdout="", stderr="", code=0, kind=0):
    return dict(stdout=stdout, stderr=stderr, code=code, kind=kind)


def wire(name, probes):
    named = name.encode()
    fields = []
    payloads = []
    for row in probes:
        stdout = row["stdout"].encode()
        stderr = row["stderr"].encode()
        fields.extend((row["kind"], row["code"] & ((1 << 64) - 1), len(stdout), len(stderr)))
        payloads.extend((stdout, stderr))
    return MAGIC + struct.pack("<9Q", len(named), *fields) + named + b"".join(payloads)


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reference(module, name, probes):
    current = [-1]

    def monotonic():
        current[0] += 1
        return 20 if probes[current[0]]["kind"] == 1 else 0

    def run(argv, **kwargs):
        row = probes[current[0]]
        if row["kind"] == 2:
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        if row["kind"] == 3:
            raise OSError("unavailable fixture")
        assert row["kind"] == 0
        assert argv[0] == "systemctl" and argv[-2:] == ["--", name]
        assert ("--user" in argv) == (current[0] == 1)
        assert kwargs["timeout"] == 3
        return SimpleNamespace(returncode=row["code"], stdout=row["stdout"], stderr=row["stderr"])

    with patch.object(module.time, "monotonic", monotonic), \
            patch.object(module.subprocess, "run", run), \
            patch.object(module, "user_environment", lambda: {}):
        result = module.inspect_linux_service(name, 15)
    assert current[0] == 1
    return result


def cases():
    # Every stable state pair, both failure signs, absent/unrecognised state,
    # and each exception path meet at the original resolver.
    probes = [capture("LoadState=" + state + "\n") for state in STATES]
    probes += [capture(), capture("LoadState=unrecognised\n"),
               capture("LoadState=loaded\n", code=-9),
               capture("LoadState=not-found\n", code=1)]
    probes += [capture(kind=kind) for kind in (1, 2, 3)]
    for i, pair in enumerate(itertools.product(probes, repeat=2)):
        yield "state-pair-" + str(i), "hepta-test@1.service", pair
    samples = ["", "a", "\"\\\x00\x01\x08\x09", "汉字😀", "é" * 65,
               "x" * 127 + "é", "x" * 128, "x" * 129,
               "x" * 511 + "😀", "x" * 512, "x" * 513]
    separators = ("\n", "\r", "\r\n", "\v", "\f", "\x1c", "\x1d", "\x1e",
                  "\x85", "\u2028", "\u2029")
    for i, (value, separator) in enumerate(itertools.product(samples, separators)):
        stdout = separator.join(["LoadState=loaded"] + [key + "=" + value for key in PROPERTIES[1:]])
        stderr = "\u3000\u2003\x1f" + value + "\u00a0\n"
        yield "unicode-lines-" + str(i), "a" * 128, (capture(stdout, stderr), capture("LoadState=not-found"))
    whitespace = "\t\n\v\f\r\x1c\x1d\x1e\x1f \x85\xa0\u1680" + "".join(chr(x) for x in range(0x2000, 0x200b)) + "\u2028\u2029\u202f\u205f\u3000"
    for i, value in enumerate((whitespace, whitespace + "x" + whitespace,
                               "\u200b", "\ufeff", " " * 511 + "é", " " * 512 + "x")):
        yield "stderr-strip-" + str(i), "_.@-", (capture("LoadState=loaded", value), capture(kind=3))
    for i, code in enumerate((-2**63, -2**31, -1, 0, 1, 2**31 - 1, 2**63 - 1)):
        yield "signed-exit-" + str(i), "x", (capture("LoadState=loaded", code=code), capture(kind=2))
    rng = random.Random(0x748DA044)
    values = samples + ["not-found", "loaded", "stub", "bad-setting", "false", "a=b=c"]
    for i in range(160):
        rows = []
        for _ in range(2):
            lines = [rng.choice(PROPERTIES + ("Other", "", "loadstate")) + "=" + rng.choice(values)
                     for __ in range(rng.randrange(0, 36))]
            # Include duplicate truncation records even if a later short value wins.
            lines += ["Description=" + "x" * 513, "Description=short",
                      "Description=" + "汉" * 171, "LoadState=" + rng.choice(STATES)]
            rows.append(capture(rng.choice(separators).join(lines), rng.choice(values), rng.choice((0, 0, -9, 1))))
        yield "random-duplicates-" + str(i), "unit_" + str(i), rows


def malformed(valid):
    for length in (0, 1, 7, 8, 15, 16, 40, 79, 80):
        yield "short-" + str(length), valid[:length]
    for offset, value in ((0, 0), (8, 0), (8, 129), (8, 2**64 - 1),
                          (16, 4), (32, 2**64 - 1), (40, 2**64 - 1),
                          (48, 4), (64, 2**64 - 1), (72, 2**64 - 1)):
        value_raw = bytearray(valid)
        struct.pack_into("<Q", value_raw, offset, value)
        yield "header-" + str(offset) + "-" + str(value), bytes(value_raw)
    yield "trailing", valid + b"x"
    for ch in (0, 10, 32, 47, 58, 92, 127, 128, 255):
        altered = bytearray(valid)
        altered[80] = ch
        yield "name-" + str(ch), bytes(altered)
    altered = bytearray(valid)
    altered[-1] = 255
    yield "invalid-utf8", bytes(altered)
    altered = bytearray(valid)
    struct.pack_into("<Q", altered, 16, 2)
    yield "exception-with-payload", bytes(altered)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.runtime / "scripts"))
    from hia_native_loader import NativeModule
    original = args.original.read_bytes()
    helper = load(args.original, "service_status_original")
    args.output.mkdir(parents=True, exist_ok=False)
    module = NativeModule(args.manifest, manifest_sha256=SHA(args.manifest.read_bytes()))
    count = 0
    fixture = None
    with (args.output / "observations.jsonl").open("xb") as handle:
        for label, name, probes in cases():
            raw = wire(name, probes)
            expected = reference(helper, name, probes)
            result = module.invoke(raw, output_capacity=131072, workspace_capacity=1024)
            actual = json.loads(result)
            row = dict(case=label, input_hex=raw.hex(), actual_utf8=result.decode(),
                       expected=expected, exact_value=actual == expected,
                       exact_canonical=result == ENCODE(expected).rstrip(b"\n"))
            handle.write(ENCODE(row))
            handle.flush()
            if not row["exact_value"] or not row["exact_canonical"]:
                raise ValueError("original/native observation mismatch: " + label)
            fixture = raw
            count += 1
    invalid = 0
    with (args.output / "controls.jsonl").open("xb") as handle:
        for label, raw in malformed(fixture):
            returned, output, workspace = module.invoke_raw(raw, output_capacity=8192,
                workspace_capacity=1024, output_fill=0xA7, workspace_fill=0x39)
            handle.write(ENCODE(dict(case=label, input_hex=raw.hex(), returned=returned,
                                    output_sha256=SHA(output), workspace_sha256=SHA(workspace))))
            if returned != 0xffffffff or output != bytes([0xA7]) * len(output):
                raise ValueError("malformed input not rejected before output: " + label)
            invalid += 1
        for output_size, workspace_size in ((0, 1024), (1, 1024), (64, 1024), (8192, 0), (8192, 1023)):
            returned, output, workspace = module.invoke_raw(fixture, output_capacity=output_size,
                workspace_capacity=workspace_size, output_fill=0xA7, workspace_fill=0x39)
            handle.write(ENCODE(dict(case="capacity", output_size=output_size,
                workspace_size=workspace_size, returned=returned,
                output_sha256=SHA(output), workspace_sha256=SHA(workspace))))
            if returned != 0xfffffffe:
                raise ValueError("short buffer status differs")
            invalid += 1
    assert args.original.read_bytes() == original
    result = dict(schema="hepta.runtime.service-status-observation.qualification.v1",
                  original_sha256=SHA(original), manifest_sha256=SHA(args.manifest.read_bytes()),
                  native_image_sha256=module.metadata["image_sha256"],
                  source_sha256=module.metadata["source_sha256"],
                  exact_original_observations=count, admission_controls=invalid,
                  native_image_executed=True, semantic_python_fallback=False,
                  public_route_qualified=False, transport_qualified=False,
                  environment_ownership_qualified=False, darwin_qualified=False,
                  full_service_status_tool_qualified=False, whole_runtime_replaced=False,
                  files={p.name: dict(bytes=p.stat().st_size, sha256=SHA(p.read_bytes()))
                         for p in args.output.iterdir() if p.is_file()}, passed=True)
    (args.output / "RESULT.json").write_bytes(ENCODE(result))
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
