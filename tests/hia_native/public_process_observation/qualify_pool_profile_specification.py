#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify HIA Specification values and exact errors against the complete original Rust."""
import argparse
from collections import Counter
import ctypes
import hashlib
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import time

from qualify_controller_startup import Guarded, load_images

INVALID = 0xffffffff
SHORT = 0xfffffffe
DATA = 2097152
MESSAGE = 131072
LIMIT = 262144
MAX_DIAGNOSTIC_BYTES = 6 * LIMIT + 66
OUTPUT_CAPACITY = 2097152
assert MESSAGE + MAX_DIAGNOSTIC_BYTES <= DATA
assert 64 + MAX_DIAGNOSTIC_BYTES <= OUTPUT_CAPACITY
FIELDS = ("schema", "allow_bounded_cached_authentication", "ssh_config", "ssh_config_sha256",
          "known_hosts", "known_hosts_sha256", "ssh_sha256", "false_sha256", "shell_sha256",
          "agent_socket", "socket_parent")
KINDS = (1, 2, 6, 1, 6, 1, 1, 1, 1, 6, 6)
HERE = Path(__file__).resolve().parent


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def fixture_cases():
    result = []
    def add(name, raw, group):
        assert len(raw) <= LIMIT
        result.append({"name": name, "raw": raw, "group": group})
    base = dict(zip(FIELDS, ("hepta-observation-ssh-pool/v1", True, "/tmp/config", "0" * 64,
                "/tmp/known", "1" * 64, "2" * 64, "3" * 64, "4" * 64, "/tmp/agent", "/tmp")))
    raw = encoded(base)
    add("object-canonical", raw, "success")
    add("object-false-is-a-valid-deserialize", encoded(base | {FIELDS[1]: False}), "success")
    add("sequence", encoded(list(base.values())), "success")
    add("sequence-false", encoded([base[n] if i != 1 else False for i, n in enumerate(FIELDS)]), "success")
    add("empty-strings-before-profile-policy", encoded({n: False if i == 1 else "" for i, n in enumerate(FIELDS)}), "success")
    add("whitespace-and-byte-columns", b" \n\t\r " + raw + b" \r\n\t", "success")
    rng = random.Random(0x53504543)
    for turn in range(12):
        keys = list(FIELDS)
        rng.shuffle(keys)
        add("object-permutation-" + str(turn), encoded({n: base[n] for n in keys}), "success")
    key_escaped = b"{" + b",".join(
        (('"' + "".join("\\u%04x" % ord(ch) for ch in key) + '"').encode() + b":" + encoded(value))
        for key, value in base.items()) + b"}"
    add("all-field-names-escaped", key_escaped, "success")
    for label, text in (("nul", "\0"), ("quotes", '\"\\/'), ("controls", "\t\r\n\b\f"),
                        ("cjk", "汉字日本語"), ("non-bmp", "🙂\U0010ffff"),
                        ("combining", "e\u0301"), ("line-separator", "\u2028\u2029"),
                        ("private-unassigned", "\u0378\ue000\U000f0000")):
        add("all-values-" + label, encoded({n: True if i == 1 else text for i, n in enumerate(FIELDS)}), "success")
    ascii_escaped = json.dumps(base | {"schema": "汉字🙂\n"}, ensure_ascii=True, separators=(",", ":")).encode()
    add("surrogate-pair-and-unicode-escapes", ascii_escaped, "success")
    maximum = base | {"schema": ""}
    pad = LIMIT - len(encoded(maximum))
    maximum["schema"] = "x" * pad
    add("complete-original-profile-byte-bound", encoded(maximum), "success")
    add("previous-large-workspace-then-short", raw, "success")
    # Derive ordering and exact data errors: no assertion is modeled here.
    for i, name in enumerate(FIELDS):
        add("missing-" + name, encoded({n: value for n, value in base.items() if n != name}), "missing")
        prefix = b'{"' + name.encode() + b'":' + encoded(base[name])
        for suffix, tail in (
            ("before-value", b',"' + name.encode() + b'":null}'),
            ("before-bad-colon", b',"' + name.encode() + b'" !}'),
            ("at-close", b',"' + name.encode() + b'"}'),
            ("escaped", b',"' + ("\\u%04x" % ord(name[0])).encode() + name[1:].encode() + b'":false}'),
        ):
            add("duplicate-" + name + "-" + suffix, prefix + tail, "duplicate")
    add("empty-map-missing-first", b"{}", "missing")
    for key in ("unknown", "", "schemaX", "SCHEMA", "a\nb", 'a`b', "汉字", "allow_bounded_cached_authenticatioN"):
        quoted = encoded(key)
        for label, suffix in (("colon", b":null}"), ("bad-colon", b" !}"), ("close", b"}"), ("eof", b"")):
            add("unknown-" + str(len(result)) + "-" + label, b"{" + quoted + suffix, "unknown")
    add("unknown-after-complete", raw[:-1] + b',"tail":0}', "unknown")
    add("unknown-before-invalid-utf8-value", b'{"z":"\xff"}', "unknown")
    add("unknown-before-deep-value", b'{"z":' + b"[" * 150 + b"0" + b"]" * 150 + b"}", "unknown")
    for count in range(11):
        add("sequence-length-" + str(count), encoded(list(base.values())[:count]), "sequence")
    seq = encoded(list(base.values()))
    for suffix in (b",0]", b",null]", b",]", b" x]", b",", b"", b"\n , \n]"):
        add("sequence-end-" + str(len(result)), seq[:-1] + suffix, "sequence")
    primitives = (b"null", b"true", b"false", b"0", b"-1", b"1.5", b"1e30", b'""',
                  b'"s\\n\\t\\u0000"', b"[]", b"{}", b"[1", b"{", b'"')
    for index, name in enumerate(FIELDS):
        for value in primitives:
            add("typed-" + name + "-" + str(len(result)), b'{"' + name.encode() + b'":' + value + b"}", "typed")
    for value in primitives + (b"NaN", b"Infinity", b"undefined", b"+1", b".1"):
        add("root-" + str(len(result)), value, "root")
    numbers = [b"-0", b"0.0", b"-0.0", b"1e0", b"1e-7", b"1e-6", b"1e21", b"1e22",
        b"18446744073709551615", b"18446744073709551616", b"-9223372036854775808", b"-9223372036854775809",
        b"9007199254740991", b"9007199254740993", b"5e-324", b"2e-324", b"-1e-400",
        b"1.7976931348623157e308", b"1.7976931348623159e308", b"1e309", b"1e-309", b"1e-999999",
        b"0e999999", b"1e999999", b"1.00000000000000011102230246251565404236316680908203125",
        b"01", b"-01", b"-", b"1.", b"1e", b"1e+", b"1e-", b"1.2.3", b"1e2x",
        b"9" * 400, b"0." + b"0" * 400 + b"1"]
    for power in (-308, -100, -10, -1, 0, 1, 10, 100, 308):
        numbers += [("1.2345678901234567e" + str(power)).encode(), ("-9.999999999999999e" + str(power)).encode()]
    for _ in range(48):
        bits = rng.getrandbits(64)
        value = struct.unpack("<d", struct.pack("<Q", bits))[0]
        if value == value and abs(value) != float("inf"):
            numbers.append(repr(value).encode())
    for value in numbers:
        add("typed-number-" + str(len(result)), b'{"ssh_config":' + value + b"}", "numbers")
    # Exact UTF-8 validation, escape precedence, Unicode debug and byte columns.
    string_bodies = [b"\xff", b"\xc0\x80", b"\xc2", b"\xed\xa0\x80", b"\xf4\x90\x80\x80",
        b"\xf0\x9f", b"\x80", b"\\x", b"\\u", b"\\u12", b"\\uXXXX", b"\\uD800",
        b"\\uDC00", b"\\uD800\\u0041", b"\\uD800x", b"\\uD800\\uD800",
        b"\\uD800\\uDC00", b"\\u0000", b"\\u007f", b"\\u0085", b"\n", b"\r", b"\0"]
    for content in string_bodies:
        for prefix, suffix in ((b'{"schema":"', b'"}'), (b'{"allow_bounded_cached_authentication":"', b'"}'),
                               (b'{"', b'":0}')):
            add("string-lex-" + str(len(result)), prefix + content + suffix, "strings")
    for point in (0, 1, 9, 10, 13, 31, 34, 92, 127, 128, 159, 173, 0x300, 0x378,
                  0x600, 0x200b, 0x2028, 0x2029, 0x2060, 0xd7ff, 0xe000, 0xffff,
                  0x10000, 0x1f642, 0xf0000, 0x10ffff):
        add("rust-debug-scalar-" + str(point), b'{"allow_bounded_cached_authentication":' + encoded(chr(point)) + b"}", "strings")
    for prefix in (b"", b" \n", "汉字".encode(), b"\r\n\t", b"\n\n\n"):
        add("line-column-invalid-prefix-" + str(len(result)), prefix + b'{"schema":false}', "syntax")
    # Every truncation of a small valid object exercises original EOF precedence.
    compact = encoded({n: True if i == 1 else "" for i, n in enumerate(FIELDS)})
    for size in range(len(compact)):
        add("truncation-" + str(size), compact[:size], "syntax")
    for value in (b"", b" ", b"[", b"{", b"{]", b"[}", b"{0:0}", b"{true:0}", b'{"schema"}',
                  b'{"schema":}', b'{"schema":,}', b'{"schema":"",}', b"[true,]", b'["",]',
                  b'["",true,]', b'["" true]', b'{"schema":"x" "ssh_config":""}', b"\xef\xbb\xbf{}"):
        add("syntax-" + str(len(result)), value, "syntax")
    for tail in (b"null", b"[]", b"{}", b"\0", b"\xff", b",", b"\nfalse"):
        add("complete-object-tail-" + str(len(result)), raw + tail, "syntax")
    # Seeded byte mutations compare actual original output, including precedence.
    for index in range(96):
        mutated = bytearray(compact)
        at = rng.randrange(len(mutated))
        mutated[at] = rng.choice([0, 9, 10, 32, 34, 44, 58, 91, 93, 123, 125, 128, 255])
        add("seeded-byte-mutation-" + str(index), bytes(mutated), "mutation")
    # Retain the previous multibyte expansion case in the complete original list.
    text = "\u0080" * ((LIMIT - 64) // 2)
    add("bounded-debug-expansion", b'{"allow_bounded_cached_authentication":' + encoded(text) + b"}", "strings")
    # DEL is legal unescaped JSON and expands from one input byte to six Debug
    # bytes. Both new inputs use the complete unchanged original byte limit.
    add("original-limit-root-del-debug-expansion",
        b'"' + b"\x7f" * (LIMIT - 2) + b'"', "diagnostic-boundary")
    prefix, suffix = b'{"allow_bounded_cached_authentication":"', b'"}'
    add("original-limit-bool-del-debug-expansion",
        prefix + b"\x7f" * (LIMIT - len(prefix) - len(suffix)) + suffix, "diagnostic-boundary")
    assert len({row["name"] for row in result}) == len(result)
    return result


def native_request(raw):
    return b"HPOSJQ01" + struct.pack("<2Q", 1, len(raw)) + raw


class Native:
    def __init__(self, image):
        self.image = image
        # Never truncate the returned machine register to a 32-bit status.
        image._entry.restype = ctypes.c_uint64
        self.output = Guarded(OUTPUT_CAPACITY)
        self.work = Guarded(DATA + 2 * LIMIT + 8)
        self.calls = 0

    def call(self, wire, output=None, work=None):
        out = self.output if output is None else output
        scratch = self.work if work is None else work
        source = ctypes.create_string_buffer(wire, len(wire))
        assert len(wire) <= self.image.metadata["input_capacity"]
        assert out.size <= self.image.metadata["output_capacity"]
        assert scratch.size <= self.image.metadata["workspace_capacity"]
        value = self.image._entry(ctypes.addressof(source), len(wire), out.address, out.size,
                                  scratch.address, scratch.size)
        self.calls += 1
        assert source.raw == wire
        return value

    def observe(self, raw):
        count = self.call(native_request(raw))
        if not 64 <= count <= self.output.size:
            return {"unexpected_native_status_u64": count}
        wire = self.output.read(count)
        words = struct.unpack_from("<7Q", wire, 8)
        status, category, line, column, size, reserved1, reserved2 = words
        assert wire[:8] == b"HPOSJP01" and reserved1 == reserved2 == 0
        assert count == 64 + size
        if status == 1:
            assert category in (1, 2, 3)
            return {"ok": False, "error": wire[64:].decode(), "line": line, "column": column,
                    "category": {1: "Syntax", 2: "Eof", 3: "Data"}[category]}
        assert status == 0 and category == 11 and line == column == 0
        assert size >= 352
        fields, cursor = [], 352
        for index, expected in enumerate(KINDS):
            kind, offset, extent, value = struct.unpack_from("<4Q", wire, 64 + 32 * index)
            assert kind == expected
            if kind == 2:
                assert offset == extent == 0 and value in (0, 1)
                fields.append({"kind": kind, "value": bool(value)})
            else:
                assert value == 0 and offset == cursor and offset + extent <= size
                fields.append({"kind": kind, "bytes": wire[64+offset:64+offset+extent].hex()})
                cursor += extent
        assert cursor == size
        return {"ok": True, "fields": fields}

    def controls(self, good, bad, boundary_cases):
        rows = []
        before = self.calls
        valid = native_request(good)
        malformed = [
            ("empty", b""), ("short-header", valid[:23]),
            ("wrong-magic", b"XXXXXXXX" + valid[8:]),
            ("wrong-version", valid[:8] + struct.pack("<Q", 2) + valid[16:]),
            ("upper-version", valid[:8] + struct.pack("<Q", (1 << 32) | 1) + valid[16:]),
            ("upper-extent", valid[:16] + struct.pack("<Q", (1 << 32) | len(good)) + good),
            ("extent-minus-one", valid[:16] + struct.pack("<Q", len(good)-1) + good),
            ("extent-plus-one", valid[:16] + struct.pack("<Q", len(good)+1) + good),
            ("extra-byte", valid + b" "),
            ("original-limit-plus-one", native_request(b" " * (LIMIT+1))),
        ]
        for name, wire in malformed:
            ctypes.memset(self.output.address, 0xA6, self.output.size)
            ctypes.memset(self.work.address, 0x5B, self.work.size)
            code = self.call(wire)
            assert code == INVALID and self.output.read(self.output.size) == bytes([0xA6]) * self.output.size
            assert self.work.read(self.work.size) == bytes([0x5B]) * self.work.size
            rows.append({"case": name, "status_u64": code, "output_and_workspace_unchanged": True})
        control_cases = [("success", good), ("typed-error", bad), ("syntax-error", b"{")]
        control_cases.extend((case["name"], case["raw"]) for case in boundary_cases)
        for name, raw in control_cases:
            wire = native_request(raw)
            count = self.call(wire)
            assert 64 <= count < self.output.size
            expected = self.output.read(count)
            for short_size in sorted({0, 63, count-1}):
                with Guarded(short_size) as out:
                    ctypes.memset(out.address, 0xA6, out.size)
                    code = self.call(wire, output=out)
                    assert code == SHORT and out.read(out.size) == bytes([0xA6]) * out.size
                rows.append({"case": name + "-output-" + str(short_size), "status_u64": code, "output_unchanged": True})
            with Guarded(count) as out:
                assert self.call(wire, output=out) == count and out.read(count) == expected
            rows.append({"case": name + "-exact-output", "exact": True})
            need = DATA + 2 * len(raw) + 8
            with Guarded(need-1) as work:
                ctypes.memset(work.address, 0x5B, work.size)
                ctypes.memset(self.output.address, 0xA6, self.output.size)
                code = self.call(wire, work=work)
                assert code == SHORT and self.output.read(self.output.size) == bytes([0xA6]) * self.output.size
                assert work.read(work.size) == bytes([0x5B]) * work.size
            rows.append({"case": name + "-short-workspace", "status_u64": code, "output_and_workspace_unchanged": True})
            with Guarded(need) as work, Guarded(count) as out:
                assert self.call(wire, output=out, work=work) == count and out.read(count) == expected
                assert work.read(need)[DATA:DATA + len(raw)] == raw
            rows.append({"case": name + "-exact-workspace", "exact": True,
                         "exact_output": True, "copied_input_unchanged": True})
        return rows, self.calls - before

    def close(self):
        self.output.close()
        self.work.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "oracle", "output", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime, build, oracle = (p.resolve(strict=True) for p in (args.runtime, args.build, args.oracle))
    output = args.output.absolute()
    output.mkdir(mode=0o700)
    args.report.parent.resolve(strict=True)
    assert not args.report.exists()
    started = time.monotonic_ns()
    proof_raw = (oracle / "BUILD.json").read_bytes()
    proof = json.loads(proof_raw)
    assert proof["exit_code"] == 0 and proof["complete_original_prefix_retained"]
    assert proof["installed_configuration_stub_always_refuses"]
    for name, expected in proof["source_inputs"].items():
        assert pin((runtime / name).read_bytes()) == expected, name
    for name, expected in proof["crate_sources"].items():
        assert pin((oracle / "crate" / name).read_bytes()) == expected, name
    executable = Path(proof["executable"]["path"])
    assert pin(executable.read_bytes()) == {k: proof["executable"][k] for k in ("bytes", "sha256")}
    bridge = (HERE / "pool_profile_specification_original_bridge.rs").read_bytes()
    original = (runtime / "src/mcp/runtime/ssh_observation_profile.rs").read_bytes()
    assert (oracle / "crate/src/mcp/runtime/profile.rs").read_bytes() == original + b"\n" + bridge
    cases = fixture_cases()
    request = b"".join(encoded({"raw": row["raw"].hex()}) + b"\n" for row in cases)
    (output / "original-input.ndjson").write_bytes(request)
    process = subprocess.run([str(executable)], input=request, cwd=runtime,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180, check=False)
    (output / "original-output.ndjson").write_bytes(process.stdout)
    (output / "original.stderr").write_bytes(process.stderr)
    assert process.returncode == 0, (process.returncode, process.stderr.decode(errors="replace"))
    reference = [json.loads(row) for row in process.stdout.splitlines()]
    assert len(reference) == len(cases)
    diagnostic_lengths = [len(row["error"].encode()) for row in reference if not row["ok"]]
    assert max(diagnostic_lengths, default=0) <= MAX_DIAGNOSTIC_BYTES
    boundary_cases = [row for row in cases if row["group"] == "diagnostic-boundary"]
    boundary_observations = []
    for case, expected in zip(cases, reference, strict=True):
        if case["group"] == "diagnostic-boundary":
            assert len(case["raw"]) == LIMIT and not expected["ok"] and expected["category"] == "Data"
            diagnostic_bytes = len(expected["error"].encode())
            if case["name"] == "original-limit-root-del-debug-expansion":
                assert diagnostic_bytes == MAX_DIAGNOSTIC_BYTES
            boundary_observations.append({"case": case["name"], "input_bytes": len(case["raw"]),
                "original_diagnostic_bytes": diagnostic_bytes, "response_bytes": 64 + diagnostic_bytes})
    images = load_images(runtime, build)
    owner = Native(images["pool_profile_specification"])
    observations, differences = [], []
    try:
        for case, expected in zip(cases, reference, strict=True):
            observed = owner.observe(case["raw"])
            row = {"case": case["name"], "group": case["group"], "input": pin(case["raw"]),
                   "original": expected, "native": observed}
            observations.append(row)
            if observed != expected:
                differences.append(row)
        raw_observations = b"".join(encoded(row) + b"\n" for row in observations)
        (output / "comparison.ndjson").write_bytes(raw_observations)
        (output / "DIFFERENCES.json").write_text(json.dumps(differences, sort_keys=True, indent=2) + "\n")
        assert not differences, [(r["case"], r["original"], r["native"]) for r in differences[:8]]
        controls, control_calls = owner.controls(cases[0]["raw"], b'{"ssh_config":1.5}', boundary_cases)
        report = {"status": "PASS", "schema": "hepta.runtime.pool-profile-specification-qualified.v1",
            "source_head": subprocess.check_output(["git", "-C", str(runtime), "rev-parse", "HEAD"]).decode().strip(),
            "scope": "complete original Specification derive only",
            "original_profile_source": pin(original), "original_observer": pin(proof_raw),
            "original_executable": pin(executable.read_bytes()), "original_unchanged_complete_profile": True,
            "original_expected_values_generated_by_serde_json": True,
            "comparison_count": len(cases), "groups": dict(Counter(r["group"] for r in cases)),
            "successes": sum(v["ok"] for v in reference),
            "error_categories": dict(Counter(v["category"] for v in reference if not v["ok"])),
            "framing_capacity_control_records": len(controls), "framing_capacity_native_calls": control_calls,
            "native_calls": owner.calls, "controls": controls, "full_u64_return_observed": True,
            "output_atomic_rejection_controls": True, "whole_original_input_limit": LIMIT,
            "diagnostic_boundary_cases": boundary_observations,
            "maximum_original_diagnostic_bytes": max(diagnostic_lengths, default=0),
            "capacity_contract": {"message_offset": MESSAGE, "data_offset": DATA,
                "maximum_diagnostic_bytes": MAX_DIAGNOSTIC_BYTES,
                "maximum_response_bytes": 64 + MAX_DIAGNOSTIC_BYTES,
                "default_output_capacity": owner.output.size,
                "maximum_workspace_capacity": owner.work.size},
            "construction": pin((build / "CONSTRUCTION.json").read_bytes()),
            "compiler_admission": pin((build / "COMPILER_ADMISSION.json").read_bytes()),
            "comparison": pin(raw_observations), "original_input": pin(request),
            "original_output": pin(process.stdout), "original_stderr": pin(process.stderr),
            "qualification_source": pin(Path(__file__).read_bytes()),
            "elapsed_ns": time.monotonic_ns() - started, "full_profile_qualified": False,
            "public_route_qualified": False}
        args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        print(json.dumps(report, sort_keys=True))
    finally:
        owner.close()
        for image in images.values():
            image.close()


if __name__ == "__main__":
    main()
