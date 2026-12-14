# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Test inputs only; expected reports always come from the unchanged Rust oracle."""
import hashlib
import json
from pathlib import Path
import subprocess

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def encode_map(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def vlq(value):
    encoded = abs(value) * 2 + int(value < 0)
    assert encoded <= 0xffffffff
    result = ""
    while True:
        digit = encoded & 31
        encoded >>= 5
        result += ALPHABET[digit | (32 if encoded else 0)]
        if not encoded:
            return result


def mappings(positions):
    previous = [0, 0, 0, 0, 0]
    result = []
    for record in positions:
        fields = []
        for i, value in enumerate(record):
            fields.append(vlq(value - previous[i]))
            previous[i] = value
        result.append("".join(fields))
    return ",".join(result)


def vectors(oracle, output):
    result = []

    def add(label, value, collection="summary", offset=0, limit=256, position=None):
        result.append((label, value if isinstance(value, bytes) else encode_map(value),
                       collection, offset, limit, position))

    all_escapes = ''.join(chr(i) for i in range(32)) + '"\\/<>é😀\u2028\u2029'
    escaped = {"version": 3, "file": all_escapes, "sourceRoot": all_escapes,
               "sources": [None, "", all_escapes], "names": [all_escapes, "", "名字😀"],
               "sourcesContent": [None, "", "😀\r\nx\rY\n\u2028Z\u2029"],
               "ignoreList": [2, 2],
               "mappings": mappings([[0, 0, 0, 0, 0], [1, 1, 0, 0, 1], [2, 2, 0, 1, 2]])}
    add("names-escaped", escaped, "names")
    add("escaped-mappings", escaped, "mappings", position={"line": 1, "column": 2})
    add("names-page", escaped, "names", 1, 1)
    add("names-page-at-end", escaped, "names", 3, 256)
    add("no-recorded-mapping", {"version": 3, "mappings": ";A"},
        position={"line": 1, "column": 0xffffffff})
    add("explicitly-unmapped", {"version": 3, "mappings": "A"}, "mappings",
        position={"line": 1, "column": 0})
    add("embedded-empty", {"version": 3, "sourceRoot": "", "sources": [None],
        "sourcesContent": [""], "mappings": mappings([[0, 0, 0, 0], [1, 0, 0, 1]])}, "mappings")
    points = [(0, 0), (0, 1), (0, 2), (0, 3), (1, 0), (1, 1), (1, 2),
              (2, 1), (3, 0), (4, 1), (5, 0), (5, 1), (99, 0)]
    add("utf16-boundaries", {"version": 3, "sources": ["x"],
        "sourcesContent": ["😀\r\nx\rY\n\u2028Z\u2029"],
        "mappings": mappings([[i, 0, line, column] for i, (line, column) in enumerate(points)])},
        "mappings", position={"line": 1, "column": 0xffffffff})
    add("coordinate-boundaries", {"version": 3, "sources": ["x"],
        "mappings": mappings([[2147483647, 0, 2147483647, 2147483647],
                              [4294967294, 0, 4294967294, 4294967294]])}, "mappings",
        position={"line": 0xffffffff, "column": 0xffffffff})
    add("source-count-16384", {"version": 3, "sources": [None] * 16384, "mappings": ""},
        "sources", 16383, 1)
    add("name-count-16384", {"version": 3, "names": [""] * 16384, "mappings": ""},
        "names", 16383, 1)
    add("offset-outside-selected", {"version": 3, "mappings": ""}, "names", 1, 1)
    crowded = {"version": 3, "mappings": ",".join(["A"] * 257)}
    add("query-257", crowded, "mappings", position={"line": 1, "column": 0})
    add("offset-before-query-257", crowded, "names", 1, 1, {"line": 1, "column": 0})
    add("query-before-response-quota", {"version": 3, "sources": ["s" * 16384],
        "sourceRoot": "r" * 16384, "mappings": ",".join(["AAAA"] * 257)}, "mappings",
        position={"line": 1, "column": 0})
    add("empty-primary-ignore", {"version": 3, "sources": ["x"], "ignoreList": [],
        "x_google_ignoreList": [999], "mappings": "AAAA"}, "mappings")
    add("shared-content-payloads", {"version": 3, "sources": ["a", "b"],
        "sourcesContent": ["\r\n😀", "\r\n😀"],
        "mappings": mappings([[0, 0, 1, 1], [1, 1, 1, 2]])}, "sources")
    # Observe the exact original serializer before choosing a boundary input.
    # This is test-data calibration, never construction of semantic output.
    calibration = output / "quota-calibration"
    calibration.mkdir()
    value = {"version": 3, "file": "", "names": ["x" * 16384] * 63, "mappings": ""}
    request = {"op": "report", "request": {"text": encode_map(value).decode(),
        "expected_analysis_sha256": None, "collection": "names", "offset": 0,
        "limit": 256, "generated_position": None}}
    raw_request = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
    child = subprocess.run([str(oracle)], input=raw_request, capture_output=True, timeout=30)
    (calibration / "request.jsonl").write_bytes(raw_request)
    (calibration / "stdout.jsonl").write_bytes(child.stdout)
    (calibration / "stderr.log").write_bytes(child.stderr)
    assert child.returncode == 0
    observed = json.loads(child.stdout)
    assert observed["ok"]
    raw = child.stdout.rstrip(b"\r\n")
    prefix = b'{"ok":true,"report":'
    assert raw.startswith(prefix) and raw.endswith(b"}")
    raw = raw[len(prefix):-1]
    padding = 1048576 - len(raw)
    assert 1 <= padding <= 16383
    evidence = {"original_report_bytes": len(raw), "original_stdout_sha256": hashlib.sha256(child.stdout).hexdigest(),
                "original_request_sha256": hashlib.sha256(raw_request).hexdigest(),
                "ascii_file_bytes_for_exact_limit": padding, "test_data_only": True}
    (calibration / "CALIBRATION.json").write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n")
    for delta in (-1, 0, 1):
        at = dict(value)
        at["file"] = "p" * (padding + delta)
        add({-1: "response-quota-minus-one", 0: "response-quota-exact", 1: "response-quota-plus-one"}[delta],
            at, "names")
    bare = b'{"version":3,"mappings":""}'
    add("exact-8mib-map-bytes", bare + b" " * ((8 << 20) - len(bare)))
    return result
