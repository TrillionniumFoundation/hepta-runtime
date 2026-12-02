# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pure fixture construction. Only the complete original Rust observer supplies expected results."""
from pathlib import Path
import argparse
import hashlib
import json

def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)

def cases():
    rows = []
    def add(label, raw, order=..., operations=("input", "mcp_input")):
        for operation in operations:
            request = {"op": operation, "raw": raw}
            if operation == "mcp_input" and order is not ...:
                request["argument_keys"] = order
            rows.append({"ordinal": len(rows), "label": label + ":" + operation,
                         "request_json": encode(request)})
    def numeric(label, field, token):
        raw = '{"path":"/original/input","' + field + '":' + token + '}'
        for operation in ("input", "mcp_input"):
            rows.append({"ordinal": len(rows), "label": label + ":" + operation,
                         "request_json": '{"op":' + encode(operation) + ',"raw":' + raw + '}'})
    for ordinal, value in enumerate((None, False, True, 0, 1, -1, "", "path", [], [1], {}, {"x": 1})):
        add("root-" + str(ordinal), value)
    paths = [None, False, True, 0, 1, -1, [], [1], {}, "", "/", "//", "/x", "relative",
             ".", "..", "./x", "../x", "~", "~/x", "C:/x", "C:\\x", "\\\\server\\x",
             "\x00", "/a\x00b", "\x00/", "😀", "/😀", "/e\u0301", "/é",
             "/\u2028", "/\u2029", "/\ufeff", "/\u0085", "/\n", "/\\", "/\""]
    for ordinal, path in enumerate(paths):
        add("path-" + str(ordinal), {"path": path})
    numbers = ["0", "-0", "0.0", "-0.0", "1", "1.0", "1e0", "-1", "-1.0",
               "0.5", "-0.5", "63", "64", "65", "255", "256", "257",
               "67108863", "67108864", "536870911", "536870912", "536870913",
               "9007199254740990", "9007199254740991", "9007199254740992",
               "9007199254740993", "-9007199254740991", "-9007199254740992",
               "9223372036854775807", "-9223372036854775808", "18446744073709551615",
               "18446744073709551616", "18446744073709555712",
               "0.99999999999999999", "0.9999999999999999",
               "255.99999999999999", "256.00000000000001",
               "536870911.99999999", "536870912.00000001",
               "1e-400", "-1e-400", "5e-324", "-5e-324",
               "1.7976931348623157e308", "-1.7976931348623157e308"]
    for field in ("max_file_bytes", "max_entries"):
        for ordinal, token in enumerate(numbers):
            numeric(field + "-number-" + str(ordinal), field, token)
        for ordinal, value in enumerate((None, False, True, "", "1", [], [1], {}, {"length": 1})):
            add(field + "-type-" + str(ordinal), {"path": "/x", field: value})
    whitespace = ["\t", "\n", "\v", "\f", "\r", " ", "\u00a0", "\u1680",
                  *[chr(i) for i in range(0x2000, 0x200b)], "\u2028", "\u2029",
                  "\u202f", "\u205f", "\u3000", "\ufeff"]
    not_whitespace = ["\u0085", "\u180e", "\u200b", "\u2060", "\x00"]
    decimal = ["", " ", "0", "-0", "+0", "1", "+1", "-1", ".1", ".999", "1.", "+.1",
               ".", "+.", "1e", "1e+", "1e-", "1e0", "01", "001.00", "1_0",
               "0x", "0x0", "0x1", "0Xff", "-0x1", "+0x1", "0x1g",
               "0b0", "0b1", "0B10", "0b2", "0o0", "0o1", "0O77", "0o8",
               "Infinity", "+Infinity", "-Infinity", "inf", "+inf", "-inf",
               "INF", "infinity", "INFINITY", "NaN", "nan", "+NaN", "1e999999999999999999999",
               "-1e999999999999999999999", "1e-999999999999999999999",
               "0.9999999999999999444888487687421729788184165954589843749",
               "0.999999999999999944488848768742172978818416595458984375",
               "0.9999999999999999444888487687421729788184165954589843751",
               "0.99999999999999994", "0.99999999999999995",
               "999999999999999944488848768742172978818416595458984375e-54",
               "0000999999999999999944488848768742172978818416595458984375e-54"]
    for ordinal, text in enumerate(decimal):
        add("length-string-" + str(ordinal), {"path": {"length": text}})
    for ordinal, space in enumerate(whitespace + not_whitespace):
        for middle in ("1", "0", ".99999999999999995", "Infinity", "0x1"):
            add("length-trim-" + str(ordinal) + "-" + middle,
                {"path": {"length": space + middle + space}})
    for ordinal, value in enumerate((None, False, True, 0, 1, -1, 0.5, [], [None],
                                   [False], [True], [1], ["1"], [[1]], [[True]], [0, 1],
                                   {}, {"valueOf": 1}, {"toString": None},
                                   [0, {"toString": 0}], [[{"toString": False}]],
                                   {"x": {"toString": None}}, [{"x": {"toString": 0}}])):
        add("length-value-" + str(ordinal), {"path": {"length": value}})
    for depth in (1, 2, 3, 15, 63):
        for leaf in (True, "1", "0", {"toString": None}, None):
            value = leaf
            for _ in range(depth):
                value = [value]
            add("length-nested-" + str(depth) + "-" + encode(leaf), {"path": {"length": value}})
    for token in numbers:
        raw = '{"path":{"length":' + token + '}}'
        rows.append({"ordinal": len(rows), "label": "length-number-" + token,
                     "request_json": '{"op":"mcp_input","raw":' + raw + '}'})
    unknowns = {"z": 1, "a": 2, "__proto__": {"length": 0}, '"': 3, "\\": 4,
                "\x00": 5, "\n": 6, "\u2028": 7, "😀": 8, "é": 9}
    raw = {"path": "/valid", **unknowns}
    for ordinal, order in enumerate((..., None, 1, {}, [], list(unknowns), list(reversed(unknowns)),
                                    ["z", "z", "missing", "__proto__"], ["path"],
                                    ["__proto__", "a", "max_entries", "z"])):
        add("unknown-order-" + str(ordinal), raw, order)
    add("aggregate-order", {"path": "", "max_file_bytes": -1, "max_entries": 257, "z": 0, "a": 0})
    add("exception-drops-prior", {"path": {"length": [0, {"toString": None}]},
                                "max_file_bytes": -1, "max_entries": 0, "unknown": 1})
    add("absolute-after-all-fields", {"path": "relative", "max_entries": 0, "z": 0})
    add("proto-only", {"path": "/valid", "__proto__": None})
    add("large-key", {"path": "/valid", "k" * 70000: 0})
    add("large-order-duplicates", {"path": "/valid", "x": 0}, ["x"] * 8193,
        operations=("mcp_input",))
    # A literal LF delimits records. U+2028/U+2029 remain part of JSON strings.
    return rows

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    rows = cases()
    payload = b"".join(encode(row).encode("utf-8") + b"\n" for row in rows)
    (args.output / "cases.jsonl").write_bytes(payload)
    manifest = {"schema": "hepta.runtime.rea-elf-input-case-plan.v1", "cases": len(rows),
                "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
                "expected_results": "Not generated; complete original hia-rea-pure-original input/mcp_input only",
                "semantic_python_oracle": False, "native_execution": False,
                "native_hia_qualified": False, "public_worker_qualified": False,
                "whole_runtime_qualified": False}
    (args.output / "manifest.json").write_text(encode(manifest) + "\n")
    print(encode(manifest), flush=True)

if __name__ == "__main__":
    main()
