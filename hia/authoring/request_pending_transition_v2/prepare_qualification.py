#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare full-string typed fixtures and unchanged original Rust policy bodies.

This is a finite input preparation step. It does not execute Rust or native HIA,
grant qualification, change the active runtime, or impose a new input domain.
"""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = "17ad19473e54624f2acde224a7e4fed66b24b0b6"
INDEX_PATH = "src/mcp/runtime/request_archive_index.rs"
AUDIT_PATH = "src/mcp/runtime/request_audit.rs"
OWNER_SHA = "1e9b09402344924e77d55d8b989c63315719b32dc076476bb0232724f9481859"
AUDIT_SHA = "aa321326aec60dd3c1e56246c7c01b7e4e394202355c08e2b44de42b40f8bd10"
MASK = (1 << 64) - 1


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def q(*words):
    return struct.pack("<" + "Q" * len(words), *(word & MASK for word in words))


def word(raw, at):
    return struct.unpack_from("<Q", raw, at)[0]


def block(source, marker):
    start = source.index(marker)
    opening = source.index("{", start)
    depth = 0
    for at in range(opening, len(source)):
        if source[at] == "{":
            depth += 1
        elif source[at] == "}":
            depth -= 1
            if depth == 0:
                return source[start:at + 1]
    raise ValueError("unclosed original source block")


def original_parts(runtime):
    raw = subprocess.check_output(["git", "-C", str(runtime), "show", BASE + ":" + INDEX_PATH])
    audit = subprocess.check_output(["git", "-C", str(runtime), "show", BASE + ":" + AUDIT_PATH])
    require(pin(raw)["sha256"] == OWNER_SHA and pin(audit)["sha256"] == AUDIT_SHA,
            "original production owner identity changed")
    text = raw.decode("utf-8")
    audit_text = audit.decode("utf-8")
    start = text.index("\t\t\tif *key != id(&entry.record.request_id)? {", text.index("impl PendingView"))
    end_marker = "\t\t\tview.entries.insert(*key, entry.clone());"
    end = text.index(end_marker, start) + len(end_marker)
    transition_body = text[start:end]
    start = text.index("\tfn changed_count(")
    count_body = text[start:text.index("\n\tfn totals(", start)]
    functions = {
        "id": block(text, "fn id(value: &str) -> Result<Id> {"),
        "valid_tool": block(audit_text, "fn valid_tool(value: &str) -> bool {"),
        "state_key": block(text, "fn state_key(record: &Record) -> Result<Vec<u8>> {"),
        "tool_key": block(text, "fn tool_key(record: &Record) -> Result<Vec<u8>> {"),
        "transition": transition_body,
        "changed_count": count_body,
    }
    require(pin(transition_body.encode())["sha256"] == "37f57764ed86f1488ac4fbe3cc0a49ba6ebf18378411bc8c97e92f8a18a4a7be",
            "original PendingView transition body changed")
    require(pin(count_body.encode())["sha256"] == "a38f01bd946505af83692271e23c5784f09b8e5b7de4765d286767e117e905e3",
            "original checked count body changed")
    schemas = {
        "DurableState": block(audit_text, "enum DurableState {"),
        "Record": block(audit_text, "pub(super) struct Record<S> {"),
        "FileStamp": block(text, "struct FileStamp {"),
        "Entry": block(text, "struct Entry {"),
    }
    # Only serde derives and module visibility are absent in the std-only
    # fixture adapter. Every field and its width remain the production schema.
    typed = "#[derive(Clone, Copy, PartialEq, Eq)]\n" + schemas["DurableState"] + "\n"
    typed += "#[derive(Clone, PartialEq, Eq)]\n" + schemas["Record"].replace("pub(super) ", "").replace("struct Record<S>", "struct RecordFields<S>") + "\n"
    typed += "type Record = RecordFields<String>;\n"
    typed += "#[derive(Clone, Copy, PartialEq, Eq)]\n" + schemas["FileStamp"] + "\n"
    typed += "#[derive(Clone)]\n" + schemas["Entry"]
    return raw, audit, functions, schemas, typed


def record(**overrides):
    value = {"request_id": "1" * 64, "owner": "a" * 64, "tool_name": "host_list",
             "state": 0, "accepted": 10, "elapsed": None,
             "stamp": [1, 2, 0o100600, 1000, 1, 123, 7, 8, 9, 10]}
    value.update(overrides)
    return value


def encode_transition(new, old=None, key=None):
    key = bytes.fromhex(new["request_id"]) if key is None else key
    require(len(key) == 32, "fixture key width")
    raw = bytearray(400)
    raw[:8] = b"HAPD0002"
    raw[8:24] = q(2, int(old is not None))
    raw[32:64] = key
    for number, value in enumerate([new] + ([] if old is None else [old])):
        base = 64 + number * 168
        for field, name in enumerate(("request_id", "owner", "tool_name")):
            payload = value[name].encode("utf-8")
            raw[base + 16 * field:base + 16 * field + 16] = q(len(raw), len(payload))
            raw.extend(payload)
        elapsed = value["elapsed"]
        raw[base + 48:base + 168] = q(value["state"], value["accepted"] & MASK,
            value["accepted"] >> 64, int(elapsed is not None), 0 if elapsed is None else elapsed,
            *value["stamp"])
    raw[24:32] = q(len(raw))
    return bytes(raw)


def encode_key(original, key):
    source = original.encode("utf-8")
    header = q(2, len(source), 0) + key
    native = b"HAPK0002" + header + (source if len(source) == 64 else bytes(64))
    oracle = b"HAPKO002" + header + source
    require(len(native) == 128, "key admission frame width")
    return native, oracle


def v1_record(raw):
    return record(request_id=raw[:32].hex(), owner=raw[32:64].hex(),
                  tool_name=raw[72:72 + word(raw, 64)].decode("utf-8"),
                  state=word(raw, 136), accepted=word(raw, 144) | (word(raw, 152) << 64),
                  elapsed=word(raw, 168) if word(raw, 160) else None,
                  stamp=[word(raw, at) for at in range(176, 256, 8)])


def fixture_cases(v1_prepared):
    rows = []

    def add(name, wire, oracle=None, family="transition"):
        rows.append({"name": name, "family": family, "wire_hex": wire.hex(),
                     "oracle_wire_hex": (wire if oracle is None else oracle).hex()})

    original_cases = json.loads((v1_prepared / "cases.json").read_bytes())
    original_wire = (v1_prepared / "oracle-input.bin").read_bytes()
    meta = json.loads((v1_prepared / "PREPARED.json").read_bytes())
    reconstructed = b"".join(struct.pack("<I", len(bytes.fromhex(row["wire_hex"]))) + bytes.fromhex(row["wire_hex"]) for row in original_cases)
    require(reconstructed == original_wire and pin(original_wire) == meta["input"] and meta["cases"] == len(original_cases) == 432,
            "retained v1 typed fixture source changed")
    for row in original_cases:
        wire = bytes.fromhex(row["wire_hex"])
        if wire[:8] == b"HAPC0001":
            add("original-" + row["name"], b"HAPC0002" + q(2, word(wire, 16), word(wire, 24)), family="original-count")
        else:
            require(wire[:8] == b"HAPD0001" and len(wire) == 576, "retained v1 fixture envelope")
            new = v1_record(wire[64:320])
            old = v1_record(wire[320:576]) if word(wire, 16) else None
            add("original-" + row["name"], encode_transition(new, old, wire[32:64]), family="original-transition")

    key = b"\x11" * 32
    keys = ["", "1" * 63, "1" * 64, "c" * 64, "1" * 65, "1" * 65537,
            "A" * 64, "\0" * 64, "é" * 32, "😀" * 16,
            "f" * 63 + "g", "g" + "1" * 63, "2" * 63 + "G"]
    for index, original in enumerate(keys):
        native, oracle = encode_key(original, key)
        add(f"key-full-string-{index}", native, oracle, "prelookup-key")
    # Every invalid position must win over a key mismatch at an earlier byte.
    for position in range(64):
        original = "2" * position + "G" + "1" * (63 - position)
        native, oracle = encode_key(original, key)
        add(f"key-invalid-digit-at-{position}", native, oracle, "prelookup-key")

    for case in range(10):
        old = record()
        new = record()
        if case in (0, 1):
            old.update(owner="short", tool_name="INVALID")
            new = copy.deepcopy(old)
            if case == 1:
                new["stamp"][1] += 1
        elif case == 2:
            new.update(owner="short", tool_name="INVALID")
        elif case == 3:
            old.update(owner="short", tool_name="INVALID")
        elif case == 4:
            old["tool_name"] = new["tool_name"] = "INVALID"
            new["stamp"][1] += 1
        elif case == 5:
            old.update(state=1, tool_name="INVALID", elapsed=1)
            new = copy.deepcopy(old)
            new["elapsed"] = 2
        elif case in (6, 7, 8):
            old["request_id"] = "invalid"
            if case in (7, 8):
                old.update(state=1, elapsed=1)
            if case == 7:
                new.update(state=1, elapsed=1)
        else:
            old.update(state=1, elapsed=1)
            new.update(owner="short", tool_name="INVALID")
        add(f"real-redb-legacy-{case}", encode_transition(new, old, key), family="ten-legacy-regressions")

    values = ["", "short", "A" * 64, "\0" * 64, "é" * 32, "😀" * 16,
              "_" * 65, "x" * 65537, "e\u0301", "é"]
    for index, value in enumerate(values):
        for old_state in range(3):
            old = record(owner=value, tool_name=value, state=old_state,
                         elapsed=None if old_state == 0 else MASK)
            add(f"invalid-equal-{index}-{old_state}", encode_transition(old, old, key), family="early-keep")
            stamped = copy.deepcopy(old)
            stamped["stamp"][1] += 1
            add(f"invalid-stamp-only-{index}-{old_state}", encode_transition(stamped, old, key), family="ordered-owner-error")
            new = copy.deepcopy(old)
            new["tool_name"] += "a"
            add(f"full-tool-identity-{index}-{old_state}", encode_transition(new, old, key), family="full-string-identity")
            new = copy.deepcopy(old)
            new["owner"] += "a"
            add(f"full-owner-identity-{index}-{old_state}", encode_transition(new, old, key), family="full-string-identity")
            for new_state in range(3):
                new = copy.deepcopy(old)
                new.update(state=new_state, elapsed=None if new_state == 0 else 7)
                add(f"invalid-state-{index}-{old_state}-{new_state}", encode_transition(new, old, key), family="legacy-state-order")
        add(f"absent-invalid-owner-and-tool-{index}", encode_transition(record(owner=value, tool_name=value), None, key), family="absent-owner-first")
        add(f"absent-invalid-tool-{index}", encode_transition(record(tool_name=value), None, key), family="absent-tool")

    for owner in ("A" * 64, "é", "e\u0301", "a" * 64):
        for tool in ("", "INVALID", "host_list", "_" * 64):
            old = record(owner=owner, tool_name=tool, state=1, elapsed=1)
            new = copy.deepcopy(old)
            new["accepted"] += 1 << 64
            new.update(state=0, elapsed=None)
            add(f"u128-identity-before-ignore-{len(rows)}", encode_transition(new, old, key), family="u128-identity-order")

    for state in range(3):
        for old_request in ("", "invalid", "A" * 64, "\0" * 64, "é" * 32, "1" * 65537):
            old = record(request_id=old_request, state=state, elapsed=MASK)
            for new_state in range(3):
                new = record(state=new_state, elapsed=MASK)
                add(f"old-request-domain-{len(rows)}", encode_transition(new, old, key), family="old-request-not-immutable-id")

    extreme = record(accepted=(1 << 128) - 1, elapsed=MASK,
        stamp=[MASK, MASK, (1 << 32) - 1, (1 << 32) - 1, MASK, MASK,
               -(1 << 63), (1 << 63) - 1, -1, -2])
    add("all-full-width-fields-identical", encode_transition(extreme, extreme, key), family="full-width")
    changed = copy.deepcopy(extreme)
    changed["stamp"][1] -= 1
    add("all-full-width-fields-stamp-only", encode_transition(changed, extreme, key), family="full-width")
    names = [row["name"] for row in rows]
    require(len(names) == len(set(names)), "duplicate fixture identity")
    return rows, {"cases": len(original_cases), "prepared_receipt": pin((v1_prepared / "PREPARED.json").read_bytes()),
                  "input": pin(original_wire), "cases_file": pin((v1_prepared / "cases.json").read_bytes())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--v1-prepared", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and __debug__, "use Python -I -B without optimization")
    index, audit, functions, schemas, typed = original_parts(args.runtime)
    template = (HERE / "oracle_template.rs").read_text()
    replacements = {
        "ORIGINAL_TYPED_FIELDS_WITHOUT_SERDE": typed,
        "ORIGINAL_ID": functions["id"], "ORIGINAL_VALID_TOOL": functions["valid_tool"],
        "ORIGINAL_KEY_FUNCTIONS": functions["state_key"] + "\n" + functions["tool_key"],
        "ORIGINAL_CHANGED_COUNT": functions["changed_count"], "ORIGINAL_TRANSITION": functions["transition"],
    }
    oracle = template
    for label, body in replacements.items():
        marker = "/* " + label + " */"
        require(oracle.count(marker) == 1, "oracle source insertion marker changed: " + label)
        oracle = oracle.replace(marker, body)
    require(all(body in oracle for body in functions.values()), "an original business function was changed")
    rows, retained = fixture_cases(args.v1_prepared)
    payload = b"".join(q(len(bytes.fromhex(row["oracle_wire_hex"]))) + bytes.fromhex(row["oracle_wire_hex"]) for row in rows)
    native = b"".join(q(len(bytes.fromhex(row["wire_hex"]))) + bytes.fromhex(row["wire_hex"]) for row in rows)
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    (output / "oracle.rs").write_text(oracle)
    (output / "cases.json").write_text(json.dumps(rows, sort_keys=True, indent=2) + "\n")
    (output / "oracle-input.bin").write_bytes(payload)
    (output / "native-input.bin").write_bytes(native)
    parts = output / "original-production-parts"
    parts.mkdir()
    for name, body in functions.items():
        (parts / (name + ".rs.txt")).write_text(body)
    metadata = {"schema": "hepta.runtime.request-pending-transition.oracle-inputs.v2",
        "status": "PREPARED_NOT_EXECUTED", "original_commit": BASE,
        "original_sources": {INDEX_PATH: pin(index), AUDIT_PATH: pin(audit)},
        "original_functions": {name: pin(body.encode()) for name, body in functions.items()},
        "original_typed_schemas": {name: pin(body.encode()) for name, body in schemas.items()},
        "unchanged_production_bodies": True, "typed_schema_changes": ["omit serde derives and attributes", "remove private module visibility", "name generic fixture RecordFields<String>"],
        "oracle_template": pin(template.encode()), "oracle_source": pin(oracle.encode()),
        "retained_v1_inputs": retained, "cases": len(rows),
        "families": {name: sum(row["family"] == name for row in rows) for name in sorted({row["family"] for row in rows})},
        "oracle_input": pin(payload), "native_input": pin(native),
        "cases_file": pin((output / "cases.json").read_bytes()),
        "full_typed_strings_preserved": True, "key_oracle_retains_original_request_string": True,
        "original_json_decode_executed": False, "rust_executed": False,
        "native_executed": False, "production_activated": False}
    (output / "PREPARED.json").write_text(json.dumps(metadata, sort_keys=True, indent=2) + "\n")
    print(json.dumps(metadata, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
