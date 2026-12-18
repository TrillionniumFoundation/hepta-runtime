#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author a complete HIA slot-status result owner over original native receipts.

This is an explicit development component. The original SQL snapshot adapter
supplies its observed values and actual receipt bytes. HIA independently checks
their correspondence and owns all result checks, receipt hashing and result JSON
production. Journal/SQLite/image admission remain their original owners.
"""
from __future__ import annotations
import argparse, ast, hashlib, json, sys
from pathlib import Path

CATALOG_SHA = "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
FIELDS = ("arguments", "snapshot", "present", "ledger_receipt", "ledger_identity",
          "catalog_sha256", "request_key", "target_slot", "current", "generation",
          "epoch", "active_artifact", "context", "in_flight_leases",
          "snapshot_is_adoption_authority", "manifest_sha256", "source_sha256", "image_sha256")
ERRORS = {
    4294967240: ["E_HIA_FIELDS", "slot observation has missing or unknown fields"],
    4294967241: ["E_HIA_SLOT_STATUS", "slot observation binding or authority marker differs"],
    4294967242: ["E_HIA_SLOT_STATUS", "an existing slot lacks its active version or context"],
    4294967243: ["E_HIA_FIELDS", "observed slot version has missing or unknown fields"],
    4294967244: ["E_HIA_RANGE", "observed generation must be a canonical u64 decimal string"],
    4294967245: ["E_HIA_RANGE", "observed epoch must be a canonical u64 decimal string"],
    4294967246: ["E_HIA_RANGE", "observed lease count must be a u64 integer"],
    4294967247: ["E_HIA_RANGE", "observed lease count must be a canonical u64 decimal string"],
    4294967248: ["E_HIA_SLOT_NATIVE_CUSTODY", "slot result does not match its actual native receipt"],
    4294967249: ["E_HIA_SLOT_RESULT_INPUT", "slot result input or native identity is invalid"],
}

ENTRY = r'''
def slot_result(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    bound = (length(s) + 1) >> 1
    bound = bound + 1
    if bound > 262144:
        bound = 262144
    if length(s) > 8388608 or length(o) < 16777728 or length(w) < 64 + bound * 56 + length(s) + 32768:
        return 4294967293
    put(o, 48, 262144)
    put(o, 56, 128)
    status = widen(decode_json(s, w, o))
    if status >= 4294967000:
        return status
    index = 0
    while index < get(w, 8):
        record = 64 + index * 56
        if get(w, record) == 7:
            if widen(decimal_convert(s, w, get(w, record + 24), get(w, record + 32))) != 8:
                return 4294967249
        index = index + 1
    code = result_fields(s, o, w)
    restore_order(w)
    return code

def result_fields(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    if exact_keys(w, 0, 126, 6) == 0:
        return 4294967249
    arguments = field(w, 0, 1)
    identity = field(w, 0, 5)
    catalog = field(w, 0, 6)
    if exact_keys(w, arguments, 448, 3) == 0:
        return 4294967249
    if kind(w, field(w, arguments, 7)) != 4 or kind(w, field(w, arguments, 8)) != 4:
        return 4294967249
    if string_equal(w, catalog, field(w, arguments, 6)) == 0 or catalog_ok(w, catalog) == 0:
        return 4294967249
    code = snapshot_fields(s, w, arguments, field(w, 0, 2), field(w, 0, 3))
    if code != 0:
        return code
    if exact_keys(w, identity, 458752, 3) == 0:
        return 4294967249
    if hex_string(w, field(w, identity, 16), 64) == 0 or hex_string(w, field(w, identity, 17), 64) == 0 or hex_string(w, field(w, identity, 18), 64) == 0:
        return 4294967249
    if receipt_fields(s, o, w) == 0:
        return 4294967248
    if receipt_digest(o, w) == 0:
        return 4294967249
    return render_result(s, o, w)

def snapshot_fields(s:readbuf, w:mutbuf, arguments:u64, snapshot:u64, present:u64) -> u64:
    p = length(w) - 32768
    if exact_keys(w, snapshot, 62208, 6) == 0:
        return 4294967240
    if string_equal(w, field(w, snapshot, 8), field(w, arguments, 8)) == 0 or kind(w, field(w, snapshot, 15)) != 1:
        return 4294967241
    present_kind = kind(w, present)
    artifact = field(w, snapshot, 12)
    context = field(w, snapshot, 13)
    if present_kind != 1 and present_kind != 2:
        return 4294967242
    if present_kind == 2 and (kind(w, artifact) == 0 or kind(w, context) == 0):
        return 4294967242
    current = field(w, snapshot, 9)
    if exact_keys(w, current, 3072, 2) == 0:
        return 4294967243
    generation = field(w, current, 10)
    epoch = field(w, current, 11)
    if canonical_u64(s, w, generation, 1) == 0:
        return 4294967244
    put(w, p + 24, get(w, p + 16))
    if canonical_u64(s, w, epoch, 1) == 0:
        return 4294967245
    put(w, p + 32, get(w, p + 16))
    leases = field(w, snapshot, 14)
    if kind(w, leases) != 3:
        return 4294967246
    if canonical_u64(s, w, leases, 0) == 0:
        return 4294967247
    put(w, p + 40, get(w, p + 16))
    return 0

def receipt_digest(o:mutbuf, w:mutbuf) -> u64:
    p = length(w) - 32768
    # Decode exactly the admitted native receipt for HIA SHA-256. The host
    # supplies no receipt digest and cannot replace the bytes with a flag.
    start = get(w, p)
    size = get(w, p + 8)
    index = 0
    while index < size:
        store(o, index, hex_byte(w, start, index))
        index = index + 1
    if widen(hash_sha256(o, w, size)) != 32:
        return 0
    index = 0
    while index < 32:
        value = byte(w, length(w) - 4096 + 1088 + index)
        store(w, p + 512 + index * 2, hex_digit(value >> 4))
        store(w, p + 513 + index * 2, hex_digit(value & 15))
        index = index + 1
    return 1

def render_result(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    p = length(w) - 32768
    arguments = field(w, 0, 1)
    snapshot = field(w, 0, 2)
    identity = field(w, 0, 5)
    put(w, 56, 0)
    text_open(o, w)
    emit_node(s, o, w, field(w, snapshot, 12))
    text_catalog(o, w)
    emit_node(s, o, w, field(w, 0, 6))
    text_context(o, w)
    emit_node(s, o, w, field(w, snapshot, 13))
    text_current(o, w)
    emit_node(s, o, w, field(w, snapshot, 9))
    text_leases(o, w)
    emit_node(s, o, w, field(w, snapshot, 14))
    text_observation(o, w)
    emit_node(s, o, w, field(w, identity, 18))
    text_manifest(o, w)
    emit_node(s, o, w, field(w, identity, 16))
    text_receipt(o, w)
    append_string(o, w, p + 512, 64)
    text_source(o, w)
    emit_node(s, o, w, field(w, identity, 17))
    text_present(o, w)
    emit_node(s, o, w, field(w, 0, 3))
    text_key(o, w)
    emit_node(s, o, w, field(w, arguments, 7))
    text_target(o, w)
    emit_node(s, o, w, field(w, arguments, 8))
    append_byte(o, w, 125)
    if get(w, 56) > 8388608:
        return 4294967293
    return get(w, 56)

def receipt_fields(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    receipt = field(w, 0, 4)
    if kind(w, receipt) != 4:
        return 0
    record = 64 + receipt * 56
    start = get(w, record + 24)
    chars = get(w, record + 32)
    if chars < 128 or (chars & 1) != 0 or hex_string(w, receipt, chars) == 0:
        return 0
    size = chars >> 1
    if hex_word(w, start, 0) != @RESULT_MAGIC@ or hex_word(w, start, 8) != 0 or hex_word(w, start, 56) != 2:
        return 0
    action = hex_word(w, start, 16)
    count = hex_word(w, start, 24)
    leases = hex_word(w, start, 32)
    if action > 1 or hex_word(w, start, 40) != 0 or action + 1 != kind(w, field(w, 0, 3)):
        return 0
    p = length(w) - 32768
    put(w, p, start)
    put(w, p + 8, size)
    if leases != get(w, p + 40):
        return 0
    if action == 0:
        if size != 64 or count != 0 or leases != 0 or hex_word(w, start, 48) != 0:
            return 0
        return absent_fields(w)
    if count != 4 or size < 96 or hex_word(w, start, 48) != size - 96:
        return 0
    return present_fields(s, o, w)

def absent_fields(w:mutbuf) -> u64:
    p = length(w) - 32768
    snapshot = field(w, 0, 2)
    if get(w, p + 24) != 0 or get(w, p + 32) != 0 or kind(w, field(w, snapshot, 13)) != 0 or kind(w, field(w, snapshot, 12)) != 0:
        return 0
    return 1

def present_fields(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    p = length(w) - 32768
    start = get(w, p)
    size = get(w, p + 8)
    remaining = size - 96
    cursor = 96
    index = 0
    while index < 4:
        width = hex_word(w, start, 64 + index * 8)
        if width > remaining:
            return 0
        put(w, p + 80 + index * 8, cursor)
        put(w, p + 112 + index * 8, width)
        remaining = remaining - width
        cursor = cursor + width
        index = index + 1
    if remaining != 0:
        return 0
    snapshot = field(w, 0, 2)
    current = field(w, snapshot, 9)
    if tagged_field(w, start, get(w, p + 80), get(w, p + 112), field(w, current, 10)) == 0:
        return 0
    if tagged_field(w, start, get(w, p + 88), get(w, p + 120), field(w, current, 11)) == 0:
        return 0
    if tagged_field(w, start, get(w, p + 96), get(w, p + 128), field(w, snapshot, 13)) == 0:
        return 0
    put(w, 56, 0)
    count = emit_node(s, o, w, field(w, snapshot, 12))
    if count >= 4294967000 or count != get(w, p + 136):
        return 0
    cursor = get(w, p + 104)
    index = 0
    while index < count:
        if byte(o, index) != hex_byte(w, start, cursor + index):
            return 0
        index = index + 1
    return 1

def tagged_field(w:mutbuf, start:u64, at:u64, width:u64, node:u64) -> u64:
    if kind(w, node) != 4:
        return 0
    record = 64 + node * 56
    size = get(w, record + 32)
    value = get(w, record + 24)
    if width == 0 or width - 1 != size or hex_byte(w, start, at) != 83:
        return 0
    index = 0
    while index < size:
        if byte(w, value + index) != hex_byte(w, start, at + 1 + index):
            return 0
        index = index + 1
    return 1

def canonical_u64(s:readbuf, w:mutbuf, node:u64, string_mode:u64) -> u64:
    if (string_mode == 1 and kind(w, node) != 4) or (string_mode == 0 and kind(w, node) != 3):
        return 0
    record = 64 + node * 56
    start = get(w, record + 24)
    size = get(w, record + 32)
    if size == 0 or size > 20:
        return 0
    if string_mode == 0 and size == 2 and byte(s, start) == 45 and byte(s, start + 1) == 48:
        put(w, length(w) - 32768 + 16, 0)
        return 1
    value = 0
    index = 0
    while index < size:
        digit = 0
        if string_mode == 1:
            digit = byte(w, start + index)
        else:
            digit = byte(s, start + index)
        if digit < 48 or digit > 57 or (index == 0 and digit == 48 and size != 1):
            return 0
        digit = digit - 48
        if value > 1844674407370955161 or (value == 1844674407370955161 and digit > 5):
            return 0
        value = value * 10 + digit
        index = index + 1
    put(w, length(w) - 32768 + 16, value)
    return 1

def kind(w:mutbuf, node:u64) -> u64:
    if node == 18446744073709551615 or node >= get(w, 8):
        return 18446744073709551615
    return get(w, 64 + node * 56)

def exact_keys(w:mutbuf, node:u64, mask:u64, count:u64) -> u64:
    if kind(w, node) != 6 or get(w, 64 + node * 56 + 32) != count:
        return 0
    seen = 0
    child = get(w, 64 + node * 56 + 24)
    while child != 18446744073709551615:
        record = 64 + child * 56
        key = field_code(w, get(w, record + 40), get(w, record + 48))
        if key == 0 or (seen & (1 << key)) != 0:
            return 0
        seen = seen | (1 << key)
        child = get(w, record + 16)
    return choose(seen == mask, 1, 0)

def string_equal(w:mutbuf, a:u64, b:u64) -> u64:
    if kind(w, a) != 4 or kind(w, b) != 4:
        return 0
    ra = 64 + a * 56
    rb = 64 + b * 56
    size = get(w, ra + 32)
    if size != get(w, rb + 32):
        return 0
    aa = get(w, ra + 24)
    bb = get(w, rb + 24)
    index = 0
    while index < size:
        if byte(w, aa + index) != byte(w, bb + index):
            return 0
        index = index + 1
    return 1

def catalog_ok(w:mutbuf, node:u64) -> u64:
    if kind(w, node) != 4:
        return 0
    record = 64 + node * 56
    return catalog_code(w, get(w, record + 24), get(w, record + 32))

def hex_string(w:mutbuf, node:u64, size:u64) -> u64:
    if kind(w, node) != 4:
        return 0
    record = 64 + node * 56
    if get(w, record + 32) != size:
        return 0
    start = get(w, record + 24)
    index = 0
    while index < size:
        if hex_value(byte(w, start + index)) == 16:
            return 0
        index = index + 1
    return 1

def hex_value(value:u64) -> u64:
    if value >= 48 and value <= 57:
        return value - 48
    if value >= 97 and value <= 102:
        return value - 87
    return 16

def hex_byte(w:mutbuf, start:u64, index:u64) -> u64:
    return (hex_value(byte(w, start + index * 2)) << 4) | hex_value(byte(w, start + index * 2 + 1))

def hex_word(w:mutbuf, start:u64, offset:u64) -> u64:
    value = 0
    index = 0
    while index < 8:
        value = value | (hex_byte(w, start, offset + index) << (index * 8))
        index = index + 1
    return value

def emit_node(s:readbuf, o:mutbuf, w:mutbuf, node:u64) -> u64:
    record = 64 + node * 56
    parent = get(w, record + 8)
    sibling = get(w, record + 16)
    put(w, record + 8, 18446744073709551615)
    put(w, record + 16, 18446744073709551615)
    count = serialize(s, o, w, node)
    put(w, record + 8, parent)
    put(w, record + 16, sibling)
    return count
'''

LITERALS = {
    "text_open": b'{"active_artifact":',
    "text_catalog": b',"catalog_sha256":',
    "text_context": b',"context":',
    "text_current": b',"current":',
    "text_leases": b',"in_flight_leases":',
    "text_observation": b',"native_observation":{"execution_authority_granted":false,"is_formal_proof":false,"journal":null,"observation_scope":"original_request","slot_ledger":{"image_sha256":',
    "text_manifest": b',"manifest_sha256":',
    "text_receipt": b',"opcode":2,"receipt_sha256":',
    "text_source": b',"schema":"hepta.hia.slot-ledger-native.v1","source_sha256":',
    "text_present": b'}},"present":',
    "text_key": b',"request_key":',
    "text_target": b',"snapshot_is_adoption_authority":false,"target_slot":',
}

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def source_program():
    from tools.generate_hia_agent_journal import matcher, literal, journal_data_source
    from tools.generate_hia_worker_request import (
        ENTRY as worker, canonical_program, decimal_program, format_program,
        hash_program, replace_once)
    from tools.generate_hia_agent_journal import ENTRY as journal
    canonical = canonical_program()
    canonical = replace_once(canonical, "def serialize(s:readbuf, o:mutbuf, w:mutbuf) -> u64:",
                             "def serialize(s:readbuf, o:mutbuf, w:mutbuf, root:u64) -> u64:")
    canonical = replace_once(canonical, "    put(w, 56, 0)\n    node = 0\n", "    node = root\n")
    support = []
    for source, names in ((journal, ("field", "word_at")), (worker, ("restore_order",))):
        tree = ast.parse(source)
        support.extend(ast.unparse(node) for node in tree.body if node.name in names)
    if len(support) != 3:
        raise ValueError("original HIA helper list changed")
    return "\n".join((ENTRY.replace("@RESULT_MAGIC@", str(int.from_bytes(b"HIASLRS1", "little"))),
        *support, matcher("field_code", FIELDS), matcher("catalog_code", (CATALOG_SHA,)),
        *(literal(name, raw) for name, raw in LITERALS.items()), canonical,
        journal_data_source(), decimal_program(), format_program(), hash_program()))

def document():
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions
    nodes = ast.parse(source_program()).body
    if len({node.name for node in nodes}) != len(nodes):
        raise ValueError("duplicate complete HIA result symbol")
    names = {node.name: "f" + str(index) for index, node in enumerate(nodes)}
    signatures = {node.name: ([a.annotation.id for a in node.args.args], node.returns.id) for node in nodes}
    total = total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        builder = Builder(node, names, signatures, total)
        builder.statements(node.body)
        functions.append({"name": names[node.name], "params": [builder.param(v) for v in builder.params],
                          "returns": [builder.returns], "effects": ["read", "write", "trap"],
                          "entry": "b0", "blocks": builder.blocks})
    return compact_authoring_cfg({"schema": "hepta.hia.program.v8", "module": "slot_status_result",
                                  "functions": functions})

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    hepta = args.hepta.resolve(strict=True)
    sys.path.insert(0, str(hepta))
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    from hepta.hia_program import verify_program
    from tools.build_hia_json_preflight import current_sources
    before = current_sources()
    doc = document()
    verify_program(doc)
    raw = render_assembly(doc).encode()
    if assemble_program(raw).as_dict() != doc:
        raise ValueError("complete HIA assembly round trip differs")
    if before != current_sources():
        raise ValueError("authoring dependencies changed")
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (output / "slot_status_result.hepta").write_bytes(raw)
    author = Path(__file__).read_bytes()
    report = {"schema": "hepta.runtime.slot-status-result-source.v1", "status": "SOURCE_VERIFIED",
        "author": pin(author), "source": pin(raw), "catalog_sha256": CATALOG_SHA,
        "functions": len(doc["functions"]),
        "blocks": sum(len(f["blocks"]) for f in doc["functions"]),
        "operations": sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"]),
        "maximum_block_parameters": max(len(b["params"]) for f in doc["functions"] for b in f["blocks"]),
        "source_manifest": before, "complete_component_helpers": True,
        "native_execution_observed": False, "cold_qualified": False,
        "snapshot_SQL_and_object_transport_hosted": True, "result_constraints_and_JSON_owner": "HIA",
        "native_receipt_digest_computed_by_HIA": True, "ordinary_selector_modified": False,
        "errors": ERRORS}
    (output / "REPORT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "source", "functions", "blocks", "operations")}, sort_keys=True))

if __name__ == "__main__":
    main()
