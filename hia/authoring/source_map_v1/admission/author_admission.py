#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the native regular-map JSON/declaration admission component."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
FIELDS = ["version", "file", "sourceRoot", "sources", "names", "mappings",
          "sourcesContent", "ignoreList", "x_google_ignoreList", "sections"]
STATE = ["CURSOR", "ERROR_STAGE", "ERROR_CODE", "ERROR_POSITION", "CURRENT_FIELD",
         "ERROR_ITEM", "EXPECTED_KIND", "FOUND_KIND", "VALUE_START", "POOL_CURSOR",
         "STRING_OFFSET", "STRING_LENGTH", "STRING_LINES", "STRING_UNITS", "SEEN_FIELDS",
         "VERSION", "FILE_OFFSET", "FILE_LENGTH", "ROOT_OFFSET", "ROOT_LENGTH",
         "MAPPINGS_OFFSET", "MAPPINGS_LENGTH", "SOURCE_COUNT", "NAME_COUNT", "CONTENT_COUNT",
         "PRIMARY_COUNT", "GOOGLE_COUNT", "PRESENT_FIELDS", "SOURCE_START", "NAME_START",
         "PRIOR_LINES", "EMBEDDED_TOTAL", "NUMBER_VALUE", "NUMBER_NEGATIVE", "NUMBER_FLOAT",
         "NUMBER_OVERFLOW", "IGNORE_ORIGIN", "IGNORE_CHOSEN_COUNT", "IGNORE_CHOSEN_BASE"]
CONSTANTS = {name: index * 8 for index, name in enumerate(STATE)}
CONSTANTS.update({
    "REQUEST": int.from_bytes(b"SMADIN01", "little"),
    "RESPONSE": int.from_bytes(b"SMADOUT1", "little"),
    "GROW": int.from_bytes(b"HGRWS002", "little"),
    "LITERAL_NULL": int.from_bytes(b"null", "little"),
    "LITERAL_TRUE": int.from_bytes(b"true", "little"),
    "LITERAL_FALSE": int.from_bytes(b"false", "little"),
    "NONE": (1 << 64) - 1, "INVALID": (1 << 32) - 1,
    "SHORT": (1 << 32) - 2, "CLOSE_STRING": 1114112, "KEY_BASE": 320,
    "SOURCE_BASE": 512, "CONTENT_BASE": 262672, "NAME_BASE": 786992,
    "PRIMARY_BASE": 1049152, "GOOGLE_BASE": 1180232, "FLAGS_BASE": 1311312,
    "POOL_BASE": 1327744,
})

def require(ok, message):
    if not ok:
        raise ValueError(message)

def key_source():
    lines = ["def key_field(w:mutbuf) -> u64:"]
    for index, name in enumerate(FIELDS, 1):
        raw = name.encode("ascii")
        padded = raw.ljust(24, b"\0")
        terms = ["word_load(w, STRING_LENGTH) == " + str(len(raw))]
        for offset in range(0, len(raw), 8):
            terms.append("word_load(w, KEY_BASE + " + str(offset) + ") == " +
                         str(int.from_bytes(padded[offset:offset + 8], "little")))
        lines += ["    if " + " and ".join(terms) + ":", "        return " + str(index)]
    return "\n".join(lines + ["    return 0", ""])

def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
            "run python3 -I -B without optimization")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    hepta = args.hepta.resolve(strict=True)
    pseudo = (here / "admission.pseudo").read_bytes()
    sys.path.insert(0, str(hepta))
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    class Constants(ast.NodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in CONSTANTS:
                return ast.copy_location(ast.Constant(CONSTANTS[node.id]), node)
            return node
    combined = pseudo.decode() + "\n" + key_source()
    nodes = [Constants().visit(node) for node in ast.parse(combined).body]
    require(all(isinstance(node, ast.FunctionDef) for node in nodes), "non-function authoring input")
    names = {node.name: "f" + str(index) for index, node in enumerate(nodes)}
    require(len(names) == len(nodes), "duplicate HIA function")
    signatures = {node.name: ([p.annotation.id for p in node.args.args], node.returns.id) for node in nodes}
    total = total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        builder = Builder(node, names, signatures, total)
        builder.statements(node.body)
        functions.append({"name": names[node.name], "params": [builder.param(p) for p in builder.params],
                          "returns": [builder.returns], "effects": ["read", "write", "trap"],
                          "entry": "b0", "blocks": builder.blocks})
    document = compact_authoring_cfg({"schema": "hepta.hia.program.v9",
                                      "module": "source_map_admission_v1", "functions": functions})
    raw = render_assembly(document).encode()
    require(assemble_program(raw).as_dict() == document, "checked HIA roundtrip differs")
    functions = document["functions"]
    stats = {"functions": len(functions), "blocks": sum(len(f["blocks"]) for f in functions),
             "operations": sum(len(b["ops"]) for f in functions for b in f["blocks"])}
    require(stats["functions"] <= 128 and stats["blocks"] <= 1536 and stats["operations"] <= 8192,
            "fixed compiler module budget exceeded")
    require(all(len(f["blocks"]) <= 256 and all(len(b["params"]) <= 16 for b in f["blocks"])
                for f in functions), "fixed compiler function/block budget exceeded")
    inputs = {}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(hepta) and path.is_file():
                inputs[str(path.relative_to(hepta))] = PIN(path.read_bytes())
    report = {
        "schema": "hepta.runtime.source-map-admission.author.v1",
        "source": PIN(raw), "pseudo": PIN(pseudo), "author": PIN(Path(__file__).read_bytes()),
        "hepta_inputs": inputs, "aliases": names, "constants": CONSTANTS, "fields": FIELDS, **stats,
        "request_header_bytes": 64, "response_header_bytes": 192,
        "request_words": ["SMADIN01", "version=1", "map_utf8_bytes", "source_start",
                          "name_start", "prior_indexed_lines", "reserved_zero", "reserved_zero"],
        "response_words": ["SMADOUT1", "stage", "error_code", "error_byte_position",
                           "error_field", "error_item", "source_count", "name_count",
                           "content_declaration_count", "new_indexed_lines", "source_table_offset",
                           "name_table_offset", "pool_offset", "pool_bytes", "mappings_offset",
                           "mappings_bytes", "file_offset", "file_bytes", "root_offset", "root_bytes",
                           "source_start", "name_start", "ignore_origin", "selected_ignore_count"],
        "source_row_words": ["name_offset_or_none", "name_bytes", "content_offset_or_none",
                             "content_bytes", "content_lines", "content_utf16_units",
                             "ignored", "global_source_index"],
        "name_row_words": ["name_offset", "name_bytes", "global_name_index"],
        "error_header_words_6_to_9": ["expected_kind", "found_kind", "raw_value_start", "parser_cursor"],
        "stage": {"0": "admitted", "1": "json_or_serde_shape_refusal", "2": "declaration_refusal",
                  "3": "requires_indexed_map_admission"},
        "semantic_errors": {
            "64": "source-map version must be 3",
            "65": "source-map declaration exceeds 16 KiB",
            "66": "source-map declarations exceed 16384 rows",
            "67": "source-map ignoreList index is outside sources",
            "68": "source-map embedded content exceeds 1000000 indexed lines",
            "69": "regular source map requires a mappings string",
            "70": "source map exceeds 8 MiB"},
        "maximum_map_bytes": 8388608, "workspace_formula": "1327744 + 2 * map_utf8_bytes",
        "known_member_duplicates_rejected_including_null": True,
        "unknown_member_duplicates_ignored": True,
        "ignored_strings_skip_surrogate_pair_validation": True,
        "ignored_numbers_skip_numeric_range_conversion": True,
        "ignored_containers_have_no_128_depth_limit": True,
        "rawmap_struct_sequence_of_exactly_ten_fields_supported": True,
        "serde_textual_diagnostic_rendering_implemented": False,
        "serde_json_float_roundtrip_required": True,
        "finite_f64_overflow_boundary": str((1 << 1024) - (1 << 970)),
        "indexed_map_admission_implemented": False, "mappings_validation_owned_by_component": False,
        "native_executed": False, "public_route_registered": False,
        "production_activated": False, "whole_runtime_replaced": False, "old_stack_removal_qualified": False,
    }
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "source_map_admission_v1.hepta").write_bytes(raw)
    (args.output / "source_map_admission_v1_composition.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": "AUTHORED", "source": PIN(raw), **stats}, sort_keys=True))

if __name__ == "__main__":
    main()
