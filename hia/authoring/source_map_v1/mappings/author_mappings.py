#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce the native HIA regular source-map mappings decoder and stable sort.

Python is a source authoring aid only. The generated HIA owns all VLQ decoding,
delta checks, mapping construction, whole-input validation and stable ordering.
No host, filesystem, URL or executable appears in the generated program.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REFERENCE_COMMIT = "8da8ca25a59c186c155d9456ae17bd3836e53dd5"
WORD = lambda value: int.from_bytes(value.encode("ascii"), "little")
CONSTANTS = {"REQUEST": WORD("SMAPIN01"), "RESPONSE": WORD("SMAPOUT1"),
             "GROW": WORD("HGRWS002"), "INVALID": 4294967295,
             "SHORT": 4294967294, "MAX_U32": 4294967295,
             "NONE": 18446744073709551615}
ERRORS = {
    "1": "invalid source-map Base64 VLQ character",
    "2": "unterminated source-map VLQ",
    "3": "source-map VLQ exceeds 32 bits",
    "4": "source-map VLQ exceeds seven encoded digits",
    "5": "source-map segment has more than five fields",
    "6": "source-map segment must contain one, four or five fields",
    "7": "source-map generated column is negative or exceeds the bounded coordinate range",
    "8": "source-map section line overflow",
    "9": "source-map section line cannot be represented one-based",
    "10": "source-map section column overflow",
    "11": "source-map source index is negative or exceeds the bounded coordinate range",
    "12": "source-map original line is negative or exceeds the bounded coordinate range",
    "13": "source-map original column is negative or exceeds the bounded coordinate range",
    "14": "source-map source index is outside sources",
    "15": "source-map name index is negative or exceeds the bounded coordinate range",
    "16": "source-map name index is outside names",
    "17": "source-map mappings exceed 200000 segments",
    "18": "source-map mappings exceed 1000000 generated lines"
}

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        raise ValueError("run source authoring with -I -B")
    hepta = args.hepta.resolve(strict=True)
    sys.path.insert(0, str(hepta))
    import ast
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    original = (HERE / "reference/rea_source_map_parser.rs").read_bytes()
    if identity(original)["sha256"] != "201ac0637581eddad3a34af444279ce73febf5dad1d29cad28ae92d556cc8cef":
        raise ValueError("original Rust parser identity differs")
    pseudo = (HERE / "mappings.pseudo").read_text()
    class Constants(ast.NodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in CONSTANTS:
                return ast.copy_location(ast.Constant(CONSTANTS[node.id]), node)
            return node
    nodes = [Constants().visit(node) for node in ast.parse(pseudo).body]
    if not all(isinstance(node, ast.FunctionDef) for node in nodes):
        raise ValueError("authoring has a non-function")
    names = {node.name: "f" + str(index) for index, node in enumerate(nodes)}
    if len(names) != len(nodes):
        raise ValueError("duplicate authoring function")
    signatures = {node.name: ([p.annotation.id for p in node.args.args], node.returns.id)
                  for node in nodes}
    total = total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        builder = Builder(node, names, signatures, total)
        builder.statements(node.body)
        functions.append({"name": names[node.name],
                          "params": [builder.param(p) for p in builder.params],
                          "returns": [builder.returns], "effects": ["read","write","trap"],
                          "entry": "b0", "blocks": builder.blocks})
    document = compact_authoring_cfg({"schema":"hepta.hia.program.v8",
                                       "module":"source_map_mappings_v1",
                                       "functions": functions})
    raw = render_assembly(document).encode()
    if assemble_program(raw).as_dict() != document:
        raise ValueError("HIA assembly roundtrip differs")
    functions = document["functions"]
    proof = {"source":identity(raw), "functions":len(functions),
             "blocks":sum(len(f["blocks"]) for f in functions),
             "operations":sum(len(b["ops"]) for f in functions for b in f["blocks"]),
             "authoring_backend":"Hepta Builder, compact_authoring_cfg and checked assembly",
             "runtime_support_dependency":False}
    if proof["functions"] > 128 or proof["blocks"] > 1536 or proof["operations"] > 8192:
        raise ValueError("fixed compiler module budget exceeded")
    for function in functions:
        if len(function["blocks"]) > 256 or any(len(b["params"]) > 16 for b in function["blocks"]):
            raise ValueError("fixed compiler per-function budget exceeded")
    proof.update({
        "schema": "hepta.runtime.source-map-mappings-author.v1",
        "aliases": names,
        "original": {"repository": "TrillionniumFoundation/hepta-runtime",
                     "commit": REFERENCE_COMMIT,
                     "path": "src/mcp/rea_source_map_parser.rs", **identity(original)},
        "author": identity(Path(__file__).read_bytes()),
        "pseudo": identity(pseudo.encode()),
        "constants": CONSTANTS,
        "errors": ERRORS,
        "input": {"magic": "SMAPIN01", "version": 1, "header_bytes": 96,
                  "words": ["magic", "version", "mode", "source_count", "name_count",
                            "source_start", "name_start", "offset_line", "offset_column",
                            "prior_mapping_count", "mappings_bytes", "reserved_zero"],
                  "modes": {"0": "validate_all_and_count", "1": "declaration_order",
                            "2": "stable_generated_position_order"}},
        "output": {"magic": "SMAPOUT1", "header_bytes": 32, "row_bytes": 48,
                   "words": ["magic", "status", "new_mapping_count", "error_byte_offset"],
                   "row": ["line_zero_based", "column", "source_index_or_none",
                           "original_line_zero_based_or_none", "original_column_or_none",
                           "name_index_or_none"],
                   "none_word": 18446744073709551615,
                   "error_has_no_partial_rows": True},
        "workspace": {"control_bytes": 256, "stable_sort_extra_bytes_per_row": 48},
        "native_executed": False, "public_route_registered": False,
        "public_route_qualified": False, "whole_runtime_replaced": False,
        "production_activated": False, "old_stack_removal_qualified": False
    })
    inputs = {}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(hepta) and path.is_file():
                inputs[str(path.relative_to(hepta))] = identity(path.read_bytes())
    proof["authoring_inputs"] = inputs
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "source_map_mappings_v1.hepta").write_bytes(raw)
    (args.output / "source_map_mappings_v1_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")},
                     sort_keys=True))

if __name__ == "__main__":
    main()
