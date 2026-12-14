#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the pure HIA sorted source-map query selector with the Hepta Builder."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
WORD = lambda value: int.from_bytes(value.encode("ascii"), "little")
CONSTANTS = {"REQUEST": WORD("SMQIN001"), "RESPONSE": WORD("SMQOUT01"),
             "GROW": WORD("HGRWS002"), "INVALID": 4294967295,
             "SHORT": 4294967294, "MAX_U32": 4294967295,
             "NONE": 18446744073709551615}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
            "run python3 -I -B without optimization")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--hepta", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    hepta = a.hepta.resolve(strict=True)
    here = Path(__file__).resolve().parent
    pseudo = (here / "query.pseudo").read_bytes()
    sys.path.insert(0, str(hepta))
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    class Constants(ast.NodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in CONSTANTS:
                return ast.copy_location(ast.Constant(CONSTANTS[node.id]), node)
            return node
    nodes = [Constants().visit(node) for node in ast.parse(pseudo).body]
    require(all(isinstance(node, ast.FunctionDef) for node in nodes), "non-function authoring input")
    names = {node.name: "f" + str(index) for index, node in enumerate(nodes)}
    require(len(names) == len(nodes), "duplicate function")
    signatures = {node.name: ([parameter.annotation.id for parameter in node.args.args], node.returns.id)
                  for node in nodes}
    total = total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        builder = Builder(node, names, signatures, total)
        builder.statements(node.body)
        functions.append({"name": names[node.name], "params": [builder.param(p) for p in builder.params],
                          "returns": [builder.returns], "effects": ["read", "write", "trap"],
                          "entry": "b0", "blocks": builder.blocks})
    document = compact_authoring_cfg({"schema": "hepta.hia.program.v9",
                                      "module": "source_map_query_v1", "functions": functions})
    raw = render_assembly(document).encode()
    require(assemble_program(raw).as_dict() == document, "HIA assembly roundtrip differs")
    functions = document["functions"]
    stats = {"functions": len(functions), "blocks": sum(len(f["blocks"]) for f in functions),
             "operations": sum(len(b["ops"]) for f in functions for b in f["blocks"])}
    require(stats["functions"] <= 128 and stats["blocks"] <= 1536 and stats["operations"] <= 8192,
            "fixed compiler module budget exceeded")
    require(all(len(f["blocks"]) <= 256 and all(len(b["params"]) <= 16 for b in f["blocks"])
                for f in functions), "fixed compiler block budget exceeded")
    inputs = {}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(hepta) and path.is_file():
                inputs[str(path.relative_to(hepta))] = PIN(path.read_bytes())
    report = {
        "schema": "hepta.runtime.source-map-query.author.v1", "source": PIN(raw),
        "pseudo": PIN(pseudo), "author": PIN(Path(__file__).read_bytes()),
        "authoring_inputs": inputs, "aliases": names, "constants": CONSTANTS, **stats,
        "input_header": ["SMQIN001", "version=1", "row_count", "source_count", "name_count",
                         "query_line_one_based", "query_column", "reserved=0"],
        "input_rows": "six little-endian u64 fields per mapping, sorted by generated (line0,column)",
        "output_header": ["SMQOUT01", "error_code", "query_status", "matched_line0_or_none",
                          "matched_column_or_none", "first_index_or_none", "mapping_count",
                          "column_interpolated=0"],
        "output_rows": "all coincident six-u64 mapping records in original stable order",
        "query_status": {"0": "no_recorded_mapping", "1": "mapped", "2": "explicitly_unmapped",
                         "3": "coincident_mappings"},
        "errors": {"1": "source-map query line must be one-based",
                   "2": "source-map query has more than 256 coincident mappings"},
        "limits": {"rows": 200000, "sources": 16384, "names": 16384, "coincident_rows": 256},
        "workspace_bytes": 64, "output_header_bytes": 64, "mapping_row_bytes": 48,
        "private_frame_error": 4294967295, "short_buffer_error": 4294967294,
        "output_growth_return": 4294967248, "native_executed": False,
        "sorting_owned_by_this_component": False, "metadata_rendering_owned_by_this_component": False,
        "public_route_registered": False, "production_activated": False,
        "whole_runtime_replaced": False, "old_stack_removal_qualified": False,
    }
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output / "source_map_query_v1.hepta").write_bytes(raw)
    (a.output / "source_map_query_v1_composition.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": "AUTHORED", "source": PIN(raw), **stats}, sort_keys=True))


if __name__ == "__main__":
    main()
