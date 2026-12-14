#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Generate the HIA UTF-16 source-map line index; build-time authoring only."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

def require(condition, message):
    if not condition:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
            "run with isolated python -I -B, without optimization")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.hepta.resolve(strict=True)
    here = Path(__file__).resolve().parent
    source = (here / "content.pseudo").read_bytes()
    before = {path: (root / path).read_bytes() for path in (
        "tools/generate_hia_selfhost.py",
        "hepta/hia_agent_assembly.py",
        "hepta/hia_program.py")}
    sys.path.insert(0, str(root))
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    constants = {
        "REQUEST_MAGIC": int.from_bytes(b"HSMC0001", "little"),
        "RESULT_MAGIC": int.from_bytes(b"HSMI0001", "little"),
    }
    class Constants(ast.NodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in constants:
                return ast.copy_location(ast.Constant(constants[node.id]), node)
            return node
    nodes = [Constants().visit(node) for node in ast.parse(source).body]
    require(all(isinstance(node, ast.FunctionDef) for node in nodes),
            "authoring contains a non-function")
    names = {node.name: "f" + str(index) for index, node in enumerate(nodes)}
    require(len(names) == len(nodes), "duplicate authoring function")
    signatures = {node.name: ([p.annotation.id for p in node.args.args], node.returns.id)
                  for node in nodes}
    total = total_scalar_functions(nodes)
    class WordBuilder(Builder):
        def expr(self, node):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == 'word_store'):
                values = [self.expr(value) for value in node.args]
                return self.op('buffer.store.u64.le', [values[0],
                    self.cast(values[1], 'usize'), self.cast(values[2], 'u64')])
            return super().expr(node)
    functions = []
    for node in nodes:
        builder = WordBuilder(node, names, signatures, total)
        builder.statements(node.body)
        functions.append({"name": names[node.name],
                          "params": [builder.param(p) for p in builder.params],
                          "returns": [builder.returns], "effects": ["read", "write", "trap"],
                          "entry": "b0", "blocks": builder.blocks})
    program = compact_authoring_cfg({"schema": "hepta.hia.program.v9",
                                    "module": "runtime_source_map_content_v1",
                                    "functions": functions})
    raw = render_assembly(program).encode()
    require(assemble_program(raw).as_dict() == program, "HIA source roundtrip differs")
    fs = program["functions"]
    stats = {"functions": len(fs),
             "blocks": sum(len(f["blocks"]) for f in fs),
             "operations": sum(len(b["ops"]) for f in fs for b in f["blocks"])}
    require(stats["functions"] <= 128 and stats["blocks"] <= 1536
            and stats["operations"] <= 8192, "native compiler module budget exceeded")
    require(all(len(f["blocks"]) <= 256 and all(len(b["params"]) <= 16 for b in f["blocks"])
                for f in fs), "native function/block budget exceeded")
    for path, original in before.items():
        require((root / path).read_bytes() == original, "authoring dependency changed: " + path)
    report = {
        "schema": "hepta.runtime.source-map-content.author.v1",
        "source": identity(raw), "pseudo": identity(source),
        "author": identity(Path(__file__).read_bytes()),
        "hepta_inputs": {p: identity(v) for p, v in before.items()},
        "authoring_backend": "Hepta Builder, compact_authoring_cfg and checked assembly",
        "runtime_support_dependency": False,
        **stats,
        "input_header": ["HSMC0001", "version=1", "utf8_bytes", "prior_indexed_lines",
                         "query_line_zero_based", "query_column_utf16",
                         "query_enabled=0|1", "reserved=0"],
        "output_header": ["HSMI0001", "version=1", "line_count", "utf16_units",
                          "new_indexed_lines", "query_enabled", "query_defined",
                          "query_offset_or_u64_max"],
        "output_rows": "little-endian u64 start_utf16,length_utf16 pairs",
        "errors": {"INVALID_PRIOR_LINE_BUDGET": 16, "AGGREGATE_LINE_LIMIT": 17,
                   "INVALID_UTF8": 18, "UTF16_OVERFLOW": 19,
                   "BUFFER_CAPACITY": 224, "PRIVATE_FRAME": 225},
        "limits": {"utf8_bytes": 8388608, "aggregate_lines": 1000000},
        "error_output_unchanged": True, "input_readonly": True,
        "native_executed": False, "public_route_registered": False,
        "production_qualified": False, "old_stack_removal_qualified": False
    }
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "source_map_content_v1.hepta").write_bytes(raw)
    (args.output / "source_map_content_v1_composition.json").write_text(
        json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": "AUTHORED", "source": identity(raw), **stats}, sort_keys=True))
if __name__ == "__main__":
    main()

