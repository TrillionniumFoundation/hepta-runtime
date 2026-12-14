#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the indexed source-map report JSON encoder as an independent HIA module.

Static JSON punctuation and fixed prose are compiled into a bounded byte pool.
The running HIA program owns validation, pagination, content-position lookup,
all decimal formatting, string escaping, size measurement and output writes.
"""
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import sys

HEPTA_COMMIT = "09b54a915d22d268cb8912600b91783923da9c87"
OWNER = "tools/generate_hia_json_canonical.py"
OWNER_PIN = {"bytes": 8877, "sha256": "484b193542dbd06f1b11253ad12716dae9ef0426f6e9de97f9eb12a50a8fa7e2"}
OWNER_BLOB = "41fdabe9d5b32ebe3d7d3d027ddf9e92ebd767f2"
HEPTA_INPUTS_SHA256 = "5ec6682b6b389aad04270fd78b364470867c2b6159bcdad33754bad4d0db8160"
PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
WORD = lambda text: int.from_bytes(text.encode("ascii"), "little")
CONSTANTS = {"REQUEST": WORD("HSRP0001"), "RESPONSE": WORD("HSRJ0001"),
             "HSRO": WORD("HSRO0001"), "SMIX": WORD("SMIXOUT1"),
             "SMAP": WORD("SMAPOUT1"), "HSMI": WORD("HSMI0001"),
             "SMQ": WORD("SMQOUT01"), "NONE": (1 << 64) - 1,
             "MAX_U32": (1 << 32) - 1,
             "WRITE": 0, "REQ": 8, "ADMISSION": 16, "MAP_BASE": 24,
             "QUERY_BASE": 32, "DESCRIPTORS": 40, "SOURCES": 48,
             "CURSOR": 56, "NAMES": 64, "MAPPINGS": 72, "TOTAL": 80,
             "PAGE_BEGIN": 88, "PAGE_END": 96, "UNMAPPED": 104,
             "EMBEDDED_LINES": 112, "QUERY_COUNT": 120,
             "QUERY_BEGIN": 128, "QUERY_LINE": 136, "QUERY_COLUMN": 144,
             "QUERY_STATUS": 152, "POOL_BEGIN": 160, "POOL_END": 168,
             "SECTION_TABLE": 176, "NAME_TABLE": 184, "SMIX_MAPPING": 192}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify_hepta(hepta, here):
    raw = (here / "HEPTA_INPUTS.json").read_bytes()
    require(PIN(raw)["sha256"] == HEPTA_INPUTS_SHA256, "fixed dependency manifest differs")
    manifest = json.loads(raw)
    require(manifest["commit"] == HEPTA_COMMIT and len(manifest["files"]) == 50,
            "fixed dependency commit or file count differs")
    for name, record in manifest["files"].items():
        path = (hepta / name).resolve(strict=True)
        require(path.is_relative_to(hepta) and PIN(path.read_bytes()) == record["identity"],
                "official09 dependency differs: " + name)
    return manifest


def canonical_functions(owner):
    """Extract only two fixed owner functions without importing the JSON decoder."""
    require(PIN(owner) == OWNER_PIN, "official JSON owner identity differs")
    module = ast.parse(owner)
    assignment = next(n for n in module.body if isinstance(n, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == "CANONICAL" for t in n.targets))
    require(isinstance(assignment.value, ast.Call)
            and isinstance(assignment.value.func, ast.Name)
            and assignment.value.func.id == "Template"
            and len(assignment.value.args) == 1
            and isinstance(assignment.value.args[0], ast.Constant), "owner template structure changed")
    template = assignment.value.args[0].value
    selected = template[template.index("def hex_digit("):template.index("def next_node(")]
    original = ast.parse(selected).body
    require([n.name for n in original] == ["hex_digit", "append_string"], "owner function set changed")
    result = copy.deepcopy(original)
    string = result[1]
    string.args.args.insert(0, ast.arg(arg="s", annotation=ast.Name(id="readbuf", ctx=ast.Load())))
    changed = 0
    for node in ast.walk(string):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "byte" and isinstance(node.args[0], ast.Name)
                and node.args[0].id == "w"):
            node.args[0].id = "s"
            changed += 1
    require(changed == 1, "owner byte-source redirection differs")
    reverse = copy.deepcopy(result)
    require(reverse[1].args.args[0].arg == "s", "missing read-only source parameter")
    del reverse[1].args.args[0]
    undone = 0
    for node in ast.walk(reverse[1]):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "byte" and isinstance(node.args[0], ast.Name)
                and node.args[0].id == "s"):
            node.args[0].id = "w"
            undone += 1
    require(undone == 1 and ast.dump(ast.Module(body=reverse, type_ignores=[]))
            == ast.dump(ast.Module(body=original, type_ignores=[])),
            "reversing byte-source adaptation does not reproduce original owner AST")
    return result, {"source": OWNER_PIN, "git_blob_sha1": OWNER_BLOB,
                    "functions": ["hex_digit", "append_string"],
                    "readbuf_parameter_added": 1, "byte_source_redirected": changed,
                    "reverse_ast_exact": True,
                    "escaping_control_flow_and_constants_unchanged": True}


def compose(pseudo, owner):
    pool = bytearray()
    literals = {}

    class Literals(ast.NodeTransformer):
        def visit_Call(self, node):
            node = self.generic_visit(node)
            if isinstance(node.func, ast.Name) and node.func.id == "literal" and len(node.args) == 3:
                require(isinstance(node.args[2], ast.Constant)
                        and isinstance(node.args[2].value, str), "non-static JSON literal")
                raw = node.args[2].value.encode("utf-8")
                if raw not in literals:
                    literals[raw] = (512 + len(pool), len(raw))
                    pool.extend(raw)
                offset, size = literals[raw]
                node.args[2:] = [ast.Constant(offset), ast.Constant(size)]
            return node

    nodes = Literals().visit(ast.parse(pseudo)).body
    owner_nodes, owner_proof = canonical_functions(owner)
    nodes.extend(owner_nodes)
    init = ["def initialize_literals(w:mutbuf) -> u64:"]
    for i in range(10):
        init.append(f"    put(w, {256 + 8*i}, {10 ** (9-i)})")
    require(512 + len(pool) <= 8192, "static pool exceeds fixed workspace")
    padded = bytes(pool) + bytes((-len(pool)) & 7)
    for i in range(0, len(padded), 8):
        init.append(f"    put(w, {512+i}, {int.from_bytes(padded[i:i+8], 'little')})")
    init.append("    return 0")
    nodes.extend(ast.parse("\n".join(init) + "\n").body)

    class Constants(ast.NodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in CONSTANTS:
                return ast.copy_location(ast.Constant(CONSTANTS[node.id]), node)
            return node

    nodes = [Constants().visit(node) for node in nodes]
    require(all(isinstance(n, ast.FunctionDef) for n in nodes), "non-function HIA authoring input")
    ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[]))
    return nodes, owner_proof, {"offset": 512, "bytes": len(pool),
                              "literals": len(literals), "sha256": hashlib.sha256(pool).hexdigest()}


def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
            "run python3 -I -B without optimization")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    hepta = args.hepta.resolve(strict=True)
    here = Path(__file__).resolve().parent
    dependencies = verify_hepta(hepta, here)
    pseudo = (here / "report.pseudo").read_bytes()
    owner = (hepta / OWNER).read_bytes()
    nodes, owner_proof, pool = compose(pseudo, owner)
    sys.path.insert(0, str(hepta))
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    names = {n.name: "f" + str(i) for i, n in enumerate(nodes)}
    require(len(names) == len(nodes), "duplicate HIA function")
    signatures = {n.name: ([p.annotation.id for p in n.args.args], n.returns.id) for n in nodes}
    total = total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        builder = Builder(node, names, signatures, total)
        builder.statements(node.body)
        functions.append({"name": names[node.name], "params": [builder.param(p) for p in builder.params],
                          "returns": [builder.returns], "effects": ["read", "write", "trap"],
                          "entry": "b0", "blocks": builder.blocks})
    document = compact_authoring_cfg({"schema": "hepta.hia.program.v9",
                                      "module": "source_map_report_indexed_v1", "functions": functions})
    raw = render_assembly(document).encode()
    require(assemble_program(raw).as_dict() == document, "checked HIA assembly roundtrip differs")
    functions = document["functions"]
    stats = {"functions": len(functions), "blocks": sum(len(f["blocks"]) for f in functions),
             "operations": sum(len(b["ops"]) for f in functions for b in f["blocks"])}
    require(stats["functions"] <= 128 and stats["blocks"] <= 1536 and stats["operations"] <= 8192,
            "original fixed compiler module budget exceeded")
    require(all(len(f["blocks"]) <= 256 and all(len(b["params"]) <= 16 for b in f["blocks"])
                for f in functions), "original fixed compiler block budget exceeded")
    inputs = {OWNER: OWNER_PIN}
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(hepta) and path.is_file():
                inputs[str(path.relative_to(hepta))] = PIN(path.read_bytes())
    composed = (ast.unparse(ast.Module(body=nodes, type_ignores=[])) + "\n").encode()
    require(all(name in dependencies["files"] and value == dependencies["files"][name]["identity"]
                for name, value in inputs.items()), "loaded undeclared Hepta authoring input")
    report = {"schema": "hepta.runtime.source-map-report-indexed.author.v1",
              "hepta_commit": HEPTA_COMMIT, "source": PIN(raw), "pseudo": PIN(pseudo),
              "author": PIN(Path(__file__).read_bytes()), "composed": PIN(composed),
              "canonical_owner": owner_proof, "static_literal_pool": pool,
              "authoring_inputs": inputs, "aliases": names, "constants": CONSTANTS, **stats,
              "input": {"magic": "HSRP0001", "version": 1, "header_bytes": 256,
                        "maximum_bytes": 67108864, "kind": "smix_kind_1",
                        "content_descriptor_bytes": 32},
              "output": {"magic": "HSRJ0001", "header_bytes": 32,
                         "json_maximum_bytes": 1048576, "success_return": 0,
                         "all_errors_preserve_entire_output": True},
              "workspace_bytes": 8192,
              "errors": {"16": "source-map offset exceeds selected collection",
                         "17": "source-map query has more than 256 coincident mappings",
                         "18": "source-map response exceeds 1 MiB; reduce the selected page",
                         "224": "private output or workspace capacity is insufficient",
                         "225": "private component frame or cross-component invariants differ"},
              "native_executed": False, "public_route_registered": False,
              "production_qualified": False, "whole_runtime_replaced": False,
              "old_stack_removal_qualified": False}
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "source_map_report_indexed_v1.hepta").write_bytes(raw)
    (args.output / "COMPOSITION.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    (args.output / "composed-report.pseudo").write_bytes(composed)
    print(json.dumps({"status": "AUTHORED", "source": PIN(raw), **stats, "static_pool": pool}, sort_keys=True))


if __name__ == "__main__":
    main()
