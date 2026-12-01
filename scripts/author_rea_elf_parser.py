# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Development author for the native HIA ELF parser actor.

The emitted module owns ELF decisions, exact ranges, ordered observations and
three independent text budgets. SHA-256 and name decompression are explicit
native-child plans. A completed public route requires those native children,
the HIA renderer and the existing held-descriptor worker lifecycle.
"""
from pathlib import Path
import argparse, ast, hashlib, json, re, subprocess, sys

COMPILER = "d3e2c90173cf733e42b299d0c4274df4b593a12f"
CONSTANTS = {
    "MAGIC_INPUT": int.from_bytes(b"HREELFO1", "little"),
    "MAGIC_STATE": int.from_bytes(b"HREELFS1", "little"),
    "MAGIC_PLAN": int.from_bytes(b"HREELFP1", "little"),
    "MAGIC_RESULT": int.from_bytes(b"HREELFR1", "little"),
    "MAGIC_ACK": int.from_bytes(b"HREELFA1", "little"),
    "NONE": (1 << 64) - 1, "MAX_SAFE": (1 << 53) - 1,
}
ORIGINALS = {
    "src/mcp/rea_elf_notes_parser.rs": "5708f4ede936de948c19c5952462cd5b12b328fdf6d03ba908d37b160d8870dc",
    "src/mcp/rea_elf_notes_compression.rs": "c7106b85190834487523ab16d74b98c3ddc455197f4b977d5ff8df8ca789e639",
    "src/mcp/rea_elf_notes_parser_tests.rs": "d77d88b4e14601403f3f79199d9467d73eed609b1a1cacac5cad57c7a3d6e53c",
}
SHA = lambda data: hashlib.sha256(data).hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta", "runtime", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    hepta = args.hepta.resolve(strict=True)
    args.output.mkdir(mode=0o700, exist_ok=False)
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=hepta, text=True).strip() != COMPILER:
        raise ValueError("ELF author requires the original pinned compiler")
    for path, expected in ORIGINALS.items():
        if SHA((root / path).read_bytes()) != expected:
            raise ValueError("ELF original source differs: " + path)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(hepta))
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    body_path = Path(__file__).with_name("rea_elf_parser_source.py.txt")
    body = body_path.read_text()
    code = re.sub(r"\b(" + "|".join(CONSTANTS) + r")\b",
                  lambda m: str(CONSTANTS[m[0]]), body)
    (args.output / "author-input.py.txt").write_text(code)
    (args.output / "source.py.txt").write_bytes(body_path.read_bytes())
    (args.output / "author.py").write_bytes(Path(__file__).read_bytes())
    nodes = ast.parse(code).body
    if not nodes or not all(isinstance(node, ast.FunctionDef) for node in nodes):
        raise ValueError("ELF author input must contain only functions")
    names = {node.name: "f" + str(index) for index, node in enumerate(nodes)}
    signatures = {node.name: ([p.annotation.id for p in node.args.args], node.returns.id) for node in nodes}
    total = total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        builder = Builder(node, names, signatures, total)
        builder.statements(node.body)
        functions.append({
            "name": names[node.name], "params": [builder.param(p) for p in builder.params],
            "returns": [builder.returns], "effects": ["read", "write", "trap"],
            "entry": "b0", "blocks": builder.blocks,
        })
    document = compact_authoring_cfg({
        "schema": "hepta.hia.program.v8", "module": "hepta_runtime_rea_elf_parser",
        "functions": functions,
    })
    raw = render_assembly(document).encode()
    assembled = assemble_program(raw).as_dict()
    if assembled["functions"] != document["functions"]:
        raise ValueError("ELF HIA roundtrip differs")
    operations = sum(len(b["ops"]) for f in assembled["functions"] for b in f["blocks"])
    blocks = sum(len(f["blocks"]) for f in assembled["functions"])
    if operations > 8192 or len(functions) > 128 or blocks > 1536 or len(raw) > 1048576:
        raise ValueError("ELF actor exceeds the unchanged native compiler profile")
    meta = {
        "schema": "hepta.runtime.rea-elf-parser-composition.v1",
        "compiler_commit": COMPILER, "source_bytes": len(raw), "source_sha256": SHA(raw),
        "author_input_sha256": SHA(body.encode()), "functions": names,
        "instructions": operations, "blocks": blocks, "constants": CONSTANTS,
        "original_sources": ORIGINALS, "input_header_bytes": 72, "output_bytes": 128,
        "workspace_header_bytes": 4096, "table_record_bytes": 72, "entry_record_bytes": 208,
        "child_operations": {"1": "native-sha256", "2": "native-section-name-decompression"},
        "scope": "ELF decisions and complete typed workspace IR over one caller-admitted stable snapshot",
        "native_children_qualified": False, "native_hia_qualified": False,
        "public_route_qualified": False, "whole_runtime_qualified": False,
    }
    (args.output / "rea_elf_parser.hepta").write_bytes(raw)
    (args.output / "composition.json").write_text(json.dumps(meta, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"source_bytes": len(raw), "source_sha256": SHA(raw),
                      "functions": len(functions), "instructions": operations, "blocks": blocks,
                      "native_hia_qualified": False}, sort_keys=True))

if __name__ == "__main__":
    main()
