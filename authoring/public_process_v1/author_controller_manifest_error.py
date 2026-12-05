#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author typed Manifest diagnostics using the retained HIA JSON lexer."""

import argparse
import ast
import importlib.util
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "authoring/public_publication_v1"))
from source_support import ENCODE, SHA, WORD, compile_new, tools


PINS = {
    "native/serde_error.hepta": "14eea1ebc4bd12cb10e961d61bea58dded9befb15a3c67191fe6301577bc00e9",
    "authoring/public_publication_v1/source_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "src/mcp/hia_controller_release.rs": "4cdd185f8903e6a3cd7262c41fdf77d079b2fcdd88ece9fdb65bdb590bb15df0",
    "authoring/public_process_v1/controller_manifest_debug_ranges.txt": "aee47ba482c7048c1a57389cd72e3c8803992f2553918d5d3936a7ee8c41ad16",
    'scripts/author_serde_error.py': '3cd37ab678749ac0908feca4ccdfd104dc975d3fbf83be15f4f9d2ba6fb11dbd',
    'scripts/serde_error_parser_source.py.txt': '330bbd19726100b5dbcdc1076af12beee80453d009d11ca04f09f1e26692306f',
    'scripts/serde_error_string_source.py.txt': '09413ccb910dc9a810ab5ed5030c635a1b7f4b4c23b1292840e634684e8425f8',
    'scripts/serde_error_display_source.py.txt': 'cf467cc576d371e0fadf70194f522013ac750d280ea6baa70a4acb00169c3b68',
    'native/serde_error_composition.json': '74f8aa00ba0a23eb8ee59f17471e08225044a2c4fe9a627455d6f8a40e310185',
}


LITERALS = {
    300: b"invalid type: null",
    301: b"invalid type: boolean `true`",
    302: b"invalid type: boolean `false`",
    303: b"invalid type: sequence",
    304: b"invalid type: map",
    305: b"invalid type: integer `",
    306: b"invalid type: floating point `",
    307: b"invalid type: string ",
    310: b"unknown field `",
    311: b"duplicate field `schema`",
    312: b"duplicate field `files`",
    313: b"missing field `schema`",
    314: b"missing field `files`",
    315: b"invalid length 0, expected struct Manifest with 2 elements",
    316: b"invalid length 1, expected struct Manifest with 2 elements",
    317: b"`, expected `schema` or `files`",
    321: b", expected a string",
    322: b", expected a map",
    323: b", expected struct Manifest",
    324: b" at line ",
    325: b" column ",
}


def literals():
    rows = ["", "def literal(o:mutbuf, at:u64, code:u64) -> u64:"]
    for code, raw in LITERALS.items():
        rows.append(f"    if code == {code}:")
        full = len(raw) // 8 * 8
        for index in range(0, full, 8):
            rows.append(f"        put(o, at + {index}, {int.from_bytes(raw[index:index+8], 'little')})")
        for index in range(full, len(raw)):
            rows.append(f"        store(o, at + {index}, {raw[index]})")
        rows.append(f"        return at + {len(raw)}")
    return "\n".join(rows + ["    return at", ""])


def encoded_ranges(raw):
    rows = [tuple(map(int, line.split())) for line in raw.decode().splitlines()]
    previous, data = -1, bytearray()
    for start, end in rows:
        assert 128 <= start <= end <= 0x10FFFF and previous < start
        for value in (start - previous - 1, end - start):
            while value >= 128:
                data.append((value & 127) | 128)
                value >>= 7
            data.append(value)
        previous = end
    assert len(data) <= 4096
    chunks = range(0, len(data), 384)
    source = ["", "def init_debug_encoded(w:mutbuf) -> u64:"]
    source += [f"    debug_encoded_{offset}(w)" for offset in chunks]
    source += ["    return 0"]
    for offset in chunks:
        source += ["", f"def debug_encoded_{offset}(w:mutbuf) -> u64:"]
        for at in range(offset, min(offset + 384, len(data)), 8):
            source.append(f"    put(w, ENCODED_RANGES + {at}, {int.from_bytes(data[at:at+8], 'little')})")
        source.append("    return 0")
    return len(rows), "\n".join(source + [""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    for name, pin in PINS.items():
        assert SHA((runtime / name).read_bytes()) == pin, name
    spec = importlib.util.spec_from_file_location("retained_serde_author", runtime / "scripts/author_serde_error.py")
    author = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(author)
    aliases = {node.name: "f" + str(index) for index, node in enumerate(ast.parse(author.generated_source()).body)}
    # The generic source's numeric and UTF-8 helpers follow its generated functions.
    composition = json.loads((runtime / "native/serde_error_composition.json").read_bytes())
    value = composition["imports"][0]["relocation"]
    imports = {name: aliases[name] for name in (
        "clear", "pput", "pget", "space", "next_byte", "peek_position", "fail", "string", "ident",
        "number", "number_text", "decimal",
    )}
    imports.update(publish_syntax=aliases["publish"], load=value["f21"], get=value["f14"], put=value["f15"])
    count, encoded = encoded_ranges((runtime / "authoring/public_process_v1/controller_manifest_debug_ranges.txt").read_bytes())
    constants = dict(REQUEST=WORD("HCMDEQ01"), RESPONSE=WORD("HCMDEP01"), INVALID=0xffffffff,
                     SHORT=0xfffffffe, P=16384, NUMBER_TEXT=24576, DATA=1048576, MESSAGE=131072,
                     ENCODED_RANGES=32768, RANGES=65536, RANGE_COUNT=count,
                     FIELD_SCHEMA=int.from_bytes(b"schema", "little"), FIELD_FILES=int.from_bytes(b"files", "little"))
    pseudo = (runtime / "authoring/public_process_v1/controller_manifest_error.pseudo").read_text()
    pseudo += literals() + encoded
    raw, names, proof = compile_new(tools(args.hepta), (runtime / "native/serde_error.hepta").read_bytes(),
                                    imports, pseudo, constants, "public_process_controller_manifest_error_v1")
    args.output.mkdir(parents=True, exist_ok=True)
    stem = "public_process_controller_manifest_error_v1"
    (args.output / (stem + ".hepta")).write_bytes(raw)
    receipt = dict(schema="hepta.runtime.controller-manifest-error-composition.v1", runtime_references=PINS,
                   authoring_inputs={name: SHA((runtime / "authoring/public_process_v1" / name).read_bytes())
                                     for name in ("author_controller_manifest_error.py", "controller_manifest_error.pseudo")},
                   source=proof, aliases=names, original="serde_json 1.0.151 Manifest derive; float_roundtrip/raw_value",
                   rust_debug_table=dict(rustc="1.95.0", commit="59807616e1fa2540724bfbac14d7976d7e4a3860", ranges=count),
                   public_route_qualified=False, typed_manifest_diagnostic_qualified=False)
    (args.output / (stem + "_composition.json")).write_bytes(ENCODE(receipt))
    print(json.dumps({key: proof[key] for key in ("functions", "blocks", "operations", "source")}, sort_keys=True))


if __name__ == "__main__":
    main()
