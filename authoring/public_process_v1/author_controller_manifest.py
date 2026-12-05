#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the typed HIA release manifest decoder and ordered role plan."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PRIMITIVE = "native/config_json_span_native_jobs.hepta"
SUPPORT = "authoring/public_publication_v1/source_support.py"
SOURCE_TABLE = "authoring/config_native_jobs/author.py"
ORIGINAL = "src/mcp/hia_controller_release.rs"
ROLES = "authoring/public_process_v1/staged/public_process_controller_role_file_v1_composition.json"
PINS = {
    PRIMITIVE: "30661d827ecda91661192121df0e67dfe1ecd5126526fa0b413d3b0ec821b410",
    SUPPORT: "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    SOURCE_TABLE: "73a91c2ace6ba1adff27313ed009a110837b031e38c5eff40d054de3f5ffef0f",
    ORIGINAL: "4cdd185f8903e6a3cd7262c41fdf77d079b2fcdd88ece9fdb65bdb590bb15df0",
    ROLES: "b68312f6cc8debc8596946f4881b10dd265006c2fc05d3847fea28ab4275dde9",
}


def captured(name, path, payload):
    module = type(sys)(name)
    module.__file__ = str(path)
    exec(compile(payload, str(path), "exec"), module.__dict__)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    originals = {key: (args.runtime / key).read_bytes() for key in PINS}
    assert {key: hashlib.sha256(raw).hexdigest() for key, raw in originals.items()} == PINS
    support = captured("controller_manifest_support", args.runtime / SUPPORT, originals[SUPPORT])
    tables = captured("controller_manifest_tables", args.runtime / SOURCE_TABLE, originals[SOURCE_TABLE])
    api = support.tools(args.hepta)
    assemble, render = api[3:]
    baseline = assemble(originals[PRIMITIVE]).as_dict()
    originals_by_name = {fn["name"]: fn for fn in baseline["functions"]}
    literal_only = copy.deepcopy(originals_by_name)
    initialize = literal_only["f19"]["blocks"][0]["ops"]
    move, = [op for op in initialize if op["op"] == "buffer.move_within"]
    assert move["args"] == ["v0", "v5", "v6", "v7"]
    assert [op["attrs"]["value"] for op in initialize[1:4]] == [18000, 9456, 760]
    assert [op["args"] for op in initialize[4:7]] == [["v2"], ["v3"], ["v4"]]
    initialize.remove(move)  # destination [18000, 18760) is outside the new table
    memory, _ = tables.constant_table(literal_only, "f19", "f38")
    assert not any(memory[22000:22200]), "manifest typed table area already in use"
    document = copy.deepcopy(baseline)
    aliases = {
        "entry": "f0", "retained_entry": "f49", "schema_init": "f19", "retained_schema_init": "f50",
        "schema_type": "f24", "retained_schema_type": "f51", "get": "f37", "put": "f38", "load": "f39",
    }
    for original, retained in (("f0", "f49"), ("f19", "f50"), ("f24", "f51")):
        duplicate = copy.deepcopy(originals_by_name[original])
        duplicate["name"] = retained
        document["functions"].append(duplicate)

    code = (HERE / "controller_manifest.pseudo").read_bytes()
    private_struct = """
def schema_type(typ:u64) -> u64:
    if typ==111:
        return 22000
    return retained_schema_type(typ)

def schema_init(w:mutbuf) -> u64:
    retained_schema_init(w)
    put(w,22000,22064)
    put(w,22008,2)
    put(w,22016,3)
    put(w,22024,1)
    fill_range(w,22032,32,0)
    put(w,22064,22144)
    put(w,22072,6)
    put(w,22080,1)
    put(w,22088,0)
    put(w,22096,1)
    put(w,22104,22152)
    put(w,22112,5)
    put(w,22120,304)
    put(w,22128,0)
    put(w,22136,1)
    put(w,22144,SCHEMA_NAME)
    put(w,22152,FILES_NAME)
    return 0
"""
    role_order = json.loads(originals[ROLES])["role_order"]
    statements = ["def role_table(w:mutbuf) -> u64:"]
    for ordinal, role in enumerate(role_order[1:], 1):
        raw = role.encode()
        assert len(raw) <= 40
        at = 48 * ordinal
        statements.append(f"    put(w,{at},{len(raw)})")
        for offset in range(0, len(raw), 8):
            word = int.from_bytes(raw[offset:offset + 8], "little")
            statements.append(f"    put(w,{at+8+offset},{word})")
    statements.append("    return 0")
    prefix = "hepta.hia.mcp.controller.v"
    assert len(prefix) == 26
    raw, sources, receipt = support.compile_delta(
        api, render(document).encode(), aliases,
        code.decode() + private_struct + "\n\n" + "\n".join(statements),
        dict(ARENA=support.WORD("HRCFGA01"), TYPED_REQUEST=support.WORD("HRCFGJ01"),
             PLAN_REQUEST=support.WORD("HCMAQ001"), PLAN_REPLY=support.WORD("HCMAR001"),
             SCHEMA_NAME=support.WORD("schema"), FILES_NAME=support.WORD("files"),
             SCHEMA_PREFIX_A=support.WORD(prefix[:8]), SCHEMA_PREFIX_B=support.WORD(prefix[8:16]),
             SCHEMA_PREFIX_C=support.WORD(prefix[16:24]), SCHEMA_PREFIX_D=support.WORD(prefix[24:]),
             ALIGN=(1 << 64) - 8, INVALID=0xFFFFFFFF, SHORT=0xFFFFFFFE),
        "runtime_public_process_controller_manifest_v1",
    )
    # Restore only the three intentionally modified functions and remove appended
    # forms; every other original typed parser/codec function must remain byte-exact.
    inverse = assemble(raw).as_dict()
    inverse["module"] = baseline["module"]
    inverse["functions"] = [
        originals_by_name[f["name"]] if f["name"] in ("f0", "f19", "f24") else f
        for f in inverse["functions"] if f["name"] in originals_by_name
    ]
    assert render(inverse).encode() == originals[PRIMITIVE]
    assert all((args.runtime / key).read_bytes() == value for key, value in originals.items())
    receipt.update(schema="hepta.runtime.public-process.controller-manifest-author.v1",
                   aliases=sources, runtime_references=PINS, role_order=role_order,
                   pseudo=support.identity(code), author=support.identity(Path(__file__).read_bytes()),
                   complete_original_parser_inverse=True, public_route_qualified=False)
    args.output.mkdir()
    prefix = args.output / "public_process_controller_manifest_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(support.ENCODE(receipt))


if __name__ == "__main__":
    main()
