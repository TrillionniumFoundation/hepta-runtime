# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare stock, wide and budgeted HIA on the pinned Runtime slot modules."""
import argparse
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compare_slot import HEPTA, RUNTIME, NEW, OLD, HEPTA_INPUTS, inputs, read, require

COMMANDS = {
    "seed": "763df38d867534620301c4581108d5c4cda7cda15d07e4475f306c50c6ea8d60",
    "wide3": "9febe86a9f15b947bffd0a7a0a758b2e9c748c0fe2a20f20a48b48cca33f5b18",
    "bounded3": "f7fe3276bd5e34ab784c4acd3584c0d747e3b327160e07d5e126057f5d557501",
    "selector": "bd02cb0de4024846b51bfa5511a068c7742fe7317c3511ccf3279a49711dd815",
    "selector-again": "b7eeb02560cb6afc48002030fefb8413b97d885a83702b81869485a80fa174ad",
}
METERED = {"public_hia_slot_service_input_schema_v1", "public_hia_slot_service_sdk_request_v1"}
LARGER = "public_hia_slot_service_output_schema_v1"
SOURCES = {
    "public_hia_slot_frontend_v1.hepta": "f511dd7076d45efe398683f3fe903fd2a2a903b7f17760ded8a800d3cb8c36b1",
    "public_hia_slot_gateway_v1.hepta": "b7fb240844bac4a5e6ba14385a0d1be4e51ab96023d1b691b9137fbb87ea5b89",
    "public_hia_slot_service_admission_v1.hepta": "094b6eb75fbca754f3928fac762065460dd3093047fb46d24357543fa61533d2",
    "public_hia_slot_service_bridge_provider_v1.hepta": "57b0e9ad8ad8346b9475b110ea32eeb9097f5c07ad2fa98e803df9918596de41",
    "public_hia_slot_service_bridge_result_v1.hepta": "6f88b0bff2a007cc4209f2383a15f332a6e8c68977dc96cd948be7d656ae8c2e",
    "public_hia_slot_service_catalog_v1.hepta": "632ae45bd971a9b2f2b4ca77576b88c66fdf414e14aacc53a920f045bee435b3",
    "public_hia_slot_service_dispatch_v1.hepta": "14c560d4952f99c51789ee32b70e6f26bb98caf68013c0f3db7fc46f20dc8646",
    "public_hia_slot_service_http_session_v1.hepta": "f7bcd2b38bd0bad55e643062cec3eca6601c1f853f7a2556d58a024930a0a891",
    "public_hia_slot_service_input_schema_v1.hepta": "c0ebfdf28e942ca605d5f1ccff899092618fa5536bc2c814543a4300e8e4f017",
    "public_hia_slot_service_output_schema_v1.hepta": "f2bf9e8dbd7e9b7bd71b6792a193453b3a4c434ea82594e3923a314517ea82f3",
    "public_hia_slot_service_response_v1.hepta": "cd643c3148b1876db653aa00215738565391893e1682e492a1f03b0de42c70fc",
    "public_hia_slot_service_sdk_request_v1.hepta": "4887d73f0b300d0a67e724298108d781fb51b9a983ac35587c5f1fd2c2b9dc9c",
    "public_hia_slot_status_result_v1.hepta": "8dd62b3183a210c4c46738ffb4ca24945a730bfb657807da150b9a2e8899758b",
}


def structure(raw):
    from hepta.hia_agent_assembly import assemble_program
    program = assemble_program(raw).as_dict()
    functions = program["functions"]
    blocks = [block for fn in functions for block in fn["blocks"]]
    graph = {f["name"]: {op["attrs"]["function"] for b in f["blocks"] for op in b["ops"]
                          if op["op"] == "call"} for f in functions}
    mutual = set()
    for name, edges in graph.items():
        pending = set(edges) - {name}
        seen = set()
        while pending:
            node = pending.pop()
            if node == name:
                mutual.add(name)
                break
            seen.add(node)
            pending.update(graph[node] - seen)
    return {"schema": program["schema"], "functions": len(functions), "blocks": len(blocks),
            "operations": sum(len(b["ops"]) for b in blocks), "mutual_calls": sorted(mutual)}


def compile_one(path, digest, work, reference, commands):
    from tools import qualify_hia_selfhost as q
    cli = reference["cli"]
    raw = read(path, digest)
    source = structure(raw)
    tag = path.stem in METERED
    larger = path.stem == LARGER
    require(bool(source["mutual_calls"]) == tag, "unexpected call graph")
    require((source["functions"] > 128 or source["blocks"] > 1536
             or source["operations"] > 8192) == larger, "unexpected stock capacity")
    require(source["functions"] <= 192 and source["blocks"] <= 3072 and source["operations"] <= 16384,
            "wide source ceilings exceeded")
    binary = []
    for mode, expected in ((b"f", raw), (b"o", q.profile_source(raw, "selfhost_elf"))):
        request = (mode.upper() if tag else mode) + raw
        selected = cli(commands["selector"], request)
        require(selected == cli(commands["selector-again"], request)
                and selected == (b"HBR1" if tag else b"") + expected, "selector changed source")
        stock = cli(commands["seed"], expected, 2 if tag or larger else 0)
        wide = cli(commands["wide3"], expected, 2 if tag else 0)
        if tag:
            cli(commands["bounded3"], expected, 2)
            cli(commands["seed"], selected, 2)
            cli(commands["wide3"], selected, 2)
        result = cli(commands["bounded3"], selected)
        require((not stock or result == stock) and (not wide or result == wide),
                "ordinary output differs between compiler profiles")
        binary.append(result)
    record = reference["product"](q, work, path.stem, *binary)
    require(record.pop("admitted") is True, "unexpected object result")
    return {**source, "source_sha256": digest, "profile": "HBR1" if tag else "ordinary",
            "stock_reproduced": bool(stock), "wide_unframed_reproduced": bool(wide),
            "flat_matches_object_text": True, **record}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-root", type=Path, required=True)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--commands", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "clear HIA selections")
    runtime, hepta, commands = [p.resolve(strict=True) for p in
                                (args.runtime_root, args.hepta_root, args.commands)]
    os.umask(0o077)
    inputs(runtime, hepta, commands / "bounded.flat")
    helper = hepta / "experiments/hia_wide_direct/qualify.py"
    read(helper, "45caa6c642d924665e5923d9cfe4efb0b63238e47160bacf5c009b09c38b09f3")
    sys.path.insert(0, str(hepta))
    from tools.build_hia_json_preflight import current_sources
    source_map = current_sources()
    reference = runpy.run_path(str(helper))
    paths = {name: commands / name for name in COMMANDS}
    for name, path in paths.items():
        read(path, COMMANDS[name])
    native = runtime / "hia/native"
    require(set(SOURCES) == {p.name for p in native.glob("public_hia_slot_*.hepta")},
            "slot source inventory changed")
    with tempfile.TemporaryDirectory(prefix="slot-wide-") as folder:
        work = Path(folder)
        rows = {name: compile_one(native / name, digest, work, reference, paths)
                for name, digest in sorted(SOURCES.items())}
        current = compile_one(hepta / NEW, HEPTA_INPUTS[NEW], work, reference, paths)
        require(current["flat_sha256"] != rows[Path(OLD).name]["flat_sha256"], "catalog image unchanged")
    for name, path in paths.items():
        read(path, COMMANDS[name])
    for name, digest in SOURCES.items():
        read(native / name, digest)
    inputs(runtime, hepta, commands / "bounded.flat")
    require(source_map == current_sources(), "source changed during replay")
    print(json.dumps({"schema": "hepta.runtime.slot-wide-comparison.v1", "hepta_revision": HEPTA,
        "runtime_revision": RUNTIME, "commands": COMMANDS, "runtime_modules": rows,
        "hepta_current_result": current, "runtime_module_count": len(rows),
        "stock_count": sum(r["stock_reproduced"] for r in rows.values()),
        "ordinary_count": sum(r["wide_unframed_reproduced"] for r in rows.values()),
        "hbr1_count": sum(r["profile"] == "HBR1" for r in rows.values()),
        "runtime_composition_executed": False, "production_replacement_qualified": False,
        "route_registered": False}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
