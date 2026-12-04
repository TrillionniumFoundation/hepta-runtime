#!/usr/bin/env python3
"""Retain exact captured configuration bytes and original opaque lock tokens."""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
sys.dont_write_bytecode = True
SOURCE = "native/config_rea_profiles_owner_span.hepta"
SOURCE_PIN = {"bytes": 408067, "sha256": "e45c67c5e0f1af9d57f91457cd5f23f2cf5352921ded1bc918597fa7303da39e"}
PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
ENCODE = lambda value: (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def require(value, message):
    if not value:
        raise ValueError(message)


def outputs(runtime, hepta):
    support_path = runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("held_configuration_support", support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(hepta)
    assemble, render = api[3:]
    raw = (runtime / SOURCE).read_bytes()
    require(PIN(raw) == SOURCE_PIN, "Complete prior installed owner differs.")
    prior_raw = (runtime / "native/config_rea_profiles_owner_composition.json").read_bytes()
    prior = json.loads(prior_raw)
    require(prior["source"] == SOURCE_PIN, "Complete prior owner composition differs.")
    original = assemble(raw).as_dict()
    old = {function["name"]: function for function in original["functions"]}
    require(len(old) == 79, "Original installed owner function domain differs.")
    used_header_constants = {op["attrs"]["value"] for function in old.values()
        for block in function["blocks"] for op in block["ops"] if op["op"] == "const"
        and type(op["attrs"]["value"]) is int and 65096 <= op["attrs"]["value"] < 65536}
    require(not used_header_constants, "New snapshot control cells overlap original explicit cells.")
    seed = copy.deepcopy(original)
    retained = copy.deepcopy(old[prior["aliases"]["query"]])
    retained["name"] = "f79"
    seed["functions"].append(retained)
    aliases = dict(prior["aliases"], retained_held_configuration_query="f79")
    pseudo_path = runtime / "authoring/public_hia_owner/held_configuration.pseudo"
    generated, names, proof = support.compile_delta(api, render(seed).encode(), aliases,
        pseudo_path.read_text(), {"REQUEST": support.WORD("HRCFGQ01"),
            "SNAPSHOT": support.WORD("HRCFLT01"), "INVALID": 0xFFFFFFFF},
        "runtime_held_configuration_owner")
    doc = assemble(generated).as_dict()
    now = {function["name"]: function for function in doc["functions"]}
    patches = []

    def change(function, block_id, output, expected, replacement):
        block = next(block for block in now[function]["blocks"] if block["id"] == block_id)
        matches = [(index, op) for index, op in enumerate(block["ops"])
                   if op["out"] == [{"name": output, "type": "u64"}]]
        require(len(matches) == 1, "Original owner scalar anchor differs.")
        index, op = matches[0]
        require(op["op"] == "const" and op["attrs"] == {"value": expected},
                "Original owner scalar value differs.")
        before = copy.deepcopy(op)
        op["attrs"]["value"] = replacement
        patches.append({"function": function, "block": block_id, "index": index,
                        "before": before, "after": copy.deepcopy(op)})

    # The eighth region holds the captured bytes. Every existing region keeps
    # its ordinal, and the original doubling/growth receipts retain their ABI.
    for block_id, output in (("b2", "v17"), ("b3", "v26"), ("b5", "v41")):
        change("f0", block_id, output, 8388864, 9437440)
    change("f0", "b39", "v647", 16, 17)
    change("f48", "b0", "v5", 7, 8)
    change("f49", "b11", "v82", 7, 8)
    change("f49", "b15", "v137", 7, 8)
    maximum_quantum = ((1 << 64) - 1 - 1048832) // 8
    change("f49", "b4", "v37", 1317624576693387263, maximum_quantum // 2)
    change("f49", "b9", "v66", 2635249153386924287, maximum_quantum)
    block = next(block for block in now["f5"]["blocks"] if block["id"] == "b6")
    original_capture_block = copy.deepcopy(block)
    require(block["params"] == [{"name": "v37", "type": "mutbuf"},
                               {"name": "v38", "type": "mutbuf"},
                               {"name": "v40", "type": "u64"}] and
            block["term"] == {"op": "ret", "values": ["v114"]} and
            block["ops"][-1]["op"] == "call" and
            block["ops"][-1]["attrs"] == {"function": "f2"} and
            any(op["out"] == [{"name": "v63", "type": "u64"}] and op["op"] == "int.sub.wrap"
                and op["args"] == ["v40", "v62"] for op in block["ops"]),
            "Actual successful original FS capture continuation differs.")

    def const(name, value):
        return {"op": "const", "args": [], "attrs": {"value": value},
                "out": [{"name": name, "type": "u64"}]}
    def operation(name, kind, args, typ="u64", attrs=None):
        return {"op": kind, "args": args, "attrs": attrs or {},
                "out": [{"name": name, "type": typ}]}
    block["ops"] += [
        const("v200000", 3),
        operation("v200001", "call", ["v38", "v200000"], attrs={"function": names["region"]}),
        operation("v200002", "int.add.wrap", ["v200001", "v62"]),
        operation("v200003", "call", ["v38", "v200002", "v63"],
                  attrs={"function": names["capture_raw_configuration"]}),
        const("v200004", 0),
        operation("v200005", "compare.eq", ["v200003", "v200004"], "bool"),
        const("v200006", 0xFFFFFFFF),
        operation("v200007", "select", ["v200005", "v114", "v200006"]),
    ]
    block["term"] = {"op": "ret", "values": ["v200007"]}
    result, stats = support.checked_program(api, doc)
    changed = {"f0", "f5", "f8", "f48", "f49"}
    for name, function in old.items():
        if name not in changed:
            require(now[name] == function, "Original installed owner function changed: " + name)
    restored_query = copy.deepcopy(now["f79"]); restored_query["name"] = "f8"
    require(restored_query == old["f8"], "Original query relocation differs.")
    inverse = copy.deepcopy(doc)
    inverse["module"] = original["module"]
    inverse["functions"] = [copy.deepcopy(old[function["name"]]) if function["name"] in changed else function
                            for function in inverse["functions"] if function["name"] in old]
    require(inverse == original and render(inverse).encode() == raw,
            "Whole original installed owner source inverse differs.")
    report = {"schema": "hepta.runtime.held-configuration-owner.v2", **stats,
        "source": PIN(result), "baseline": SOURCE_PIN, "aliases": names,
        "inputs": {SOURCE: SOURCE_PIN, "native/config_rea_profiles_owner_composition.json": PIN(prior_raw),
                   str(support_path.relative_to(runtime)): PIN(support_path.read_bytes()),
                   str(pseudo_path.relative_to(runtime)): PIN(pseudo_path.read_bytes())},
        "author": PIN(Path(__file__).read_bytes()), "new_private_query_operation": 17,
        "prior_regions": 7, "current_regions": 8, "original_region_ordinals_preserved": True,
        "scalar_patches": patches, "capture_block": {"before": original_capture_block, "after": block},
        "source_bytes_captured_at_original_successful_fs_reply": True,
        "first_installed_bytes_not_replaced_by_reinstallation_attempt": True,
        "query_requires_original_installed_generation": True,
        "original_held_lock_token_cells": [48, 56], "new_snapshot_cells": [65096, 65104],
        "snapshot_payload": {"magic": "HRCFLT01", "header_bytes": 48,
            "fields": ["magic", "generation", "raw_bytes", "owner_lock_token", "legacy_lock_token", "reserved"],
            "payload": "exact original captured configuration bytes"},
        "original_query_relocation_exact": True, "whole_original_program_inverse_exact": True,
        "retained_exact_functions": {name: support.SHA(support.CANON(function))
                                    for name, function in old.items() if name not in changed},
        "private_operation_exposed_as_public_tool": False, "path_reopened_to_supply_configuration": False,
        "native_capture_controls_qualified": False, "actual_full_worker_call_qualified": False}
    return {"native/public_hia_held_configuration.hepta": result,
            "native/public_hia_held_configuration_composition.json": ENCODE(report)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = outputs(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in result.items():
        target = args.output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    report = json.loads(result["native/public_hia_held_configuration_composition.json"])
    print(json.dumps({key: report[key] for key in ("source", "functions", "blocks", "operations")},
                     sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
