#!/usr/bin/env python3
"""Borrow the original installed configuration span without a second full copy."""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
sys.dont_write_bytecode = True
SOURCE = "native/host_config_projection_owner.hepta"
COMPOSITION = "native/host_config_projection_owner_composition.json"
SOURCE_PIN = {"bytes": 427084, "sha256": "5178893b8acf0e366f89118c5a9b03d03af8ba6f3103d8f1ebe4e67419177116"}
PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def require(value, message):
    if not value:
        raise ValueError(message)


def outputs(runtime, hepta):
    support_path = runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("configuration_borrow_source_support", support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(hepta)
    assemble, render = api[3:]
    raw = (runtime / SOURCE).read_bytes()
    require(PIN(raw) == SOURCE_PIN, "Complete prior operation 0 through 18 owner differs.")
    prior_raw = (runtime / COMPOSITION).read_bytes()
    prior = json.loads(prior_raw)
    require(prior["source"] == SOURCE_PIN and prior["functions"] == 84
            and prior["operations"] == 7977, "Complete installed owner composition differs.")
    original = assemble(raw).as_dict()
    old = {function["name"]: function for function in original["functions"]}
    require(len(old) == 84 and prior["aliases"]["query"] == "f8",
            "The complete original query function domain differs.")
    seed = copy.deepcopy(original)
    retained = copy.deepcopy(old["f8"])
    retained["name"] = "f84"
    seed["functions"].append(retained)
    aliases = dict(prior["aliases"], retained_borrowed_configuration_query="f84")
    block = next(block for block in seed["functions"][0]["blocks"] if block["id"] == "b39")
    matches = [(index, op) for index, op in enumerate(block["ops"])
               if op["out"] == [{"name": "v647", "type": "u64"}]]
    require(len(matches) == 1, "The original entry operation bound anchor differs.")
    index, operation = matches[0]
    require(operation["op"] == "const" and operation["attrs"] == {"value": 18},
            "The original operation bound differs.")
    old_operation = copy.deepcopy(operation)
    operation["attrs"] = {"value": 19}
    pseudo_path = runtime / "authoring/public_hia_owner/borrowed_configuration.pseudo"
    generated, names, proof = support.compile_delta(
        api, render(seed).encode(), aliases, pseudo_path.read_text(),
        {"REQUEST": support.WORD("HRCFGQ01"), "SNAPSHOT": support.WORD("HRCFBS01"),
         "INVALID": 0xFFFFFFFF},
        "runtime_borrowed_configuration_installed_owner")
    current = assemble(generated).as_dict()
    now = {function["name"]: function for function in current["functions"]}
    for name, function in old.items():
        if name not in ("f0", "f8"):
            require(now[name] == function, "A retained installed owner function changed: " + name)
    restored_query = copy.deepcopy(now["f84"])
    restored_query["name"] = "f8"
    require(restored_query == old["f8"], "Complete operation 0 through 18 query inverse differs.")
    restored_entry = copy.deepcopy(now["f0"])
    restored_block = next(block for block in restored_entry["blocks"] if block["id"] == "b39")
    require(restored_block["ops"][index]["attrs"] == {"value": 19},
            "The new operation bound differs.")
    restored_block["ops"][index] = old_operation
    require(restored_entry == old["f0"], "Complete original entry inverse differs.")
    inverse = copy.deepcopy(current)
    inverse["module"] = original["module"]
    inverse["functions"] = [copy.deepcopy(old[function["name"]])
        if function["name"] in ("f0", "f8") else function
        for function in current["functions"] if function["name"] in old]
    require(inverse == original and render(inverse).encode() == raw,
            "Whole operation 0 through 18 source inverse differs.")
    proof.update({
        "schema": "hepta.runtime.borrowed-configuration.author.v1", "aliases": names,
        "baseline": SOURCE_PIN, "base_composition": PIN(prior_raw),
        "author": PIN(Path(__file__).read_bytes()),
        "inputs": {SOURCE: SOURCE_PIN, COMPOSITION: PIN(prior_raw),
                   str(support_path.relative_to(runtime)): PIN(support_path.read_bytes()),
                   str(pseudo_path.relative_to(runtime)): PIN(pseudo_path.read_bytes())},
        "whole_original_program_inverse_exact": True,
        "original_queries_0_through_18_preserved": True,
        "new_query": 19, "raw_configuration_not_reparsed": True,
        "raw_configuration_not_copied_by_new_query": True,
        "raw_configuration_not_reopened": True,
        "snapshot_magic": "HRCFBS01", "snapshot_header_bytes": 48,
        "snapshot_words": ["magic", "version", "raw_bytes", "owner_token",
                           "legacy_token", "owner_workspace_relative_offset"],
        "snapshot_response_bytes": 80,
        "raw_capture_region": 7, "raw_capture_region_offset": 48,
        "original_capture_control_cells": [65096, 65104],
        "parent_lock_tokens_only": True,
        "physical_span_binding": "same original installed control, validated by the mechanical registry borrow",
        "current_public_worker_business_qualified": False,
    })
    return {"native/public_hia_borrowed_configuration.hepta": generated,
            "native/public_hia_borrowed_configuration_composition.json": ENCODE(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = outputs(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in result.items():
        destination = args.output / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
    report = json.loads(result["native/public_hia_borrowed_configuration_composition.json"])
    print(json.dumps({key: report[key] for key in ("source", "functions", "blocks", "operations")},
                     sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
