#!/usr/bin/env python3
"""Derive a captured-span HIA gateway while preserving every original continuation."""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
sys.dont_write_bytecode = True
PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
ENCODE = lambda value: (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
SOURCE = "native/public_hia_owner_gateway.hepta"
SOURCE_PIN = {"bytes": 284574, "sha256": "545bbdc3c8bfca701e7e44ebb8816b61ed62196d3c7c0b94c63d4a8d240cac64"}


def require(value, message):
    if not value:
        raise ValueError(message)


def outputs(runtime, hepta):
    support_path = runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("public_hia_gateway_support", support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(hepta)
    _, _, _, assemble, render = api
    original = (runtime / SOURCE).read_bytes()
    require(PIN(original) == SOURCE_PIN, "Complete retained registry continuation differs.")
    composition_raw = (runtime / "native/public_hia_owner_gateway_composition.json").read_bytes()
    composition = json.loads(composition_raw)
    require(composition["source"] == SOURCE_PIN, "Registry composition differs.")
    pseudo_path = runtime / "authoring/public_hia_owner/borrowed_gateway.pseudo"
    pseudo = pseudo_path.read_text()
    constants = {"INVALID": 0xFFFFFFFF, "CANCELLED": 0xFFFFFFF7, "MAXIMUM": (1 << 64) - 1,
                 "CONFIG_REQUEST": support.WORD("HRCFGQ01"), "CONFIG_RESULT": support.WORD("HRCFGM01"),
                 "SNAPSHOT": support.WORD("HRCFBS01"), "HUB_REQUEST": support.WORD("HRLYHQ01"),
                 "RESULT_MAGIC": support.WORD("HRTCRS01")}
    raw, aliases, proof = support.compile_delta(api, original, composition["aliases"], pseudo,
                                                constants, "runtime_public_hia_borrowed_gateway")
    doc = assemble(raw).as_dict()
    baseline = assemble(original).as_dict()
    generated = set(proof["generated_functions"])
    by_name = {function["name"]: function for function in doc["functions"]}
    for function in baseline["functions"]:
        if function["name"] not in generated:
            require(by_name[function["name"]] == function, "Complete retained function differs.")
    inverse = copy.deepcopy(doc)
    inverse["module"] = baseline["module"]
    inverse["functions"] = inverse["functions"][:len(baseline["functions"])]
    for index, function in enumerate(baseline["functions"]):
        if function["name"] in generated:
            inverse["functions"][index] = copy.deepcopy(function)
    require(inverse == baseline and render(inverse).encode() == original,
            "Complete registry predecessor source inverse differs.")
    stats = {"functions": len(doc["functions"]), "blocks": sum(len(f["blocks"]) for f in doc["functions"]),
             "operations": sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"])}
    report = {"schema": "hepta.runtime.public-hia-owner.borrowed-gateway-author.v1",
              "source": PIN(raw), "baseline": SOURCE_PIN, "aliases": aliases, **stats,
              "inputs": {SOURCE: SOURCE_PIN,
                         "native/public_hia_owner_gateway_composition.json": PIN(composition_raw),
                         str(support_path.relative_to(runtime)): PIN(support_path.read_bytes()),
                         str(pseudo_path.relative_to(runtime)): PIN(pseudo.encode())},
              "author": PIN(Path(__file__).read_bytes()), "original_complete_source_inverse": True,
              "retained_control_functions": {name: proof["retained_exact_functions"][aliases[name]]
                  for name in ("entry", "child", "reserve", "request_grow", "pending_grow",
                               "admit_growth", "delivery_again", "finish")},
              "local_children": {"0": {"global": 11, "operations": [19, 6]},
                                 "1": {"global": 102, "request": "HRLYHQ01"}},
              "configuration": "descriptor of original held raw bytes and original opaque lock tokens",
              "hub_request_version": 3,
              "kernel_descriptor_resolution": "original configuration registry, by the mechanical public bridge",
              "public_native_execution_qualified": False, "actual_worker_execution_qualified": False}
    return {"native/public_hia_borrowed_gateway.hepta": raw,
            "native/public_hia_borrowed_gateway_composition.json": ENCODE(report)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    rows = outputs(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in rows.items():
        path = args.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    report = json.loads(rows["native/public_hia_borrowed_gateway_composition.json"])
    print(json.dumps({key: report[key] for key in ("source", "functions", "blocks", "operations")},
                     sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
