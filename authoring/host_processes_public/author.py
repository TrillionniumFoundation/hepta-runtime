#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose process inspection over the preserved owned gateway continuation."""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PINS = {
    "native/extract_gateway.hepta": "0ef9fb3fb78e03f695ddad302adff0cdcf24d2cef3c2ad3df3a5ae294265eb49",
    "native/extract_gateway_composition.json": "43f1017cb838a02b94ea1814de0208e336e468d40e71ed2375d292c0b3c3af0d",
    "authoring/public_publication_v1/source_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "src/mcp/runtime/operator.rs": "f9adf20f5cb6bdcfd15f993c1a548c5f35936fc060e0844a22742025b0afcaa3",
}
MAGICS = {"HEXWGQ02": "HPCGQ002", "HEXWGQ03": "HPCGQ003",
          "HEXWGS01": "HPCGS001", "HEXWGA01": "HPCGA001"}
CONSTANTS = dict(INVALID=0xFFFFFFFF, MAXIMUM=(1 << 64) - 1, DROPPED=0xFFFFFFF7)
CONSTANTS.update({name: int.from_bytes(value.encode(), "little") for name, value in {
    "PARAMS_REQUEST": "HPPRQ001", "PARAMS_RESULT": "HPPRR001",
    "MESSAGE": "HRCFGM01", "CONFIG_REQUEST": "HRCFGQ01",
    "CONFIG_PROJECTION": "HPCFQ001", "CONFIG_RESULT": "HPCFI001",
    "CAPTURE_REQUEST": "HPCPQ001", "CAPTURE_RESULT": "HPCPR001",
    "HELPER_REQUEST": "HPNQ0001", "RESULT_REQUEST": "HPRRQ001",
}.items()})


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    captured = {root / name: (root / name).read_bytes() for name in PINS}
    captured[HERE / "call.pseudo"] = (HERE / "call.pseudo").read_bytes()
    captured[Path(__file__)] = Path(__file__).read_bytes()
    for name, digest in PINS.items():
        if sha(captured[root / name]) != digest:
            raise ValueError("preserved source differs: " + name)
    support_path = root / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("host_processes_public_support", support_path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(captured[support_path], str(support_path), "exec"), support.__dict__)
    api = support.tools(args.hepta.resolve(strict=True))
    _, _, _, assemble, render = api
    original = captured[root / "native/extract_gateway.hepta"]
    composition = json.loads(captured[root / "native/extract_gateway_composition.json"])
    if support.identity(original) != composition["source"]:
        raise ValueError("complete original gateway identity differs")
    renamed, renames = support.renamed(api, original, MAGICS, "runtime_host_processes_call")
    raw, names, proof = support.compile_delta(api, renamed, composition["aliases"],
        captured[HERE / "call.pseudo"].decode(), CONSTANTS, "runtime_host_processes_call")
    before, after = assemble(renamed).as_dict(), assemble(raw).as_dict()
    old = {function["name"]: function for function in before["functions"]}
    changed = set(proof["generated_functions"])
    for function in after["functions"]:
        if function["name"] in old and function["name"] not in changed:
            if function != old[function["name"]]:
                raise ValueError("retained gateway function changed")
    restored = copy.deepcopy(after)
    restored["functions"] = [old[f["name"]] if f["name"] in changed else f
                             for f in after["functions"] if f["name"] in old]
    if render(restored).encode() != renamed:
        raise ValueError("whole renamed gateway inverse differs")
    inverse, _ = support.renamed(api, render(restored).encode(),
        {new: old for old, new in MAGICS.items()}, assemble(original).as_dict()["module"])
    if inverse != original:
        raise ValueError("whole original gateway inverse differs")
    for path, data in captured.items():
        if path.read_bytes() != data:
            raise ValueError("source changed during authoring: " + str(path))
    proof.update(schema="hepta.runtime.host-processes-call.author.v1", aliases=names,
        constants=CONSTANTS, original_gateway=support.identity(original),
        original_composition=support.identity(captured[root / "native/extract_gateway_composition.json"]),
        original_operator=support.identity(captured[root / "src/mcp/runtime/operator.rs"]),
        source_support=support.identity(captured[support_path]),
        author=support.identity(captured[Path(__file__)]),
        pseudo=support.identity(captured[HERE / "call.pseudo"]),
        private_magic_changes=renames, whole_original_gateway_inverse_exact=True,
        retained_entry_child_growth_delivery_drop_and_finish=True,
        child_roles=["params", "installed-config-op16", "host-config-permissions",
                     "fixed-helper-capture-20s", "strict-json-and-original-pretty"],
        fixed_local_children=[0, 1, 2, 3, 4], timeout_nanoseconds=20_000_000_000,
        canonical_map_input=True, original_parameter_integers_preserved=True,
        configured_target_bound_into_result=True, result_request="HPRRQ001",
        transport_implemented=False, result_projection_implemented=False,
        global_slots_assigned=False, public_registered=False, native_executed=False,
        runtime_python_required=False, runtime_rust_required=False)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / "host_processes_call.hepta").write_bytes(raw)
    (output / "host_processes_call_composition.json").write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
