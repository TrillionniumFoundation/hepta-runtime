#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose an owned read/status body with the complete original HIA continuation.

The final HRCFGM01 result, growth, token, delivery and cancellation transport are
retained. PJOWGA01 names the private child descriptor, not the final reply.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import stat
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
PREFIX = "public_process_observation_gateway_v1"
EXPECTED = {
    "authoring/public_publication_v1/source_support.py": (10613, "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"),
    "native/extract_gateway.hepta": (147439, "0ef9fb3fb78e03f695ddad302adff0cdcf24d2cef3c2ad3df3a5ae294265eb49"),
    "native/extract_gateway_composition.json": (7541, "43f1017cb838a02b94ea1814de0208e336e468d40e71ed2375d292c0b3c3af0d"),
}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def capture(path):
    path = Path(path).absolute()
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode),
            "ordinary canonical gateway source required: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, name) == getattr(after, name) for name in fields),
            "gateway source changed while reading")
    return raw, stat.S_IMODE(before.st_mode)


def derive(runtime, hepta):
    runtime, hepta = Path(runtime).resolve(strict=True), Path(hepta).resolve(strict=True)
    captured = {name: capture(runtime / name) for name in EXPECTED}
    for name, (size, digest) in EXPECTED.items():
        require(identity(captured[name][0]) == {"bytes": size, "sha256": digest},
                "complete original gateway input differs: " + name)
    author, pseudo = capture(Path(__file__)), capture(HERE / "observation_gateway.pseudo")
    support_name = "authoring/public_publication_v1/source_support.py"
    support = ModuleType("observation_gateway_source_support")
    support.__file__ = str(runtime / support_name)
    exec(compile(captured[support_name][0], support.__file__, "exec", dont_inherit=True), support.__dict__)
    for name, module in tuple(sys.modules.items()):
        if name == "hepta" or name.startswith("hepta.") or name == "tools" or name.startswith("tools."):
            location = getattr(module, "__file__", None)
            require(not location or Path(location).resolve().is_relative_to(hepta),
                    "another compiler source package is already loaded")
    api = support.tools(hepta)
    original = captured["native/extract_gateway.hepta"][0]
    composition = json.loads(captured["native/extract_gateway_composition.json"][0])
    require(identity(original) == composition["source"], "original gateway composition differs")
    original_document = api[3](original).as_dict()
    labels = {"HEXWGQ02": "PJRWGQ01", "HEXWGQ03": "PJSWGQ01",
              "HEXWGS01": "PJOWGS01", "HEXWGA01": "PJOWGA01"}
    renamed, changes = support.renamed(api, original, labels, "runtime_" + PREFIX)
    document = api[3](renamed).as_dict()
    entry = next(f for f in document["functions"] if f["name"] == composition["aliases"]["entry"])
    phase_changes = []
    # Retain every original admission operation and narrow the two phase ranges.
    # New read/status requests have one owned body, so old context phases cannot
    # be selected through a forged retained workspace.
    for block_name, output_name, old, new, comparison in (
            ("b47", "v491", 111, 101, "compare.le"),
            ("b49", "v515", 11, 1, "compare.gt")):
        block = next(b for b in entry["blocks"] if b["id"] == block_name)
        operation = next(op for op in block["ops"] if op.get("out") == [{"name": output_name, "type": "u64"}])
        require(operation == {"op": "const", "args": [], "attrs": {"value": old},
                              "out": [{"name": output_name, "type": "u64"}]},
                "original gateway phase anchor differs")
        require(sum(op["op"] == comparison and output_name in op["args"] for op in block["ops"]) == 1,
                "original gateway phase comparison differs")
        operation["attrs"]["value"] = new
        phase_changes.append([entry["name"], block_name, output_name, old, new])
    narrowed = api[4](document).encode()
    constants = {"INVALID": 0xffffffff, "MAXIMUM": (1 << 64) - 1,
                 "READ_REQUEST": support.WORD("PJRWGQ01"),
                 "STATUS_REQUEST": support.WORD("PJSWGQ01"),
                 "BODY_REQUEST": support.WORD("PJOWQ001"),
                 "BODY_RESULT": support.WORD("PJOWR001")}
    generated, names, proof = support.compile_delta(api, narrowed, composition["aliases"],
                                                    pseudo[0].decode(), constants, "runtime_" + PREFIX)
    require(set(proof["generated_functions"]) == {names["prepare"], names["after_params"]},
            "gateway policy edit domain differs")
    after = api[3](generated).as_dict()
    prior = {f["name"]: f for f in document["functions"]}
    changed = {names["prepare"], names["after_params"]}
    restored = copy.deepcopy(after)
    restored["functions"] = [copy.deepcopy(prior[f["name"]]) if f["name"] in changed else f
                             for f in restored["functions"]]
    for function_name, block_name, output_name, old, new in phase_changes:
        function = next(f for f in restored["functions"] if f["name"] == function_name)
        block = next(b for b in function["blocks"] if b["id"] == block_name)
        operation = next(op for op in block["ops"] if op.get("out") == [{"name": output_name, "type": "u64"}])
        require(operation["attrs"]["value"] == new, "gateway phase inverse differs")
        operation["attrs"]["value"] = old
    for function_name, block_name, outputs, old, new in changes:
        function = next(f for f in restored["functions"] if f["name"] == function_name)
        block = next(b for b in function["blocks"] if b["id"] == block_name)
        operation = next(op for op in block["ops"] if op.get("out") == outputs)
        require(operation["op"] == "const" and operation["attrs"]["value"] == new,
                "gateway private magic inverse differs")
        operation["attrs"]["value"] = old
    restored["module"] = original_document["module"]
    require(api[4](restored).encode() == original, "entire original gateway AST inverse differs")
    finish_name = names["finish"]
    require(next(f for f in after["functions"] if f["name"] == finish_name)
            == next(f for f in original_document["functions"] if f["name"] == finish_name),
            "original HRCFGM01 finish changed")
    loaded = {}
    for name, module in sorted(sys.modules.items()):
        if name == "hepta" or name.startswith("hepta.") or name == "tools" or name.startswith("tools."):
            filename = getattr(module, "__file__", None)
            if filename:
                path = Path(filename).resolve(strict=True)
                require(path.is_relative_to(hepta), "loaded gateway author compiler escaped source root")
                loaded[path] = capture(path)
    for name, value in captured.items():
        require(capture(runtime / name) == value, "gateway source changed at terminal readback: " + name)
    require(capture(Path(__file__)) == author and capture(HERE / "observation_gateway.pseudo") == pseudo,
            "gateway author or policy changed during generation")
    for path, value in loaded.items():
        require(capture(path) == value, "gateway author compiler source changed")
    proof.update(schema="hepta.runtime.public-process.observation-gateway.v1", aliases=names,
                 baseline=identity(original), baseline_composition=identity(captured["native/extract_gateway_composition.json"][0]),
                 source_inputs={name: identity(value[0]) for name, value in captured.items()},
                 author=identity(author[0]), pseudo=identity(pseudo[0]),
                 loaded_compiler_sources={str(p.relative_to(hepta)): identity(v[0]) for p, v in loaded.items()},
                 private_magic_changes=changes, phase_domain_changes=phase_changes,
                 whole_original_source_inverse_exact=True, original_finish_exact=True,
                 original_continuation_and_growth_retained=True, local_children=["owned-observation-body"],
                 required_global_wiring={"gateway": 135, "child0": 136}, allowed_phases=[0, 1, 99, 101],
                 request_header_bytes=48, body_request_header_bytes=32, body_reply_header_bytes=32,
                 final_reply_magic="HRCFGM01", child_descriptor_magic="PJOWGA01",
                 final_logical_return=32, status_mapping={"0": "success", "1": "runtime-error",
                    "2": "typed-params-error", "3": "empty-detach-to-CANCELLED"},
                 user_pool_or_owner_capability=False, public_routes_registered=False,
                 native_executed=False, public_route_qualified=False)
    return {PREFIX + ".hepta": generated, PREFIX + "_composition.json": support.ENCODE(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    generated = derive(args.runtime, args.hepta)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in generated.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: identity(raw) for name, raw in generated.items()}, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
