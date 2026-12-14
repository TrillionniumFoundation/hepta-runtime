#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Keep the process owner and import exact HIA arithmetic for its clock result."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE = Path(__file__).resolve().parent
BASELINE = "8d9d1f0497b62a7cfe4140153f3bf168394051d251156e15e1e3a26c0c9db5b7"
ARITHMETIC = "9c79fd920948720c56b1f4713c17c9eb6a23ab17338ffd6394a3795ef717313b"
SUPPORT = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"


def derive(runtime, hepta, baseline):
    support_raw = (runtime / "authoring/public_publication_v1/source_support.py").read_bytes()
    if hashlib.sha256(support_raw).hexdigest() != SUPPORT:
        raise ValueError("source author support changed")
    support = ModuleType("host_processes_clock_support")
    exec(compile(support_raw, "source_support.py", "exec"), support.__dict__)
    raw = baseline.read_bytes()
    support.require(support.SHA(raw) == BASELINE, "exact original process owner required")
    arithmetic_raw = (runtime / "native/finite_binary64.hepta").read_bytes()
    support.require(support.SHA(arithmetic_raw) == ARITHMETIC, "qualified arithmetic source changed")
    api = support.tools(hepta)
    _, _, _, assemble, render = api
    before = assemble(raw).as_dict()
    source = copy.deepcopy(before)
    source["schema"] = "hepta.hia.program.v8"
    compatible = assemble(render(source)).as_dict()
    support.require(compatible == source and compatible["functions"] == before["functions"],
                    "v8 source compatibility changed an instruction")
    arithmetic = assemble(arithmetic_raw).as_dict()
    old = {f["name"]: f for f in arithmetic["functions"]}
    roots = {"binary64_multiply": "f13", "binary64_divide": "f14"}
    closure, queue = set(), list(roots.values())
    while queue:
        name = queue.pop()
        if name in closure:
            continue
        closure.add(name)
        queue.extend(op["attrs"]["function"] for block in old[name]["blocks"]
                     for op in block["ops"] if op["op"] == "call")
    mapping = {name: "f" + str(len(source["functions"]) + index)
               for index, name in enumerate(sorted(closure, key=lambda name: int(name[1:])))}
    inverse = {value: key for key, value in mapping.items()}
    imports = {}
    for name in sorted(closure, key=lambda name: int(name[1:])):
        function = copy.deepcopy(old[name])
        function["name"] = mapping[name]
        for block in function["blocks"]:
            for op in block["ops"]:
                if op["op"] == "call":
                    op["attrs"]["function"] = mapping[op["attrs"]["function"]]
        source["functions"].append(function)
        restored = copy.deepcopy(function)
        restored["name"] = inverse[restored["name"]]
        for block in restored["blocks"]:
            for op in block["ops"]:
                if op["op"] == "call":
                    op["attrs"]["function"] = inverse[op["attrs"]["function"]]
        support.require(restored == old[name], "imported arithmetic changed")
        imports[name] = dict(destination=mapping[name], ast_sha256=support.SHA(support.CANON(restored)))
    # Original aliases are fixed by the admitted owner, not a mutable manifest.
    names = dict(render_end="f22", read64="f27", get="f28", put="f29", decimal="f25",
                 literal_more="f43", literal_true="f44", literal_false="f45",
                 literal_next="f46", literal_sample="f47", literal_end="f48")
    names.update({alias: mapping[name] for alias, name in roots.items()})
    pseudo = (HERE / "clock.pseudo").read_bytes()
    current, names, proof = support.compile_delta(api, render(source).encode(), names,
        pseudo.decode(), dict(INVALID=0xFFFFFFFF, SHORT=0xFFFFFFFE), "runtime_host_processes_linux")
    after = assemble(current).as_dict()
    for previous, selected in zip(before["functions"], after["functions"], strict=False):
        if previous["name"] != "f22":
            support.require(previous == selected, "unrelated process function changed")
    proof.update(schema="hepta.runtime.host-processes-linux.clock-author.v1",
        original_source=support.identity(raw), arithmetic_source=support.identity(arithmetic_raw),
        arithmetic_imports_inverse_exact=imports, author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo), source_support=support.identity(support_raw), aliases=names,
        schema_compatibility={"previous_schema": before["schema"], "selected_schema": after["schema"],
                              "original_instructions_valid_under_v8": True},
        original_process_functions_unchanged_except=["f22"],
        clock_semantics="PyTime_AsSecondsDouble signed nanoseconds; binary64 multiplication by 1000; truncation toward zero",
        public_route_qualified=False, whole_runtime_replaced=False, runtime_python_required=False)
    return current, support.ENCODE(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "baseline", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    raw, proof = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True),
                        args.baseline.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "host_processes_linux.hepta").write_bytes(raw)
    (args.output / "host_processes_linux_clock_composition.json").write_bytes(proof)


if __name__ == "__main__":
    main()
