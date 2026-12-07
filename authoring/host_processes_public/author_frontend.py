#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add the host-process selector while retaining the entire selected frontend."""
from __future__ import annotations

import argparse
import ast
import copy
import importlib.util
import json
from pathlib import Path
import sys


def derive(root: Path, hepta: Path):
    support_path = root / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("host_public_frontend_support", support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(hepta)
    source = root / "native/public_process_list_frontend.hepta"
    composition = source.with_name("public_process_list_frontend_composition.json")
    raw, composition_raw = source.read_bytes(), composition.read_bytes()
    prior_composition = json.loads(composition_raw)
    support.require(support.identity(raw) == prior_composition["source"], "current frontend differs")
    support.require(prior_composition["process_list_selector"] == 41
                    and prior_composition["retained_service_selector"] == 40
                    and prior_composition["prior_hia_selectors"] == list(range(23, 34)),
                    "current frontend selector domain differs")
    base = root / "authoring/public_service_status_v1/retained_frontend"
    pseudo_path = base / "public_hia_worker_frontend_v1.pseudo"
    constants_path = base / "constants.json"
    service_composition = root / "native/public_service_frontend_composition.json"
    current = pseudo_path.read_text()
    for document in (json.loads(service_composition.read_bytes()), prior_composition):
        for old, new in document["pseudo_edits"]:
            support.require(current.count(old) == 1, "retained frontend author anchor differs")
            current = current.replace(old, new, 1)
        support.require(support.identity(current.encode()) == document["pseudo"],
                        "retained complete frontend author differs")
    before = api[3](raw).as_dict()
    aliases = prior_composition["aliases"]
    constants = json.loads(constants_path.read_bytes())
    rebuilt, _, _ = support.compile_delta(api, raw, aliases, current, constants, before["module"])
    support.require(rebuilt == raw, "complete original frontend reproduction differs")
    original = current
    edits = []

    def replace(old, new):
        nonlocal current
        support.require(current.count(old) == 1, "frontend replacement anchor differs")
        current = current.replace(old, new, 1)
        edits.append((old, new))

    name = b"host_processes"
    match = "*".join([f"choose(get(w,at)=={int.from_bytes(name[:8], 'little')},44,0)"]
                     + [f"choose(byte(w,at+{i})=={name[i]},1,0)" for i in range(8, len(name))])
    tool_kind = next(node for node in ast.parse(current).body if node.name == "tool_kind")
    size_branch = next(node for node in tool_kind.body if isinstance(node, ast.If)
                       and isinstance(node.test, ast.Compare)
                       and isinstance(node.test.left, ast.Name) and node.test.left.id == "size"
                       and ast.literal_eval(node.test.comparators[0]) == len(name))
    old = "".join(current.splitlines(keepends=True)[size_branch.lineno - 1:size_branch.end_lineno])
    replace(old, old + f"        process_host={match}\n"
                      "        kind=choose(process_host!=0,process_host,kind)\n")
    replace("phase==6 and ((get(w,112)>=14 and get(w,112)<=33) or (get(w,112)&18446744073709551614)==40):",
            "phase==6 and (choose(get(w,112)>=14,1,0)*choose(get(w,112)<=33,1,0)+choose((get(w,112)&18446744073709551614)==40,1,0)+choose(get(w,112)==44,1,0))!=0:")
    node = next(node for node in ast.parse(current).body if node.name == "binary_request_magic").body[0]
    expression = ast.get_source_segment(current, node.value)
    replace(ast.get_source_segment(current, node), "return choose(get(w,112)==44,"
            + str(support.WORD("HPCGQ002")) + "," + expression + ")")
    replace("or get(w,48)==22 or extended!=0 or (get(w,48)&18446744073709551614)==40):",
            "or get(w,48)==22 or extended!=0 or (choose((get(w,48)&18446744073709551614)==40,1,0)+choose(get(w,48)==44,1,0))!=0):")
    inverse = current
    for old, new in reversed(edits):
        support.require(inverse.count(new) == 1, "frontend inverse anchor differs")
        inverse = inverse.replace(new, old, 1)
    support.require(inverse == original, "complete frontend author inverse differs")
    generated, names, proof = support.compile_delta(
        api, raw, aliases, current, constants, "runtime_public_host_processes_frontend")
    after = api[3](generated).as_dict()
    changed = {aliases[name] for name in ("tool_kind", "prepare", "binary_request_magic", "after_tool")}
    old_functions = {function["name"]: function for function in before["functions"]}
    for function in after["functions"]:
        if function["name"] not in changed:
            support.require(function == old_functions[function["name"]], "retained frontend function changed")
    restored = copy.deepcopy(after)
    restored["module"] = before["module"]
    restored["functions"] = [copy.deepcopy(old_functions[function["name"]])
                             if function["name"] in changed else function
                             for function in after["functions"]]
    support.require(api[4](restored).encode() == raw, "whole original frontend inverse differs")
    inputs = (support_path, source, composition, pseudo_path, constants_path, service_composition)
    proof.update(schema="hepta.runtime.public-host-processes.frontend.v1", aliases=names,
                 baseline=support.identity(raw), baseline_composition=support.identity(composition_raw),
                 pseudo_edits=edits, pseudo=support.identity(current.encode()),
                 source_inputs={str(path.relative_to(root)): support.identity(path.read_bytes()) for path in inputs},
                 author=support.identity(Path(__file__).read_bytes()),
                 whole_original_source_inverse_exact=True, whole_original_source_reproduced=True,
                 retained_process_list_selector=41, retained_service_selector=40,
                 prior_hia_selectors=list(range(23, 34)), host_processes_selector=44,
                 reserved_observation_selectors=[42, 43], public_registered=False,
                 public_route_qualified=False)
    return {"public_host_processes_frontend.hepta": generated,
            "public_host_processes_frontend_composition.json": support.ENCODE(proof),
            "public_host_processes_frontend.pseudo": current.encode()}


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    files = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in files.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({"generated": sorted(files), "retained_frontend_inverse_exact": True}))
