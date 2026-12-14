#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose process observation selectors with the complete host-process frontend.

The existing host selector, its branch compaction and all unrelated functions
are preserved. Construction records complete pseudo and HIA inverses; installed
route qualification is a separate obligation for the new composed product.
"""
from pathlib import Path
from types import ModuleType
import argparse
import ast
import copy
import hashlib
import json
import stat
import sys


EXPECTED = {
    "native/public_host_processes_frontend.hepta": (433823, "97c92a184d39e616001c904826f8406745caa6cf977743c827d7b12fb292138d"),
    "native/public_host_processes_frontend_composition.json": (16572, "e9adeb2c766d568752f21372d343ab2e8e24d44ffd8cb89fa882b51566171107"),
    "native/public_process_list_frontend.hepta": (431762, "c40e62960427dcc819a1d855142f59cfdaffa47ea1addae19ee7ffbd94c9ac17"),
    "native/public_process_list_frontend_composition.json": (17245, "93ed1870bc0e0da777b86013663fb472b91dfd71c0baeb9f1ddcab553ae07104"),
    "native/public_service_frontend.hepta": (430304, "4fb9752d38753e86d9b7b400ee6d9bf5d33767dd78f32c6fc4c3b5fb03f33086"),
    "native/public_service_frontend_composition.json": (15021, "c1631785d2c2754fb7056c41d36e6defad7f48e51490ff744efbfeb9b95f8560"),
    "authoring/public_publication_v1/source_support.py": (10613, "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"),
    "authoring/public_service_status_v1/retained_frontend/public_hia_worker_frontend_v1.pseudo": (4825, "fcc8faddef36a6deb83d5186559fa9488987241fb79c4f810948ab7b2d7d848e"),
    "authoring/public_service_status_v1/retained_frontend/constants.json": (850, "3a4c9fc4a074e444fbccf833e917d2f140ebe3e2d4e2a8df6f700cb6a916195c"),
}
CHANGED = ("tool_kind", "prepare", "binary_request_magic", "after_tool")
PREFIX = "public_process_observation_host_frontend"


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def capture(path):
    path = Path(path).absolute()
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode),
            "ordinary canonical source required: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields),
            "source changed during read: " + str(path))
    return raw, stat.S_IMODE(before.st_mode)


def derive(runtime, hepta):
    runtime, hepta = Path(runtime).resolve(strict=True), Path(hepta).resolve(strict=True)
    inputs = {name: capture(runtime / name) for name in EXPECTED}
    for name, (size, digest) in EXPECTED.items():
        require(identity(inputs[name][0]) == {"bytes": size, "sha256": digest},
                "complete retained frontend input differs: " + name)
    author = capture(Path(__file__))
    support_name = "authoring/public_publication_v1/source_support.py"
    support = ModuleType("observation_host_frontend_support")
    support.__file__ = str(runtime / support_name)
    exec(compile(inputs[support_name][0], support.__file__, "exec", dont_inherit=True), support.__dict__)
    for name, module in tuple(sys.modules.items()):
        if name == "hepta" or name.startswith("hepta.") or name == "tools" or name.startswith("tools."):
            location = getattr(module, "__file__", None)
            require(not location or Path(location).resolve().is_relative_to(hepta),
                    "another compiler source package is already loaded")
    api = support.tools(hepta)
    raw = inputs["native/public_host_processes_frontend.hepta"][0]
    chain = [json.loads(inputs["native/" + name + "_composition.json"][0])
             for name in ("public_service_frontend", "public_process_list_frontend", "public_host_processes_frontend")]
    host = chain[-1]
    require(host["source"] == identity(raw) and host["host_processes_selector"] == 44
            and host["reserved_observation_selectors"] == [42, 43]
            and host["retained_process_list_selector"] == 41
            and host["retained_service_selector"] == 40,
            "complete host frontend identity or selectors differ")
    for previous, current in zip(chain, chain[1:]):
        require(current["baseline"] == previous["source"], "frontend predecessor differs")
    pseudo_name = "authoring/public_service_status_v1/retained_frontend/public_hia_worker_frontend_v1.pseudo"
    current = inputs[pseudo_name][0].decode()
    for proof in chain:
        for old, new in proof["pseudo_edits"]:
            require(current.count(old) == 1, "retained pseudo edit is ambiguous")
            current = current.replace(old, new, 1)
        require(identity(current.encode()) == proof["pseudo"], "complete pseudo reproduction differs")
    constants = json.loads(inputs["authoring/public_service_status_v1/retained_frontend/constants.json"][0])
    before = api[3](raw).as_dict()
    aliases = host["aliases"]
    rebuilt, _, _ = support.compile_delta(api, raw, aliases, current, constants, before["module"])
    require(rebuilt == raw, "entire host frontend reproduction differs")
    original, edits = current, []

    def replace(old, new):
        nonlocal current
        require(current.count(old) == 1, "observation pseudo edit is ambiguous: " + old)
        current = current.replace(old, new, 1)
        edits.append([old, new])

    for name, selector in (("process_read", 42), ("process_status", 43)):
        data = name.encode()
        match = "*".join([f"choose(get(w,at)=={int.from_bytes(data[:8], 'little')},{selector},0)"]
                         + [f"choose(byte(w,at+{i})=={data[i]},1,0)" for i in range(8, len(data))])
        kind = next(node for node in ast.parse(current).body if node.name == "tool_kind")
        branch = next(node for node in kind.body if isinstance(node, ast.If)
                      and isinstance(node.test, ast.Compare) and isinstance(node.test.left, ast.Name)
                      and node.test.left.id == "size" and ast.literal_eval(node.test.comparators[0]) == len(data))
        old = "".join(current.splitlines(keepends=True)[branch.lineno - 1:branch.end_lineno])
        replace(old, old + "        observation=" + match
                + "\n        kind=choose(observation!=0,observation,kind)\n")
    # Both are inside the existing host-aware expression. Its 44 branch stays
    # byte-for-byte present and the 40/41 mask expands to the reserved 42/43.
    for at in (112, 48):
        replace(f"(get(w,{at})&18446744073709551614)==40",
                f"(get(w,{at})&18446744073709551612)==40")
    node = next(node for node in ast.parse(current).body if node.name == "binary_request_magic").body[0]
    expression = ast.get_source_segment(current, node.value)
    replace(ast.get_source_segment(current, node),
            "return choose(get(w,112)==42," + str(support.WORD("PJRWGQ01"))
            + ",choose(get(w,112)==43," + str(support.WORD("PJSWGQ01")) + "," + expression + "))")
    inverse = current
    for old, new in reversed(edits):
        require(inverse.count(new) == 1, "observation pseudo inverse is ambiguous")
        inverse = inverse.replace(new, old, 1)
    require(inverse == original, "complete host frontend pseudo inverse differs")
    generated, names, proof = support.compile_delta(api, raw, aliases, current, constants, "runtime_" + PREFIX)
    after = api[3](generated).as_dict()
    old_functions = {function["name"]: function for function in before["functions"]}
    changed = {aliases[name] for name in CHANGED}
    require(len(after["functions"]) == len(before["functions"]) == 103,
            "frontend function inventory differs")
    require(set(proof["generated_functions"]) == changed, "frontend edit function domain differs")
    for function in after["functions"]:
        require(function["name"] in changed or function == old_functions[function["name"]],
                "unrelated frontend function changed: " + function["name"])
    restored = copy.deepcopy(after)
    restored["module"] = before["module"]
    restored["functions"] = [copy.deepcopy(old_functions[f["name"]]) if f["name"] in changed else f
                             for f in after["functions"]]
    require(api[4](restored).encode() == raw, "entire host frontend AST inverse differs")
    require(proof["blocks"] <= 1536 and proof["operations"] <= 8192,
            "original compiler capacity exceeded")
    loaded = {}
    for name, module in sorted(sys.modules.items()):
        if name == "hepta" or name.startswith("hepta.") or name == "tools" or name.startswith("tools."):
            filename = getattr(module, "__file__", None)
            if filename:
                path = Path(filename).resolve(strict=True)
                require(path.is_relative_to(hepta), "loaded author compiler escaped source root")
                loaded[path] = capture(path)
    for name, value in inputs.items():
        require(capture(runtime / name) == value, "frontend input changed before final readback: " + name)
    require(capture(Path(__file__)) == author, "frontend author changed during generation")
    for path, value in loaded.items():
        require(capture(path) == value, "loaded frontend author dependency changed")
    proof.update(schema="hepta.runtime.public-observation-host.frontend.v1", aliases=names,
                 baseline=identity(raw), baseline_composition=identity(inputs["native/public_host_processes_frontend_composition.json"][0]),
                 source_inputs={name: identity(value[0]) for name, value in inputs.items()}, author=identity(author[0]),
                 loaded_compiler_sources={str(p.relative_to(hepta)): identity(v[0]) for p, v in loaded.items()},
                 pseudo=identity(current.encode()), pseudo_edits=edits, changed_functions=list(CHANGED),
                 whole_original_source_reproduced=True, whole_original_source_inverse_exact=True,
                 whole_original_pseudo_inverse_exact=True, retained_host_processes_selector=44,
                 retained_service_selector=40, retained_process_list_selector=41,
                 process_read_selector=42, process_status_selector=43,
                 required_global_wiring={"42": 142, "43": 142, "44": 126},
                 compiler_capacity={"functions": 128, "blocks": 1536, "operations": 8192},
                 public_routes_registered=False, public_route_qualified=False, native_executed=False)
    return {PREFIX + ".hepta": generated, PREFIX + "_composition.json": support.ENCODE(proof),
            PREFIX + ".pseudo": current.encode()}


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    generated = derive(args.runtime, args.hepta)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in generated.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: identity(raw) for name, raw in generated.items()}, sort_keys=True))
