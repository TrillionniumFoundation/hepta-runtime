#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the additive HIA slot-status transport from complete pinned predecessors.

This is source authoring. The default public route and embedded service owner
remain unqualified until their separate end-to-end business gates pass.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import stat
import sys
import types

sys.dont_write_bytecode = True
NAME = b"hia_slot_status"
MAGIC = int.from_bytes(b"HHIQ0012", "little")
FRONTEND = "native/public_dispatch_compact_frontend_v1.hepta"
FRONTEND_COMPOSITION = "authoring/public_dispatch_compact_v1/frontend_composition.json"
SELECTOR_POLICY = "authoring/public_dispatch_compact_v1/selector.pseudo"
CONTINUATION_POLICY = "authoring/public_process_wait_v1/frontend.pseudo"
CONSTANTS = "authoring/public_service_status_v1/retained_frontend/constants.json"
GATEWAY = "native/public_hia_worker_gateway_v1.hepta"
GATEWAY_POLICY = "native/public_hia_worker_gateway_v1.pseudo"
GATEWAY_COMPOSITION = "native/public_hia_worker_gateway_v1_composition.json"
SUPPORT = "authoring/public_publication_v1/source_support.py"
PINS = {
    FRONTEND: (415387, "2e1d10efd0a21dc8c3c58e00dda599435b6a8a4b6da72e3e3a29666703067a9f"),
    FRONTEND_COMPOSITION: (14066, "03f76e74b3fc2cfc7be1f92f55ca6eb5a597dddd7c1bb64ee2b4ec9420f34c9f"),
    SELECTOR_POLICY: (2827, "ac6cecb718cde803c5497393aa4ebc3271d83b991939d1257c41d9e3863a8a9e"),
    CONTINUATION_POLICY: (6804, "09c1cceb673d0c96c8164d22b63559e1f5768346fe3125fff443a527169a7cf1"),
    CONSTANTS: (850, "3a4c9fc4a074e444fbccf833e917d2f140ebe3e2d4e2a8df6f700cb6a916195c"),
    GATEWAY: (186442, "1eaaece0b46ebcc169d6894a95cafba729f64969d406ad7feccf8e2de0cfb5f6"),
    GATEWAY_POLICY: (12059, "3a43d0cd778f1ed636d64fab33169fc9348a269db484442543ed76d9d19dd076"),
    GATEWAY_COMPOSITION: (7913, "918580d37483c8e8897b7e46663ad04993d60ae31c99343cac6aaf5c89bee6a9"),
    SUPPORT: (10613, "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"),
}
EXPECTED_SOURCE_SHA256 = {
    "frontend": "f511dd7076d45efe398683f3fe903fd2a2a903b7f17760ded8a800d3cb8c36b1",
    "gateway": "b7fb240844bac4a5e6ba14385a0d1be4e51ab96023d1b691b9137fbb87ea5b89",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def admit(root):
    captured = {}
    for name, (size, sha) in PINS.items():
        path = root / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not path.is_symlink(),
                "authoring input is not a single-link ordinary file: " + name)
        raw = path.read_bytes()
        require(identity(raw) == {"bytes": size, "sha256": sha},
                "complete authoring input differs: " + name)
        captured[name] = raw
    return captured


def functions(pseudo, names):
    nodes = [n for n in ast.parse(pseudo).body if isinstance(n, ast.FunctionDef)]
    result = []
    for name in names:
        selected = [n for n in nodes if n.name == name]
        require(len(selected) == 1, "authoring function is absent or duplicated: " + name)
        result.append(ast.get_source_segment(pseudo, selected[0]) + "\n")
    return "\n".join(result)


def replace_once(text, old, new):
    require(text.count(old) == 1, "whole authoring anchor differs: " + old[:100])
    return text.replace(old, new, 1)


def frontend_policies(captured):
    selector = captured[SELECTOR_POLICY].decode()
    continuation = functions(captured[CONTINUATION_POLICY].decode(),
                             ("prepare", "binary_request_magic", "after_tool"))
    old = selector + "\n" + continuation
    words = [int.from_bytes(NAME.ljust(24, b"\0")[i:i+8], "little") for i in (0, 8, 16)]
    row = "    kind=choose(tool_name_matches(w,at,size," + ",".join(map(str, [len(NAME), *words])) + "),46,kind)\n"
    selector = replace_once(selector, "    if kind!=0:\n", row + "    if kind!=0:\n")
    continuation = replace_once(
        continuation,
        "choose((get(w,112)&18446744073709551614)==44,1,0))!=0:",
        "choose((get(w,112)&18446744073709551614)==44,1,0)+choose(get(w,112)==46,1,0))!=0:")
    nodes = [n for n in ast.parse(continuation).body if isinstance(n, ast.FunctionDef)
             and n.name == "binary_request_magic"]
    require(len(nodes) == 1 and len(nodes[0].body) == 1
            and isinstance(nodes[0].body[0], ast.Return), "complete magic policy differs")
    expression = ast.get_source_segment(continuation, nodes[0].body[0].value)
    continuation = replace_once(continuation, "    return " + expression,
                                f"    return choose(get(w,112)==46,{MAGIC}," + expression + ")")
    continuation = replace_once(
        continuation,
        "    extended=choose(get(w,48)>=23,1,0)*choose(get(w,48)<=33,1,0)\n",
        "    extended=choose(get(w,48)>=23,1,0)*choose(get(w,48)<=33,1,0)+choose(get(w,48)==46,1,0)\n")
    return old, selector + "\n" + continuation


def gateway_policies(captured):
    old = functions(captured[GATEWAY_POLICY].decode(), ("literal_size", "literal", "request_kind"))
    new = replace_once(old, "    return 0\n\ndef literal(",
                       f"    if ident==22:\n        return {len(NAME)}\n    return 0\n\ndef literal(")
    literal = ["    if ident==22:", f"        put(w,at+0,{int.from_bytes(NAME[:8], 'little')})"]
    literal += [f"        store(w,at+{i},{NAME[i]})" for i in range(8, len(NAME))]
    literal += [f"        return at+{len(NAME)}"]
    new = replace_once(new, "    return at\n", "\n".join(literal) + "\n    return at\n")
    suffix = "        return 11\n    return 0\n"
    new = replace_once(new, suffix, f"        return 11\n    if magic=={MAGIC}:\n        return 12\n    return 0\n")
    return old, new


def gateway_entry(api, raw):
    before = api[3](raw).as_dict()
    doc = copy.deepcopy(before)
    entry = doc["functions"][0]
    block = next(b for b in entry["blocks"] if b["id"] == "b7")
    term = block["term"]
    require(term["op"] == "jump" and term["target"] == "b6"
            and term["args"][:3] == ["v44", "v45", "v46"]
            and len(term["args"]) == 4, "complete gateway continuation differs")
    last = block["ops"][-1]
    require(last["op"] == "bool.and" and term["args"][-1] == last["out"][0]["name"],
            "complete gateway magic rejection differs")
    magic_values = {op["attrs"]["value"] for op in block["ops"] if op["op"] == "const"}
    require(all(int.from_bytes(f"HHIQ{i:04}".encode(), "little") in magic_values
                for i in range(2, 12)), "gateway predecessor magic set differs")
    cursor = max(int(v["name"][1:]) for b in entry["blocks"] for op in b["ops"]
                 for v in op.get("out", [])) + 1
    const, reject, both = ("v" + str(cursor + n) for n in range(3))
    block["ops"] += [
        {"op": "const", "args": [], "attrs": {"value": MAGIC},
         "out": [{"name": const, "type": "u64"}]},
        {"op": "compare.ne", "args": ["v55", const], "attrs": {},
         "out": [{"name": reject, "type": "bool"}]},
        {"op": "bool.and", "args": [term["args"][-1], reject], "attrs": {},
         "out": [{"name": both, "type": "bool"}]},
    ]
    term["args"][-1] = both
    inverse = copy.deepcopy(doc)
    inverse["functions"][0] = before["functions"][0]
    require(inverse == before, "gateway entry extension changed another function")
    return api[4](doc).encode()


def derive(runtime, hepta):
    runtime, hepta = Path(runtime), Path(hepta)
    captured = admit(runtime)
    support = types.ModuleType("hia_slot_status_source_support")
    support.__file__ = str(runtime / SUPPORT)
    exec(compile(captured[SUPPORT], support.__file__, "exec", dont_inherit=True), support.__dict__)
    api = support.tools(hepta)
    outputs = {}
    for label, path, composition_path, policies, constants in (
        ("frontend", FRONTEND, FRONTEND_COMPOSITION, frontend_policies(captured),
         json.loads(captured[CONSTANTS])),
        ("gateway", GATEWAY, GATEWAY_COMPOSITION, gateway_policies(captured), {}),
    ):
        original = captured[path]
        aliases = json.loads(captured[composition_path])["aliases"]
        before = api[3](original).as_dict()
        old_policy, pseudo = policies
        replay, _, _ = support.compile_delta(api, original, aliases, old_policy, constants, before["module"])
        require(replay == original, "whole predecessor policy does not reproduce: " + label)
        baseline = gateway_entry(api, original) if label == "gateway" else original
        module = "runtime_public_hia_slot_" + label + "_v1"
        raw, aliases, proof = support.compile_delta(api, baseline, aliases, pseudo, constants, module)
        after = api[3](raw).as_dict()
        require(len(before["functions"]) == len(after["functions"]), "function extent changed")
        changed = [a["name"] for a, b in zip(before["functions"], after["functions"], strict=True) if a != b]
        inverse = copy.deepcopy(after)
        inverse["module"] = before["module"]
        for index, previous in enumerate(before["functions"]):
            if previous["name"] in changed:
                inverse["functions"][index] = previous
        require(api[4](inverse).encode() == original, "whole predecessor source inverse differs")
        require(identity(raw)["sha256"] == EXPECTED_SOURCE_SHA256[label],
                "recovered HIA source differs from the previously observed source: " + label)
        if label == "gateway":
            proof["retained_exact_functions"].pop("f0", None)
        proof.update(
            schema="hepta.runtime.public-hia-slot-transport-source.v1",
            aliases=aliases, predecessor={"path": path, **identity(original)},
            inputs={name: identity(data) for name, data in captured.items()},
            author=identity(Path(__file__).read_bytes()), pseudo=identity(pseudo.encode()),
            changed_functions=changed, whole_predecessor_policy_reproduced=True,
            whole_predecessor_source_inverse_exact=True, public_name=NAME.decode(),
            public_selector=46, private_request_magic="HHIQ0012", private_owner_slot=98,
            original_tool_ordinals_unchanged=True, native_component_qualified=False,
            embedded_service_owner_qualified=False, public_route_qualified=False,
            default_route_enabled=False, old_stack_removed=False)
        base = "public_hia_slot_" + label + "_v1"
        outputs[base + ".hepta"] = raw
        outputs[base + ".pseudo"] = pseudo.encode()
        outputs[base + "_composition.json"] = support.ENCODE(proof)
    require(admit(runtime) == captured, "authoring inputs changed during derivation")
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True, help="Runtime hia directory")
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--write", action="store_true", help="Write the six generated native source files")
    args = parser.parse_args()
    outputs = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    if args.write:
        for name, raw in outputs.items():
            (args.runtime / "native" / name).write_bytes(raw)
    for name, raw in outputs.items():
        require((args.runtime / "native" / name).read_bytes() == raw, "tracked generated source differs: " + name)
    print(json.dumps({name: identity(raw) for name, raw in outputs.items()}, sort_keys=True))


if __name__ == "__main__":
    main()
