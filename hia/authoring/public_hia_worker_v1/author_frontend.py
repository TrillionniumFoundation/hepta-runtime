#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extend the admitted public frontend without changing its previous routes.

This author owns selector and continuation plumbing only. A selector is not
evidence that a Worker was executed; the installed public gate must observe
the real native Worker and its bound report separately.
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import sys
import types

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PINS = {
    "native/public_inode_frontend.hepta": (412902, "cdf3f9c997c05222a3e3d49af4c8b04c4d8735eeed336c4782fb3c405eb645e7"),
    "native/public_inode_frontend_composition.json": (12535, "b293267384777f0a1f16d4afdc2ece1c455eb7c5e4aa1f243b345663b471c7f2"),
    "authoring/public_publication_v1/source_support.py": (10613, "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"),
    "src/mcp/hia_tool_catalog.json": (233965, "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"),
    "authoring/public_binary_inode/retained/frontend/public_upload_frontend.pseudo": (2322, "7c7dc8d4430b3f659b63c09fd8a6be197d253e3c8b9dca7438f63b57e8db282a"),
    "authoring/public_binary_inode/author_frontend.py": (3928, "f27ddd439c089b77af5bb3332a470f601487ee8944babaf1dbd3bf4af0846fe9"),
}
TOOLS = ("hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
         "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt",
         "hia_rollback")
REPLACED = ("tool_kind", "prepare", "binary_request_magic", "after_tool")


def admitted_sources(root):
    result = {}
    for name, (size, digest) in PINS.items():
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("frontend source is not an ordinary file: " + name)
        raw = path.read_bytes()
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("complete previous frontend input differs: " + name)
        result[name] = raw
    return result


def load_support(root, raw):
    name = "public_hia_worker_source_support"
    module = types.ModuleType(name)
    module.__file__ = str(root / "authoring/public_publication_v1/source_support.py")
    sys.modules[name] = module
    exec(compile(raw, module.__file__, "exec", dont_inherit=True), module.__dict__)
    return module


def prior_pseudo(buffers):
    author = ast.parse(buffers["authoring/public_binary_inode/author_frontend.py"])
    assignments = [node.value for node in ast.walk(author) if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == "edits" for target in node.targets)]
    if len(assignments) != 1:
        raise ValueError("complete inode author edit declaration differs")
    edits = ast.literal_eval(assignments[0])
    prior = buffers["authoring/public_binary_inode/retained/frontend/public_upload_frontend.pseudo"].decode()
    for old, new in edits:
        if prior.count(old) != 1:
            raise ValueError("complete inode author anchor differs")
        prior = prior.replace(old, new, 1)
    constants = None
    for node in ast.walk(author):
        if not isinstance(node, ast.Dict):
            continue
        try:
            value = ast.literal_eval(node)
        except (ValueError, TypeError):
            continue
        if isinstance(value, dict) and "INODE_REQUEST" in value:
            if constants is not None or any(type(k) is not str or type(v) is not str for k, v in value.items()):
                raise ValueError("complete inode constant declaration differs")
            constants = {key: int.from_bytes(value.encode(), "little") for key, value in value.items()}
    if constants is None:
        raise ValueError("complete inode constants absent")
    return prior, constants


def frontend_pseudo(prior):
    matches = {}
    for ordinal, name in enumerate(TOOLS, 23):
        raw = name.encode("ascii")
        checks = []
        for offset in range(0, len(raw) // 8 * 8, 8):
            checks.append(f"choose(get(w,at+{offset})=={int.from_bytes(raw[offset:offset + 8], 'little')},{ordinal if not checks else 1},0)")
        for offset in range(len(raw) // 8 * 8, len(raw)):
            checks.append(f"choose(byte(w,at+{offset})=={raw[offset]},1,0)")
        matches.setdefault(len(raw), []).append("*".join(checks))
    lines = prior.splitlines(keepends=True)
    tool = ast.parse(prior).body[0]
    edits = []
    present = set()
    for node in tool.body:
        if not (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Name) and node.test.left.id == "size"):
            continue
        size = ast.literal_eval(node.test.comparators[0])
        if size not in matches:
            continue
        present.add(size)
        old = "".join(lines[node.lineno - 1:node.end_lineno])
        new = old + "        hia=" + "+".join(matches[size]) + "\n        kind=choose(hia!=0,hia,kind)\n"
        edits.append((old, new))
    missing = ""
    for size in sorted(matches.keys() - present):
        missing += f"    if size=={size}:\n        kind=" + "+".join(matches[size]) + "\n"
    edits.append(("    kind=0\n", "    kind=0\n" + missing))
    edits.append(("get(w,112)<=22:", "get(w,112)<=33:"))
    original_return = next(node for node in ast.parse(prior).body if node.name == "binary_request_magic").body[0]
    expression = ast.get_source_segment(prior, original_return.value)
    for ordinal in range(1, 12):
        magic = ("HHIQ" + str(ordinal).zfill(4)).encode("ascii")
        expression = f"choose(get(w,112)=={22 + ordinal},{int.from_bytes(magic, 'little')},{expression})"
    old = ast.get_source_segment(prior, original_return)
    edits.append((old, "return " + expression))
    header = "def after_tool(s:readbuf,o:mutbuf,w:mutbuf,code:u64,size:u64) -> u32:\n"
    edits.append((header, header + "    extended=choose(get(w,48)>=23,1,0)*choose(get(w,48)<=33,1,0)\n"))
    edits.append(("or get(w,48)==22):", "or get(w,48)==22 or extended!=0):"))
    edits.append(("    return retained_read_after_tool(s,o,w,code,size)\n",
                  "    if extended!=0:\n        return after_catalog(s,o,w,code,size)\n"
                  "    return retained_read_after_tool(s,o,w,code,size)\n"))
    current = prior
    for old, new in edits:
        if current.count(old) != 1:
            raise ValueError("HIA frontend edit anchor differs")
        current = current.replace(old, new, 1)
    inverse = current
    for old, new in reversed(edits):
        if inverse.count(new) != 1:
            raise ValueError("HIA frontend inverse anchor differs")
        inverse = inverse.replace(new, old, 1)
    if inverse != prior:
        raise ValueError("complete HIA frontend pseudo inverse differs")
    return current, edits


def derive(root, hepta):
    buffers = admitted_sources(root)
    support = load_support(root, buffers["authoring/public_publication_v1/source_support.py"])
    api = support.tools(hepta.resolve(strict=True))
    raw = buffers["native/public_inode_frontend.hepta"]
    composition = json.loads(buffers["native/public_inode_frontend_composition.json"])
    catalog = json.loads(buffers["src/mcp/hia_tool_catalog.json"])
    support.require(tuple(tool["name"] for tool in catalog["tools"]) == TOOLS,
                    "complete catalog tool ordinal domain differs")
    support.require(composition["source"] == support.identity(raw),
                    "retained frontend composition does not bind its whole source")
    before = api[3](raw).as_dict()
    old = {function["name"]: function for function in before["functions"]}
    aliases = dict(composition["aliases"])
    prior, constants = prior_pseudo(buffers)
    rebuilt, _, _ = support.compile_delta(api, raw, aliases, prior, constants, before["module"])
    support.require(rebuilt == raw, "complete previous frontend reproduction differs")
    pseudo, edits = frontend_pseudo(prior)
    generated, names, proof = support.compile_delta(
        api, raw, aliases, pseudo, constants, "runtime_public_hia_worker_frontend_v1")
    after = api[3](generated).as_dict()
    functions = {function["name"]: function for function in after["functions"]}
    for name, function in old.items():
        if name not in {aliases[alias] for alias in REPLACED}:
            support.require(functions[name] == function, "previous public function changed: " + name)
    inverse = copy.deepcopy(after)
    inverse["module"] = before["module"]
    inverse["functions"] = [copy.deepcopy(old[function["name"]])
                            if function["name"] in {aliases[alias] for alias in REPLACED} else function
                            for function in after["functions"] if function["name"] in old]
    support.require(api[4](inverse).encode() == raw, "complete previous frontend inverse differs")
    support.require(admitted_sources(root) == buffers, "frontend author inputs changed during derivation")
    proof.update(schema="hepta.runtime.public-hia-worker.frontend-author.v1", aliases=names,
                 baseline=support.identity(raw), baseline_composition=support.identity(
                     buffers["native/public_inode_frontend_composition.json"]),
                 catalog=support.identity(buffers["src/mcp/hia_tool_catalog.json"]),
                 changed_functions={alias: aliases[alias] for alias in REPLACED},
                 pseudo_edits=edits, whole_original_source_reproduced=True,
                 whole_original_source_inverse_exact=True,
                 original_prepared_arguments_and_context_unchanged=True,
                 public_selectors={name: index for index, name in enumerate(TOOLS, 23)},
                 private_request_magics={name: "HHIQ" + str(index).zfill(4)
                                         for index, name in enumerate(TOOLS, 1)},
                 author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo.encode()),
                 public_route_qualified=False, native_worker_executed=False, old_stack_removed=False)
    return {"public_hia_worker_frontend_v1.hepta": generated,
            "public_hia_worker_frontend_v1_composition.json": support.ENCODE(proof),
            "public_hia_worker_frontend_v1.pseudo": pseudo.encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    files = derive(args.runtime.resolve(strict=True), args.hepta)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in files.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                      for name, raw in files.items()}, sort_keys=True))


if __name__ == "__main__":
    main()
