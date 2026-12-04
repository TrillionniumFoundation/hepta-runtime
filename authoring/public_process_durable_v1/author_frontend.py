#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add exact process/request names to an admitted preceding HIA frontend.

This constructor preserves every preceding selector and every unchanged HIA
function. It produces source; registration and effect qualification belong to
the complete composed dispatcher. Shared source and compiler gates are retained.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


ROUTES = (
    (42, "process_start"),
    (43, "process_status"),
    (44, "process_read"),
    (45, "process_wait"),
    (46, "process_cancel"),
    (47, "process_list"),
    (48, "process_list_page"),
    (49, "process_checkpoint"),
    (50, "request_start"),
    (51, "request_cancel"),
    (52, "request_status"),
    (53, "request_result"),
    (54, "request_history"),
    (55, "request_archive"),
)
SUPPORT = "authoring/public_publication_v1/source_support.py"
SUPPORT_SHA = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
PREVIOUS_SOURCE_SHA = "21377940403ef4937dd36ad503c0835b5ab069d5c6c9a0c1ceea3d7e36a5cd49"
PREVIOUS_COMPOSITION_SHA = "16768173df9ae7f71c6e5c8b7de6d861b0d5a5d1c8a3b796f9b51322f574e469"
PREVIOUS_PSEUDO_SHA = "b7d15cfb3b7e652ab7ab2bd2ac07a719125e1f8813b77cb41e55f91159fa0e3a"
CONSTANTS_SHA = "3a4c9fc4a074e444fbccf833e917d2f140ebe3e2d4e2a8df6f700cb6a916195c"
CHANGED = ("tool_kind", "prepare", "binary_request_magic", "after_tool")


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def function(text, name):
    nodes = [node for node in ast.parse(text).body
             if isinstance(node, ast.FunctionDef) and node.name == name]
    if len(nodes) != 1:
        raise ValueError("preceding complete function differs: " + name)
    return nodes[0]


def line_range(text, node):
    lines = text.splitlines(keepends=True)
    return sum(map(len, lines[:node.lineno - 1])), sum(map(len, lines[:node.end_lineno]))


def expression(name, selector):
    raw = name.encode("ascii")
    comparisons = []
    if len(raw) < 8:
        raise ValueError("new exact-name domain is shorter than its word reader")
    # The caller's exact length guard makes every overlapping word safe. The
    # last word ends at the name's last byte; their union covers all bytes and
    # keeps these fourteen matches inside the unchanged8192-operation budget.
    offsets = list(range(0, len(raw) - 7, 8))
    if offsets[-1] != len(raw) - 8:
        offsets.append(len(raw) - 8)
    for offset in offsets:
        value = int.from_bytes(raw[offset:offset + 8], "little")
        comparisons.append(f"choose(get(w,at+{offset})=={value},{selector if offset == 0 else 1},0)")
    return "*".join(comparisons)


def transform(prior):
    """Use existing length branches; only the new 17-byte name needs a branch.

    The original frontend already approaches its 1536-block compiler limit.
    Reusing its complete length guards retains safe reads without raising that
    limit or multiplying fourteen new branch pairs.
    """
    current = prior
    edits = []

    def replace(before, after):
        nonlocal current
        if not before or current.count(before) != 1 or before == after:
            raise ValueError("preceding source anchor differs")
        current = current.replace(before, after, 1)
        edits.append([before, after])

    by_length = {}
    for selector, name in ROUTES:
        by_length.setdefault(len(name), []).append((selector, name))
    if [selector for selector, _ in ROUTES] != list(range(42, 56)):
        raise ValueError("private public-selector reservation differs")
    for size, routes in sorted(by_length.items()):
        node = function(current, "tool_kind")
        branches = [part for part in node.body if isinstance(part, ast.If)
                    and isinstance(part.test, ast.Compare)
                    and ast.dump(part.test, include_attributes=False)
                    == ast.dump(ast.parse(f"size=={size}", mode="eval").body,
                                include_attributes=False)]
        match = "+".join(expression(name, selector) for selector, name in routes)
        addition = f"        route={match}\n        kind=choose(route!=0,route,kind)\n"
        if len(branches) == 1:
            start, end = line_range(current, branches[0])
            before = current[start:end]
            if not before.endswith("\n"):
                raise ValueError("preceding length branch is not line-complete")
            replace(before, before + addition)
        elif not branches and size == 17:
            returns = [part for part in node.body if isinstance(part, ast.If)
                       and ast.dump(part.test, include_attributes=False)
                       == ast.dump(ast.parse("kind!=0", mode="eval").body,
                                   include_attributes=False)]
            if len(returns) != 1:
                raise ValueError("preceding fallback boundary differs")
            start, end = line_range(current, returns[0])
            before = current[start:end]
            replace(before, f"    if size==17:\n" + addition + before)
        else:
            raise ValueError("preceding safe name-length domain differs: " + str(size))

    # Preserve both original short-circuit structures. The two disjoint
    # unsigned eight-member sets admit exactly40..55, leaving34..39 excluded.
    # choose lowers to a value selection, so this adds no conditional blocks.
    for name, offset in (("prepare", 112), ("after_tool", 48)):
        node = function(current, name)
        old_function = ast.get_source_segment(current, node)
        old_mask = f"(get(w,{offset})&18446744073709551614)==40"
        new_mask = (f"(choose((get(w,{offset})&18446744073709551608)==40,1,0)"
                    f"+choose((get(w,{offset})&18446744073709551608)==48,1,0))!=0")
        if old_function.count(old_mask) != 1:
            raise ValueError("preceding exact40/41 guard differs: " + name)
        replace(old_function, old_function.replace(old_mask, new_mask, 1))

    magic = function(current, "binary_request_magic")
    if len(magic.body) != 1 or not isinstance(magic.body[0], ast.Return):
        raise ValueError("preceding request magic function differs")
    old_magic = ast.get_source_segment(current, magic.body[0].value)
    new_magic = old_magic
    for selector, _ in ROUTES:
        word = int.from_bytes(("HPDQ" + str(selector).zfill(4)).encode(), "little")
        new_magic = f"choose(get(w,112)=={selector},{word},{new_magic})"
    old_function = ast.get_source_segment(current, magic)
    replace(old_function, old_function.replace(old_magic, new_magic, 1))

    inverse = current
    for before, after in reversed(edits):
        if inverse.count(after) != 1:
            raise ValueError("complete preceding frontend inverse is ambiguous")
        inverse = inverse.replace(after, before, 1)
    if inverse != prior:
        raise ValueError("complete preceding frontend inverse differs")
    if {node.name for node in ast.parse(current).body} != {node.name for node in ast.parse(prior).body}:
        raise ValueError("frontend transformation added or removed a function")
    return current, edits


def derive(runtime, hepta, source, composition_raw, pseudo, constants_raw):
    for label, raw, expected in (
        ("source", source, PREVIOUS_SOURCE_SHA),
        ("composition", composition_raw, PREVIOUS_COMPOSITION_SHA),
        ("pseudo", pseudo.encode(), PREVIOUS_PSEUDO_SHA),
        ("constants", constants_raw, CONSTANTS_SHA),
    ):
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError("complete admitted selector41 frontend differs: " + label)
    support_path = runtime / SUPPORT
    support_raw = support_path.read_bytes()
    if hashlib.sha256(support_raw).hexdigest() != SUPPORT_SHA:
        raise ValueError("complete original HIA source constructor differs")
    spec = importlib.util.spec_from_file_location("process_durable_source_support", support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(hepta)
    composition = json.loads(composition_raw)
    constants = json.loads(constants_raw)
    if support.identity(source) != composition["source"]:
        raise ValueError("preceding frontend source binding differs")
    before = api[3](source).as_dict()
    aliases = composition["aliases"]
    reproduced, _, _ = support.compile_delta(api, source, aliases, pseudo, constants, before["module"])
    if reproduced != source:
        raise ValueError("complete preceding frontend author reproduction differs")
    current, edits = transform(pseudo)
    generated, names, proof = support.compile_delta(
        api, source, aliases, current, constants, "runtime_public_process_durable_frontend_v1")
    after = api[3](generated).as_dict()
    changed = {aliases[name] for name in CHANGED}
    old_functions = {item["name"]: item for item in before["functions"]}
    if len(after["functions"]) != len(before["functions"]):
        raise ValueError("preceding frontend function domain differs")
    for item in after["functions"]:
        if item["name"] not in changed and item != old_functions[item["name"]]:
            raise ValueError("unrelated preceding frontend function changed")
    inverse, _, _ = support.compile_delta(api, generated, names, pseudo, constants, before["module"])
    if inverse != source:
        raise ValueError("complete preceding HIA source regenerated inverse differs")
    proof.update({
        "schema": "hepta.runtime.public-process-durable.frontend.v1",
        "aliases": names,
        "baseline": identity(source),
        "baseline_composition": identity(composition_raw),
        "baseline_pseudo": identity(pseudo.encode()),
        "constants": identity(constants_raw),
        "source_constructor": identity(support_raw),
        "author": identity(Path(__file__).read_bytes()),
        "pseudo": identity(current.encode()),
        "pseudo_edits": edits,
        "public_selectors": {name: selector for selector, name in ROUTES},
        "private_request_magics": {name: "HPDQ" + str(selector).zfill(4) for selector, name in ROUTES},
        "whole_previous_frontend_reproduced": True,
        "whole_previous_frontend_inverse_exact": True,
        "whole_previous_frontend_regenerated_inverse_exact": True,
        "original_function_domain_preserved": True,
        "reserved_selectors_34_through_39_unchanged": True,
        "prior_host_processes_selector_41_preserved": True,
        "unsigned_extended_domain": list(range(40, 56)),
        "original_compiler_budgets_unchanged": True,
        "public_route_registered": False,
        "public_route_qualified": False,
        "whole_runtime_replaced": False,
    })
    return generated, current, proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "previous_source", "previous_composition",
                 "previous_pseudo", "constants", "output"):
        parser.add_argument("--" + name.replace("_", "-"), type=Path, required=True)
    args = parser.parse_args()
    input_paths = (Path(__file__).resolve(), args.previous_source, args.previous_composition,
                   args.previous_pseudo, args.constants, args.runtime / SUPPORT)
    captured = {path: path.read_bytes() for path in input_paths}
    raw, pseudo, proof = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True),
        captured[args.previous_source], captured[args.previous_composition],
        captured[args.previous_pseudo].decode(), captured[args.constants])
    if any(path.read_bytes() != expected for path, expected in captured.items()):
        raise ValueError("frontend authoring input changed before publication")
    proof["source_terminal_stable"] = True
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, data in (("public_process_durable_frontend.hepta", raw),
                       ("public_process_durable_frontend.pseudo", pseudo.encode()),
                       ("public_process_durable_frontend_composition.json",
                        (json.dumps(proof, sort_keys=True, indent=2) + "\n").encode())):
        with (args.output / name).open("xb") as stream:
            stream.write(data)
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations",
        "public_selectors", "whole_previous_frontend_inverse_exact", "public_route_qualified")},
        sort_keys=True), flush=True)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
