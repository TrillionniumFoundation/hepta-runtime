#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Inventory exact current325 snapshot consumers without native execution."""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def calls(function):
    return [operation["attrs"]["function"]
            for block in function["blocks"] for operation in block["ops"]
            if operation["op"] == "call"]


def normalized(function):
    result = copy.deepcopy(function)
    result["name"] = "function"
    for block in result["blocks"]:
        for operation in block["ops"]:
            if operation["op"] == "call":
                operation["attrs"]["function"] = "callee"
    return result


def closure_match(original, target, old_root, new_root):
    """Require complete body equality modulo a bijective call relocation."""
    forward, backward = {}, {}
    pending = [(old_root, new_root)]
    while pending:
        old, new = pending.pop()
        if old in forward:
            if forward[old] != new:
                return None
            continue
        if new in backward or old not in original or new not in target:
            return None
        left, right = original[old], target[new]
        if normalized(left) != normalized(right):
            return None
        forward[old], backward[new] = new, old
        pending.extend(zip(calls(left), calls(right), strict=True))
    return forward


def reachable(functions, root="f0"):
    paths, queue = {root: [root]}, [root]
    for name in queue:
        for child in calls(functions[name]):
            if child not in paths:
                paths[child] = paths[name] + [child]
                queue.append(child)
    return paths


def constant_writes(function):
    result = []
    for block in function["blocks"]:
        values = {}
        for index, operation in enumerate(block["ops"]):
            if operation["op"] == "const" and len(operation["out"]) == 1:
                values[operation["out"][0]["name"]] = operation["attrs"]["value"]
            elif operation["op"] == "call" and len(operation["args"]) == 3:
                _, address, value = operation["args"]
                if values.get(address) in (8256, 8264, 8272) and value in values:
                    result.append(dict(block=block["id"], index=index,
                        address=values[address], value=values[value],
                        callee=operation["attrs"]["function"]))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "manifest", "hepta", "compiler-admission", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    author_path = HERE / "author.py"
    author_raw = author_path.read_bytes()
    spec = importlib.util.spec_from_file_location("catalog_consumer_author", author_path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(author_raw, str(author_path), "exec"), support.__dict__)
    pin = support.identity
    inputs_raw = (HERE / "INPUTS.json").read_bytes()
    inputs = json.loads(inputs_raw)
    manifest_raw = args.manifest.read_bytes()
    support.require(pin(manifest_raw) == inputs["pins"]["manifest"], "manifest differs")
    manifest = json.loads(manifest_raw)
    admission_raw = args.compiler_admission.read_bytes()
    support.require(pin(admission_raw) == inputs["pins"]["compiler_admission"],
                    "compiler source admission differs")
    admission = json.loads(admission_raw)
    loader = support.CapturedHepta(args.hepta, admission["source_inputs"])
    sys.meta_path.insert(0, loader)
    from hepta.hia_agent_assembly import assemble_program, render_assembly

    runtime = args.runtime.resolve(strict=True)
    binding = manifest["source_binding"]["files"]
    identity_path = "native/config_identity_rea.hepta"
    identity_raw = (runtime / identity_path).read_bytes()
    support.require(pin(identity_raw) == binding[identity_path], "identity source differs")
    original = {function["name"]: function
                for function in assemble_program(identity_raw).as_dict()["functions"]}
    needles = {name: ('"value":' + str(int.from_bytes(name.encode(), "little"))).encode()
               for name in ("HRCFGI01", "HRCFGA01", "HRCFGM01")}
    records, captured = {}, {}
    for member in manifest["members"]:
        relative = member["source"]
        if relative in records:
            records[relative]["members"].append(member["name"])
            continue
        path = runtime / relative
        support.require(path.resolve(strict=True).is_relative_to(runtime),
                        "manifest member escapes current325 source root")
        raw = path.read_bytes()
        support.require(pin(raw)["sha256"] == member["source_sha256"] and
                        pin(raw) == binding[relative], "member binding differs: " + relative)
        captured[path] = raw
        record = dict(source=relative, **pin(raw), members=[member["name"]],
                      markers=[name for name, value in needles.items() if value in raw])
        has_table = b'"value":8264}' in raw and b'"value":9456}' in raw
        record["host_schema_literal_candidate"] = has_table
        if has_table or "HRCFGA01" in record["markers"]:
            document = assemble_program(raw).as_dict()
            support.require(render_assembly(document).encode() == raw,
                            "member source roundtrip differs")
            functions = {function["name"]: function for function in document["functions"]}
            paths = reachable(functions)
            tables, admission_matches, initializer_matches = [], [], []
            for name, function in functions.items():
                writes = constant_writes(function)
                if writes:
                    tables.append(dict(function=name, entry_call_path=paths.get(name), writes=writes,
                                       complete_function_sha256=support.function_digest(function)))
                if normalized(function) == normalized(original["f6"]):
                    match = closure_match(original, functions, "f6", name)
                    if match is not None:
                        admission_matches.append(dict(function=name, entry_call_path=paths.get(name),
                            whole_original_admission_closure_relocated_exact=True,
                            relocation=match))
                if normalized(function) == normalized(original["f32"]):
                    match = closure_match(original, functions, "f32", name)
                    if match is not None:
                        initializer_matches.append(dict(function=name, entry_call_path=paths.get(name),
                            whole_original_schema_initializer_closure_relocated_exact=True,
                            relocation=match))
            record.update(schema_literal_writes=tables,
                          original_identity_admission_matches=admission_matches,
                          original_identity_initializer_matches=initializer_matches)
        records[relative] = record
    loader.recheck()
    support.require(all(path.read_bytes() == raw for path, raw in captured.items()) and
                    args.manifest.read_bytes() == manifest_raw and
                    args.compiler_admission.read_bytes() == admission_raw and
                    author_path.read_bytes() == author_raw and
                    (HERE / "INPUTS.json").read_bytes() == inputs_raw,
                    "consumer inventory input changed")
    report = dict(schema="hepta.runtime.current325-snapshot-consumers.v1",
        source_only=True, native_executed=False, manifest=pin(manifest_raw),
        original_identity=dict(path=identity_path, **pin(identity_raw)),
        source_count=len(records), source_bytes=sum(row["bytes"] for row in records.values()),
        records=list(records.values()), all_inputs_rechecked=True,
        author=pin(author_raw), inventory=pin(Path(__file__).read_bytes()),
        executed_authoring_sources={name: pin(raw) for name, raw in loader.captured.items()},
        candidate_scan_is_not_a_universal_semantic_compatibility_proof=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("xb") as file:
        file.write(support.encoded(report))
    candidates = [dict(source=row["source"], members=row["members"],
        tables=row.get("schema_literal_writes", []),
        exact_identity_admission=[item["function"] for item in row.get("original_identity_admission_matches", [])],
        exact_identity_initializer=[item["function"] for item in row.get("original_identity_initializer_matches", [])])
        for row in records.values() if row["host_schema_literal_candidate"] or "HRCFGA01" in row["markers"]]
    print(json.dumps(dict(status="SOURCE_CONSUMER_INVENTORY_PASS", sources=len(records),
                         report=pin(args.output.read_bytes()), candidates=candidates), sort_keys=True))


if __name__ == "__main__":
    main()
