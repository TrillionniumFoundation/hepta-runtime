#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit word64 lowering for the unchanged x86-64 borrowed workspace profile.

Every original operation, function, recursive SCC and loan signature is retained
through a reversible map. Only the newly introduced typed helpers gain the
conservative read/write/trap declaration and pure usize-to-u64 comparison casts.
Whole-eight-byte bounds checks precede every write. This is source lowering;
it grants no direct v9-native, current-cold or ordinary-service qualification.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def project(checked, base):
    from hepta.hia_program import verify_program
    projected, proof = base.project(checked)
    prior = projected.as_dict()
    candidate = copy.deepcopy(prior)
    helpers = set(proof["helper_functions"])
    names = {f["name"] for f in checked.as_dict()["functions"]}
    require(not helpers & names, "word helper aliases an original function")
    effects, comparisons = [], []
    for function in candidate["functions"]:
        if function["name"] not in helpers:
            continue
        before = list(function["effects"])
        require(set(before) <= {"read", "write", "trap"}, "helper effects escape original profile")
        function["effects"] = ["read", "write", "trap"]
        effects.append({"function": function["name"], "before": before, "after": list(function["effects"])})
        types = base.types_by_name(function)
        used = set(types)
        for block in function["blocks"]:
            operations = []
            for ordinal, operation in enumerate(block["ops"]):
                if operation["op"] not in {"compare.le", "compare.ge"}:
                    operations.append(operation)
                    continue
                require(len(operation["args"]) == 2 and operation["attrs"] == {}
                        and all(types[arg] == "usize" for arg in operation["args"]),
                        "whole-word helper comparison shape differs")
                replacement = copy.deepcopy(operation)
                casts = []
                for index, argument in enumerate(operation["args"]):
                    name = "word64_compare_u64_" + str(len(comparisons)) + "_" + str(index)
                    require(name not in used, "comparison SSA name collides")
                    used.add(name)
                    casts.append({"op": "int.cast", "args": [argument],
                                  "out": [{"name": name, "type": "u64"}], "attrs": {"mode": "wrap"}})
                    replacement["args"][index] = name
                comparisons.append({"function": function["name"], "block": block["id"],
                    "original_op_index": ordinal, "projected_op_index": len(operations),
                    "original": copy.deepcopy(operation), "casts": casts, "projected": replacement})
                operations.extend(casts)
                operations.append(replacement)
            block["ops"] = operations
    require(len(effects) == len(helpers) and len(comparisons) == 2 * len(helpers),
            "every typed helper must retain its two ordered whole-word comparisons")
    result = verify_program(candidate)
    inverse = copy.deepcopy(result.as_dict())
    functions = {f["name"]: f for f in inverse["functions"]}
    for row in reversed(comparisons):
        block = next(b for b in functions[row["function"]]["blocks"] if b["id"] == row["block"])
        at = row["projected_op_index"]
        require(block["ops"][at:at + 3] == row["casts"] + [row["projected"]],
                "helper comparison inverse differs")
        block["ops"][at:at + 3] = [row["original"]]
    for row in effects:
        require(functions[row["function"]]["effects"] == row["after"], "helper effect inverse differs")
        functions[row["function"]]["effects"] = row["before"]
    require(inverse == prior, "complete generic projection inverse differs")
    original_inverse = copy.deepcopy(result.as_dict())
    original_inverse["functions"] = [f for f in original_inverse["functions"] if f["name"] not in helpers]
    original_inverse["schema"] = "hepta.hia.program.v9"
    functions = {f["name"]: f for f in original_inverse["functions"]}
    for row in proof["operation_mapping"]:
        block = next(b for b in functions[row["function"]]["blocks"] if b["id"] == row["block"])
        require(block["ops"][row["op_index"]] == row["projected"], "original word operation map differs")
        block["ops"][row["op_index"]] = copy.deepcopy(row["original"])
    require(original_inverse == checked.as_dict(), "complete original v9 inverse differs")
    require(base.recursive_sccs(result.as_dict()) == proof["recursive_sccs"], "original recursive SCCs differ")
    proof.update(profile="explicit-generic-word64-workspace-x86-64-v1",
        helper_effect_changes=effects, helper_comparison_changes=comparisons,
        comparison_casts_added=2 * len(comparisons),
        projected_shape=base.shape(result.as_dict()),
        projected_function_count=len(result.as_dict()["functions"]),
        projected_canonical_document=pin(canonical(result.as_dict())),
        complete_generic_projection_inverse_exact=True,
        complete_original_v9_inverse_exact=True,
        all_original_function_effects_unchanged=True,
        helper_loan_types_usize_arithmetic_and_buffer_indices_unchanged=True,
        whole_eight_byte_precheck_order_preserved=True,
        target_scalar_profile={"target": "x86_64", "usize_bits": 64, "comparison_bits": 64},
        original_native_profile_limits_unchanged=True,
        previous_native_observations_transferred=False)
    return result, proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta", "source", "projector", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--source-sha256", required=True)
    parser.add_argument("--projector-sha256", required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "isolated, nonoptimized interpreter without bytecode writes required")
    paths = [args.source.resolve(strict=True), args.projector.resolve(strict=True), Path(__file__).resolve()]
    captures = {p: p.read_bytes() for p in paths}
    original_raw, projector_raw, author_raw = [captures[p] for p in paths]
    require(pin(original_raw)["sha256"] == args.source_sha256
            and pin(projector_raw)["sha256"] == args.projector_sha256, "explicit source or generic projector pin differs")
    sys.path.insert(0, str(args.hepta.resolve(strict=True)))
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    from tools.build_hia_json_preflight import current_sources
    sources = current_sources()
    spec = importlib.util.spec_from_file_location("retained_generic_word_projection", paths[1])
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    checked = assemble_program(original_raw)
    projected, proof = project(checked, base)
    raw = render_assembly(projected).encode()
    require(assemble_program(raw).as_dict() == projected.as_dict(), "complete lowered assembly round trip differs")
    require(all(p.read_bytes() == value for p, value in captures.items()) and current_sources() == sources,
            "projection sources changed")
    proof.update(original_source=pin(original_raw), projected_source=pin(raw),
                 source_author=pin(author_raw), original_source_author=pin(projector_raw), source_manifest=sources)
    out = args.output.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    (out / "original.hepta").write_bytes(original_raw)
    (out / "projected.hepta").write_bytes(raw)
    (out / "PROJECTION.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("status", "profile", "original_source", "projected_source",
        "projected_shape", "helper_functions", "comparison_casts_added")}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
