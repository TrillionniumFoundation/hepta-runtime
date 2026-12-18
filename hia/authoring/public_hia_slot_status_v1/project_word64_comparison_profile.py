#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Keep word helpers' usize arithmetic and add explicit u64 comparison casts.

Only four comparison instructions in the two new helpers are transformed. The
selected x86-64 profile represents usize as 64 bits, so wrapping into u64 preserves
each compared value. Original functions, borrows, accesses and bounds order stay
exact. This is source lowering, not a change to the retained native compiler.
"""
from __future__ import annotations
import argparse, copy, hashlib, json, sys
from pathlib import Path

PREVIOUS_REPORT_SHA = "fa5c16d6d4aba2b18bcfb95315a32abd15c99781991b83db5178079d54eb9693"
PREVIOUS_SOURCE_SHA = "2a17473ac74d8c96a9cf1389afa749ed50832d7f4cd2593a16c338e47d72dd8b"
ORIGINAL_SOURCE_SHA = "c0ebfdf28e942ca605d5f1ccff899092618fa5536bc2c814543a4300e8e4f017"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta", "projection", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    require(not sys.flags.optimize, "comparison profile requires assertions")
    root, previous = args.hepta.resolve(strict=True), args.projection.resolve(strict=True)
    captures = {p: p.read_bytes() for p in (previous / "original.hepta", previous / "projected.hepta",
                                          previous / "PROJECTION.json", Path(__file__).resolve())}
    original_raw, prior_raw, report_raw = [captures[previous / n] for n in ("original.hepta", "projected.hepta", "PROJECTION.json")]
    require(pin(original_raw)["sha256"] == ORIGINAL_SOURCE_SHA and pin(prior_raw)["sha256"] == PREVIOUS_SOURCE_SHA
        and pin(report_raw)["sha256"] == PREVIOUS_REPORT_SHA, "complete previous profile pins differ")
    sys.path.insert(0, str(root))
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    from hepta.hia_program import verify_program
    from tools.build_hia_json_preflight import current_sources
    manifest = current_sources()
    proof = json.loads(report_raw)
    require(proof["source_manifest"] == manifest and proof["complete_document_inverse_exact"] is True
        and proof["complete_previous_projection_inverse_exact"] is True, "previous profile source relation differs")
    original = assemble_program(original_raw).as_dict()
    old = assemble_program(prior_raw).as_dict()
    candidate = copy.deepcopy(old)
    helpers = set(proof["helper_functions"])
    require(helpers == {"f70", "f71"} and len(old["functions"]) == 72, "complete helper/function set differs")
    edits = []
    for function in candidate["functions"]:
        if function["name"] not in helpers:
            continue
        values = [*function["params"], *[p for b in function["blocks"] for p in b["params"]],
                  *[p for b in function["blocks"] for op in b["ops"] for p in op["out"]]]
        types = {p["name"]: p["type"] for p in values}
        used = set(types)
        for block in function["blocks"]:
            operations = []
            for ordinal, operation in enumerate(block["ops"]):
                if operation["op"] not in {"compare.le", "compare.ge"}:
                    operations.append(operation)
                    continue
                require(len(operation["args"]) == 2 and operation["attrs"] == {}
                    and all(types[arg] == "usize" for arg in operation["args"]), "helper comparison shape differs")
                replacement = copy.deepcopy(operation)
                casts = []
                for index, arg in enumerate(operation["args"]):
                    name = "word64_compare_u64_" + str(len(edits)) + "_" + str(index)
                    require(name not in used, "new comparison SSA name collides")
                    used.add(name)
                    casts.append({"op": "int.cast", "args": [arg],
                        "out": [{"name": name, "type": "u64"}], "attrs": {"mode": "wrap"}})
                    replacement["args"][index] = name
                edits.append({"function": function["name"], "block": block["id"],
                    "original_op_index": ordinal, "projected_op_index": len(operations),
                    "original": copy.deepcopy(operation), "casts": casts,
                    "projected": replacement})
                operations.extend(casts); operations.append(replacement)
            block["ops"] = operations
    require(len(edits) == 4, "complete helper comparison count differs")
    checked = verify_program(candidate)
    inverse = copy.deepcopy(checked.as_dict())
    functions = {f["name"]: f for f in inverse["functions"]}
    for row in reversed(edits):
        block = next(b for b in functions[row["function"]]["blocks"] if b["id"] == row["block"])
        index = row["projected_op_index"]
        require(block["ops"][index:index+3] == row["casts"] + [row["projected"]], "helper comparison inverse differs")
        block["ops"][index:index+3] = [row["original"]]
    require(inverse == old, "complete previous helper profile inverse differs")
    source_inverse = copy.deepcopy(checked.as_dict())
    source_inverse["functions"] = [f for f in source_inverse["functions"] if f["name"] not in helpers]
    source_inverse["schema"] = "hepta.hia.program.v9"
    functions = {f["name"]: f for f in source_inverse["functions"]}
    for row in proof["operation_mapping"]:
        block = next(b for b in functions[row["function"]]["blocks"] if b["id"] == row["block"])
        require(block["ops"][row["op_index"]] == row["projected"], "original word map changed")
        block["ops"][row["op_index"]] = copy.deepcopy(row["original"])
    require(source_inverse == original, "complete original v9 inverse differs")
    raw = render_assembly(checked).encode()
    require(assemble_program(raw).as_dict() == checked.as_dict(), "complete assembly round trip differs")
    require(all(p.read_bytes() == v for p, v in captures.items()) and current_sources() == manifest,
        "comparison profile sources changed")
    prior_author = proof["source_author"]
    proof.update(profile="explicit-word64-helper-u64-compare-x86-64-v1",
        previous_helper_effect_profile_report=pin(report_raw),
        previous_helper_effect_profile_source=pin(prior_raw),
        previous_helper_effect_profile_author=prior_author,
        projected_source=pin(raw), projected_canonical_document=pin(canonical(checked.as_dict())),
        source_author=pin(captures[Path(__file__).resolve()]),
        helper_comparison_changes=edits, comparison_casts_added=8,
        complete_previous_helper_profile_inverse_exact=True,
        all_original_function_effects_unchanged=True,
        all_helper_operations_and_loan_types_unchanged=False,
        helper_loan_types_usize_arithmetic_and_buffer_indices_unchanged=True,
        helper_only_changes_are_explicit_pure_comparison_casts=True,
        whole_eight_byte_precheck_order_preserved=True,
        target_scalar_profile={"target": "x86_64", "usize_bits": 64, "comparison_bits": 64},
        compiler_comparison_type_gate_unchanged=True,
        native_semantic_projection_qualified=False, previous_native_observations_transferred=False)
    proof["projected_shape"] = {"functions": len(candidate["functions"]),
        "blocks": sum(len(f["blocks"]) for f in candidate["functions"]),
        "operations": sum(len(b["ops"]) for f in candidate["functions"] for b in f["blocks"])}
    require(proof["projected_shape"] == {"functions": 72, "blocks": 949, "operations": 8238}, "actual lowered budget differs")
    output = args.output.resolve(); output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (output / "original.hepta").write_bytes(original_raw)
    (output / "projected.hepta").write_bytes(raw)
    (output / "PROJECTION.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({k: proof[k] for k in ("status", "profile", "original_source", "projected_source",
        "projected_shape", "comparison_casts_added", "complete_previous_helper_profile_inverse_exact",
        "complete_document_inverse_exact")}, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
