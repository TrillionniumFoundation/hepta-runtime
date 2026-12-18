#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit compatibility profile for newly introduced word64 helpers only.

The retained generic borrowed-object compiler admits read/write/trap declarations.
This profile conservatively declares that superset on the added word helpers;
every original function, helper instruction and loan type is preserved exactly.
The original v9-to-v8 projection and its finite native evidence remain distinct.
"""
from __future__ import annotations
import argparse, copy, hashlib, importlib.util, json, sys
from pathlib import Path

PREVIOUS_REPORT_SHA = "c361670332d40e1751cf8d12e9a9304b9fce374d3e5657c04610a242b79fa669"
PREVIOUS_SOURCE_SHA = "baa5bee200a9b642bed22e42122ce237d36d98c2f01c2a3e8878c247705054db"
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
    for name in ("hepta", "projection", "projector", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    require(not sys.flags.optimize, "projection profile requires assertions")
    hepta, previous, projector = [getattr(args, n).resolve(strict=True) for n in ("hepta", "projection", "projector")]
    captures = {p: p.read_bytes() for p in (previous / "original.hepta", previous / "projected.hepta",
                                          previous / "PROJECTION.json", projector, Path(__file__).resolve())}
    original_raw, prior_raw, report_raw = [captures[previous / n] for n in ("original.hepta", "projected.hepta", "PROJECTION.json")]
    require(pin(original_raw)["sha256"] == ORIGINAL_SOURCE_SHA and pin(prior_raw)["sha256"] == PREVIOUS_SOURCE_SHA
        and pin(report_raw)["sha256"] == PREVIOUS_REPORT_SHA, "retained complete projection pins differ")
    prior = json.loads(report_raw)
    require(prior["source_author"] == pin(captures[projector]), "original generic projector source differs")
    sys.path.insert(0, str(hepta))
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    from hepta.hia_program import verify_program
    from tools.build_hia_json_preflight import current_sources
    manifest = current_sources()
    spec = importlib.util.spec_from_file_location("retained_word64_generic_projection", projector)
    base = importlib.util.module_from_spec(spec); spec.loader.exec_module(base)
    original = assemble_program(original_raw)
    projected, proof = base.project(original)
    require(render_assembly(projected).encode() == prior_raw, "original complete projection did not reproduce")
    require(proof["operation_mapping"] == prior["operation_mapping"]
        and proof["helper_functions"] == prior["helper_functions"], "complete word mapping changed")
    old = projected.as_dict(); candidate = copy.deepcopy(old)
    helpers = set(proof["helper_functions"])
    original_names = {f["name"] for f in original.as_dict()["functions"]}
    require(not (helpers & original_names) and len(helpers) == 2, "new helper set differs")
    edits = []
    for function in candidate["functions"]:
        if function["name"] in helpers:
            before = list(function["effects"])
            require(set(before) <= {"read", "write", "trap"}, "helper has effects outside retained profile")
            function["effects"] = ["read", "write", "trap"]
            edits.append({"function": function["name"], "before": before, "after": list(function["effects"])})
    checked = verify_program(candidate)
    inverse = copy.deepcopy(checked.as_dict())
    functions = {f["name"]: f for f in inverse["functions"]}
    for edit in edits:
        require(functions[edit["function"]]["effects"] == edit["after"], "new helper effects differ")
        functions[edit["function"]]["effects"] = edit["before"]
    require(inverse == old, "complete previous v8 document inverse differs")
    # Independently reconstruct the original v9 document from the new profile.
    source_inverse = copy.deepcopy(checked.as_dict())
    source_inverse["functions"] = [f for f in source_inverse["functions"] if f["name"] not in helpers]
    source_inverse["schema"] = "hepta.hia.program.v9"
    functions = {f["name"]: f for f in source_inverse["functions"]}
    for row in proof["operation_mapping"]:
        block = next(b for b in functions[row["function"]]["blocks"] if b["id"] == row["block"])
        require(block["ops"][row["op_index"]] == row["projected"], "word source-map operation differs")
        block["ops"][row["op_index"]] = copy.deepcopy(row["original"])
    require(source_inverse == original.as_dict(), "complete original v9 document inverse differs")
    raw = render_assembly(checked).encode()
    require(assemble_program(raw).as_dict() == checked.as_dict(), "complete compatibility source round trip differs")
    require(base.recursive_sccs(checked.as_dict()) == proof["recursive_sccs"], "original SCCs changed")
    require(all(p.read_bytes() == b for p, b in captures.items()) and current_sources() == manifest,
        "profile authoring inputs changed")
    proof.update(profile="explicit-word64-new-helper-read-write-trap-v1",
        original_source=pin(original_raw), projected_source=pin(raw),
        projected_canonical_document=pin(canonical(checked.as_dict())),
        projected_shape=base.shape(checked.as_dict()),
        source_author=pin(captures[Path(__file__).resolve()]),
        original_source_author=pin(captures[projector]),
        previous_projection_report=pin(report_raw), previous_projected_source=pin(prior_raw),
        helper_effect_changes=edits, complete_previous_projection_inverse_exact=True,
        all_original_function_effects_unchanged=True,
        all_helper_operations_and_loan_types_unchanged=True,
        new_helper_effect_declarations_conservatively_widened=True,
        compiler_borrowed_effect_gate_unchanged=True,
        native_semantic_projection_qualified=False,
        previous_native_observations_transferred=False,
        original_v9_workspace_frontend_qualified=False, source_manifest=manifest)
    output = args.output.resolve(); output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (output / "original.hepta").write_bytes(original_raw)
    (output / "projected.hepta").write_bytes(raw)
    (output / "PROJECTION.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({k: proof[k] for k in ("status", "profile", "original_source", "projected_source",
        "projected_shape", "helper_effect_changes", "complete_previous_projection_inverse_exact",
        "complete_document_inverse_exact")}, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
