#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the exact current-catalog validator and prove its complete inverse."""
from pathlib import Path
import argparse
import copy
import json
import sys

sys.dont_write_bytecode = True


def generate(runtime, hepta):
    sys.path[:0] = [str(runtime / "scripts"), str(hepta)]
    import hia_native_current_catalog as profile
    from hepta.hia_agent_assembly import assemble_program, render_assembly

    original = profile.checked_bytes(runtime, profile.OLD_SOURCE, profile.OLD_SOURCE_PIN)
    profile.checked_bytes(runtime, profile.CATALOG, profile.CATALOG_PIN)
    generated, changes = profile.derive_source(original)
    before = assemble_program(original).as_dict()
    after = assemble_program(generated).as_dict()
    profile.require(render_assembly(before).encode() == original
                    and render_assembly(after).encode() == generated,
                    "complete validator HIA assembly roundtrip differs")
    inverse = copy.deepcopy(after)
    by_name = {function["name"]: function for function in inverse["functions"]}
    block = by_name["f57"]["blocks"][0]
    profile.require(len(by_name["f57"]["blocks"]) == 1 and block["id"] == "b0",
                    "literal installation CFG differs")
    for change in changes:
        matches = [operation for operation in block["ops"]
                   if operation["out"] == [dict(name=change["output"], type="u64")]]
        profile.require(len(matches) == 1 and matches[0] == dict(
            op="const", args=[], attrs=dict(value=change["after"]),
            out=[dict(name=change["output"], type="u64")]),
            "current catalog constant instruction differs")
        matches[0]["attrs"]["value"] = change["before"]
    profile.require(inverse == before and render_assembly(inverse).encode() == original,
                    "complete original validator program inverse differs")
    retained = {function["name"]: profile.identity(
        json.dumps(function, sort_keys=True, separators=(",", ":")).encode())
        for function in before["functions"] if function["name"] != "f57"}
    proof = dict(schema=profile.PROFILE, source=profile.identity(generated),
                 baseline=profile.OLD_SOURCE_PIN,
                 catalog=dict(path=profile.CATALOG, **profile.CATALOG_PIN),
                 previous_catalog_sha256=profile.OLD_DIGEST,
                 literal_range=list(profile.LITERAL_RANGE), constant_changes=changes,
                 changed_functions=["f57"], retained_exact_functions=retained,
                 whole_original_program_inverse_exact=True,
                 functions=len(after["functions"]),
                 blocks=sum(len(function["blocks"]) for function in after["functions"]),
                 operations=sum(len(block["ops"]) for function in after["functions"]
                                for block in function["blocks"]),
                 author=profile.identity(Path(__file__).read_bytes()),
                 public_worker_dispatch_qualified=False, production_activated=False,
                 old_path_removed=False, whole_runtime_replaced=False)
    return generated, profile.encoded(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime, hepta = args.runtime.resolve(strict=True), args.hepta.resolve(strict=True)
    source, proof = generate(runtime, hepta)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "config_validation_span_hia_catalog_v1.hepta").write_bytes(source)
    (args.output / "config_validation_span_hia_catalog_v1_composition.json").write_bytes(proof)
    print(json.dumps(dict(status="COMPLETE_SOURCE_DERIVATION_PASS",
                          source=json.loads(proof)["source"], changed_constant_words=9), sort_keys=True))


if __name__ == "__main__":
    main()
