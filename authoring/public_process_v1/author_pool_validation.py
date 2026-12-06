#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author retained validation work and owner acceptance as an HIA state machine."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REFERENCES = {
    "authoring/public_publication_v1/source_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta":
        "eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json":
        "15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/runtime/ssh_observation_validation.rs":
        "a03afdff594755032acf748f8f0cff433086969865fcfc72ac8d1e06abc31c55",
    "src/mcp/runtime/ssh_observation_activity.rs":
        "1c3b835852bdff2917d60fdf91ed7273a56dbc20b854d5272586f1e7f45f3adf",
    "src/mcp/runtime/ssh_observation_pool.rs":
        "6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a",
}
ERRORS = (
    "observation validation cancelled or expired before authority acceptance",
    "observation activity counter overflow",
    "observation validation stopped before authority acceptance",
    "observation validation deadline; no result accepted",
    "observation file acceptance attempted outside its lifetime owner thread",
    "observation file validation cancelled or expired before acceptance",
    "observation validation worker unavailable: ",
    "observation validation worker unavailable: discarded queued validation closure",
)


def error_writer():
    functions = []
    selector = ["def error_text(o:mutbuf,at:u64,code:u64) -> u64:"]
    for index, text in enumerate(ERRORS, 1):
        label, raw = "validation_error_" + str(index), text.encode()
        lines = ["def " + label + "(o:mutbuf,at:u64) -> u64:"]
        cursor = 0
        while cursor + 8 <= len(raw):
            lines.append(f"    put(o,at+{cursor},{int.from_bytes(raw[cursor:cursor+8], 'little')})")
            cursor += 8
        lines.extend(f"    store(o,at+{i},{raw[i]})" for i in range(cursor, len(raw)))
        lines.append("    return " + str(len(raw)))
        functions.append("\n".join(lines))
        selector.extend((f"    if code=={index}:", f"        return {label}(o,at)"))
    functions.append("\n".join((*selector, "    return 0")))
    return "\n\n".join(functions)


def derive(runtime, hepta):
    original = {name: (runtime / name).read_bytes() for name in REFERENCES}
    for name, raw in original.items():
        assert hashlib.sha256(raw).hexdigest() == REFERENCES[name], "Validation authority differs: " + name
    support_path = runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("pool_validation_support", support_path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(original[support_path.relative_to(runtime).as_posix()], str(support_path), "exec"), support.__dict__)
    baseline = original["native/extract_body_adapter.hepta"]
    composition = json.loads(original["native/extract_body_adapter_composition.json"])
    support.require(composition["source"] == support.identity(baseline), "Validation primitive source differs")
    roots = {name: composition["aliases"][name] for name in ("load", "get", "put")}
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, GROW=0xffffffd0,
                     MAXIMUM=(1 << 64)-1, STOP=1, IDLE=2, UNLINK=4, ENQUEUE=8, WAKE=16)
    for name, value in {"REQUEST": "HPOVQ001", "RESPONSE": "HPOVR001", "OWNER": "HPOVO001",
                        "TICKET": "HPOVT001", "GROW_MAGIC": "HGRWS002"}.items():
        constants[name] = support.WORD(value)
    path = HERE / "pool_validation.pseudo"
    pseudo = path.read_bytes()
    raw, aliases, proof = support.compile_new(support.tools(hepta), baseline, roots,
        pseudo.decode() + "\n\n" + error_writer(), constants, "runtime_public_process_pool_validation_v1")
    support.require(path.read_bytes() == pseudo and all((runtime / n).read_bytes() == r for n, r in original.items()),
                    "Validation authority changed during authoring")
    proof.update(schema="hepta.runtime.public-process.pool-validation-author.v1", aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo),
        original_references=REFERENCES, owner_prefix_bytes=64, ticket_fixed_bytes=192,
        variable_error_offset=256, absolute_deadline="original monotonic u128 nanoseconds, low/high",
        activity_has_no_admission_count_limit=True, late_worker_result_retains_original_custody=True,
        worker_result_precedes_stop_and_timer=True, completed_ticket_drop_freezes=True,
        core_owner_full_read_precedes_fresh_boundary_and_final_check=True,
        carrier_serializes_owned_state=True, public_route_qualified=False)
    return raw, support.ENCODE(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    raw, receipt = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    stem = args.output / "public_process_pool_validation_v1"
    stem.with_suffix(".hepta").write_bytes(raw)
    stem.with_name(stem.name + "_composition.json").write_bytes(receipt)


if __name__ == "__main__":
    main()
