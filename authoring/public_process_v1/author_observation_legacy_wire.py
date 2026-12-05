#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate HIA wire encoding for already-bound legacy read/status routes."""

import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType


HERE = Path(__file__).resolve().parent
PINS = {
    "authoring/public_publication_v1/source_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "authoring/public_process_v1/staged/public_process_observation_completion_v1.hepta":
        "1a99f414092fff90a938a4f8b8a436ae7be5367ddd1bb0c96603b011392f57a8",
    "authoring/public_process_v1/staged/public_process_observation_completion_v1_composition.json":
        "8a49eb13211f8aa3df449bb046270a17581c58a0c03d02fd1d015d9c76e45a2d",
}
KEYS = (
    "hia_status_lifecycle_facts", "hia_status_lifecycle_owner", "hia_status_native_receipt",
    "hia_status_snapshot", "hia_status_terminal_facts", "hia_status_terminal_witness",
    "job_dir", "job_id", "limit", "op", "request_digest", "stderr_offset", "stdout_offset",
    "unit", "wait_seconds",
)
LITERALS = ("true", '"read"', '"status"', "null")
ERRORS = ("legacy job has no full observation binding",
          "observation_pool_payload_unsupported: original observation fields exceed64KiB; no fallback",
          "observation_pool_payload_unsupported: queued command and stdin exceed64KiB; no fallback")


def fixed_writer(name, values, first=0):
    chooser = [f"def {name}(o:mutbuf,at:u64,field:u64,write:u64) -> u64:"]
    emitters = []
    for field, value in enumerate(values, first):
        label = f"{name}_{field}"
        raw = value.encode()
        chooser.extend((f"    if field=={field}:", f"        return {label}(o,at,write)"))
        emitters.append("\n".join((f"def {label}(o:mutbuf,at:u64,write:u64) -> u64:", "    if write==1:",
                                    *(f"        store(o,at+{i},{byte})" for i, byte in enumerate(raw)),
                                    f"    return at+{len(raw)}")))
    return ["\n".join((*chooser, "    return at")), *emitters]


def mask(*keys):
    return sum(1 << KEYS.index(key) for key in keys)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    originals = {path: (args.runtime / path).read_bytes() for path in PINS}
    for path, raw in originals.items():
        if hashlib.sha256(raw).hexdigest() != PINS[path]:
            raise ValueError("Original HIA source differs: " + path)
    support_path = next(iter(PINS))
    support = ModuleType("observation_legacy_wire_source_support")
    exec(compile(originals[support_path], str(args.runtime / support_path), "exec"), support.__dict__)
    original = next(raw for path, raw in originals.items() if path.endswith(".hepta"))
    record = json.loads(next(raw for path, raw in originals.items() if path.endswith(".json")))
    support.require(record["source"] == support.identity(original), "Completion source/receipt disagree")
    imports = {name: record["aliases"][name] for name in ("load", "put", "utf8", "escape_size", "escaped")}
    imports["get"] = imports["load"]
    fields = dict(zip(("LIFECYCLE_FACTS", "LIFECYCLE_OWNER", "NATIVE_RECEIPT", "SNAPSHOT",
                       "TERMINAL_FACTS", "TERMINAL_WITNESS"), map(mask, KEYS[:6])))
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, REQUEST=support.WORD("PJLWQ001"),
                     RESPONSE=support.WORD("PJLWR001"), **fields)
    read = ("limit", "stderr_offset", "stdout_offset")
    operator = ("job_dir", "job_id", "request_digest", "unit")
    constants.update(SYSTEM_STATUS=mask("job_id", "op"), SYSTEM_READ=mask("job_id", "op", *read),
                     OPERATOR_STATUS=mask(*operator, "wait_seconds"), OPERATOR_READ=mask(*operator, *read))
    pseudo = (HERE / "observation_legacy_wire.pseudo").read_bytes()
    sizes = ["def error_size(code:u64) -> u64:"]
    for code, error in enumerate(ERRORS, 1):
        sizes.extend((f"    if code=={code}:", f"        return {len(error.encode())}"))
    functions = [pseudo.decode(), *fixed_writer("encode_key", tuple(f'"{key}":' for key in KEYS)),
                 *fixed_writer("encode_value_literal", LITERALS), *fixed_writer("encode_error", ERRORS, 1),
                 "\n".join((*sizes, "    return 0"))]
    raw, aliases, composition = support.compile_new(
        support.tools(args.hepta), original, imports, "\n\n".join(functions), constants,
        "runtime_public_process_legacy_wire_v1")
    support.require(all((args.runtime / path).read_bytes() == value for path, value in originals.items()),
                    "Original HIA inputs changed")
    composition.update(schema="hepta.runtime.public-process.observation-legacy-wire-author.v1",
                       aliases=aliases, author=support.identity(Path(__file__).read_bytes()),
                       pseudo=support.identity(pseudo), original_references={
                           path: support.identity(value) for path, value in originals.items()},
                       public_route_qualified=False)
    args.output.mkdir(parents=True)
    prefix = args.output / "public_process_observation_legacy_wire_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(support.ENCODE(composition))


if __name__ == "__main__":
    main()
