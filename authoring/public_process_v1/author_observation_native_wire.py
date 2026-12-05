#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the HIA outer native observation frame, independent of transport."""

import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

from author_observation_legacy_wire import PINS, fixed_writer


HERE = Path(__file__).resolve().parent
REFERENCES = PINS | {
    "src/mcp/runtime/ssh.rs":
        "4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063",
    "src/mcp/runtime/native_jobs.rs":
        "7694bc766af2bdc6f6827ea497e566eafa0c397a8638a4588f0fbd72c1794e56",
    "src/mcp/runtime/config.rs":
        "229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc",
}
ERRORS = (
    "native target image exceeds entry bound",
    "observation_pool_payload_unsupported: native command and control exceed64KiB; no fallback",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    originals = {path: (args.runtime / path).read_bytes() for path in REFERENCES}
    for path, expected in REFERENCES.items():
        if hashlib.sha256(originals[path]).hexdigest() != expected:
            raise ValueError("Original source differs: " + path)
    support_path = next(iter(PINS))
    support = ModuleType("observation_native_wire_source_support")
    exec(compile(originals[support_path], str(args.runtime / support_path), "exec"), support.__dict__)
    source = next(raw for path, raw in originals.items() if path.endswith(".hepta"))
    record = json.loads(next(raw for path, raw in originals.items() if path.endswith(".json")))
    support.require(record["source"] == support.identity(source), "Completion source/receipt disagree")
    imports = {name: record["aliases"][name] for name in ("load", "put", "utf8")}
    constants = {name: support.WORD(value) for name, value in (
        ("REQUEST", "PJNEQ001"), ("RESPONSE", "PJNER001"),
        ("OBSERVE", "HIAJOBQ1"), ("ENVELOPE", "HIAJEX01"),
    )}
    constants.update(INVALID=0xffffffff, SHORT=0xfffffffe)
    pseudo = (HERE / "observation_native_wire.pseudo").read_bytes()
    sizes = ["def error_size(code:u64) -> u64:"]
    for code, error in enumerate(ERRORS, 1):
        sizes.extend((f"    if code=={code}:", f"        return {len(error.encode())}"))
    functions = [pseudo.decode(), *fixed_writer("emit_error", ERRORS, 1), "\n".join((*sizes, "    return 0"))]
    raw, aliases, composition = support.compile_new(
        support.tools(args.hepta), source, imports, "\n\n".join(functions), constants,
        "runtime_public_process_native_wire_v1")
    support.require(all((args.runtime / path).read_bytes() == value for path, value in originals.items()),
                    "Original inputs changed")
    composition.update(schema="hepta.runtime.public-process.observation-native-wire-author.v1",
                       aliases=aliases, author=support.identity(Path(__file__).read_bytes()),
                       pseudo=support.identity(pseudo), original_references={
                           path: support.identity(value) for path, value in originals.items()},
                       public_route_qualified=False)
    args.output.mkdir(parents=True)
    prefix = args.output / "public_process_observation_native_wire_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(support.ENCODE(composition))


if __name__ == "__main__":
    main()
