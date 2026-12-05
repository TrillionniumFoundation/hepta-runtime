#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the observation release-admission continuation, not the Store ABI."""

import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

from author_observation_legacy_wire import PINS, fixed_writer


HERE = Path(__file__).resolve().parent
REFERENCES = PINS | {
    "src/mcp/hia_controller_release.rs":
        "4cdd185f8903e6a3cd7262c41fdf77d079b2fcdd88ece9fdb65bdb590bb15df0",
    "src/mcp/runtime/config.rs":
        "229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc",
    "src/mcp/runtime/native_jobs.rs":
        "7694bc766af2bdc6f6827ea497e566eafa0c397a8638a4588f0fbd72c1794e56",
}
ROLES = ("hia-job-entry", "hia-job-submit", "hia-job-observation", "hia-job-cancel", "hia-job-launch")
BASE_ERRORS = (
    "native job transport requires Linux; no fallback",
    "native job transport requires an admitted v26 controller; no fallback",
    "native job profile was not configured",
)
ROLE_ERRORS = tuple(f"invalid native job role {role}: expected a normalized absolute installed role path "
                    "and lowercase SHA256" for role in ROLES)
IDENTITY_ERRORS = tuple(f"native job artifact {role} differs from the configured identity" for role in ROLES)


def suffix_reader(word):
    rows = ["def suffix(s:readbuf,at:u64,n:u64,role:u64) -> u64:",
            "    if n<8 or load(s,at)!=" + str(word("hia-job-")) + ":", "        return 0"]
    for index, role in enumerate(ROLES):
        checks = " and ".join(f"byte(s,at+{offset})=={byte}"
                              for offset, byte in enumerate(role.encode()[8:], 8))
        rows += [f"    if role=={index}:", f"        if n!={len(role)}:", "            return 0",
                 f"        return choose({checks},1,0)"]
    return "\n".join((*rows, "    return 0"))


def error_functions():
    sizes = ["def error_size(code:u64) -> u64:"]
    writers = ["def emit_error(o:mutbuf,at:u64,code:u64,write:u64) -> u64:"]
    out = []
    for first, label, errors in ((1, "base_error", BASE_ERRORS), (10, "role_error", ROLE_ERRORS),
                                 (20, "identity_error", IDENTITY_ERRORS)):
        for code, error in enumerate(errors, first):
            sizes += [f"    if code=={code}:", f"        return {len(error.encode())}"]
        writers += [f"    if code>={first} and code<{first+len(errors)}:",
                    f"        return {label}(o,at,code,write)"]
        out.extend(fixed_writer(label, errors, first))
    return ["\n".join((*sizes, "    return 0")), "\n".join((*writers, "    return at")), *out]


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
    support = ModuleType("observation_admission_source_support")
    exec(compile(originals[support_path], str(args.runtime / support_path), "exec"), support.__dict__)
    source = next(raw for path, raw in originals.items() if path.endswith(".hepta"))
    record = json.loads(next(raw for path, raw in originals.items() if path.endswith(".json")))
    support.require(record["source"] == support.identity(source), "Completion source/receipt disagree")
    imports = {name: record["aliases"][name] for name in ("load", "put", "utf8")}
    imports["get"] = imports["load"]
    constants = {key: support.WORD(value) for key, value in (
        ("REQUEST", "PJNAQ001"), ("RESPONSE", "PJNAR001"),
        ("PROFILE", "PJBNP001"), ("CHILD", "PJNRR001"),
    )}
    constants.update(INVALID=0xffffffff, SHORT=0xfffffffe)
    pseudo = (HERE / "observation_admission.pseudo").read_bytes()
    functions = [pseudo.decode(), suffix_reader(support.WORD), *error_functions()]
    raw, aliases, proof = support.compile_new(
        support.tools(args.hepta), source, imports, "\n\n".join(functions), constants,
        "runtime_public_process_observation_admission_v1")
    support.require(all((args.runtime / path).read_bytes() == value for path, value in originals.items()),
                    "Original inputs changed")
    proof.update(schema="hepta.runtime.public-process.observation-admission-author.v1",
                 role_order=ROLES, aliases=aliases, author=support.identity(Path(__file__).read_bytes()),
                 pseudo=support.identity(pseudo), original_references={
                     path: support.identity(value) for path, value in originals.items()},
                 public_route_qualified=False)
    args.output.mkdir(parents=True)
    prefix = args.output / "public_process_observation_admission_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(support.ENCODE(proof))


if __name__ == "__main__":
    main()
