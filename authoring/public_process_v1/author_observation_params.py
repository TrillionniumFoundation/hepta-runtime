#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive read/status typed parameters with the original caller limit intact."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
from types import ModuleType


SUPPORT = "authoring/public_publication_v1/source_support.py"
REFERENCE_AUTHOR = "authoring/public_process_v1/author_params.py"
REFERENCE = {
    "native/public_process_params_v1.hepta":
        "6493c54a21cc6bfc6ab6438e93055fb1908e51ddb5943ed6e8e250ab7d903804",
    "native/public_process_params_v1_composition.json":
        "0cb0ba662405a3167ac30c3eefec20de0e6e70bf6d88cdb2cbcef9a369809ea6",
    "authoring/public_process_v1/params.pseudo":
        "6abbc6f17b7caffff1fefa41d0e565a5bb5ba5eb06554798c4513a133a85c0cd",
    REFERENCE_AUTHOR:
        "5a420125ddbd4d50d78c323844e1ee0c4ef9788dbf2814ac3578e712fa562185",
}


def replace_one(source, before, after):
    if source.count(before) != 1:
        raise ValueError("Pinned typed-parameter source anchor differs: " + before)
    return source.replace(before, after)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "typed-reference", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    sources = {args.typed_reference / path: digest for path, digest in REFERENCE.items()}
    support_path = args.runtime / SUPPORT
    sources[support_path] = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
    original = {path: path.read_bytes() for path in sources}
    for path, digest in sources.items():
        if hashlib.sha256(original[path]).hexdigest() != digest:
            raise ValueError("Pinned typed-parameter input differs: " + str(path))
    support = ModuleType("observation_params_source_support")
    exec(compile(original[support_path], str(support_path), "exec"), support.__dict__)
    native, composition, pseudo, reference_author = (original[args.typed_reference / path] for path in REFERENCE)
    baseline = json.loads(composition)
    support.require(baseline["source"] == support.identity(native), "Typed parser composition differs")

    # The compatibility lane needs the same typed result plus the original
    # non-null limit. Capture it at the point the exact original parser still
    # has the unsigned value, before the normal observation clamp.
    text = pseudo.decode()
    entry, separator, rest = text.partition("\ndef project(")
    support.require(bool(separator), "Typed parser entry boundary differs")
    success_start = rest.index("\ndef success(")
    success_and_header = rest[success_start:]
    entry = replace_one(entry, "kind<1 or kind>3", "kind<1 or kind>2")
    success_and_header = replace_one(success_and_header,
        "        limit=get(w,META+176)\n        if limit>16384:",
        "        limit=get(w,META+176)\n        put(o,88,1)\n        put(o,96,limit)\n        if limit>16384:")
    # The original Serde formatter uses "or" when exactly two fields are
    # expected. Preserve every other error fragment in the typed parser.
    reference = ModuleType("read_status_original_params")
    reference.__file__ = str(args.typed_reference / REFERENCE_AUTHOR)
    exec(compile(reference_author, reference.__file__, "exec"), reference.__dict__)
    literal = reference.literals().partition("\ndef field_key(")[0]
    def emit(text):
        return "".join(f"            emit(w,o,{byte})\n" for byte in text)
    status_branch = "        if get(w,824)==2:\n"
    literal = replace_one(literal,
        status_branch + emit(b"`, expected one of `host`, `job_id`"),
        status_branch + emit(b"`, expected `host` or `job_id`"))
    delta = entry + "\n" + success_and_header + "\n" + literal
    constants = {"INVALID": 0xffffffff, "CAPACITY": 0xfffffffe, "MAXIMUM": (1 << 64) - 1,
                 "META": 65536, "REQUEST": support.WORD("PJOPQ001"), "RESPONSE": support.WORD("PJOPR001")}
    api = support.tools(args.hepta)
    raw, aliases, proof = support.compile_delta(api, native, baseline["aliases"], delta, constants,
                                               "runtime_public_process_observation_params_v1")
    before, after = (api[3](image).as_dict() for image in (native, raw))
    changed = {baseline["aliases"][key] for key in ("entry", "success", "process_header", "literal")}
    support.require(set(proof["generated_functions"]) == changed, "Unexpected typed parser replacement")
    prior = {item["name"]: item for item in before["functions"]}
    inverse = copy.deepcopy(after)
    inverse["module"] = before["module"]
    inverse["functions"] = [prior[item["name"]] if item["name"] in changed else item
                            for item in inverse["functions"]]
    support.require(api[4](inverse).encode() == native, "Original typed parser inverse differs")
    support.require(all(path.read_bytes() == value for path, value in original.items()),
                    "Typed parser source changed during generation")
    proof.update(schema="hepta.runtime.public-process.observation-params-author.v1",
                 aliases=aliases, original_references=REFERENCE | {SUPPORT: sources[support_path]},
                 original_inverse_exact=True, operation_kinds={"process_read": 1, "process_status": 2},
                 legacy_raw_limit_present_offset=88, legacy_raw_limit_value_offset=96,
                 author=support.identity(Path(__file__).read_bytes()), public_route_qualified=False)
    args.output.mkdir(parents=True)
    prefix = args.output / "public_process_observation_params_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(support.ENCODE(proof))


if __name__ == "__main__":
    main()
