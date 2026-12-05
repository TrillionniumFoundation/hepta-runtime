#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the private HIA read/status registry and configuration continuation."""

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
}
CHILDREN = (
    "canonical-value", "observation-params", "reference-binding", "installed-configuration",
    "prepare-registry-directory", "read-registry-record", "decode-registry-record", "observation-profile",
)


def derive(runtime, hepta):
    originals = {name: (runtime / name).read_bytes() for name in REFERENCES}
    for name, raw in originals.items():
        if hashlib.sha256(raw).hexdigest() != REFERENCES[name]:
            raise ValueError("Private preflight reference differs: " + name)
    name, adapter_name, composition_name = REFERENCES
    support_path = runtime / name
    spec = importlib.util.spec_from_file_location("observation_preflight_author_support", support_path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(originals[name], str(support_path), "exec"), support.__dict__)
    api = support.tools(hepta)
    original = originals[adapter_name]
    baseline = json.loads(originals[composition_name])
    support.require(support.identity(original) == baseline["source"], "Continuation composition differs")
    renamed, magic_changes = support.renamed(api, original, {"HEXACA01": "PJOGA001"},
                                              "runtime_observation_preflight_adapter_import")
    roots = {alias: baseline["aliases"][alias] for alias in
             ("load", "get", "put", "child", "region", "region_capacity", "reserve", "request_grow",
              "pending_grow", "admit_growth", "delivery_again")}
    constants = {
        "INVALID": 0xffffffff, "SHORT": 0xfffffffe,
        "DELIVERY": 0xffffffcd, "FIRST_ERROR": 0xffff0000, "MAXIMUM": (1 << 64) - 1,
        "MAX_RECORD": 4194304, "ACTION": 256,
    }
    constants.update({key: support.WORD(value) for key, value in {
        "REQUEST": "PJOGQ001", "RESPONSE": "PJOGR001", "STATE": "PJOGS001", "ACK": "PJOGA001",
        "VALUE_REQUEST": "HJSVS002", "VALUE_RESPONSE": "HJSVR002",
        "PARAMS_REQUEST": "PJOPQ001", "PARAMS_RESPONSE": "PJOPR001",
        "BIND_REQUEST": "PJBOQ001", "BIND_RESPONSE": "PJBOR001",
        "CFG_REQUEST": "HRCFGQ01", "MESSAGE": "HRCFGM01", "IDENTITY": "HRCFGI01",
        "DIRECTORY_REQUEST": "PJODQ001", "IO_REQUEST": "PJIOQ001", "IO_RESPONSE": "PJIOR001",
        "RECORD_REQUEST": "PJRCQ001", "RECORD_RESPONSE": "PJRCR001",
        "PROFILE_REQUEST": "HPCFQ001", "PROFILE_RESPONSE": "PJBOP001",
        "NATIVE_REQUEST": "HPCNQ001", "NATIVE_RESPONSE": "PJBNP001",
    }.items()})
    unknown = "unknown or invalid durable job `"
    constants.update({f"UNKNOWN{offset}": support.WORD(unknown[offset:offset + 8])
                      for offset in range(0, len(unknown), 8)})
    pseudo = HERE / "observation_preflight.pseudo"
    source = pseudo.read_bytes()
    raw, aliases, proof = support.compile_new(api, renamed, roots, source.decode(), constants,
                                               "runtime_public_process_observation_preflight_v1")
    support.require(all((runtime / name).read_bytes() == blob for name, blob in originals.items()),
                    "Preflight reference changed during generation")
    support.require(pseudo.read_bytes() == source, "Preflight authoring source changed during generation")
    proof.update(schema="hepta.runtime.public-process.observation-preflight-author.v1",
                 aliases=aliases, references=REFERENCES, action_magic_changes=magic_changes,
                 pseudo=support.identity(source), author=support.identity(Path(__file__).read_bytes()),
                 local_children=dict(enumerate(CHILDREN)), installed_config_queries=[6, 16],
                 registry_directory_authority="installed state root, never tool parameters",
                 supplies_public_entry=False, remote_effect_authorized=False)
    return raw, support.ENCODE(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("runtime", "hepta", "output"):
        parser.add_argument("--" + field, type=Path, required=True)
    args = parser.parse_args()
    raw, composition = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True)
    prefix = args.output / "public_process_observation_preflight_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(composition)


if __name__ == "__main__":
    main()
