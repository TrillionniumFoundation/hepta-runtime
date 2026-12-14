#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the HIA dispatch between original public observation owners.

This writes source only. It neither registers a public node nor supplies an
implementation for any selected transport owner.
"""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE = Path(__file__).resolve().parent
REFERENCES = {
    "authoring/public_publication_v1/source_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta": "eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json": "15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "native/public_process_record_v1.hepta": "f0b36c318b3c553f0bd582372d079e7cf901ccd2234b5b43dbb50eaeb8e9dae2",
    "src/mcp/runtime/jobs.rs": "821a8be6322d641021955f6bf12511c53f7c3a9bd2941012a9e3dd36a5a43204",
}
CHILDREN = (
    "direct-native-read", "direct-native-complete-status",
    "requested-pool-read", "requested-pool-complete-status",
    "legacy-system-read", "legacy-system-complete-status",
    "legacy-python-read", "legacy-python-complete-status",
)


def derive(runtime, hepta):
    originals = {name: (runtime / name).read_bytes() for name in REFERENCES}
    for name, raw in originals.items():
        if hashlib.sha256(raw).hexdigest() != REFERENCES[name]:
            raise ValueError("Original observation dispatch authority differs: " + name)
    support_name = "authoring/public_publication_v1/source_support.py"
    support = ModuleType("observation_execution_author_support")
    exec(compile(originals[support_name], str(runtime / support_name), "exec"), support.__dict__)
    api = support.tools(hepta)
    original = originals["native/extract_body_adapter.hepta"]
    composition = json.loads(originals["native/extract_body_adapter_composition.json"])
    support.require(support.identity(original) == composition["source"], "Original continuation differs")
    renamed, changes = support.renamed(api, original, {"HEXACA01": "PJOXOA01"},
        "observation_execution_adapter")
    roots = {name: composition["aliases"][name] for name in (
        "load", "get", "put", "child", "region", "region_capacity", "reserve",
        "request_grow", "pending_grow", "admit_growth", "delivery_again")}
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, FIRST_ERROR=0xffff0000,
        CALL=0xfffffff0, GROW=0xffffffd0, WAIT=0xffffffdf, DELIVERY=0xffffffcd,
        MAX_U32=(1 << 32)-1, MAXIMUM=(1 << 64)-1, ACTION=256)
    constants.update({name: support.WORD(value) for name, value in {
        "REQUEST": "PJOOQ001", "RESPONSE": "PJOOR001", "STATE": "PJOXOS01", "ACK": "PJOXOA01",
        "PREFLIGHT": "PJOGR001", "BINDING": "PJBOR001", "PARAMS": "PJOPR001",
        "RECORD": "PJRCR001", "PROFILE": "PJBOP001", "NATIVE_PROFILE": "PJBNP001",
        "NATIVE_REQUEST": "PJONOQ01", "STATUS_REQUEST": "PJSTQ001", "PAYLOAD": "HIAJOBQ1",
    }.items()})
    path = HERE / "observation_execution.pseudo"
    pseudo = path.read_bytes()
    raw, aliases, proof = support.compile_new(api, renamed, roots, pseudo.decode(), constants,
        "runtime_public_process_observation_execution_v1")
    support.require(all((runtime / name).read_bytes() == value for name, value in originals.items()),
        "Original dispatch authority changed during authoring")
    support.require(path.read_bytes() == pseudo, "Observation execution policy changed during authoring")
    proof.update(schema="hepta.runtime.public-process.observation-execution-author.v1",
        aliases=aliases, references=REFERENCES, action_magic_changes=changes,
        pseudo=support.identity(pseudo), author=support.identity(Path(__file__).read_bytes()),
        local_children=dict(enumerate(CHILDREN)),
        record_idempotency_key={"source_key_function": "f14", "field_id": 13,
            "source_projection_function": "f6", "offset_word": 288, "length_word": 296,
            "original_rust": "record.idempotency_key.as_deref().unwrap_or(\"\")"},
        public_status_wait_seconds=0, requested_pool_precedes_record_transport_branch=True,
        performs_transport_fallback=False, owns_or_resets_transport_deadline=False,
        completed_children_retained_for_delivery=True,
        child_implementations_qualified=False, public_route_qualified=False)
    return raw, support.ENCODE(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    raw, proof = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    stem = args.output / "public_process_observation_execution_v1"
    stem.with_suffix(".hepta").write_bytes(raw)
    stem.with_name(stem.name + "_composition.json").write_bytes(proof)


if __name__ == "__main__":
    main()
