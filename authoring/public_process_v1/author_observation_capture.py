#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the installed native-job role capture and immutable cache policy."""

import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

from author_observation_admission import REFERENCES as ADMISSION_REFERENCES, ROLES
from author_observation_legacy_wire import fixed_writer
from author_observation_preflight import REFERENCES as CONTINUATION_REFERENCES


HERE = Path(__file__).resolve().parent
REFERENCES = CONTINUATION_REFERENCES | {
    "src/mcp/hia_controller_release.rs": ADMISSION_REFERENCES["src/mcp/hia_controller_release.rs"],
    "src/mcp/runtime/native_jobs.rs": ADMISSION_REFERENCES["src/mcp/runtime/native_jobs.rs"],
    "authoring/public_process_v1/author_observation_legacy_wire.py":
        "6b2e546eab1750fc51bdda422d6cdc0c45a18665e8bf29f27d1abeaf094afb6c",
    "native/public_process_original_errno_v1.hepta":
        "47932421785118ce245079ae00572a8ef4fa393666774a0268cb31bf93462daa",
    "authoring/public_process_v1/observation_capture_bridge.S":
        "9a884fca90b1f4d14eb5f9f40bfcb1b2d210c8594f710edb3c5096cfdc235dc9",
}
SHA_SOURCE = "examples/hia_bootstrap/sha256.hepta"
SHA_PIN = "93e97ac37f91fea4e0fa927f1af3b197bff31fb5f8edd2bfd4e70566fdc23c80"
ROLE_NAMES = ROLES + ("hia-worker-prepare", "hia-job-receipt", "hia-job-supervisor")
ERRORS = (
    "native job transport requires an installed HIA controller release",
    "native job transport requires a complete v26 HIA controller release",
    "unlisted native job artifact role",
    "missing sealed native job image",
    "native job image has not retained all immutability seals",
    "invalid sealed native job image extent",
    "cannot capture sealed native job image",
    "sealed native job image identity changed",
    "native job image cache was not initialized",
)


def error_source():
    identity = tuple(f"native job artifact {role} differs from the configured identity" for role in ROLE_NAMES)
    writes = (*fixed_writer("plain_error", ERRORS, 1), *fixed_writer("role_error", identity, 20))
    dispatch = """def emit_error(o:mutbuf,at:u64,code:u64,write:u64) -> u64:
    if code>=20:
        return role_error(o,at,code,write)
    return plain_error(o,at,code,write)
"""
    sizes = ["def error_size(code:u64) -> u64:"]
    for first, messages in ((1, ERRORS), (20, identity)):
        for code, message in enumerate(messages, first):
            sizes.extend((f"    if code=={code}:", f"        return {len(message.encode())}"))
    sizes.append("    return 0")
    return "\n\n".join((dispatch, "\n".join(sizes), *writes))


def derive(runtime, hepta):
    pinned = {runtime / name: sha for name, sha in REFERENCES.items()}
    pinned[hepta / SHA_SOURCE] = SHA_PIN
    inputs = {path: path.read_bytes() for path in pinned}
    for path, raw in inputs.items():
        if hashlib.sha256(raw).hexdigest() != pinned[path]:
            raise ValueError("Sealed capture source differs: " + str(path))
    support_name, source_name, receipt_name = CONTINUATION_REFERENCES
    support_path = runtime / support_name
    support = ModuleType("observation_capture_source_support")
    exec(compile(inputs[support_path], str(support_path), "exec"), support.__dict__)
    source = inputs[runtime / source_name]
    record = json.loads(inputs[runtime / receipt_name])
    support.require(record["source"] == support.identity(source), "Capture source/receipt disagree")
    imports = {name: record["aliases"][name] for name in ("load", "get", "put", "request_grow")}
    constants = {name: support.WORD(value) for name, value in {
        "REQUEST": "PJSCQ001", "RESPONSE": "PJNRR001", "STATE": "PJSCS001",
        "EFFECT": "PJSCX001", "ACK": "PJSCA001", "ERRNO_RESPONSE": "HMDERR01",
    }.items()}
    constants.update(INVALID=0xFFFFFFFF, SHORT=0xFFFFFFFE, CALL=0xFFFFFFF0, ACTION=256,
                     CAPTURE_REPLY=176, ERRNO_AREA=4096, DATA=8192, MAXIMUM=(1 << 64) - 1,
                     NEGATIVE_ERRNO=(1 << 64) - 4095, INTERRUPTED=(1 << 64) - 4)
    pseudo = HERE / "observation_capture.pseudo"
    authoring = pseudo.read_bytes()
    raw, aliases, proof = support.compile_new(support.tools(hepta), source, imports,
        authoring.decode() + "\n\n" + error_source(), constants,
        "runtime_public_process_observation_capture_v1")
    support.require(all(path.read_bytes() == value for path, value in inputs.items()),
                    "Sealed capture source changed during generation")
    support.require(pseudo.read_bytes() == authoring, "Capture policy changed during generation")
    proof.update(schema="hepta.runtime.public-process.observation-capture-author.v1", aliases=aliases,
                 runtime_references=REFERENCES, sha256_child={SHA_SOURCE: SHA_PIN}, role_order=ROLE_NAMES,
                 author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(authoring),
                 effects=["seals", "fstat-size", "pread", "hia-sha256", "protect-read-only", "hia-errno"],
                 lease_source="already admitted process-owned release slot",
                 admits_release_manifest=False, public_route_qualified=False)
    return raw, support.ENCODE(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    raw, composition = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True)
    prefix = args.output / "public_process_observation_capture_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(composition)


if __name__ == "__main__":
    main()
