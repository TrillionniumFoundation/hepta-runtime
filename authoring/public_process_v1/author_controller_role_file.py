#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the HIA startup controller role read, identity, and sealing policy."""

import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

from author_observation_capture import SHA_PIN, SHA_SOURCE
from author_observation_preflight import REFERENCES as BUFFER_REFERENCES


HERE = Path(__file__).resolve().parent
CATALOG = "src/mcp/hia_tool_catalog.json"
REFERENCES = BUFFER_REFERENCES | {
    "src/mcp/hia_controller_release.rs":
        "4cdd185f8903e6a3cd7262c41fdf77d079b2fcdd88ece9fdb65bdb590bb15df0",
    "src/mcp/hia_helper_process.rs":
        "cb062f12a9f21abbcef52457db6a287023ee2e9cc9dff8f7d0a62bc07b84dba2",
    CATALOG:
        "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26",
    "authoring/public_process_v1/controller_role_file_bridge.S":
        "31c9eba206377d7b3a1a79450fb7997312606a28fe6f13a62bcf96c5fcfc2b6e",
}
ROLES = (
    "hia-controller.json", "HIA_AGENT_NATIVE_TOOL_CATALOG.json",
    "hia-agent-mcp-request", "hia-agent-mcp-reply", "hia-agent-mcp-terminal",
    "hia-agent-mcp-negotiation", "hia-agent-mcp-catalog", "hia-agent-mcp-uri",
    "hia-agent-mcp-input-schema", "hia-agent-mcp-response-schema", "hia-agent-mcp-proof-schema",
    "hia-worker-prepare", "hia-job-receipt", "hia-agent-job-terminal-receipt",
    "hia-job-supervisor", "hia-job-entry", "hia-job-submit", "hia-job-observation",
    "hia-job-cancel", "hia-job-launch",
)


def derive(runtime, hepta):
    pins = {runtime / name: pin for name, pin in REFERENCES.items()}
    pins[hepta / SHA_SOURCE] = SHA_PIN
    originals = {path: path.read_bytes() for path in pins}
    for path, raw in originals.items():
        if hashlib.sha256(raw).hexdigest() != pins[path]:
            raise ValueError("Controller role source differs: " + str(path))

    support_name, source_name, receipt_name = BUFFER_REFERENCES
    support_path = runtime / support_name
    support = ModuleType("controller_role_source_support")
    exec(compile(originals[support_path], str(support_path), "exec"), support.__dict__)
    source = originals[runtime / source_name]
    receipt = json.loads(originals[runtime / receipt_name])
    support.require(receipt["source"] == support.identity(source), "Controller role buffer source differs")
    aliases = {name: receipt["aliases"][name] for name in ("load", "get", "put", "request_grow")}
    constants = {name: support.WORD(value) for name, value in {
        "REQUEST": "HCRFQ001", "RESPONSE": "HCRFR001", "STATE": "HCRFS001",
        "EFFECT": "HCRFX001", "ACK": "HCRFA001",
    }.items()}
    constants.update(
        CATALOG_SIZE=len(originals[runtime / CATALOG]), ACTION=256, DATA=8192,
        INVALID=0xFFFFFFFF, SHORT=0xFFFFFFFE, CALL=0xFFFFFFF0,
        BYTE_ALIGN=(1 << 64) - 8, NO_FD=(1 << 64) - 1, MAX_FD=(1 << 31) - 1,
        INTERRUPTED=(1 << 64) - 4, ELF_PREFIX=0x010102464C457F,
        ELF_PREFIX_MASK=(1 << 56) - 1, ELF_X86_EXEC=0x003E0002,
        OPEN_FLAGS=0xA0800, MEMFD_FLAGS=3, EXEC_MODE=0o500, REQUIRED_SEALS=15,
    )
    pseudo = HERE / "controller_role_file.pseudo"
    authoring = pseudo.read_bytes()
    native, generated_aliases, proof = support.compile_new(
        support.tools(hepta), source, aliases, authoring.decode(), constants,
        "runtime_public_process_controller_role_file_v1",
    )
    support.require(all(path.read_bytes() == raw for path, raw in originals.items()),
                    "Controller role references changed during generation")
    support.require(pseudo.read_bytes() == authoring, "Controller role policy changed during generation")
    proof.update(
        schema="hepta.runtime.public-process.controller-role-file-author.v1",
        aliases=generated_aliases, runtime_references=REFERENCES, role_order=ROLES,
        sha256_child={SHA_SOURCE: SHA_PIN}, author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(authoring),
        effects=["open", "metadata", "geteuid", "read", "close-input", "hia-sha256", "memfd",
                 "write", "mode", "seal", "rewind", "close-image"],
        admits_release_manifest=False, public_route_qualified=False,
    )
    return native, support.ENCODE(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    native, proof = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True)
    prefix = args.output / "public_process_controller_role_file_v1"
    prefix.with_suffix(".hepta").write_bytes(native)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(proof)


if __name__ == "__main__":
    main()
