#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the HIA private installed-release startup transaction."""

import argparse
import json
from pathlib import Path
import re
from types import ModuleType

from author_controller_role_file import CATALOG, REFERENCES as ROLE_REFERENCES, ROLES
from author_observation_preflight import REFERENCES as BUFFER_REFERENCES


HERE = Path(__file__).resolve().parent
RUST = "src/mcp/hia_controller_release.rs"
REFERENCES = ROLE_REFERENCES | {
    "authoring/public_process_v1/staged/public_process_controller_role_file_v1_composition.json":
        "b68312f6cc8debc8596946f4881b10dd265006c2fc05d3847fea28ab4275dde9",
    "authoring/public_process_v1/staged/public_process_controller_manifest_v1_composition.json":
        "3f44afb2bece97759464718c07a7a13da69b9a619999bd0c3ff9f13299488fe2",
    "authoring/public_process_v1/staged/public_process_controller_manifest_error_v1_composition.json":
        "d097b08164818bf2c0c2ec3a83fa63d1611b020a531fec50f878418870956a98",
    "authoring/public_process_v1/controller_startup_bridge.S":
        "fecf5bae7c1fdad9e41b36eee8d649ac47db9b560bcabc5ec19d2440febdd668",
}


def environment_order(raw):
    """Derive literal probe order from the original Rust installation owner."""
    text = raw.decode()
    body = lambda name: text.split("const " + name + ":", 1)[1].split("= [", 1)[1].split("];", 1)[0]
    filters = re.findall(r'\("([A-Z_]+)", "hia-[^"]+"\)', body("FILTERS"))
    workers = re.findall(r'"([A-Z_]+)"', body("WORKER_ROLES"))
    jobs = re.findall(r'\("([A-Z_]+)", "hia-[^"]+"', body("NATIVE_JOB_ROLES"))
    assert (len(filters), len(workers), len(jobs)) == (9, 12, 5)
    receipts = [re.search(r'const ' + name + r': &str = "([A-Z_]+)";', text)[1]
                for name in ("RECEIPT_ROLE", "WITNESS_ROLE", "TERMINAL_RECEIPT_ROLE")]
    roles = (*filters, *workers, *receipts, *jobs)
    return tuple(f"HIA_LOCAL_MCP_{role}_{kind}" for role in roles for kind in ("IMAGE", "SHA256")) + (
        "HIA_LOCAL_MCP_CATALOG_DATA",)


def packed_writer(name, values, first=0):
    # Every destination is padded for the last overlapping eight-byte store.
    dispatch = [f"def {name}(o:mutbuf,at:u64,code:u64) -> u64:"]
    writers = []
    for number, text in enumerate(values, first):
        suffix = f"{name}_{number}"
        dispatch.extend((f"    if code=={number}:", f"        return {suffix}(o,at)"))
        raw = text.encode()
        stores = [f"    put(o,at+{index},{int.from_bytes(raw[index:index+8], 'little')})"
                  for index in range(0, len(raw), 8)]
        writers.append("\n".join((f"def {suffix}(o:mutbuf,at:u64) -> u64:", *stores,
                                   f"    return at+{len(raw)}")))
    dispatch.append("    return at")
    return ["\n".join(dispatch), *writers]


def derive(runtime, hepta):
    support_name, source_name, composition_name = BUFFER_REFERENCES
    originals = {name: (runtime / name).read_bytes() for name in REFERENCES}
    support_path = runtime / support_name
    support = ModuleType("controller_startup_support")
    exec(compile(originals[support_name], str(support_path), "exec"), support.__dict__)
    for name, raw in originals.items():
        support.require(support.SHA(raw) == REFERENCES[name], "Startup reference differs: " + name)
    adapter = json.loads(originals[composition_name])
    support.require(adapter["source"] == support.identity(originals[source_name]), "Buffer source differs")
    aliases = {name: adapter["aliases"][name] for name in ("load", "get", "put", "request_grow")}
    env_fields = environment_order(originals[RUST])
    constants = {name: support.WORD(value) for name, value in {
        "REQUEST": "HCSRQ001", "REPLY": "HCSRR001", "STATE": "HCSRS001",
        "EFFECT": "HCSRX001", "ACK": "HCSRA001", "TYPED_REQUEST": "HRCFGJ01",
        "ARENA_MAGIC": "HRCFGA01", "PLAN_REQUEST": "HCMAQ001", "PLAN_REPLY": "HCMAR001",
        "ROLE_REQUEST": "HCRFQ001", "ROLE_REPLY": "HCRFR001",
        "DIAGNOSTIC_REQUEST": "HCMDEQ01", "DIAGNOSTIC_REPLY": "HCMDEP01",
    }.items()}
    mib = 1 << 20
    constants.update(
        INVALID=0xFFFFFFFF, SHORT=0xFFFFFFFE, CALL=0xFFFFFFF0, MAX_WORK=0x7FFFFFFF,
        ACTION=256, STAGED=512, INPUT=4096, CATALOG=mib//2, RESULT=mib,
        RESULT_CAP=4*mib+40, CANON_CAP=16384, ARENA=6*mib+8, ARENA_CAP=mib-8,
        DIAGNOSTIC_CAP=131072,
        PLAN=7*mib, HEX=8*mib, HEX_STRIDE=2*mib+8, JSON=15*mib, PATH_AREA=22*mib,
        NO_FD=(1 << 64)-1, MAX_FD=(1 << 31)-1, BYTE_ALIGN=(1 << 64)-8,
        CATALOG_SIZE=len(originals[CATALOG]), ENV_COUNT=len(env_fields),
    )
    pseudo = HERE / "controller_startup.pseudo"
    authored = pseudo.read_bytes()
    literal_writers = (
        *packed_writer("environment_name", env_fields),
        *packed_writer("role_name", ROLES[1:], 1),
        *packed_writer("terminal_prefix", ('"encoder":{"hex":"', '"supervisor":{"hex":"', '"writer":{"hex":"')),
        *packed_writer("terminal_suffix", ('","sha256":"',)),
    )
    raw, generated, receipt = support.compile_new(
        support.tools(hepta), originals[source_name], aliases,
        authored.decode() + "\n\n" + "\n\n".join(literal_writers), constants,
        "runtime_public_process_controller_startup_v1",
    )
    support.require(all((runtime/name).read_bytes() == value for name,value in originals.items()),
                    "Startup reference changed during generation")
    support.require(pseudo.read_bytes() == authored, "Startup policy changed during generation")
    receipt.update(
        schema="hepta.runtime.public-process.controller-startup-author.v1", aliases=generated,
        runtime_references=REFERENCES, role_order=ROLES, environment_order=env_fields,
        author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(authored),
        effects=["env-presence", "canonical-path", "hia-role-file", "hia-typed-manifest",
                 "hia-ordered-plan", "close-staged-role", "publish-single-release",
                 "hia-typed-manifest-diagnostic"],
        private_startup=True, public_route_qualified=False,
    )
    return raw, support.ENCODE(receipt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    source, receipt = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True)
    prefix = args.output / "public_process_controller_startup_v1"
    prefix.with_suffix(".hepta").write_bytes(source)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(receipt)


if __name__ == "__main__":
    main()
