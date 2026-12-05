#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the HIA projection from an installed release to native role capture."""

import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

from author_observation_preflight import REFERENCES as BUFFER_REFERENCES

HERE = Path(__file__).resolve().parent
REFERENCES = {'authoring/public_publication_v1/source_support.py': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8', 'native/extract_body_adapter.hepta': 'eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964', 'native/extract_body_adapter_composition.json': '15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b', 'src/mcp/hia_controller_release.rs': '4cdd185f8903e6a3cd7262c41fdf77d079b2fcdd88ece9fdb65bdb590bb15df0', 'authoring/public_process_v1/staged/public_process_controller_startup_v1.hepta': '7fbdb60ea33d58b86e303fd243103225612a77231fb9057f24d3f3a74cb5e245', 'authoring/public_process_v1/staged/public_process_controller_startup_v1_composition.json': '42a3d7af45631a9b5f66a1c5fd265ae6af264ffff9aa417a51f9a8fec7aeab73', 'authoring/public_process_v1/staged/public_process_observation_capture_v1.hepta': 'a1f232f3125a1459767396460b2742833e45b6c4736493c107a74669e0d204e3', 'authoring/public_process_v1/staged/public_process_observation_capture_v1_composition.json': 'cff23d1a8db8513741ed439618c577966b8ae54c83380b00633ed4ed5cf7c019', 'authoring/public_process_v1/controller_release_carrier.c': 'daf26971e0fbf4adc8b968700b7a27d78550b448de1f967be75081a43aceeb40'}
STARTUP = "authoring/public_process_v1/staged/public_process_controller_startup_v1_composition.json"
CAPTURE = "authoring/public_process_v1/staged/public_process_observation_capture_v1_composition.json"


def derive(runtime, hepta):
    originals = {name: (runtime/name).read_bytes() for name in REFERENCES}
    for name, raw in originals.items():
        if hashlib.sha256(raw).hexdigest() != REFERENCES[name]:
            raise ValueError("Installed release reference differs: " + name)
    support_name, source_name, composition_name = BUFFER_REFERENCES
    support_path = runtime / support_name
    support = ModuleType("controller_release_author_support")
    exec(compile(originals[support_name], str(support_path), "exec"), support.__dict__)
    base = json.loads(originals[composition_name])
    support.require(base["source"] == support.identity(originals[source_name]), "Buffer source differs")
    startup = json.loads(originals[STARTUP])
    capture = json.loads(originals[CAPTURE])
    for record, name in ((startup, STARTUP), (capture, CAPTURE)):
        source_path = name.replace("_composition.json", ".hepta")
        support.require(record["source"] == support.identity(originals[source_path]), "Owner source differs")
    names = startup["role_order"]
    roles = capture["role_order"]
    support.require(len(names) == len(set(names)) == 20 and len(roles) == 8, "Role table differs")
    indexes = [names.index(role) for role in roles]
    dispatch = ["def startup_role(role:u64) -> u64:"]
    for index, ordinal in enumerate(indexes):
        dispatch.extend((f"    if role=={index}:", f"        return {ordinal}"))
    dispatch.append("    return 0")
    roots = {name: base["aliases"][name] for name in ("load", "put")}
    constants = {name: support.WORD(value) for name,value in {
        "REQUEST":"HCRLQ001", "RESPONSE":"HCRLR001",
        "STARTUP_STATE":"HCSRS001", "CAPTURE_REQUEST":"PJSCQ001",
    }.items()}
    constants.update(INVALID=0xffffffff, SHORT=0xfffffffe, NO_FD=(1<<64)-1,
                     MAX_FD=(1<<31)-1, BYTE_ALIGN=(1<<64)-8)
    path = HERE / "controller_release.pseudo"
    authored = path.read_bytes()
    raw, aliases, proof = support.compile_new(support.tools(hepta), originals[source_name], roots,
        authored.decode() + "\n\n" + "\n".join(dispatch), constants, "runtime_public_process_controller_release_v1")
    support.require(all((runtime/name).read_bytes() == value for name,value in originals.items()),
                    "Installed release reference changed during generation")
    support.require(path.read_bytes() == authored, "Installed release policy changed during generation")
    proof.update(schema="hepta.runtime.public-process.controller-release-author.v1", aliases=aliases,
                 runtime_references=REFERENCES, capture_roles=roles, startup_ordinals=indexes,
                 author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(authored),
                 snapshot={"bytes":1648, "startup_windows":[[0,8],[88,40],[512,1600]],
                           "excludes_mutable_phase":True},
                 lease_source="acquire-loaded process-owned startup publication cell",
                 public_route_qualified=False)
    return raw, support.ENCODE(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args = parser.parse_args()
    raw, receipt = derive(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True)
    base = args.output / "public_process_controller_release_v1"
    base.with_suffix(".hepta").write_bytes(raw)
    base.with_name(base.name+"_composition.json").write_bytes(receipt)


if __name__ == "__main__":
    main()
