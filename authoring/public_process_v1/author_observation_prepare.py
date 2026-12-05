#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the native observation preparation continuation with installed custody."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType
from author_observation_preflight import REFERENCES as BUFFER_REFERENCES
HERE=Path(__file__).resolve().parent
REFERENCES={'authoring/public_publication_v1/source_support.py': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8', 'native/extract_body_adapter.hepta': 'eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964', 'native/extract_body_adapter_composition.json': '15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b', 'src/mcp/runtime/native_jobs.rs': '7694bc766af2bdc6f6827ea497e566eafa0c397a8638a4588f0fbd72c1794e56', 'authoring/public_process_v1/staged/public_process_observation_admission_v1.hepta': '39deadb4684d51251d84169feaa2ac7465faecb4c45bfea6ed064df65fd52f71', 'authoring/public_process_v1/staged/public_process_observation_admission_v1_composition.json': '8e3f09401974ada357cd29f338b4c507b3584b9c608aa6398de8d2d42a660751', 'authoring/public_process_v1/staged/public_process_controller_release_v1.hepta': 'b3c8585bc5ad984c942f8545ee03623ebe3c2c2b890cb74105e8a77418f18f1c', 'authoring/public_process_v1/staged/public_process_controller_release_v1_composition.json': '04e83a28f4e5f3b46cfbeb3078dff018819033a4a01fe70dcc374d75ddd97a18', 'authoring/public_process_v1/staged/public_process_observation_native_wire_v1.hepta': '2a1024fdf4ba3f1f6ae304ea321c4ce41dd1ad1c8484d2d09a087d3c1a6e7415', 'authoring/public_process_v1/staged/public_process_observation_native_wire_v1_composition.json': '9d791a7e72663868ab67be664dfe2f1a62ba08e89b00de84118f864b3739e790', 'authoring/public_process_v1/observation_prepare_carrier.c': '328df8c51d91c0c8a25f00f633391dafdb14d855694e99c7098025c46546ad32'}

def derive(runtime,hepta):
    original={name:(runtime/name).read_bytes() for name in REFERENCES}
    for name,raw in original.items():
        if hashlib.sha256(raw).hexdigest()!=REFERENCES[name]:
            raise ValueError("Observation preparation input differs: "+name)
    support_name,source_name,receipt_name=BUFFER_REFERENCES
    support=ModuleType("observation_prepare_author_support")
    exec(compile(original[support_name],str(runtime/support_name),"exec"),support.__dict__)
    base=json.loads(original[receipt_name])
    support.require(base["source"]==support.identity(original[source_name]),"Buffer source differs")
    roots={name:base["aliases"][name] for name in ("load","get","put","request_grow")}
    constants={name:support.WORD(value) for name,value in {
        "REQUEST":"PJNPQ001","RESPONSE":"PJNPR001","STATE":"PJNPS001",
        "EFFECT":"PJNPX001","ACK":"PJNPA001","ADMISSION_REQUEST":"PJNAQ001",
        "ADMISSION_RESPONSE":"PJNAR001","RELEASE_REQUEST":"PJNCQ001",
        "RELEASE_RESPONSE":"PJNRR001","WIRE_REQUEST":"PJNEQ001",
        "WIRE_RESPONSE":"PJNER001","ENVELOPE":"HIAJEX01",
    }.items()}
    constants.update(INVALID=0xffffffff,SHORT=0xfffffffe,CALL=0xfffffff0,
        FIRST_ERROR=0xffff0000,INPUT=4096,RESULT_CAP=32768,MAX_WORK=0x7fffffff,
        BYTE_ALIGN=(1<<64)-8,ACTION=256)
    p=HERE/"observation_prepare.pseudo"
    authored=p.read_bytes()
    raw,aliases,proof=support.compile_new(support.tools(hepta),original[source_name],roots,
        authored.decode(),constants,"runtime_public_process_observation_prepare_v1")
    support.require(all((runtime/name).read_bytes()==raw for name,raw in original.items()),"Input changed")
    support.require(p.read_bytes()==authored,"Preparation authoring changed")
    proof.update(schema="hepta.runtime.public-process.observation-prepare-author.v1",
        aliases=aliases,runtime_references=REFERENCES,author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(authored),children=["admission","installed-release-capture","native-wire"],
        borrowed_native_image=True,deadline_owner="unchanged enclosing absolute transport deadline",
        public_route_qualified=False)
    return raw,support.ENCODE(proof)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    raw,receipt=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True)
    base=a.output/"public_process_observation_prepare_v1"
    base.with_suffix(".hepta").write_bytes(raw)
    base.with_name(base.name+"_composition.json").write_bytes(receipt)
if __name__=="__main__":
    main()
