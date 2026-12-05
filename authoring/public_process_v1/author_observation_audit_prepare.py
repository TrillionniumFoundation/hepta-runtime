#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author frozen directory preparation before the shared audit append lease."""
import argparse
import json
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
SOURCE="authoring/public_process_v1/staged/public_process_observation_append_v1.hepta"
COMPOSITION=SOURCE.replace(".hepta","_composition.json")
SUPPORT="authoring/public_publication_v1/source_support.py"
def derive(runtime,hepta):
    captured={name:(runtime/name).read_bytes() for name in (SOURCE,COMPOSITION,SUPPORT)}
    support=ModuleType("observation_audit_prepare_support")
    exec(compile(captured[SUPPORT],str(runtime/SUPPORT),"exec"),support.__dict__)
    support.require(support.SHA(captured[SUPPORT])=="2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
                    "Preparation source support differs")
    support.require(support.SHA(captured[SOURCE])=="724fd7868c4087105e608bb7714c3a1a1fd40a9018131f64f231b394543263b0",
                    "Original observation append differs")
    base=json.loads(captured[COMPOSITION])
    support.require(base["source"]==support.identity(captured[SOURCE]),"Append composition differs")
    roots={name:base["aliases"][name] for name in ("put","utf8")}
    roots["load"]=base["aliases"]["read64"]
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,FIRST_ERROR=0xffff0000)
    constants.update({name:support.WORD(value) for name,value in {
        "REQUEST":"PJOAPQ01","RESPONSE":"PJOAPR01","FROZEN":"HPOAQ001",
        "PREPARED":"HPOAQ002","MKDIR_REQUEST":"PJAUMQ01","MKDIR_RESPONSE":"PJAUMR01"}.items()})
    pseudo=(HERE/"observation_audit_prepare.pseudo").read_bytes()
    raw,aliases,proof=support.compile_new(support.tools(hepta),captured[SOURCE],roots,
        pseudo.decode(),constants,"runtime_public_process_observation_audit_prepare_v1")
    support.require(all((runtime/name).read_bytes()==value for name,value in captured.items()),
                    "Preparation source changed")
    proof.update(schema="hepta.runtime.public-process.observation-audit-prepare-author.v1",
        aliases=aliases,author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo),original_references={name:support.identity(raw) for name,raw in captured.items()},
        phase_order=["create_dir_all outside shared append lease","append with frozen preparation Result"],
        public_route_qualified=False)
    return raw,support.ENCODE(proof)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True)
    prefix=a.output/"public_process_observation_audit_prepare_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name+"_composition.json").write_bytes(proof)
if __name__=="__main__":main()

