#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose observation completion with installed configuration and audit owners."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
REFERENCES={
    "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta":"eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json":"15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/runtime/jobs.rs":"821a8be6322d641021955f6bf12511c53f7c3a9bd2941012a9e3dd36a5a43204",
    "native/public_service_pretty.hepta":"f648bb0990cde2c26635100b990e649b64e8270dc413aced8d2f36b5b8033a7b",
}
CHILDREN=("installed-state-root","original-realtime-clock","completion-value",
          "start-retained-audit","await-retained-audit","original-pretty-value")

def derive(runtime,hepta):
    originals={name:(runtime/name).read_bytes() for name in REFERENCES}
    for name,raw in originals.items():
        if hashlib.sha256(raw).hexdigest()!=REFERENCES[name]:raise ValueError("Original completion source differs: "+name)
    support_path=runtime/"authoring/public_publication_v1/source_support.py"
    support=ModuleType("observation_finish_support")
    exec(compile(originals[str(support_path.relative_to(runtime))],str(support_path),"exec"),support.__dict__)
    api=support.tools(hepta)
    original=originals["native/extract_body_adapter.hepta"]
    composition=json.loads(originals["native/extract_body_adapter_composition.json"])
    support.require(support.identity(original)==composition["source"],"Original continuation identity differs")
    renamed,magic_changes=support.renamed(api,original,{"HEXACA01":"PJOFSA01"},"observation_finish_adapter")
    roots={name:composition["aliases"][name] for name in (
        "load","get","put","child","region","region_capacity","reserve","request_grow",
        "pending_grow","admit_growth","delivery_again")}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,FAULT=0xfffffff9,
        FIRST_ERROR=0xffff0000,DELIVERY=0xffffffcd,MAXIMUM=(1<<64)-1,ACTION=256)
    constants.update({name:support.WORD(value) for name,value in {
        "REQUEST":"PJOFSQ01","STATE":"PJOFSS01","ACK":"PJOFSA01",
        "PREFLIGHT":"PJOGR001","PARAMS":"PJOPR001","RECORD":"PJRCR001",
        "CFG_REQUEST":"HRCFGQ01","MESSAGE":"HRCFGM01",
        "CLOCK_REQUEST":"PJOFSC01","CLOCK_RESULT":"PJOFST01",
        "COMPLETION_REQUEST":"PJOCP001","FROZEN":"HPOAQ001",
        "START_RESULT":"PJOFSB01","POLL_REQUEST":"PJOFSP01","POLL_RESULT":"PJOFSR01",
        "PRETTY_REQUEST":"SVCPJ001"}.items()})
    path=HERE/"observation_finish.pseudo";pseudo=path.read_bytes()
    raw,aliases,proof=support.compile_new(api,renamed,roots,pseudo.decode(),constants,
        "runtime_public_process_observation_finish_v1")
    support.require(all((runtime/name).read_bytes()==value for name,value in originals.items()),"Original completion source changed")
    support.require(path.read_bytes()==pseudo,"Completion continuation changed during generation")
    proof.update(schema="hepta.runtime.public-process.observation-finish-author.v1",aliases=aliases,
        references=REFERENCES,action_magic_changes=magic_changes,pseudo=support.identity(pseudo),
        author=support.identity(Path(__file__).read_bytes()),local_children=dict(enumerate(CHILDREN)),
        installed_config_queries=[6],canonical_value_not_reparsed=True,retained_audit_worker=True,
        synchronous_prepare_before_first_suspend=True,public_route_qualified=False)
    return raw,support.ENCODE(proof)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True,exist_ok=False)
    stem=a.output/"public_process_observation_finish_v1"
    stem.with_suffix(".hepta").write_bytes(raw)
    stem.with_name(stem.name+"_composition.json").write_bytes(proof)
if __name__=="__main__":main()
