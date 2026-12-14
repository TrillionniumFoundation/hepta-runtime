#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose the public observation request's HIA continuation."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
REFERENCES={
    "authoring/public_process_v1/observation_finish.pseudo":"f9341f17dc64f210d8369bc267ca9e5c2a789d7a0a0a39947517e8d4327589a8",
    "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta":"eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json":"15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/runtime/jobs.rs":"821a8be6322d641021955f6bf12511c53f7c3a9bd2941012a9e3dd36a5a43204",
    "authoring/public_process_v1/observation_preflight.pseudo":"252aeb2e434a46129e669f75c3e33ffce09c32104cd3abf818247c0db5041100",
}
CHILDREN=("installed-observation-capabilities","original-observation-preflight",
          "original-observation-execution","retained-observation-completion")

def derive(runtime,hepta):
    originals={name:(runtime/name).read_bytes() for name in REFERENCES}
    for name,raw in originals.items():
        if hashlib.sha256(raw).hexdigest()!=REFERENCES[name]:
            raise ValueError("Original public observation source differs: "+name)
    support_path=runtime/"authoring/public_publication_v1/source_support.py"
    support=ModuleType("observation_body_author_support")
    exec(compile(originals[str(support_path.relative_to(runtime))],str(support_path),"exec"),support.__dict__)
    api=support.tools(hepta)
    original=originals["native/extract_body_adapter.hepta"]
    composition=json.loads(originals["native/extract_body_adapter_composition.json"])
    support.require(support.identity(original)==composition["source"],"Original continuation identity differs")
    renamed,magic_changes=support.renamed(api,original,{"HEXACA01":"PJOWBA01"},"observation_body_adapter")
    roots={name:composition["aliases"][name] for name in (
        "load","get","put","child","region","region_capacity","reserve","request_grow",
        "pending_grow","admit_growth","delivery_again")}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,FIRST_ERROR=0xffff0000,
        CALL=0xfffffff0,GROW=0xffffffd0,WAIT=0xffffffdf,DELIVERY=0xffffffcd,
        MAX_U32=(1<<32)-1,MAXIMUM=(1<<64)-1,ACTION=256)
    constants.update({name:support.WORD(value) for name,value in {
        "REQUEST":"PJOWQ001","RESPONSE":"PJOWR001","STATE":"PJOWBS01","ACK":"PJOWBA01",
        "CAPABILITIES_REQUEST":"PJOPCQ01","CAPABILITIES":"PJOPC001",
        "PREFLIGHT_REQUEST":"PJOGQ001","PREFLIGHT_RESULT":"PJOGR001",
        "EXECUTION_REQUEST":"PJOOQ001","EXECUTION_RESULT":"PJOOR001",
        "FINISH_REQUEST":"PJOFSQ01","MESSAGE":"HRCFGM01"}.items()})
    path=HERE/"observation_body.pseudo";pseudo=path.read_bytes()
    raw,aliases,proof=support.compile_new(api,renamed,roots,pseudo.decode(),constants,
        "runtime_public_process_observation_body_v1")
    support.require(all((runtime/name).read_bytes()==value for name,value in originals.items()),
        "Original public observation source changed")
    support.require(path.read_bytes()==pseudo,"Public observation continuation changed during generation")
    proof.update(schema="hepta.runtime.public-process.observation-body-author.v1",aliases=aliases,
        references=REFERENCES,action_magic_changes=magic_changes,pseudo=support.identity(pseudo),
        author=support.identity(Path(__file__).read_bytes()),local_children=dict(enumerate(CHILDREN)),
        pool_intent_from_installed_capability_only=True,completed_child_delivery_never_reexecutes=True,
        observation_error_skips_completion=True,canonical_value_not_reparsed=True,
        uses_original_retained_completion=True,constructs_or_resets_transport_deadline=False,
        global_routes_registered=False,public_route_qualified=False)
    return raw,support.ENCODE(proof)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();raw,proof=derive(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True,exist_ok=False)
    stem=args.output/"public_process_observation_body_v1"
    stem.with_suffix(".hepta").write_bytes(raw)
    stem.with_name(stem.name+"_composition.json").write_bytes(proof)
if __name__=="__main__":main()
