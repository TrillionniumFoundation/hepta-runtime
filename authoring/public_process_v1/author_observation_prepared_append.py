#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive an append owner whose directory preparation occurred before its lock."""
import argparse
import ast
import json
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
SOURCE="authoring/public_process_v1/staged/public_process_observation_append_v1.hepta"
COMPOSITION=SOURCE.replace(".hepta","_composition.json")
POLICY="authoring/public_process_v1/observation_append.pseudo"
BASE_COMPOSITION="native/jobs_audit_inode_append_composition.json"
SUPPORT="authoring/public_publication_v1/source_support.py"
def items(text):
    return {node.name:ast.get_source_segment(text,node) for node in ast.parse(text).body}
def derive(runtime,hepta):
    captured={name:(runtime/name).read_bytes() for name in (SOURCE,COMPOSITION,POLICY,BASE_COMPOSITION,SUPPORT)}
    support=ModuleType("observation_prepared_append_support")
    exec(compile(captured[SUPPORT],str(runtime/SUPPORT),"exec"),support.__dict__)
    support.require(support.SHA(captured[SUPPORT])=="2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
                    "Prepared append support differs")
    support.require(support.SHA(captured[SOURCE])=="724fd7868c4087105e608bb7714c3a1a1fd40a9018131f64f231b394543263b0"
        and support.SHA(captured[POLICY])=="3167e0affa8434573afe0a88682b71156de85094572c73dfaea1193cdbdb703d",
        "Original append owner or policy differs")
    base=json.loads(captured[COMPOSITION]);native=json.loads(captured[BASE_COMPOSITION])
    support.require(base["source"]==support.identity(captured[SOURCE]),"Original append composition differs")
    api=support.tools(hepta);document=api[3](captured[SOURCE]).as_dict()
    old_module=document["module"]
    # STAT occupies [384,640); all other fixed regions start at 1024 or later.
    # Neither selected word is addressed by the retained owner.
    support.require(not any(op.get("op")=="const" and op.get("attrs",{}).get("value") in (640,648)
        for f in document["functions"] for b in f["blocks"] for op in b["ops"]),
        "Prepared-result words overlap a retained fixed reference")
    renamed,magic_changes=support.renamed(api,captured[SOURCE],{"HPOAQ001":"HPOAQ002"},
        "runtime_public_process_observation_prepared_append_v1_body")
    constants={**native["constants"],"ACTION":256,"STAT":384,"STAMP":1024,
        "TEMP_STAMP":1440,"TOKEN":1536,"FROZEN_REQUEST":support.WORD("HPOAQ002")}
    pseudo=(HERE/"observation_prepared_append.pseudo").read_bytes()
    new=items(pseudo.decode());old=items(captured[POLICY].decode())
    changed=("request_admitted","open_prepared")
    derived,names,delta=support.compile_delta(api,renamed,base["aliases"],
        "\n\n".join(new[name] for name in changed),constants,
        "runtime_public_process_observation_prepared_append_v1_body")
    inverse,_,_=support.compile_delta(api,derived,names,
        "\n\n".join(old[name] for name in changed),constants,
        "runtime_public_process_observation_prepared_append_v1_body")
    support.require(inverse==renamed,"Prepared append delta inverse differs")
    recovered,_=support.renamed(api,inverse,{"HPOAQ002":"HPOAQ001"},old_module)
    support.require(recovered==captured[SOURCE],"Complete original append inverse differs")
    roots={"body":names["append_entry"],"admitted":names["request_admitted"],
        "read64":names["read64"],"put":names["put"]}
    raw,aliases,proof=support.compile_new(api,derived,roots,new["entry"],constants,
        "runtime_public_process_observation_prepared_append_v1")
    support.require(all((runtime/name).read_bytes()==value for name,value in captured.items()),
                    "Prepared append authority changed")
    proof.update(schema="hepta.runtime.public-process.observation-prepared-append-author.v1",
        aliases=aliases,author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo),original_references={name:support.identity(raw) for name,raw in captured.items()},
        inner_delta=delta,complete_original_inverse_exact=True,private_magic_changes=magic_changes,
        prepared_result_workspace=[640,648],retained_pump=base["retained_intent_pump"],
        original_operation_admissions_preserved=True,public_route_qualified=False)
    return raw,support.ENCODE(proof)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True)
    prefix=a.output/"public_process_observation_prepared_append_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name+"_composition.json").write_bytes(proof)
if __name__=="__main__":main()

