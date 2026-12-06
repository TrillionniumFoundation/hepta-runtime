#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the original direct legacy status transport and its fixed command."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys
from types import ModuleType

HERE=Path(__file__).resolve().parent
PREFIX="public_process_observation_legacy_status_operation_v1"
MATERIAL="public_process_observation_legacy_status_materialize_v1"
TAIL="public_process_observation_legacy_status_materialize_tail_v1"
P="authoring/public_process_v1/"
OLD_AUTHOR="ced1e56a119f2143230d18db14096fbc9e3c2fcbaac6a564ef0302d1e9555c91"
SPLIT=12672

def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def loaded(name,path,raw):
    module=ModuleType(name);module.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),module.__dict__)
    return module

def status_commands(old,originals):
    original=Path(old.__file__).read_bytes()
    text=original.decode();tree=ast.parse(text)
    found=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="original_commands"]
    assert len(found)==1
    before=ast.get_source_segment(text,found[0]);assert text.count(before)==1
    assert before.count("READ_CODE")==2
    after=before.replace("READ_CODE","STATUS_CODE").replace("pub async fn read_job(","async fn status_record(")
    assert after.replace("STATUS_CODE","READ_CODE").replace("async fn status_record(","pub async fn read_job(")==before
    namespace=dict(old.__dict__)
    exec(compile(after,old.__file__+"[whole-status-command-projection]","exec",dont_inherit=True),namespace)
    commands,proof=namespace["original_commands"](originals)
    assert len(commands[4])==47 and len(commands[5])==25342
    proof["complete_command_author_inverse"]=dict(original=pin(before.encode()),derived=pin(after.encode()),
        before=before,after=after,whole_original_restored=True)
    return commands,proof

def derive(runtime,hepta,rust_std,legacy_read_source):
    runtime,hepta,rust_std,legacy_read_source=(Path(p).resolve(strict=True) for p in
        (runtime,hepta,rust_std,legacy_read_source))
    old_path=legacy_read_source/"author_observation_legacy_read_owner.py"
    old_raw=old_path.read_bytes();assert pin(old_raw)["sha256"]==OLD_AUTHOR
    old=loaded("legacy_status_original_read_author",old_path,old_raw)
    old_snapshot=old.capture(old_path);assert old_snapshot[0]==old_raw
    author=old.capture(Path(__file__))
    projection_path=HERE/"observation_legacy_status_operation_projection.py"
    projection_raw=old.capture(projection_path)
    projection=loaded("legacy_status_operation_projection",projection_path,projection_raw[0])
    originals={name:old.capture(runtime/name) for name in old.REFERENCES}
    standard={name:old.capture(rust_std/name) for name in old.STANDARD}
    assert {n:pin(v[0])["sha256"] for n,v in originals.items()}==old.REFERENCES
    assert {n:pin(v[0])["sha256"] for n,v in standard.items()}==old.STANDARD
    predecessors={
        P+"staged/public_process_observation_params_v1.hepta":"0897d404a4085dde52020f72d333fd6c771aae3ac55c22559e486c9d18a31a77",
        P+"staged/public_process_observation_binding_v1.hepta":"210cce5d05f43b9b5b29264ab808b46ef16f902f21e4668e54c0cfcd9ec2c485"}
    prior={n:old.capture(runtime/n) for n in predecessors}
    assert {n:pin(v[0])["sha256"] for n,v in prior.items()}==predecessors
    before=old.capture(legacy_read_source/"observation_legacy_read_owner.pseudo")
    own_pseudo,inverse=projection.owner(before[0])
    pseudos={name:old.capture(HERE/(name+".pseudo")) for name in
        ("observation_legacy_status_operation","observation_legacy_status_materialize")}
    assert own_pseudo==pseudos["observation_legacy_status_operation"][0]
    path="authoring/public_publication_v1/source_support.py"
    support=loaded("legacy_status_operation_source_support",runtime/path,originals[path][0])
    for name,module in tuple(sys.modules.items()):
        if name=="hepta" or name.startswith("hepta.") or name=="tools" or name.startswith("tools."):
            filename=getattr(module,"__file__",None)
            assert not filename or Path(filename).resolve().is_relative_to(hepta)
    api=support.tools(hepta)
    primitive=originals["native/extract_body_adapter.hepta"][0]
    composition=json.loads(originals["native/extract_body_adapter_composition.json"][0]);assert composition["source"]==pin(primitive)
    renamed,changes=support.renamed(api,primitive,{"HEXACA01":"PJLSOA01"},"legacy_status_operation_continuation_adapter")
    merged,roots,imports=old.merge_primitives(api,support,renamed,composition,originals)
    commands,command_proof=status_commands(old,originals)
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,FAULT=0xfffffff9,CANCELLED=0xfffffff7,
        FIRST_ERROR=0xffff0000,CALL=0xfffffff0,GROW=0xffffffd0,WAIT=0xffffffdf,DELIVERY=0xffffffcd,
        MAX_U32=(1<<32)-1,MAXIMUM=(1<<64)-1,ACTION=256,
        DEADLINE_ERROR_SIZE=len(old.ERRORS[0]),SYSTEM_ERROR_SIZE=len(old.ERRORS[1]))
    constants.update({name:support.WORD(value) for name,value in {
        "REQUEST":"PJLSOQ01","RESPONSE":"PJOOR001","STATE":"PJLSOS01","ACK":"PJLSOA01",
        "PREFLIGHT":"PJOGR001","BINDING":"PJBOR001","PARAMS":"PJOPR001","RECORD":"PJRCR001","PROFILE":"PJBOP001",
        "CLOCK_REQUEST":"PJONC001","CLOCK_RESULT":"PJONCT01","WIRE_REQUEST":"PJLWQ001","WIRE_RESULT":"PJLWR001",
        "MATERIALIZE_REQUEST":"PJLSMQ01","COMMAND_REQUEST":"PJODCQ01","COMMAND_RESULT":"PJODCR01",
        "CAPTURE_REQUEST":"PJODSQ01","CAPTURE":"HRSCAP01","TRANSPORT_REQUEST":"HRTRQ001","TRANSPORT_RESULT":"HRTRR001",
        "VALUE_REQUEST":"HJSVS002","VALUE_RESULT":"HJSVR002","DIAGNOSTIC_REQUEST":"HSJERQ01","DIAGNOSTIC_RESULT":"HSJERR01"}.items()})
    owner_text=own_pseudo.decode()+"\n"+old.fixed_writer("error",dict(enumerate(old.ERRORS,1)))
    own,aliases,proof=support.compile_new(api,merged,roots,owner_text,constants,"runtime_"+PREFIX)
    material_constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,FIRST_ERROR=0xffff0000,MAXIMUM=(1<<64)-1,
        GROW=0xffffffd0,SYSTEM_SIZE=len(commands[4]),PYTHON_SIZE=len(commands[5]))
    material_constants.update({name:support.WORD(value) for name,value in {
        "REQUEST":"PJLSMI01","RESPONSE":"PJODCQ01","WIRE":"PJLWR001","GROW_MAGIC":"HGRWS002"}.items()})
    materials={};parts={4:(commands[4],b""),5:(commands[5][:SPLIT],commands[5][SPLIT:])}
    assert all(a+b==commands[r] for r,(a,b) in parts.items())
    for part,prefix in enumerate((MATERIAL,TAIL)):
        selected={r:values[part] for r,values in parts.items()}
        text=pseudos["observation_legacy_status_materialize"][0].decode()+"\n"+old.fixed_writer("command",selected)
        raw,ma,mp=support.compile_new(api,primitive,{n:composition["aliases"][n] for n in ("load","get","put")},
            text,dict(material_constants,PART=part),"runtime_"+prefix)
        materials[prefix]=(raw,ma,mp,pin(text.encode()),selected)
    compiler_sources={}
    for name,module in tuple(sys.modules.items()):
        if name=="hepta" or name.startswith("hepta.") or name=="tools" or name.startswith("tools."):
            filename=getattr(module,"__file__",None)
            if filename:
                path=Path(filename).resolve(strict=True);assert path.is_relative_to(hepta)
                compiler_sources[path]=old.capture(path)
    for n,v in originals.items():assert old.capture(runtime/n)==v
    for n,v in prior.items():assert old.capture(runtime/n)==v
    for n,v in standard.items():assert old.capture(rust_std/n)==v
    for n,v in pseudos.items():assert old.capture(HERE/(n+".pseudo"))==v
    for path,v in compiler_sources.items():assert old.capture(path)==v
    assert old.capture(old_path)==old_snapshot
    assert old.capture(legacy_read_source/"observation_legacy_read_owner.pseudo")==before
    assert old.capture(projection_path)==projection_raw and old.capture(Path(__file__))==author
    common=dict(author=pin(author[0]),original_read_author=pin(old_raw),projection=pin(projection_raw[0]),
        runtime_references={n:pin(v[0]) for n,v in originals.items()},
        predecessor_references={n:pin(v[0]) for n,v in prior.items()},
        rust_1_95_sources={n:pin(v[0]) for n,v in standard.items()},
        loaded_compiler_sources={str(p.relative_to(hepta)):pin(v[0]) for p,v in compiler_sources.items()},
        command_source_proof=command_proof,public_route_qualified=False,native_executed=False,rust_executed=False)
    proof.update(**common,schema="hepta.runtime.legacy-status-operation-author.v1",aliases=aliases,
        pseudo=pin(own_pseudo),owner_inverse=inverse,action_magic_changes=changes,additional_inverse_imports=imports,
        local_children=dict(enumerate(old.CHILDREN)),only_direct_status_routes=[4,5],absolute_deadline_u128=True,
        system_deadline_seconds=20,python_deadline_wait_plus_seconds=10,
        complete_outer_status_loop_claimed=False,private_wait_and_fact_fields=True)
    result={PREFIX+".hepta":own,PREFIX+".pseudo":own_pseudo,PREFIX+"_composition.json":support.ENCODE(proof)}
    for part,prefix in enumerate((MATERIAL,TAIL)):
        raw,aliases,mp,text_pin,selected=materials[prefix]
        mp.update(**common,schema="hepta.runtime.legacy-status-materialize-author.v1",aliases=aliases,
            pseudo=pin(pseudos["observation_legacy_status_materialize"][0]),fixed_command_source=text_pin,
            part=part,part_count=2,whole_fixed_commands={str(k):pin(v) for k,v in commands.items()},
            fixed_chunks={str(k):pin(v) for k,v in selected.items()},split=SPLIT,
            no_intermediate_delivery=True,actual_process_environment_required=True)
        result.update({prefix+".hepta":raw,prefix+".pseudo":pseudos["observation_legacy_status_materialize"][0],
                       prefix+"_composition.json":support.ENCODE(mp)})
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","rust-std","legacy-read-source","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args();result=derive(a.runtime,a.hepta,a.rust_std,a.legacy_read_source)
    a.output.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,raw in result.items():(a.output/name).write_bytes(raw)
    print(json.dumps({n:pin(v) for n,v in result.items()},sort_keys=True),flush=True)
if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
