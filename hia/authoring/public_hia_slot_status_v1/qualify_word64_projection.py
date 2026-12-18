#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Native differential qualification of explicit generic word64 source lowering.

Original v9 and projected v8 fixtures are independently compiled by the same
admitted development HIA compiler. This does not execute the complete service
SDK or input schema, or qualify a native v9 workspace frontend.
"""
from __future__ import annotations
import argparse
from copy import deepcopy
import ctypes
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import random
import resource
import signal
import struct
import sys
import time
import types

FIXTURE_PIN={"bytes":11418,"sha256":"82d39b01c60992e1db32eca2361f374001a560a23d3eb6a0162f834b2a5aa4b3"}


def require(ok,message):
    if not ok:
        raise AssertionError(message)


def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}


def loaded(name,path,raw):
    value=types.ModuleType(name);value.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),value.__dict__)
    return value


def load_file_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result)
    return result


class Shared:
    def __init__(self,raw):
        self.size=len(raw)
        self.mapping=mmap.mmap(-1,max(1,len(raw)+32),flags=mmap.MAP_SHARED|mmap.MAP_ANONYMOUS,
                               prot=mmap.PROT_READ|mmap.PROT_WRITE)
        self.mapping[:]=b"\xd7"*len(self.mapping)
        self.mapping[16:16+len(raw)]=raw
        self.address=ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))+16

    def snapshot(self):
        return bytes(self.mapping)

    def close(self):
        self.mapping.close()


def invoke(image,source,target,result):
    return image.entry(source.address,source.size,target.address,target.size,result.address,result.size)


def actual_trap(action):
    pid=os.fork()
    if pid==0:
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        libc=ctypes.CDLL(None)
        libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
        libc.prctl.restype=ctypes.c_int
        if libc.prctl(4,0,0,0,0)!=0:
            os._exit(98)
        signal.alarm(5)
        try:
            action()
        except BaseException:
            os._exit(99)
        os._exit(0)
    got,status=os.waitpid(pid,0)
    require(got==pid and os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGILL,
            ("expected the native bounds trap",status))
    return status


def readonly_fixture(original):
    value=deepcopy(original);value["module"]="word_projection_readonly"
    fn=value["functions"][0]
    # The six-C entry remains (readbuf, mutbuf, mutbuf). Its first loan holds
    # the readonly target; the second carries controls and is not modified.
    for b in fn["blocks"]:
        names={p["name"] for p in b["params"]}
        if not any(name.endswith("source") for name in names):
            for p in b["params"]:
                if p["name"].endswith("target"):
                    require(p["type"]=="mutbuf","readonly branch target type differs")
                    p["type"]="readbuf"
    entry=next(b for b in fn["blocks"] if b["id"]=="entry")
    length=next(op for op in entry["ops"] if op["op"]=="buffer.len")
    require(length["args"]==["source"],"fixture control-length anchor differs")
    length["args"]=["target"]
    decode=next(b for b in fn["blocks"] if b["id"]=="decode")
    changed=0
    for op in decode["ops"]:
        if op["op"]=="buffer.load" or (op["op"]=="call" and op["attrs"].get("function")=="get"):
            require(op["args"][0]=="dsource","fixture control read anchor differs")
            op["args"][0]="dtarget";changed+=1
    require(changed==3 and decode["term"]["args"][0]=="dtarget","fixture decode anchors differ")
    decode["term"]["args"][0]="dsource"
    get=next(f for f in value["functions"] if f["name"]=="get")
    for p in [*get["params"],*[p for b in get["blocks"] for p in b["params"]]]:
        if p["name"]=="input":
            require(p["type"]=="readbuf","fixture get loan differs")
            p["type"]="mutbuf"
    number=0
    for b in fn["blocks"]:
        for op in b["ops"]:
            if op["op"].startswith("buffer.store.u64."):
                op["op"]=op["op"].replace("store","load")
                op["args"]=op["args"][:2]
                op["out"]=[{"name":"readonly_discard"+str(number),"type":"u64"}]
                number+=1
    require(number==2,"readonly fixture lost its two controls")
    return value

def overlap_fixture(author,original,store_order,load_order):
    p,i,c=author.param,author.instruction,author.const
    args=[p("source","readbuf"),p("target","mutbuf"),p("result","mutbuf")]
    ops=[
        c("write_at","usize",1),c("value_at","usize",9),c("read_at","usize",17),
        i("call",["source","write_at"],[("write_word","u64")],function="get"),
        i("int.cast",["write_word"],[("write_offset","usize")],mode="wrap"),
        i("call",["source","value_at"],[("value","u64")],function="get"),
        i("call",["source","read_at"],[("read_word","u64")],function="get"),
        i("int.cast",["read_word"],[("read_offset","usize")],mode="wrap"),
        i("buffer.store.u64."+store_order,["target","write_offset","value"]),
        i("buffer.load.u64."+load_order,["target","read_offset"],[("loaded","u64")]),
        i("call",["result","loaded"],function="put"),c("answer","u32",8)]
    fn={"name":"f0","params":args,"returns":["u32"],"effects":["read","write","trap"],"entry":"entry",
        "blocks":[author.block("entry",args,ops,author.returns("answer"))]}
    value=deepcopy(original)
    value["module"]="word_projection_overlap_"+store_order+"_"+load_order
    value["functions"]=[fn,*deepcopy(original["functions"][1:])]
    return value


class Observer:
    def __init__(self,images):
        self.images,self.rows=images,[]

    def case(self,fixture,label,header,initial_target,expected_target,expected_result,trapped):
        paired=[]
        for variant in ("original","projected"):
            if fixture=="readonly":
                require(expected_target==initial_target,"readonly oracle changed the target")
                source,target,result=Shared(initial_target),Shared(header),Shared(b"\xa5"*8)
            else:
                source,target,result=Shared(header),Shared(initial_target),Shared(b"\xa5"*8)
            before=source.snapshot(),target.snapshot(),result.snapshot()
            try:
                image=self.images[(fixture,variant)]
                if trapped:
                    status=actual_trap(lambda:invoke(image,source,target,result))
                    observed={"status":"SIGILL","wait_status":status}
                else:
                    code=invoke(image,source,target,result)
                    require(code==8,(label,variant,"return word",code))
                    observed={"status":"returned","return_word":code}
                expected_full_target=before[1] if fixture=="readonly" else before[1][:16]+expected_target+before[1][-16:]
                expected_full_result=before[2][:16]+expected_result+before[2][-16:]
                after=source.snapshot(),target.snapshot(),result.snapshot()
                require(after==(before[0],expected_full_target,expected_full_result),
                        (fixture,label,variant,"complete caller buffer differs",
                         [pin(x) for x in after],[pin(x) for x in (before[0],expected_full_target,expected_full_result)]))
                observed.update(case=label,fixture=fixture,variant=variant,input=pin(header),
                                source=pin(after[0]),target=pin(after[1]),result=pin(after[2]),
                                source_unchanged=True,all_caller_bytes_observed=True,
                                target_extent=len(initial_target))
                self.rows.append(observed)
                paired.append((observed["status"],after))
            finally:
                source.close();target.close();result.close()
        require(paired[0]==paired[1],(fixture,label,"native variants diverged"))

    def ordinary(self,fixture,readonly=False):
        rng=random.Random(0x48494139)
        for n in (8,9,15,16,31,64,4095,4096,4097):
            offsets=set(range(min(24,n-7)))|{n-8}
            for offset in sorted(offsets):
                for tag in range(4):
                    initial=bytes(rng.randrange(256) for _ in range(n))
                    value=rng.getrandbits(64)
                    order="little" if tag%2==0 else "big"
                    expected_target=bytearray(initial);expected_result=b"\xa5"*8
                    if tag<2:
                        expected_result=int.from_bytes(initial[offset:offset+8],order).to_bytes(8,"little")
                    elif not readonly:
                        expected_target[offset:offset+8]=value.to_bytes(8,order)
                    header=bytes([tag])+struct.pack("<QQ",offset,value)
                    self.case(fixture,f"valid-{n}-{offset}-{tag}",header,initial,
                              bytes(expected_target),expected_result,False)
        invalid=[(n,0) for n in range(8)]+[(8,1),(9,2),(31,24),(31,31),(31,32),
                   (31,1<<32),(31,(1<<32)+1),(31,1<<63),(31,(1<<64)-1)]
        for n,offset in invalid:
            for tag in range(4):
                header=bytes([tag])+struct.pack("<QQ",offset,0xFEDCBA9876543210)
                self.case(fixture,f"bounds-{n}-{offset}-{tag}",header,b"\xa5"*n,b"\xa5"*n,b"\xa5"*8,True)

    def overlap(self,fixture,write_order,read_order):
        rng=random.Random(0x48494140)
        orders={"le":"little","be":"big"}
        pairs=[(a,b) for a in (0,1,7,8,16,24) for b in (0,1,7,8,16,24)]
        pairs.extend([(25,0),(0,25),(31,31),(1<<32,0),(0,1<<32),((1<<64)-1,0)])
        for index,(write_at,read_at) in enumerate(pairs):
            initial=bytes(rng.randrange(256) for _ in range(32));value=rng.getrandbits(64)
            target=bytearray(initial);result=b"\xa5"*8
            write_ok=write_at<=32 and 8<=32-write_at
            read_ok=read_at<=32 and 8<=32-read_at
            if write_ok:
                target[write_at:write_at+8]=value.to_bytes(8,orders[write_order])
                if read_ok:
                    result=int.from_bytes(target[read_at:read_at+8],orders[read_order]).to_bytes(8,"little")
            header=b"\0"+struct.pack("<QQQ",write_at,value,read_at)
            self.case(fixture,"overlap-"+str(index),header,initial,bytes(target),result,
                      not(write_ok and read_ok))

    def guarded_page(self,fixture):
        page=mmap.PAGESIZE
        libc=ctypes.CDLL(None)
        libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
        libc.mprotect.restype=ctypes.c_int
        for variant in ("original","projected"):
            area=mmap.mmap(-1,2*page,flags=mmap.MAP_SHARED|mmap.MAP_ANONYMOUS,
                           prot=mmap.PROT_READ|mmap.PROT_WRITE)
            address=ctypes.addressof(ctypes.c_char.from_buffer(area))
            require(libc.mprotect(address+page,page,0)==0,"guard page setup failed")
            try:
                target=types.SimpleNamespace(address=address,size=page)
                for tag in range(4):
                    for offset in (page-8,page-7):
                        area[:page]=b"\xa5"*page
                        source=Shared(bytes([tag])+struct.pack("<QQ",offset,0xFEDCBA9876543210))
                        result=Shared(b"\xa5"*8)
                        source_before=source.snapshot();result_before=result.snapshot()
                        try:
                            action=lambda:invoke(self.images[(fixture,variant)],source,target,result)
                            if offset==page-7:
                                status=actual_trap(action)
                                require(area[:page]==b"\xa5"*page and result.snapshot()==result_before
                                        and source.snapshot()==source_before,"guard failure changed caller bytes")
                                outcome={"status":"SIGILL","wait_status":status}
                            else:
                                require(action()==8,"guarded valid word failed")
                                expected=bytearray(b"\xa5"*page);expected_result=b"\xa5"*8
                                if tag>=2:
                                    expected[offset:offset+8]=(0xFEDCBA9876543210).to_bytes(8,"little" if tag==2 else "big")
                                require(area[:page]==expected and result.snapshot()==result_before
                                        and source.snapshot()==source_before,"guarded word bytes differ")
                                outcome={"status":"returned","return_word":8}
                            self.rows.append({"case":f"guard-{tag}-{offset}","fixture":fixture,"variant":variant,
                                "target_extent":page,"source":pin(source.snapshot()),"target":pin(area[:page]),
                                "result":pin(result.snapshot()),"all_caller_bytes_observed":True,**outcome})
                        finally:
                            source.close();result.close()
            finally:
                require(libc.mprotect(address+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0,"guard restore failed")
                area.close()

    def high_offset(self,fixture):
        high=(1<<32)+1
        for variant in ("original","projected"):
            area=mmap.mmap(-1,high+32,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS|
                           getattr(mmap,"MAP_NORESERVE",0),prot=mmap.PROT_READ|mmap.PROT_WRITE)
            address=ctypes.addressof(ctypes.c_char.from_buffer(area))
            try:
                target=types.SimpleNamespace(address=address,size=high+8)
                for tag in range(4):
                    value=0xFEDCBA9876543210
                    area[:64]=b"\xd7"*64;area[high-16:high+24]=b"\xd7"*40
                    area[high:high+8]=value.to_bytes(8,"little")
                    source=Shared(bytes([tag])+struct.pack("<QQ",high,value));result=Shared(b"\xa5"*8)
                    try:
                        before_source=source.snapshot()
                        require(invoke(self.images[(fixture,variant)],source,target,result)==8,"high offset was truncated")
                        expected=value.to_bytes(8,"little" if tag in (0,2) else "big")
                        if tag<2:
                            require(area[high:high+8]==value.to_bytes(8,"little"),"high load wrote target")
                            require(result.snapshot()==b"\xd7"*16+expected+b"\xd7"*16,"high load differs")
                        else:
                            require(area[high:high+8]==expected and
                                    result.snapshot()==b"\xd7"*16+b"\xa5"*8+b"\xd7"*16,"high store differs")
                        require(area[:64]==b"\xd7"*64 and area[high-16:high]==b"\xd7"*16
                                and area[high+8:high+24]==b"\xd7"*16
                                and source.snapshot()==before_source,"high-offset guard differs")
                        self.rows.append({"case":"high-offset-"+str(tag),"fixture":fixture,"variant":variant,
                            "status":"returned","return_word":8,"target_extent":high+8,"offset":high,
                            "source":pin(source.snapshot()),"result":pin(result.snapshot()),
                            "low_64_bytes":area[:64].hex(),"high_guarded_40_bytes":area[high-16:high+24].hex(),
                            "all_caller_bytes_observed":False,
                            "scope":"sparse full-width ABI witness; only low and high guarded ranges observed"})
                    finally:
                        source.close();result.close()
            finally:
                area.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","bootstrap","consumer_projections","workspace_selection","output"):
        parser.add_argument("--"+name.replace("_","-"),type=Path,required=True)
    parser.add_argument("--workspace-selection-sha256",required=True)
    args=parser.parse_args()
    require(not sys.flags.optimize,"native qualification assertions require a nonoptimized process")
    runtime,hepta,bootstrap,consumers,selection=[getattr(args,k).resolve(strict=True) for k in
        ("runtime","hepta","bootstrap","consumer_projections","workspace_selection")]
    output=args.output.resolve();output.mkdir(mode=0o700,parents=True,exist_ok=False)
    start=time.monotonic()
    transport_path=runtime/"authoring/public_hia_slot_status_v1/qualify_native.py"
    transport=load_file_module("slot_transport_for_word_projection",transport_path)
    loader,loader_proof=transport.admitted_loader(runtime,output)
    inputs=loader.Inputs()
    own_source=inputs.read(Path(__file__).resolve())
    inputs.read(transport_path)
    bootstrap_proof=transport.admit_bootstrap(inputs,bootstrap,
        inputs.read(hepta/"examples/hia_bootstrap/selfhost.hepta"))
    selection_raw=inputs.read(selection)
    require(pin(selection_raw)["sha256"]==args.workspace_selection_sha256,
            "generic workspace compiler selection differs")
    sys.path.insert(0,str(hepta))
    from tools import qualify_hia_selfhost as compiler
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    from hepta.hia_program import HIAProgramRejected,verify_program
    compiler_manifest=compiler.source_manifest()
    projection_path=runtime/"authoring/public_hia_slot_status_v1/project_word64_v1.py"
    projection_raw=inputs.read(projection_path)
    author=loaded("word_projection_author",projection_path,projection_raw)
    fixture_path=hepta/"tools/hia_word_memory_cases.py"
    fixture_raw=inputs.read(fixture_path)
    require(pin(fixture_raw)==FIXTURE_PIN,"independent complete fixture author differs")
    fixture_author=loaded("word_projection_independent_fixtures",fixture_path,fixture_raw)
    original=fixture_author.foreign_program()
    original["module"]="word_projection_mutable"
    documents={"mutable":original,"readonly":readonly_fixture(original)}
    for write_order in ("le","be"):
        for read_order in ("le","be"):
            documents["overlap_"+write_order+"_"+read_order]=overlap_fixture(
                author,original,write_order,read_order)
    consumer_rows={}
    for role in ("sdk_request","input_schema"):
        directory=consumers/role
        proof_raw=inputs.read(directory/"PROJECTION.json")
        proof=json.loads(proof_raw)
        original_source=inputs.read(directory/"original.hepta")
        candidate_source=inputs.read(directory/"projected.hepta")
        require(proof["original_source"]==pin(original_source)
                and proof["projected_source"]==pin(candidate_source)
                and proof["source_author"]==pin(projection_raw),"consumer projection custody differs")
        repeated,repeated_proof=author.project(assemble_program(original_source))
        require(render_assembly(repeated).encode()==candidate_source
                and repeated_proof["operation_mapping"]==proof["operation_mapping"]
                and repeated_proof["recursive_sccs"]==proof["recursive_sccs"],
                "complete consumer projection does not reproduce")
        consumer_rows[role]={"original_source":pin(original_source),"projected_source":pin(candidate_source),
            "projection_report":pin(proof_raw),"operation_count":len(proof["operation_mapping"]),
            "recursive_sccs":proof["recursive_sccs"],"projected_shape":proof["projected_shape"],
            "complete_document_inverse_exact":True,"service_behavior_executed":False}
    refusal_rows=[]
    invalid=deepcopy(original)
    invalid["schema"]="hepta.hia.program.v8"
    for label,value in (("old-schema-with-words",invalid),):
        try:
            author.project(verify_program(value))
        except (HIAProgramRejected,ValueError) as error:
            refusal_rows.append({"case":label,"exception":type(error).__name__,"message":str(error)})
        else:
            raise AssertionError("invalid source acquired a semantic projection")
    bad=readonly_fixture(original)
    word=next(op for b in bad["functions"][0]["blocks"] for op in b["ops"]
              if op["op"]=="buffer.load.u64.le")
    word["op"]="buffer.store.u64.le";word["args"].append(word["args"][0].removesuffix("target")+"value");word["out"]=[]
    try:
        author.project(verify_program(bad))
    except (HIAProgramRejected,ValueError) as error:
        refusal_rows.append({"case":"write-through-readonly","exception":type(error).__name__,"message":str(error)})
    else:
        raise AssertionError("readonly word write acquired a projection")
    images,rows,projection_rows={},{},{}
    try:
        for fixture,document in documents.items():
            checked=verify_program(document)
            projected,proof=author.project(checked)
            folder=output/fixture;folder.mkdir()
            proof.update(original_source=pin(render_assembly(checked).encode()),
                         projected_source=pin(render_assembly(projected).encode()),
                         source_author=pin(projection_raw))
            (folder/"PROJECTION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
            projection_rows[fixture]=proof
            for variant,program in (("original",checked),("projected",projected)):
                directory=folder/variant;directory.mkdir()
                raw=render_assembly(program).encode()
                source=directory/"source.hepta";source.write_bytes(raw)
                image,receipt=compiler.compile_stage(directory,"native",bootstrap/"B3.image.bin",raw)
                row={"source":str(source),"source_sha256":pin(raw)["sha256"],
                    "image":str(image),"image_sha256":pin(image.read_bytes())["sha256"],
                    "compile_receipt":str(directory/"native.receipt.json")}
                require(not image.read_bytes().startswith(b"\x7fELF"),"classic flat fixture unexpectedly produced ELF")
                images[(fixture,variant)]=loader.Image(row,inputs)
                rows[fixture+"_"+variant]=row
                print("FRESH_WORD_IMAGE",fixture,variant,images[(fixture,variant)].size,flush=True)
        observer=Observer(images)
        for fixture,readonly in (("mutable",False),("readonly",True)):
            observer.ordinary(fixture,readonly=readonly)
            for value in (0,1,(1<<32)-1,1<<32,1<<63,(1<<64)-1,0x0123456789abcdef,0xfedcba9876543210):
                for tag in range(4):
                    initial=bytes((i*17+3)&255 for i in range(17))
                    target=bytearray(initial);result=b"\xa5"*8
                    order="little" if tag%2==0 else "big"
                    if tag<2:
                        result=int.from_bytes(initial[1:9],order).to_bytes(8,"little")
                    elif not readonly:
                        target[1:9]=value.to_bytes(8,order)
                    header=bytes([tag])+struct.pack("<QQ",1,value)
                    observer.case(fixture,f"extreme-{value}-{tag}",header,initial,bytes(target),result,False)
        for write_order in ("le","be"):
            for read_order in ("le","be"):
                observer.overlap("overlap_"+write_order+"_"+read_order,write_order,read_order)
        observer.guarded_page("mutable")
        observer.high_offset("mutable")
        inputs.recheck()
        require(compiler.source_manifest()==compiler_manifest,"compiler sources changed")
        report={
            "schema":"hepta.runtime.word64-semantic-projection.native.v1","status":"PASS",
            "native_calls":len(observer.rows),"fresh_native_images":len(images),
            "returned_calls":sum(r["status"]=="returned" for r in observer.rows),
            "actual_sigill_traps":sum(r["status"]=="SIGILL" for r in observer.rows),
            "elapsed_seconds":time.monotonic()-start,
            "source_author":pin(own_source),"projection_author":pin(projection_raw),
            "independent_fixture_author":FIXTURE_PIN,
            "compiler":bootstrap_proof,"compiler_source_manifest":compiler_manifest,
            "loader_derivation":loader_proof,
            "generic_workspace_compiler_selection":{"path":str(selection),**pin(selection_raw)},
            "images":rows,"fixture_projections":projection_rows,"consumer_sources":consumer_rows,
            "source_refusals":refusal_rows,"observations":observer.rows,
            "native_semantic_projection_qualified":True,
            "all_original_consumer_functions_and_recursive_sccs_preserved":True,
            "original_v9_workspace_frontend_qualified":False,
            "workspace_consumer_execution_qualified":False,
            "whole_language_soundness_proved":False,"formal_semantic_equivalence_proved":False,
            "execution_fuel_cost_preserved":False,
            "high_offset_full_span_bytes_observed":False,
            "full_service_sdk_or_schema_behavior_qualified":False,
            "native_journal_ledger_chain_qualified":False,
            "cold_qualified":False,"public_route_qualified":False,
            "default_route_enabled":False,"old_stack_removed":False}
        (output/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print(json.dumps({k:report[k] for k in ("status","native_calls","fresh_native_images",
            "returned_calls","actual_sigill_traps","elapsed_seconds","native_semantic_projection_qualified",
            "cold_qualified","full_service_sdk_or_schema_behavior_qualified")},sort_keys=True))
    finally:
        for image in images.values():
            image.close()


if __name__=="__main__":
    main()
