#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""New v2 source identity: derive only from the captured current325 bytes."""
from __future__ import annotations
import argparse,base64,gzip,hashlib,json,re
from pathlib import Path
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
ENCODE=lambda v:(json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
BASELINE="575a50dec83e4709cd88387b1679eb67b779cfd3bbd0abfb870807fb45d3c4dd"
COMBINED="2ba35a2292f92a1dd095c6342861e246300633a7dcd1322ff544a00f70efb990"
LAYOUT="56b485fd70e98dffb2f8a9b8a5eb474939384d307db8f91dbad5b1cb8bc4ea86"
PN=dict(PN_HP_ACTIVE=3264,PN_HP_DESCRIPTORS=3296,PN_HP_CONTINUATIONS=3424,
        PN_HP_CONTEXT=3552,PN_HP_WORKMAP=3560,PN_HP_OUTMAP=3568)
def identity(raw):return dict(bytes=len(raw),sha256=SHA(raw))
def require(ok,msg):
    if not ok:raise ValueError(msg)
def between(text,first,last):
    require(text.count(first)==text.count(last)==1,"nonunique boundary")
    a=text.index(first);return text[a:text.index(last,a)+len(last)]
def inventory(text):
    c={k:int(v) for k,v in re.findall(r"^\.equ ((?:PN_|PM_)[A-Z_]+),\s*([0-9]+)(?:\s|$)",text,re.M)
       if not k.startswith("PM_FIXED_")}
    require("sub rsp, 4096\n    mov r12, rsp" in text,"PM allocation differs")
    require("mov rdi,rbp\n    mov esi,8192\n    mov eax,11" in text,"PN mapping differs")
    widths=dict(PM_TIME=16,PM_BORROW=32,PM_REG_REPLY=192,PM_POLL=32,PM_TRACE_HEADER=128,
        PN_DESCRIPTOR=64,PN_CONTINUATION=64,PN_PUBLICATION=128,PN_X_DESCRIPTORS=320,
        PN_X_CONTINUATIONS=320,PN_P_DESCRIPTORS=320,PN_P_CONTINUATIONS=320,
        PN_R_DESCRIPTORS=128,PN_R_CONTINUATIONS=128,PN_H_DESCRIPTORS=128,
        PN_H_CONTINUATIONS=128,PN_HIA_DESCRIPTORS=128,PN_HIA_CONTINUATIONS=128,
        PN_SVC_DESCRIPTORS=128,PN_SVC_CONTINUATIONS=128,PN_F_DESCRIPTOR=64,
        PN_F_CONTINUATION=64,PN_S_DESCRIPTOR=64,PN_S_CONTEXT=64)
    spaces={}
    for p,first in (("PM_",dict(name="public_host_base",start=0,end=256)),
                    ("PN_",dict(name="pending_node_magic",start=0,end=8))):
        rows=[first]+[dict(name=k,start=v,end=v+widths.get(k,8)) for k,v in c.items() if k.startswith(p)]
        rows.sort(key=lambda r:r["start"])
        require(all(a["end"]<=b["start"] for a,b in zip(rows,rows[1:])),"existing interval overlaps")
        require(rows[-1]["end"]<=4096,"existing interval overflows")
        spaces[p[:2]]=rows
    require(c["PN_SVC_OUTMAP"]+8==3256 and c["PN_F_DESCRIPTOR"]==3584,"PN gap differs")
    require(all(r["end"]<=3264 or r["start"]>=3576 for r in spaces["PN"]),"PN interval occupied")
    require(all(r["end"]<=1256 or r["start"]>=1264 for r in spaces["PM"]),"PM cell occupied")
    return dict(original_constants=c,original_intervals=spaces,pm_allocation_bytes=4096,
        pn_data_bytes=4096,pn_guarded_mapping_bytes=8192,
        new_pm_interval=dict(name="PM_PROCESSES_HUB",start=1256,end=1264),
        new_pn_intervals=[dict(name=k,start=v,end=v+(128 if k in ("PN_HP_DESCRIPTORS","PN_HP_CONTINUATIONS") else 8)) for k,v in PN.items()],
        reserved_pn_interval=[3264,3576],preserved_pn_gaps=[[3256,3264],[3576,3584]])
def admit_layout(v):
    fields={"schema","gateway_slot","capture_slot","bootstrap_slot","wire_slot","helper_slot",
        "slot_count","descriptor_table","engine_bytes","work_high","output_high","high_bytes",
        "service_cell","process_cell","pending_kind"}
    require(set(v)==fields,"explicit layout fields missing or extra")
    require(v["schema"]=="hepta.runtime.host-processes-public-transport.layout.v1","layout schema differs")
    require(all(type(v[k]) is int and v[k]>=0 for k in fields-{"schema"}),"layout is not unsigned")
    g,c=v["gateway_slot"],v["capture_slot"]
    require(g>=128 and c==g+1 and (g-64)//64==(c-64)//64,"new adjacent capture pair differs")
    roles=[v[k] for k in ("gateway_slot","capture_slot","bootstrap_slot","wire_slot","helper_slot")]
    require(len(set(roles))==5 and v["wire_slot"]>=128 and v["helper_slot"]>=128,"role alias")
    require(v["bootstrap_slot"]==79 and max(roles)<v["slot_count"]<=192,"role outside table")
    require(v["pending_kind"]==11 and v["descriptor_table"]==16384 and v["engine_bytes"]==32768,"fixed geometry differs")
    require(v["high_bytes"]==16 and v["work_high"]==16384+v["slot_count"]*64,"ownership geometry differs")
    require(v["output_high"]==v["work_high"]+16 and v["service_cell"]==v["output_high"]+16
            and v["process_cell"]==v["service_cell"]+8,"ownership/singleton overlap")
    regions=[(0,512),(512,512+v["slot_count"]*64),(16384,16384+v["slot_count"]*64),
        (v["work_high"],v["work_high"]+16),(v["output_high"],v["output_high"]+16),
        (v["service_cell"],v["service_cell"]+8),(v["process_cell"],v["process_cell"]+8)]
    require(all(a[1]<=b[0] for a,b in zip(regions,regions[1:])) and regions[-1][1]<=32768,"engine overlap")
    word=(g-64)//64*8
    require(word+8<=v["high_bytes"],"ownership word overflows")
    return dict(PN,PM_PROCESSES_HUB=1256,HP_GATEWAY_SLOT=g,HP_CAPTURE_SLOT=c,
        HP_BOOTSTRAP_SLOT=v["bootstrap_slot"],HP_WIRE_SLOT=v["wire_slot"],HP_HELPER_SLOT=v["helper_slot"],
        HP_GATEWAY_BIT=(g-64)%64,HP_CAPTURE_BIT=(c-64)%64,HP_WORK_WORD=v["work_high"]+word,
        HP_OUTPUT_WORD=v["output_high"]+word,HP_PROCESS_CELL=v["process_cell"],HP_PENDING_KIND=v["pending_kind"]),regions
def transform(original,rules):
    text,changes=original,[]
    for old,new in rules:
        count=text.count(old);require(count>0,"missing exact source anchor: "+old[:90])
        require(new not in text,"new source anchor already occurs")
        text=text.replace(old,new);changes.append(dict(before=old,after=new,occurrences=count))
    inverse=text
    for row in reversed(changes):
        require(inverse.count(row["after"])==row["occurrences"],"inverse count differs")
        inverse=inverse.replace(row["after"],row["before"])
    require(inverse==original,"whole source inverse differs")
    return text,changes
def derive(text):
    task=between(text,".equ PSV_MASK,216172782113783808","psv_close_done:\n    xor eax,eax\n    PM_RETURN\n")
    bridge=between(text,".global runtime_service_public_owned\n","svcp_destroy_return:\n    pop rbx\n    ret\n")
    tr=[("pump_service_status_","pump_processes_"),("pump_resume_service_status","pump_resume_processes"),
        ("pump_close_service_status","pump_close_processes"),("psv_","pps_"),("PSV_","PPS_"),("PN_SVC_","PN_HP_"),
        ("PM_SERVICE_HUB","PM_PROCESSES_HUB"),("runtime_service_request_poll_flat","host_processes_request_poll"),
        ("runtime_service_request_reset_flat","host_processes_request_reset"),
        ("runtime_service_public_close","runtime_processes_public_close"),
        ("RG_WORK_HIGH","HP_WORK_WORD"),("RG_OUTPUT_HIGH","HP_OUTPUT_WORD"),("120*64","HP_GATEWAY_SLOT*64"),
        ("[r14+24],121","[r14+24],HP_CAPTURE_SLOT"),
        ("[rbp+PN_CONTINUATION+24],120","[rbp+PN_CONTINUATION+24],HP_GATEWAY_SLOT"),
        ("[r15+HP_WORK_WORD],57","[r15+HP_WORK_WORD],HP_CAPTURE_BIT"),
        ("[r15+HP_OUTPUT_WORD],57","[r15+HP_OUTPUT_WORD],HP_CAPTURE_BIT"),
        ("[r15+HP_WORK_WORD],56","[r15+HP_WORK_WORD],HP_GATEWAY_BIT"),
        ("[r15+HP_OUTPUT_WORD],56","[r15+HP_OUTPUT_WORD],HP_GATEWAY_BIT"),
        (".equ PPS_MASK,216172782113783808",".equ PPS_MASK,(1<<HP_GATEWAY_BIT)|(1<<HP_CAPTURE_BIT)"),
        (".equ PPS_OUTPUT,72057594037927936",".equ PPS_OUTPUT,1<<HP_GATEWAY_BIT"),
        ("mov rax,-216172782113783809","mov rax,~PPS_MASK"),
        ("[rbp+PN_KIND],10","[rbp+PN_KIND],HP_PENDING_KIND")]
    clock="    mov edi,1\n    lea rsi,[rsp+24]\n    mov eax,228\n    syscall\n    test rax,rax\n    jnz svcp_resource_active\n"
    br=[(clock,"    /* The qualified transport starts its own fixed20s clock before preparation. */\n"),
        ("    mov r8,[rsp+24]\n    mov r9,[rsp+32]\n","    /* Qualified start takes context, hub, borrowed request and extent. */\n"),
        ("runtime_service_public_","runtime_processes_public_"),
        ("runtime_service_hub_create_flat","host_processes_hub_create"),
        ("runtime_service_hub_shutdown_flat","host_processes_hub_shutdown"),
        ("runtime_service_request_start_flat","host_processes_request_start"),
        ("runtime_service_request_poll_flat","host_processes_request_poll"),
        ("runtime_service_request_drop_flat","host_processes_request_drop"),
        ("runtime_service_request_reset_flat","host_processes_request_reset"),("svcp_","ppcp_"),
        ("121*64","HP_CAPTURE_SLOT*64"),("121*8","HP_CAPTURE_SLOT*8"),("79*8","HP_BOOTSTRAP_SLOT*8"),
        ("123*8","HP_WIRE_SLOT*8"),("124*8","HP_HELPER_SLOT*8"),("RG_SERVICE_CELL","HP_PROCESS_CELL"),
        ("[r15+RG_WORK_HIGH],57","[r15+HP_WORK_WORD],HP_CAPTURE_BIT"),
        ("    cmp rcx,128\n","    cmp rcx,64\n"),("    mov eax,128\n","    mov eax,64\n"),
        ("    call host_processes_request_drop\n    test rax,rax\n    jnz ppcp_invalid_active\n",
         "    call host_processes_request_drop\n    test rax,rax\n    jz ppcp_drop_consumed\n"
         "    /* Release consumed its reference even if final physical cleanup failed. */\n"
         "    cmp qword ptr [r12+8],3\n    jne ppcp_invalid_active\n"
         "    cmp qword ptr [r12+24],0\n    jne ppcp_invalid_active\n"
         "    /* Context+464 retains the exact release errno until final reset. */\n"
         "    mov qword ptr [rbx+32],0\n    mov qword ptr [rbx+40],0\n"
         "    jmp ppcp_resource_active\nppcp_drop_consumed:\n")]
    ta,tc=transform(task,tr);ba,bc=transform(bridge,br)
    prefix=".intel_syntax noprefix\n.section .text\n"
    ta,ba=(prefix+ta).encode(),(prefix+ba).encode()
    require(SHA(ta)=="a05a3d2f3e7b0915f0f5382b603866126ae97aad107511f53caf8a3dfa52f4ea","local v1 task relation differs")
    require(SHA(ba)=="58ed4e23d749a51415efece9c7efb766f40fbbbae4f5c767244b3317857da36c","local v1 bridge relation differs")
    return ta,ba,dict(task_original=identity(task.encode()),bridge_original=identity(bridge.encode()),
        task_changes=tc,bridge_changes=bc,whole_task_predecessor_inverse_exact=True,
        whole_bridge_predecessor_inverse_exact=True,prior_local_v1_generated_bytes_equal=True)
def mechanics(text,original):
    result={}
    for name,end in (("view_allocate","view_allocate_done:\n    pop rbx\n    ret\n"),
                     ("view_resize","view_resize_done:\n    add rsp, 8\n    pop r14\n    pop r13\n    pop r12\n    pop rbx\n    ret\n")):
        before=between(original,name+":\n",end);after=between(text,name+":\n",end)
        alias=name+"_flat:\n";require(after.count(alias)==1,"allocator alias differs")
        inverse=after.replace(alias,"")
        if name=="view_resize":
            require(inverse.count("call view_allocate_flat\n")==1,"allocator call differs")
            inverse=inverse.replace("call view_allocate_flat\n","call view_allocate\n")
        require(inverse==before,"allocator inverse differs")
        result[name]=dict(original=identity(before.encode()),current=identity(after.encode()),whole_inverse_exact=True)
    macros=between(text,".macro PM_SAVE\n",
        ".macro PM_RETURN\n    add rsp,8\n    pop r14\n    pop r13\n    pop rbx\n    pop rbp\n    ret\n.endm\n")
    return dict(allocator_functions=result,duplicate_allocator_functions_required=False,
        original_pm_macros=macros,original_pm_macros_identity=identity(macros.encode()))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("baseline","layout","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();inputs={x.resolve(strict=True):x.read_bytes() for x in (a.baseline,a.layout,Path(__file__))}
    archive=inputs[a.baseline.resolve()];require(SHA(archive)==BASELINE,"baseline identity differs")
    rawlayout=inputs[a.layout.resolve()];require(SHA(rawlayout)==LAYOUT,"root layout identity differs")
    packet=json.loads(gzip.decompress(archive));files={}
    for name,row in packet["files"].items():
        raw=base64.b64decode(row["base64"],validate=True)
        require(identity(raw)=={k:row[k] for k in ("bytes","sha256")},"captured member differs")
        files[name]=raw
        path=Path(row["path"]);require(path.read_bytes()==raw,"authoritative captured source changed: "+str(path))
        inputs[path]=raw
    require(SHA(files["combined.S"])==COMBINED,"combined differs")
    text=files["combined.S"].decode();layout=json.loads(rawlayout)
    constants,regions=admit_layout(layout);memory=inventory(text);task,bridge,proof=derive(text)
    definitions="".join(f".equ {k},{v}\n" for k,v in constants.items()).encode()
    source={"definitions.S":definitions,"task.S":task,"bridge.S":bridge}
    proof.update(schema="hepta.runtime.host-processes-public-transport.author.v2",
        new_author_identity=True,not_a_restoration_of_unreadable_local_author=True,
        baseline_archive=identity(archive),baseline_final_combined=identity(files["combined.S"]),
        layout=layout,memory=memory,engine_regions=regions,constants=constants,
        retained_mechanics=mechanics(text,files["scripts/view_call_engine.S"].decode()),
        sources={k:identity(v) for k,v in source.items()},
        input_pins={str(k):identity(v) for k,v in inputs.items()},
        request_context_bytes=4096,saved_descriptor_rows=2,saved_continuation_rows=2,
        stable_borrow_pointer_and_extent=True,final_release_errno_context_offset=464,
        shared_engine_modified=False,public_selector_assigned=False,public_registered=False,native_qualified=False)
    require(all(k.read_bytes()==v for k,v in inputs.items()),"author input changed")
    a.output.mkdir(parents=True,exist_ok=False)
    for name,raw in source.items():(a.output/name).write_bytes(raw)
    (a.output/"composition.json").write_bytes(ENCODE(proof))
    print(json.dumps(dict(status="PASS_AUTHOR",sources=proof["sources"],whole_inverse=True,layout=layout)),flush=True)
if __name__=="__main__":main()
