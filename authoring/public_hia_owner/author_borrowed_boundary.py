#!/usr/bin/env python3
"""Derive the exact captured-span mechanical successor without changing old ABI domains."""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
ENCODE=lambda data:(json.dumps(data,sort_keys=True,indent=2)+"\n").encode()
PINS=json.loads("{\"asm/public_hia_owner_hub.S\":{\"bytes\":20417,\"sha256\":\"4548925cf6c8904176799d275a06462c7410347f39c9e0da171324490c86480f\"},\"scripts/runtime_mcp_hia_owner_bridge.S\":{\"bytes\":7771,\"sha256\":\"d9607ffa31e06fb452d7ba16b43e6eba5e2230a94b8521b13f73ce50bdfdb7e1\"},\"scripts/runtime_mcp_hia_owner_extra_engine.S\":{\"bytes\":83766,\"sha256\":\"ffa7b2a4868bda6c197c1f3a4e2ecd0e6e361873d36457fb1985939e0eb7c651\"},\"scripts/runtime_mcp_configuration_borrow.S\":{\"bytes\":1861,\"sha256\":\"2779e6e35e4e3f5781e0e95f97c9babf8d52dc8882b2d6824471d5f2695bf02d\"}}")
EDITS=json.loads("{\"asm/public_hia_owner_hub.S\":[[\"    cmp eax,8\\n    je .Lhh_reserve\\n\",\"    cmp eax,8\\n    je .Lhh_reserve\\n    cmp eax,9\\n    je .Lhh_borrowed_chunk\\n\"],[\".Lhh_reserve:\\n\",\"/* Copy one bounded chunk from the same original installed capture.\\n * Only the fixed public bridge supplies the private control and token pair.\\n * Every action repeats original registry, lifetime and full geometry checks. */\\n.Lhh_borrowed_chunk:\\n    mov rbp,[r14]\\n    mov rax,[r14+8]\\n    test rax,rax\\n    jz .Lhh_drive_invalid\\n    cmp rax,65536\\n    ja .Lhh_drive_invalid\\n    mov ecx,16\\n.Lhh_borrowed_reserved:\\n    cmp qword ptr [r14+rcx],0\\n    jne .Lhh_drive_invalid\\n    add ecx,8\\n    cmp ecx,128\\n    jb .Lhh_borrowed_reserved\\n    mov rbx,[rsp+96]\\n    mov rdi,[rbx+64]\\n    mov rsi,[rbx+72]\\n    mov rdx,[rbx+80]\\n    call runtime_configuration_borrow_snapshot\\n    test rax,rax\\n    jnz .Lhh_drive_invalid\\n    cmp rdx,[rbx+112]\\n    jne .Lhh_drive_invalid\\n    cmp rcx,[rbx+120]\\n    jne .Lhh_drive_invalid\\n    cmp r8,[rbx+88]\\n    jne .Lhh_drive_invalid\\n    cmp r9,[rbx+96]\\n    jne .Lhh_drive_invalid\\n    cmp r10,[rbx+104]\\n    jne .Lhh_drive_invalid\\n    cmp rbp,r9\\n    ja .Lhh_drive_invalid\\n    sub r9,rbp\\n    mov rcx,[r14+8]\\n    cmp rcx,r9\\n    ja .Lhh_drive_invalid\\n    lea rsi,[r8+rbp]\\n    lea rdi,[r15+167772160] /* Original fixed CONFIG_RAW chunk window. */\\n    cld\\n    rep movsb\\n    mov qword ptr [r15+8],0\\n    jmp .Lhh_advance\\n\\n.Lhh_reserve:\\n\"]],\"scripts/runtime_mcp_hia_owner_bridge.S\":[[\"    cmp qword ptr [rsi+8],2\\n    jne rhp_invalid_active\\n    mov rdi,[r15+24]\\n    mov rdx,[rsi+48]\\n    mov rsi,[rsi+40]\\n    call runtime_configuration_borrow_pair\\n    test rax,rax\\n    jnz rhp_invalid_active\\n    mov rax,0x3158544342554848 /* HHUBCTX1 */\\n    cmp [r13],rax\\n    jne rhp_invalid_active\\n    mov r10,[r13+8]\\n    test r10,r10\\n    jz rhp_invalid_active\\n    mov [r10+32960],rdx\\n    mov [r10+32968],rcx\\n    mov rdi,[rsp]\\n    mov rax,[rdi+40]\\n    mov [r10+32944],rax\\n    mov rax,[rdi+48]\\n    mov [r10+32952],rax\\n    mov rax,0x3130524246435248 /* HRCFBR01 */\\n    mov [r10+32936],rax\\n\",\"    cmp qword ptr [rsi+8],3\\n    je rhp_borrowed_snapshot\\n    cmp qword ptr [rsi+8],2\\n    jne rhp_invalid_active\\n    mov rdi,[r15+24]\\n    mov rdx,[rsi+48]\\n    mov rsi,[rsi+40]\\n    call runtime_configuration_borrow_pair\\n    test rax,rax\\n    jnz rhp_invalid_active\\n    jmp rhp_borrowed_pair_ready\\nrhp_borrowed_snapshot:\\n    mov rdi,[r15+24]\\n    mov rdx,[rsi+48]\\n    mov rsi,[rsi+40]\\n    call runtime_configuration_borrow_snapshot\\n    test rax,rax\\n    jnz rhp_invalid_active\\n    mov rsi,[rsp]\\n    cmp r9,[rsi+24]\\n    jne rhp_invalid_active\\n    cmp r10,[rsi+64]\\n    jne rhp_invalid_active\\n    mov [rsp+32],rdx\\n    mov [rsp+40],rcx\\n    mov [rsp+48],r8\\n    mov [rsp+56],r9\\n    mov [rsp+64],r10\\nrhp_borrowed_pair_ready:\\n    mov rax,0x3158544342554848 /* HHUBCTX1 */\\n    cmp [r13],rax\\n    jne rhp_invalid_active\\n    /* Reject lexical reentry before changing any trusted hub metadata. */\\n    cmp qword ptr [r13+48],0\\n    jne rhp_invalid_active\\n    mov r10,[r13+8]\\n    test r10,r10\\n    jz rhp_invalid_active\\n    mov rdi,[rsp]\\n    cmp qword ptr [rdi+8],3\\n    jne rhp_borrowed_metadata\\n    mov rax,[r15+24]\\n    mov [r13+64],rax\\n    mov rax,[rdi+40]\\n    mov [r13+72],rax\\n    mov rax,[rdi+48]\\n    mov [r13+80],rax\\n    mov rax,[rsp+48]\\n    mov [r13+88],rax\\n    mov rax,[rsp+56]\\n    mov [r13+96],rax\\n    mov [r10+32984],rax\\n    mov rax,[rsp+64]\\n    mov [r13+104],rax\\n    mov [r10+32992],rax\\n    mov rdx,[rsp+32]\\n    mov [r13+112],rdx\\n    mov rcx,[rsp+40]\\n    mov [r13+120],rcx\\n    mov rax,0x3130534246435248 /* HRCFBS01 */\\n    mov [r10+32976],rax\\nrhp_borrowed_metadata:\\n    mov [r10+32960],rdx\\n    mov [r10+32968],rcx\\n    mov rax,[rdi+40]\\n    mov [r10+32944],rax\\n    mov rax,[rdi+48]\\n    mov [r10+32952],rax\\n    mov rax,0x3130524246435248 /* HRCFBR01 */\\n    mov [r10+32936],rax\\n\"]],\"scripts/runtime_mcp_hia_owner_extra_engine.S\":[[\"    cmp rax, 17\\n    ja runtime_grow_bad\\n    jne runtime_grow_config_query_admitted\\n\",\"    cmp rax, 19\\n    ja runtime_grow_bad\\n    cmp rax, 17\\n    je runtime_grow_config_captured_query_admitted\\n    cmp rax, 19\\n    jne runtime_grow_config_query_admitted\\nruntime_grow_config_captured_query_admitted:\\n\"],[\"    cmp qword ptr [rdx + 8], 17\\n    je runtime_grow_config_empty_query\\n\",\"    cmp qword ptr [rdx + 8], 17\\n    je runtime_grow_config_empty_query\\n    cmp qword ptr [rdx + 8], 19\\n    je runtime_grow_config_empty_query\\n\"]]}")
OUTPUTS=json.loads("{\"asm/public_hia_owner_hub.S\":\"asm/public_hia_owner_hub_borrowed.S\",\"scripts/runtime_mcp_hia_owner_bridge.S\":\"scripts/runtime_mcp_hia_owner_borrowed_bridge.S\",\"scripts/runtime_mcp_hia_owner_extra_engine.S\":\"scripts/runtime_mcp_hia_owner_borrowed_extra_engine.S\"}")
def require(value,message):
    if not value:raise ValueError(message)
def outputs(root):
    path=root/"authoring/public_hia_owner/author_boundary.py"
    spec=importlib.util.spec_from_file_location("complete_original_public_boundary",path)
    prior=importlib.util.module_from_spec(spec);spec.loader.exec_module(prior)
    original=prior.outputs(root)
    for name,raw in original.items():
        require((root/name).read_bytes()==raw,"Complete original boundary derivation differs: "+name)
    source={name:(root/name).read_bytes() for name in PINS}
    for name,pin in PINS.items():require(PIN(source[name])==pin,"Whole original mechanical source differs: "+name)
    result={};proof={}
    for name,pairs in EDITS.items():
        text=source[name].decode()
        for before,after in pairs:
            require(text.count(before)==1,"Borrowed mechanical source anchor differs: "+name)
            text=text.replace(before,after,1)
        inverse=text
        for before,after in reversed(pairs):
            require(inverse.count(after)==1,"Borrowed mechanical inverse anchor differs: "+name)
            inverse=inverse.replace(after,before,1)
        require(inverse.encode()==source[name],"Whole original mechanical source inverse differs: "+name)
        raw=text.encode();result[OUTPUTS[name]]=raw
        proof[name]={"baseline":PINS[name],"output":OUTPUTS[name],"source":PIN(raw),"edits":pairs,"whole_original_source_inverse":True}
    helper=root/"scripts/runtime_mcp_configuration_snapshot_borrow.S"
    owner=root/"native/host_config_projection_owner.hepta"
    require(PIN(owner.read_bytes())=={"bytes":427084,"sha256":"5178893b8acf0e366f89118c5a9b03d03af8ba6f3103d8f1ebe4e67419177116"},"Whole original configuration geometry source differs")
    text=owner.read_text();lo=text.index("fn f49(");hi=text.index("\nend\n",lo)+5
    report={"schema":"hepta.runtime.public-hia-owner.borrowed-mechanical.v1","author":PIN(Path(__file__).read_bytes()),
            "sources":proof,"original_boundary_author":PIN(path.read_bytes()),
            "configuration_registry":PINS["scripts/runtime_mcp_configuration_borrow.S"],
            "captured_span_adapter":PIN(helper.read_bytes()),"original_complete_geometry_function":PIN(text[lo:hi].encode()),
            "original_state_bytes":192<<20,"new_action":9,"maximum_copy_chunk":65536,
            "action_destination":160<<20,"all_original_action_bodies_retained":True,
            "captured_span_authority":"same installed configuration control and original opaque token pair",
            "live_registry_rechecked_for_every_chunk":True,"public_request_cannot_supply_a_pointer":True,
            "descriptor_operations_added":[],"actual_execution_qualified":False,"service_large_configuration_qualified":False}
    result["native/public_hia_borrowed_boundary_composition.json"]=ENCODE(report)
    require(prior.outputs(root)==original,"Original source changed during derivation")
    return result
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    rows=outputs(a.runtime.resolve(strict=True));a.output.mkdir(parents=True,exist_ok=False)
    for name,raw in rows.items():
        path=a.output/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    print(json.dumps({name:PIN(raw) for name,raw in rows.items()},sort_keys=True),flush=True)
if __name__=="__main__":main()
