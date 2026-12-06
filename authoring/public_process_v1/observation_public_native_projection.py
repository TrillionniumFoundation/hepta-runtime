#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive an owned public request pair from the complete original registry pair.

The process factory supplies a genuine private request bundle. This source
does not construct configuration snapshots, implement routes, or free shared
workers when a caller merely drops its future.
"""
from pathlib import Path
import argparse
import hashlib
import json

BASE={"bytes":10161,"sha256":"bb142d779f231ba5b4dff8ff0f43ce9292feb5a6fb07bb2de5ab69fb91966e49"}

REQUESTS=r'''/* The bundle's first word is its actual body request. The factory owns
 * every per-request child and its exclusive borrows until successful free. */
runtime_observation_request_start:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    mov r12,rdi
    mov [r12+48],rsi
    mov [r12+56],rdx
    mov [r12+456],r15
    mov qword ptr [r12+8],1
    mov rax,0x31305458434f4a50 /* PJOCXT01 */
    mov [r12],rax
    mov rdi,r15
    call runtime_observation_process_request_new
    test rax,rax
    jz pob_start_resource
    mov [r12+OBPUB_CONTEXT],rax
    mov rdi,[rax]
    test rdi,rdi
    jz pob_start_invalid
    mov rsi,[r12+48]
    mov rdx,[r12+56]
    call runtime_observation_body_start_native
    mov eax,eax /* Declared uint32_t API. */
    test eax,eax
    jz pob_start_done
    cmp eax,0xffff0000
    jae pob_start_settled
pob_start_invalid:
    mov eax,0xffffffff
    jmp pob_start_settled
pob_start_resource:
    mov eax,0xfffffffc
pob_start_settled:
    mov [r12+440],rax
    mov qword ptr [r12+448],0
    mov qword ptr [r12+224],0
    mov qword ptr [r12+232],0
    mov qword ptr [r12+8],2
    xor eax,eax
pob_start_done:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

runtime_observation_request_poll:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    sub rsp,32
    mov r12,rdi
    cmp [r12+456],r15
    jne pob_poll_invalid
    cmp qword ptr [r12+8],2
    je pob_poll_ready
    cmp qword ptr [r12+8],1
    jne pob_poll_invalid
    mov rax,[r12+OBPUB_CONTEXT]
    test rax,rax
    jz pob_poll_invalid
    mov rdi,[rax]
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov rsi,rsp
    call runtime_observation_body_poll_native
    mov eax,eax
    cmp eax,0xffffffdf
    je pob_poll_pending
    cmp [rsp+16],rax
    jne pob_poll_invalid
    cmp eax,32
    je pob_poll_result
    cmp eax,0xffff0000
    jb pob_poll_invalid
    mov rcx,[rsp]
    or rcx,[rsp+8]
    jnz pob_poll_invalid
    mov [r12+440],rax
    mov qword ptr [r12+448],0
    mov qword ptr [r12+224],0
    mov qword ptr [r12+232],0
    jmp pob_poll_settled
pob_poll_result:
    mov rbx,[rsp]
    test rbx,rbx
    jz pob_poll_invalid
    mov rdx,[rsp+8]
    cmp rdx,32
    jb pob_poll_invalid
    mov rax,rbx
    add rax,rdx
    jc pob_poll_invalid
    mov rax,0x31303052574f4a50 /* PJOWR001 */
    cmp [rbx],rax
    jne pob_poll_invalid
    cmp qword ptr [rbx+8],3
    ja pob_poll_invalid
    cmp qword ptr [rbx+16],0
    jne pob_poll_invalid
    mov rax,[rbx+24]
    add rax,32
    jc pob_poll_invalid
    cmp rax,rdx
    jne pob_poll_invalid
    cmp qword ptr [rbx+8],3
    jne pob_poll_publish
    cmp qword ptr [rbx+24],0
    jne pob_poll_invalid
pob_poll_publish:
    mov [r12+224],rbx
    mov [r12+232],rdx
    mov [r12+448],rdx
    mov qword ptr [r12+440],32
pob_poll_settled:
    mov qword ptr [r12+8],2
pob_poll_ready:
    xor eax,eax
    jmp pob_poll_done
pob_poll_pending:
    mov rax,[rsp]
    or rax,[rsp+8]
    or rax,[rsp+16]
    jnz pob_poll_invalid
    mov eax,1
    jmp pob_poll_done
pob_poll_invalid:
    mov rax,-22
pob_poll_done:
    add rsp,32
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

runtime_observation_request_drop:
    push rbx
    mov rbx,rdi
    cmp [rbx+456],r15
    jne pob_drop_invalid
    cmp qword ptr [rbx+8],1
    je pob_drop_admitted
    cmp qword ptr [rbx+8],2
    jne pob_drop_invalid
pob_drop_admitted:
    mov rax,[rbx+OBPUB_CONTEXT]
    test rax,rax
    jz pob_drop_settled
    mov rdi,[rax]
    call runtime_observation_body_drop_native
    test eax,eax
    jnz pob_drop_invalid
pob_drop_settled:
    mov qword ptr [rbx+8],3
    mov eax,0xfffffff7
    mov [rbx+440],rax
    mov qword ptr [rbx+448],0
    mov qword ptr [rbx+224],0
    mov qword ptr [rbx+232],0
    xor eax,eax
    jmp pob_drop_done
pob_drop_invalid:
    mov rax,-22
pob_drop_done:
    pop rbx
    ret

runtime_observation_request_reset:
    push rbx
    mov rbx,rdi
    cmp qword ptr [rbx+8],1
    je pob_reset_invalid
    mov rdi,[rbx+OBPUB_CONTEXT]
    test rdi,rdi
    jz pob_reset_zero
    call runtime_observation_process_request_free
    test rax,rax
    jnz pob_reset_done
    mov qword ptr [rbx+OBPUB_CONTEXT],0
pob_reset_zero:
    mov rdi,rbx
    xor eax,eax
    mov ecx,512
    cld
    rep stosq
    jmp pob_reset_done
pob_reset_invalid:
    mov rax,-22
pob_reset_done:
    pop rbx
    ret

'''


def identity(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}


def derive(original):
    if identity(original)!=BASE:raise ValueError("Complete original public registry carrier differs")
    source=original.decode();text=source;edits=[]
    def change(old,new,count=1):
        nonlocal text
        if text.count(old)!=count:raise ValueError((old[:100],text.count(old),count))
        text=text.replace(old,new);edits.append(dict(old=old,new=new,count=count))
    for old,new in (("runtime_process_list_","runtime_observation_"),("process_list_allocation_table","observation_original_allocation_table"),
                    ("PL_","OBPUB_"),("pl_","pob_")):
        change(old,new,text.count(old))
    change(""" * One request owns its native registry state, six mappings and directory FD.
 * Every poll executes at most one native step. All file, record, filtering,
 * ordering and result decisions remain in the five separately compiled HIA
 * images. The fixed boundary only allocates, delivers and destroys ownership.""",
""" * One public request borrows a real HIA body and its per-request owners from
 * the installed process factory. The original two-node detached ownership
 * protocol is retained. Polling and output delivery never resubmit a child.
 * Actual caller drop retains shared audit/helper workers through their owners.""")
    change(".equ OBPUB_PAIR,128\n.equ OBPUB_BODY,129\n.equ OBPUB_WORK_BIT,1\n",
           ".equ OBPUB_PAIR,135\n.equ OBPUB_BODY,136\n.equ OBPUB_WORK_BIT,8\n")
    first=text.index("runtime_observation_request_start:\n")
    last=text.index(".global runtime_observation_public_owned\n",first)
    change(text[first:last],REQUESTS)
    change("129*64","136*64",text.count("129*64"))
    change("bts qword ptr [r15+RG_WORK_HIGH+8],1\n","bts qword ptr [r15+RG_WORK_HIGH+8],8\n")
    first=text.index(".balign 8\nobservation_original_allocation_table:\n")
    change(text[first:],"/* The actual body owns its guarded maps; the factory frees its exclusive children. */\n")
    inverse=text
    for row in reversed(edits):
        if inverse.count(row["new"])!=row["count"]:raise ValueError("Ambiguous complete public carrier inverse")
        inverse=inverse.replace(row["new"],row["old"])
    if inverse!=source:raise ValueError("Complete original public request carrier inverse differs")
    raw=text.encode()
    return raw,dict(schema="hepta.runtime.public-process.observation-public-native-projection.v1",
        baseline=BASE,source=identity(raw),transforms=edits,whole_previous_public_carrier_inverse_exact=True,
        gateway_global_slot=135,body_global_slot=136,request_context_bytes=4096,
        actual_process_factory_required=True,caller_drop_is_not_worker_join=True,
        public_route_qualified=False,whole_runtime_qualified=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();raw=a.original.read_bytes();source,proof=derive(raw)
    if a.original.read_bytes()!=raw:raise ValueError("Original public carrier changed")
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/"observation_public_native_bridge.S").write_bytes(source)
    (a.output/"PROJECTION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")


if __name__=="__main__":main()
