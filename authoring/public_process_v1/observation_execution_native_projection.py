#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the private execution continuation with a complete source inverse."""
from pathlib import Path
import argparse
import hashlib
import json

BASE = {"bytes":23678,"sha256":"02e1467ca1b7163fc7e43789cf5ed732a55444e441e4db7f83e4023deb1527be"}

CHILDREN = r'''/* The selected child is exclusively borrowed. Its immutable five-word
 * binding is copied at construction, never accepted from a public frame. */
.Lox_child_reset:
    push rbx
    mov rbx,rdi
    mov rax,[rbx+OX_CHILD_ACTIVE]
    test rax,rax
    jz .Lox_child_reset_done
    cmp rax,8
    ja .Lox_child_reset_invalid
    dec rax
    imul rax,rax,40
    lea rax,[rbx+rax+OX_BINDINGS]
    mov rdi,[rax]
    call qword ptr [rax+32]
    test eax,eax
    jnz .Lox_child_reset_done
    mov qword ptr [rbx+OX_CHILD_ACTIVE],0
    jmp .Lox_child_reset_done
.Lox_child_reset_invalid:
    mov eax,OX_INVALID
.Lox_child_reset_done:
    pop rbx
    ret

.Lox_child_drop:
    push rbx
    mov rbx,rdi
    mov rax,[rbx+OX_CHILD_ACTIVE]
    test rax,rax
    jz .Lox_child_drop_done
    cmp rax,8
    ja .Lox_child_drop_invalid
    dec rax
    imul rax,rax,40
    lea rax,[rbx+rax+OX_BINDINGS]
    mov rdi,[rax]
    call qword ptr [rax+24]
    test eax,eax
    jnz .Lox_child_drop_done
    mov rdi,rbx
    call .Lox_child_reset
    jmp .Lox_child_drop_done
.Lox_child_drop_invalid:
    mov eax,OX_INVALID
.Lox_child_drop_done:
    pop rbx
    ret

/* p, child, retained input, bytes, extent*. The private callbacks declare
 * uint32_t returns; view.code is a full u64 and must equal that result. */
.Lox_execute:
    OX_ENTER 40
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    mov qword ptr [rbp],0
    cmp r13,7
    ja .Lox_execute_invalid
    imul rbx,r13,40
    lea rbx,[r12+rbx+OX_BINDINGS]
    cmp qword ptr [rbx],0
    je .Lox_execute_invalid
    mov rax,[r12+OX_CHILD_ACTIVE]
    test rax,rax
    jz .Lox_execute_start
    lea rdx,[r13+1]
    cmp rax,rdx
    jne .Lox_execute_invalid
    jmp .Lox_execute_poll
.Lox_execute_start:
    lea rax,[r13+1]
    mov [r12+OX_CHILD_ACTIVE],rax
    inc qword ptr [r12+OX_EXECUTION_STARTS]
    mov rdi,[rbx]
    mov rsi,r14
    mov rdx,r15
    call qword ptr [rbx+8]
    test eax,eax
    jnz .Lox_execute_start_failed
.Lox_execute_poll:
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov rdi,[rbx]
    mov rsi,rsp
    call qword ptr [rbx+16]
    mov eax,eax
    mov [rsp+24],rax
    cmp eax,OX_WAIT
    jne .Lox_child_completed
    mov rax,[rsp]
    or rax,[rsp+8]
    or rax,[rsp+16]
    jnz .Lox_execute_invalid
    mov eax,OX_WAIT
    jmp .Lox_execute_return
.Lox_child_completed:
    cmp [rsp+16],rax
    jne .Lox_execute_invalid
    cmp eax,OX_ERROR
    jae .Lox_child_error
    cmp eax,32
    jne .Lox_execute_invalid
    mov rsi,[rsp+8]
    cmp rsi,32
    jb .Lox_execute_invalid
    mov rax,[rsp]
    test rax,rax
    jz .Lox_execute_invalid
    add rax,rsi
    jc .Lox_execute_invalid
    lea rdi,[r12+OX_CHILD_OUTPUT]
    call .Lox_resize
    test eax,eax
    jnz .Lox_child_copy_resource
    mov rdi,[r12+OX_CHILD_OUTPUT+8]
    mov rsi,[rsp]
    mov rcx,[rsp+8]
    cld
    rep movsb
    mov rax,[rsp+8]
    mov [rbp],rax
    jmp .Lox_child_retire
.Lox_child_error:
    cmp qword ptr [rsp],0
    jne .Lox_execute_invalid
    cmp qword ptr [rsp+8],0
    jne .Lox_execute_invalid
    jmp .Lox_child_retire
.Lox_child_copy_resource:
    mov eax,OX_RESOURCE
    mov [rsp+24],rax
    jmp .Lox_child_retire
.Lox_execute_start_failed:
    mov eax,eax
    mov [rsp+24],rax
    cmp eax,OX_ERROR
    jae .Lox_child_retire
    mov eax,OX_INVALID
    mov [rsp+24],rax
.Lox_child_retire:
    mov rdi,r12
    call .Lox_child_reset
    test eax,eax
    jnz .Lox_execute_fault
    mov rax,[rsp+24]
    jmp .Lox_execute_return
.Lox_execute_fault:
    mov qword ptr [rbp],0
    mov eax,OX_FAULT
    jmp .Lox_execute_return
.Lox_execute_invalid:
    mov qword ptr [rbp],0
    mov eax,OX_INVALID
.Lox_execute_return:
    OX_LEAVE 40

'''

NEW = r'''OX_EXPORT runtime_observation_execution_new_native
    OX_ENTER 8
    mov r12,rdi
    mov r13,rsi
    test rdi,rdi
    jz .Lox_new_bad
    test rsi,rsi
    jz .Lox_new_bad
    mov rax,rsi
    mov ecx,8
.Lox_new_bindings:
    mov rdx,[rax]
    or rdx,[rax+8]
    or rdx,[rax+16]
    or rdx,[rax+24]
    or rdx,[rax+32]
    jz .Lox_new_binding_next
    cmp qword ptr [rax],0
    je .Lox_new_bad
    cmp qword ptr [rax+8],0
    je .Lox_new_bad
    cmp qword ptr [rax+16],0
    je .Lox_new_bad
    cmp qword ptr [rax+24],0
    je .Lox_new_bad
    cmp qword ptr [rax+32],0
    je .Lox_new_bad
.Lox_new_binding_next:
    add rax,40
    dec ecx
    jnz .Lox_new_bindings
    xor edi,edi
    mov esi,OX_REQUEST_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lox_new_bad
    mov rbx,rax
    mov [rbx],r12
    lea rdi,[rbx+OX_BINDINGS]
    mov rsi,r13
    mov ecx,40
    cld
    rep movsq
    mov rax,rbx
    jmp .Lox_new_return
.Lox_new_bad:
    xor eax,eax
.Lox_new_return:
    OX_LEAVE 8

'''


def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}


def derive(original):
    if identity(original) != BASE:
        raise ValueError("Complete original observation body carrier differs")
    source = original.decode(); text = source; edits = []
    def change(old, new, count=1):
        nonlocal text
        if text.count(old) != count:
            raise ValueError((old[:120], text.count(old), count))
        text = text.replace(old, new)
        edits.append({"old":old,"new":new,"count":count})
    for old,new in (("OB_","OX_"),(".Lob_",".Lox_"),
                    ("runtime_observation_body_","runtime_observation_execution_")):
        change(old,new,text.count(old))
    change("""/* Mechanical Linux x86-64 continuation for the public observation HIA body.
 * One real installed pool-intent cell and exclusively borrowed child owners
 * supply effects. HIA owns all route, error, audit and result decisions.
 * No libc, TLS, public pointers or writable static storage is linked. */""",
"""/* Mechanical Linux x86-64 continuation for the HIA execution dispatch.
 * HIA alone selects one of eight original route owners. Immutable private
 * callback bindings retain the same child through waiting and delivery.
 * No libc, TLS, public capability pointers or writable static storage. */""")
    start = text.index(".equ OX_POOL_INTENT,")
    end = text.index(".equ OX_BUSY,",start)
    change(text[start:end],".equ OX_BINDINGS,1024\n")
    start = text.index("/* Private child requests are exclusively borrowed")
    end = text.index(".Lox_enter:\n",start)
    change(text[start:end],CHILDREN)
    start = text.index("OX_EXPORT runtime_observation_execution_new_native\n")
    end = text.index("OX_EXPORT runtime_observation_execution_start_native\n",start)
    change(text[start:end],NEW)
    change("""/* The synchronous preflight runs to completion in this invocation. WAIT
 * belongs only to the same execution or retained audit child. Completed
 * bytes survive every parent delivery grow without another child start. */""",
"""/* WAIT belongs to the same selected execution child. A completed child
 * is copied before reset; delivery retries never re-enter its start. */""")
    change("0x31304142574f4a50 /* PJOWBA01 */","0x3130414f584f4a50 /* PJOXOA01 */")
    change("    cmp qword ptr [r14+16],3\n", "    cmp qword ptr [r14+16],7\n", 3)
    change("    cmp qword ptr [r14+16],2\n    jb .Lox_poll_invalid\n    cmp qword ptr [r14+16],7\n",
        "    /* All eight selected children may own a real pending future. */\n    cmp qword ptr [r14+16],7\n", 2)
    change("0x31303052574f4a50 /* PJOWR001 */","0x313030524f4f4a50 /* PJOOR001 */")
    inverse = text
    for row in reversed(edits):
        if not row["new"]:
            # Deletions have explicit disjoint predecessor anchors below.
            raise ValueError("Empty inverse transform is not admissible")
        if inverse.count(row["new"]) != row["count"]:
            raise ValueError("Ambiguous complete execution carrier inverse")
        inverse = inverse.replace(row["new"],row["old"])
    if inverse != source:
        raise ValueError("Complete execution carrier inverse differs")
    raw = text.encode()
    return raw, {"schema":"hepta.runtime.public-process.observation-execution-native-projection.v1",
        "baseline":BASE,"source":identity(raw),"transforms":edits,
        "whole_previous_body_carrier_inverse_exact":True,"private_child_bindings":8,
        "binding_bytes":40,"callback_return_abi":"uint32_t","hia_return_abi":"full uint64_t checked",
        "child_borrows_exclusive":True,"wait_restarts_child":False,
        "missing_selected_binding":"private ABI INVALID; never a fallback or public result",
        "owns_or_resets_deadline":False,"public_route_qualified":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args(); original=a.original.read_bytes(); raw,proof=derive(original)
    if a.original.read_bytes()!=original:
        raise ValueError("Original body carrier changed during projection")
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/"observation_execution_native_bridge.S").write_bytes(raw)
    (a.output/"PROJECTION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")


if __name__=="__main__":main()
