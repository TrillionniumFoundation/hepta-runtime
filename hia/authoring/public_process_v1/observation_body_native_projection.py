#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose the public observation continuation from its admitted mechanical owner.

The previous owner remains byte-for-byte reconstructible.  This projection
changes only private child dispatch and capability binding; the complete HIA
body owns ordering, rejection, completion and output.  It does not implement
the execution route in C or substitute a configuration snapshot.
"""
from pathlib import Path
import argparse
import hashlib
import json

BASE = {"bytes": 27860, "sha256":
        "9a02532ed52c491009e2ce0dc1c20098570aca55334c1fc7c0d8204fe6cdd7de"}

EXECUTE = r'''/* Private child requests are exclusively borrowed by this body.  A completed
 * child is copied before reset.  The same child is polled after WAIT; neither
 * parent HIA nor a child's start executes again until completion delivery. */
.Lob_child_reset:
    push rbx
    mov rbx,rdi
    mov rax,[rbx+OB_CHILD_ACTIVE]
    test rax,rax
    jz .Lob_child_reset_done
    cmp rax,2
    je .Lob_child_reset_preflight
    cmp rax,3
    je .Lob_child_reset_execution
    cmp rax,4
    jne .Lob_child_reset_invalid
    mov rdi,[rbx+OB_FINISH]
    call runtime_observation_finish_reset_native
    jmp .Lob_child_reset_checked
.Lob_child_reset_preflight:
    mov rdi,[rbx+OB_PREFLIGHT]
    call runtime_observation_preflight_reset_native
    jmp .Lob_child_reset_checked
.Lob_child_reset_execution:
    mov rdi,[rbx+OB_EXECUTION]
    call qword ptr [rbx+OB_EXEC_RESET]
.Lob_child_reset_checked:
    test eax,eax
    jnz .Lob_child_reset_done
    mov qword ptr [rbx+OB_CHILD_ACTIVE],0
    jmp .Lob_child_reset_done
.Lob_child_reset_invalid:
    mov eax,OB_INVALID
.Lob_child_reset_done:
    pop rbx
    ret

.Lob_child_drop:
    push rbx
    mov rbx,rdi
    mov rax,[rbx+OB_CHILD_ACTIVE]
    test rax,rax
    jz .Lob_child_drop_done
    cmp rax,2
    je .Lob_child_drop_preflight
    cmp rax,3
    je .Lob_child_drop_execution
    cmp rax,4
    jne .Lob_child_drop_invalid
    mov rdi,[rbx+OB_FINISH]
    call runtime_observation_finish_drop_native
    jmp .Lob_child_drop_checked
.Lob_child_drop_preflight:
    mov rdi,[rbx+OB_PREFLIGHT]
    call runtime_observation_preflight_drop_native
    jmp .Lob_child_drop_checked
.Lob_child_drop_execution:
    mov rdi,[rbx+OB_EXECUTION]
    call qword ptr [rbx+OB_EXEC_DROP]
.Lob_child_drop_checked:
    test eax,eax
    jnz .Lob_child_drop_done
    mov rdi,rbx
    call .Lob_child_reset
    jmp .Lob_child_drop_done
.Lob_child_drop_invalid:
    mov eax,OB_INVALID
.Lob_child_drop_done:
    pop rbx
    ret

/* body, child, input, bytes, extent*. Every callback has its declared u32
 * ABI. Full-width HIA returns are checked in the parent loop, never truncated.
 * Stack +0 is a 24-byte borrowed child view, +24 holds its return code. */
.Lob_execute:
    OB_ENTER 72
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    mov qword ptr [rbp],0
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov qword ptr [rsp+24],0
    test r13,r13
    jz .Lob_execute_capabilities
    cmp r13,3
    ja .Lob_execute_invalid
    mov rax,[r12+OB_CHILD_ACTIVE]
    test rax,rax
    jz .Lob_execute_start
    lea rdx,[r13+1]
    cmp rax,rdx
    jne .Lob_execute_invalid
    jmp .Lob_execute_poll
.Lob_execute_start:
    cmp r13,1
    je .Lob_start_preflight
    cmp r13,2
    je .Lob_start_execution
    /* Decode only the fixed invocation envelope required by the existing
     * finish ABI; all semantic fields remain the original HIA's decisions. */
    cmp r15,64
    jb .Lob_execute_invalid
    mov rax,0x31305153464f4a50 /* PJOFSQ01 */
    cmp [r14],rax
    jne .Lob_execute_invalid
    mov rax,[r14+8]
    cmp rax,1
    jb .Lob_execute_invalid
    cmp rax,2
    ja .Lob_execute_invalid
    mov rax,[r14+32]
    or rax,[r14+40]
    or rax,[r14+48]
    or rax,[r14+56]
    jnz .Lob_execute_invalid
    mov rax,[r14+16]
    add rax,[r14+24]
    jc .Lob_execute_invalid
    add rax,64
    jc .Lob_execute_invalid
    cmp rax,r15
    jne .Lob_execute_invalid
    mov qword ptr [r12+OB_CHILD_ACTIVE],4
    inc qword ptr [r12+OB_FINISH_STARTS]
    mov rdi,[r12+OB_FINISH]
    mov rsi,[r14+8]
    lea rdx,[r14+64]
    mov rcx,[r14+16]
    lea r8,[rdx+rcx]
    mov r9,[r14+24]
    call runtime_observation_finish_start_native
    jmp .Lob_started
.Lob_start_preflight:
    mov qword ptr [r12+OB_CHILD_ACTIVE],2
    inc qword ptr [r12+OB_PREFLIGHT_STARTS]
    mov rdi,[r12+OB_PREFLIGHT]
    mov rsi,r14
    mov rdx,r15
    call runtime_observation_preflight_start_native
    jmp .Lob_started
.Lob_start_execution:
    mov qword ptr [r12+OB_CHILD_ACTIVE],3
    inc qword ptr [r12+OB_EXECUTION_STARTS]
    mov rdi,[r12+OB_EXECUTION]
    mov rsi,r14
    mov rdx,r15
    call qword ptr [r12+OB_EXEC_START]
.Lob_started:
    test eax,eax
    jnz .Lob_execute_start_failed
.Lob_execute_poll:
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov rsi,rsp
    cmp r13,1
    je .Lob_poll_preflight
    cmp r13,2
    je .Lob_poll_execution
    mov rdi,[r12+OB_FINISH]
    call runtime_observation_finish_poll_native
    jmp .Lob_polled
.Lob_poll_preflight:
    mov rdi,[r12+OB_PREFLIGHT]
    call runtime_observation_preflight_poll_native
    jmp .Lob_polled
.Lob_poll_execution:
    mov rdi,[r12+OB_EXECUTION]
    call qword ptr [r12+OB_EXEC_POLL]
.Lob_polled:
    mov eax,eax /* Declared callback return type is uint32_t. */
    mov [rsp+24],rax
    cmp eax,OB_WAIT
    jne .Lob_child_completed
    mov rax,[rsp]
    or rax,[rsp+8]
    or rax,[rsp+16]
    jnz .Lob_execute_invalid
    cmp r13,1
    je .Lob_execute_poll /* All preflight children are synchronous. */
    mov eax,OB_WAIT
    jmp .Lob_execute_return
.Lob_child_completed:
    cmp [rsp+16],rax
    jne .Lob_execute_invalid
    cmp eax,OB_ERROR
    jae .Lob_child_error
    mov edx,32
    cmp r13,1
    jne .Lob_child_code
    mov edx,64
.Lob_child_code:
    cmp rax,rdx
    jne .Lob_execute_invalid
    mov rsi,[rsp+8]
    cmp rsi,rdx
    jb .Lob_execute_invalid
    mov rax,[rsp]
    test rax,rax
    jz .Lob_execute_invalid
    add rax,rsi
    jc .Lob_execute_invalid
    lea rdi,[r12+OB_CHILD_OUTPUT]
    call .Lob_resize
    test eax,eax
    jnz .Lob_child_copy_resource
    mov rdi,[r12+OB_CHILD_OUTPUT+8]
    mov rsi,[rsp]
    mov rcx,[rsp+8]
    cld
    rep movsb
    mov rax,[rsp+8]
    mov [rbp],rax
    jmp .Lob_child_retire
.Lob_child_error:
    cmp qword ptr [rsp],0
    jne .Lob_execute_invalid
    cmp qword ptr [rsp+8],0
    jne .Lob_execute_invalid
    jmp .Lob_child_retire
.Lob_child_copy_resource:
    mov eax,OB_RESOURCE
    mov [rsp+24],rax
    jmp .Lob_child_retire
.Lob_execute_start_failed:
    mov eax,eax
    mov [rsp+24],rax
    cmp eax,OB_ERROR
    jae .Lob_child_retire
    mov eax,OB_INVALID
    mov [rsp+24],rax
.Lob_child_retire:
    mov rdi,r12
    call .Lob_child_reset
    test eax,eax
    jnz .Lob_execute_fault
    mov rax,[rsp+24]
    jmp .Lob_execute_return
.Lob_execute_capabilities:
    cmp qword ptr [r12+OB_CHILD_ACTIVE],0
    jne .Lob_execute_invalid
    cmp r15,8
    jne .Lob_execute_invalid
    mov rax,0x31305143504f4a50 /* PJOPCQ01 */
    cmp [r14],rax
    jne .Lob_execute_invalid
    mov rax,[r12+OB_POOL_INTENT]
    mov rbx,[rax] /* One acquire load on x86-64 from the installed owner. */
    cmp rbx,1
    ja .Lob_execute_invalid
    lea rdi,[r12+OB_CHILD_OUTPUT]
    mov esi,24
    call .Lob_resize
    test eax,eax
    jnz .Lob_execute_resource
    mov rdx,[r12+OB_CHILD_OUTPUT+8]
    mov rax,0x31303043504f4a50 /* PJOPC001 */
    mov [rdx],rax
    mov [rdx+8],rbx
    mov qword ptr [rdx+16],0
    mov qword ptr [rbp],24
    mov eax,24
    jmp .Lob_execute_return
.Lob_execute_fault:
    mov qword ptr [rbp],0
    mov eax,OB_FAULT
    jmp .Lob_execute_return
.Lob_execute_invalid:
    mov qword ptr [rbp],0
    mov eax,OB_INVALID
    jmp .Lob_execute_return
.Lob_execute_resource:
    mov eax,OB_RESOURCE
.Lob_execute_return:
    OB_LEAVE 72

'''

NEW = r'''OB_EXPORT runtime_observation_body_new_native
    OB_ENTER 24
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    test rdi,rdi
    jz .Lob_new_bad
    test rsi,rsi
    jz .Lob_new_bad
    test rsi,7
    jnz .Lob_new_bad
    test rdx,rdx
    jz .Lob_new_bad
    test rcx,rcx
    jz .Lob_new_bad
    test r8,r8
    jz .Lob_new_bad
    mov ecx,5
    mov rax,r15
.Lob_new_binding:
    cmp qword ptr [rax],0
    je .Lob_new_bad
    add rax,8
    dec ecx
    jnz .Lob_new_binding
    xor edi,edi
    mov esi,OB_REQUEST_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lob_new_bad
    mov rbx,rax
    mov [rbx],r12
    mov [rbx+OB_POOL_INTENT],r13
    mov [rbx+OB_PREFLIGHT],r14
    lea rdi,[rbx+OB_EXECUTION]
    mov rsi,r15
    mov ecx,5
    cld
    rep movsq
    mov [rbx+OB_FINISH],rbp
    mov rax,rbx
    jmp .Lob_new_return
.Lob_new_bad:
    xor eax,eax
.Lob_new_return:
    OB_LEAVE 24

'''

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def derive(original):
    if identity(original) != BASE:
        raise ValueError("Complete admitted native operation bridge differs")
    source=original.decode(); text=source; edits=[]
    def change(old,new,count=1):
        nonlocal text
        actual=text.count(old)
        if actual != count: raise ValueError((old[:100],actual,count))
        text=text.replace(old,new)
        edits.append({"old":old,"new":new,"count":count})
    for old,new in (("NO_","OB_"),(".Lno_",".Lob_"),
                    ("runtime_observation_native_operation_","runtime_observation_body_")):
        change(old,new,text.count(old))
    change("""/* Mechanical Linux x86-64 continuation for one native observation operation.
 * HIA owns the absolute deadline, child sequence, wire and public result.
 * The installed release cache and original actor hub are private borrows.
 * No libc, TLS, replacement actor or writable static storage is linked. */""",
"""/* Mechanical Linux x86-64 continuation for the public observation HIA body.
 * One real installed pool-intent cell and exclusively borrowed child owners
 * supply effects. HIA owns all route, error, audit and result decisions.
 * No libc, TLS, public pointers or writable static storage is linked. */""")
    change(".equ OB_CACHE,104\n.equ OB_HUB,112\n", """.equ OB_POOL_INTENT,8
.equ OB_PREFLIGHT,16
.equ OB_EXECUTION,24
.equ OB_EXEC_START,32
.equ OB_EXEC_POLL,40
.equ OB_EXEC_DROP,48
.equ OB_EXEC_RESET,56
.equ OB_FINISH,64
""")
    for old,new in (("OB_TRANSPORT","OB_CHILD_ACTIVE"),
                    ("OB_CLOCK_CALLS","OB_PREFLIGHT_STARTS"),
                    ("OB_PREPARE_CALLS","OB_EXECUTION_STARTS"),
                    ("OB_SUBMIT_CALLS","OB_FINISH_STARTS")):
        change(old,new,text.count(old))
    start=text.index("/* A real monotonic sample.")
    end=text.index(".Lob_enter:\n",start)
    change(text[start:end],EXECUTE)
    start=text.index("OB_EXPORT runtime_observation_body_new_native\n")
    end=text.index("OB_EXPORT runtime_observation_body_start_native\n",start)
    change(text[start:end],NEW)
    change("""/* No yield occurs between clock, preparation and actor submission.
 * Completed pure/physical children are retained before acknowledging HIA.
 * WAIT is exposed only while this same original actor future is pending. */""",
"""/* The synchronous preflight runs to completion in this invocation. WAIT
 * belongs only to the same execution or retained audit child. Completed
 * bytes survive every parent delivery grow without another child start. */""")
    change("0x3130414f4e4f4a50 /* PJONOA01 */","0x31304142574f4a50 /* PJOWBA01 */")
    change("cmp qword ptr [r14+16],7\n", "cmp qword ptr [r14+16],3\n")
    change(".Lob_poll_resume_capture", ".Lob_poll_resume_child",text.count(".Lob_poll_resume_capture"))
    change("""    cmp qword ptr [r14+16],4
    jne .Lob_poll_invalid
""", """    cmp qword ptr [r14+16],2
    jb .Lob_poll_invalid
    cmp qword ptr [r14+16],3
    ja .Lob_poll_invalid
""",2)
    change("0x313030524f4f4a50 /* PJOOR001 */","0x31303052574f4a50 /* PJOWR001 */")
    start=text.index("    cmp qword ptr [rbx+OB_CHILD_ACTIVE],0\n",text.index(".Lob_drop_active:"))
    end=text.index(".Lob_drop_mark:\n",start)
    change(text[start:end],"""    mov rdi,rbx
    call .Lob_child_drop
    test eax,eax
    jnz .Lob_drop_failed
""")
    start=text.index("    cmp qword ptr [r12+OB_CHILD_ACTIVE],0\n",text.index("OB_EXPORT runtime_observation_body_reset_native"))
    end=text.index(".Lob_reset_release_maps:\n",start)
    change(text[start:end],"""    mov rdi,r12
    call .Lob_child_reset
    test eax,eax
    jnz .Lob_reset_failed
""")
    inverse=text
    for row in reversed(edits):
        if inverse.count(row["new"]) != row["count"]:
            raise ValueError("Ambiguous complete bridge inverse")
        inverse=inverse.replace(row["new"],row["old"])
    if inverse != source: raise ValueError("Complete bridge inverse differs")
    raw=text.encode()
    proof={"schema":"hepta.runtime.public-process.observation-body-native-projection.v1",
        "baseline":BASE,"source":identity(raw),"transforms":edits,
        "whole_previous_bridge_inverse_exact":True,
        "fixed_children":["installed-pool-intent","original-preflight","execution-owner","retained-finish"],
        "child_request_borrows_exclusive":True,"wait_children":[2,3],
        "parent_delivery_never_restarts_child":True,
        "allocates_or_resets_operation_deadline":False,
        "public_route_qualified":False}
    return raw,proof

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args(); original=a.original.read_bytes();raw,proof=derive(original)
    if a.original.read_bytes()!=original:raise ValueError("Source changed during projection")
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/"observation_body_native_bridge.S").write_bytes(raw)
    (a.output/"PROJECTION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
if __name__=="__main__":main()
