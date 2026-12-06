#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole-source inverse derivation of the full legacy status carrier."""
import hashlib

CARRIER={"bytes":36237,"sha256":"7f303f5f89e8db5e85b0b26823da89893f85e78a95156253f339107c77c93e80"}
HEADER={"bytes":2760,"sha256":"7efddc8fafc0b127917271700765290de6e8898d41a7e8b38073bd794721e5ad"}

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

class Projection:
    def __init__(self,raw,expected):
        assert pin(raw)==expected
        self.original=raw;self.text=raw.decode();self.edits=[]
    def replace(self,old,new,count=1):
        assert old!=new and self.text.count(old)==count,(old,self.text.count(old),count)
        self.text=self.text.replace(old,new);self.edits.append(dict(old=old,new=new,count=count))
    def block(self,start,stop,new):
        assert self.text.count(start)==self.text.count(stop)==1
        a=self.text.index(start);b=self.text.index(stop,a)
        self.replace(self.text[a:b],new)
    def finish(self,kind):
        restored=self.text
        for row in reversed(self.edits):
            assert restored.count(row["new"])==row["count"],row["new"]
            restored=restored.replace(row["new"],row["old"])
        assert restored.encode()==self.original
        raw=self.text.encode()
        return raw,dict(schema="hepta.runtime.legacy-status-owner-whole-inverse.v1",kind=kind,
            original=pin(self.original),derived=pin(raw),whole_original_restored=True,
            changes=self.edits,behavior_qualification_claimed=False)


CAPABILITY=r'''.Llss_capability:
    LSS_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r14,8
    jne .Llss_capability_invalid
    mov rax,0x31305143534c4a50 /* PJLSCQ01 */
    cmp [r13],rax
    jne .Llss_capability_invalid
    mov rbx,[r12+LSS_CHILD_OUTPUT+8]
    mov rdi,rbx
    xor eax,eax
    mov ecx,88
    cld
    rep stosq
    mov rax,0x31305243534c4a50 /* PJLSCR01 */
    mov [rbx],rax
    mov rax,[r12+LSS_CELL]
    mov rax,[rax]
    mov [rbx+8],rax
    test rax,rax
    jz .Llss_capability_selection
    test al,7
    jnz .Llss_capability_invalid
    mov rdx,[rax]
    mov [rbx+16],rdx
    lea rsi,[rax+88]
    lea rdi,[rbx+24]
    mov ecx,5
    rep movsq
.Llss_capability_selection:
    xor ebp,ebp
.Llss_capability_role:
    mov rdi,[r12+LSS_CAP]
    mov rsi,rbp
    mov rax,rbp
    shl rax,7
    lea rdx,[rbx+rax+64]
    mov ecx,128
    call runtime_observation_legacy_helpers_selected_native
    cmp rax,128
    jne .Llss_capability_error
    inc ebp
    cmp ebp,5
    jb .Llss_capability_role
    mov qword ptr [r15],704
    mov eax,704
    jmp .Llss_capability_return
.Llss_capability_error:
    mov edx,eax
    cmp rax,rdx
    jne .Llss_capability_invalid
    mov edx,LSS_ERROR
    cmp rax,rdx
    jae .Llss_capability_return
.Llss_capability_invalid:
    mov eax,LSS_INVALID
.Llss_capability_return:
    LSS_LEAVE 8

/* The same admitted initial environment and installed cell own every source
 * descriptor. Raw clones remain retained across delivery and all awaits. */
'''

ACQUIRE=r'''.Llss_acquire:
    LSS_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r14,16
    jne .Llss_acquire_invalid
    mov rax,0x31305141534c4a50 /* PJLSAQ01 */
    cmp [r13],rax
    jne .Llss_acquire_invalid
    cmp qword ptr [r13+8],4
    ja .Llss_acquire_invalid
    cmp qword ptr [r12+LSS_OWNED_FD],0
    jne .Llss_acquire_invalid
    cmp qword ptr [r12+LSS_HELPER],0
    jne .Llss_acquire_invalid
    mov rbx,[r12+LSS_CHILD_OUTPUT+8]
    mov rdi,[r12+LSS_CAP]
    mov rsi,[r13+8]
    mov rdx,rbx
    mov ecx,128
    call runtime_observation_legacy_helpers_acquire_native
    cmp rax,128
    jne .Llss_acquire_error
    mov qword ptr [r12+LSS_LAST_FD],-1
    mov qword ptr [r12+LSS_LAST_ROLE],-1
    mov rax,0x3130305245534a50 /* PJSER001 */
    cmp [rbx],rax
    jne .Llss_acquire_invalid
    cmp qword ptr [rbx+8],2
    jne .Llss_acquire_invalid
    mov rdx,[r13+8]
    cmp [rbx+16],rdx
    jne .Llss_acquire_invalid
    cmp qword ptr [rbx+40],0
    jne .Llss_acquire_ready
    mov rax,[rbx+48]
    cmp rax,2147483647
    ja .Llss_acquire_invalid
    mov [r12+LSS_LAST_FD],rax
    mov [r12+LSS_LAST_ROLE],rdx
    cmp rdx,4
    jne .Llss_acquire_borrow
    cmp qword ptr [rbx+56],2
    jne .Llss_acquire_invalid
    inc rax
    mov [r12+LSS_OWNED_FD],rax
    jmp .Llss_acquire_ready
.Llss_acquire_borrow:
    cmp qword ptr [rbx+56],1
    jne .Llss_acquire_invalid
.Llss_acquire_ready:
    mov qword ptr [r15],128
    mov eax,128
    jmp .Llss_acquire_return
.Llss_acquire_error:
    mov edx,eax
    cmp rax,rdx
    jne .Llss_acquire_invalid
    mov edx,LSS_ERROR
    cmp rax,rdx
    jae .Llss_acquire_return
.Llss_acquire_invalid:
    mov eax,LSS_INVALID
.Llss_acquire_return:
    LSS_LEAVE 8

'''

def carrier(original):
    p=Projection(original,CARRIER);r=p.replace
    r("runtime_observation_status_helpers_selected","runtime_observation_legacy_helpers_selected_native",
        p.text.count("runtime_observation_status_helpers_selected"))
    r("runtime_observation_status_helpers_acquire","runtime_observation_legacy_helpers_acquire_native",
        p.text.count("runtime_observation_status_helpers_acquire"))
    r("runtime_observation_status_","runtime_observation_legacy_status_",p.text.count("runtime_observation_status_"))
    r("runtime_observation_native_operation_","runtime_observation_legacy_status_operation_",
        p.text.count("runtime_observation_native_operation_"))
    r("SO_","LSS_",p.text.count("SO_"))
    r(".Lso",".Llss",p.text.count(".Lso"))
    r("/* Mechanical carrier for the HIA installed status owner. The shared helper\n"
      " * registry/status5 capability and immutable startup cell are borrowed.",
      "/* Mechanical carrier for the HIA direct legacy status owner. The shared\n"
      " * registry/initial-env helper capability and immutable cell are borrowed.")
    p.block(".Llss_capability:\n",".Llss_acquire:\n",CAPABILITY)
    p.block(".Llss_acquire:\n","/* The same actual one-snapshot owner",ACQUIRE)
    r("    lea rdi,[r12+LSS_CHILD_OUTPUT]\n    mov esi,512\n",
      "    lea rdi,[r12+LSS_CHILD_OUTPUT]\n    mov esi,704\n")
    r("    cmp rcx,3\n    jb .Llss_filter_invalid\n","    /* Original env-backed memfd may be descriptor zero. */\n")
    r("0x3130304154534a50 /* PJSTA001 */","0x31303041534c4a50 /* PJLSA001 */")
    return p.finish("carrier")

def header(original):
    p=Projection(original,HEADER);r=p.replace
    r("STATUS_OWNER","LEGACY_STATUS_OWNER",p.text.count("STATUS_OWNER"))
    r("status_owner","legacy_status_owner",p.text.count("status_owner"))
    r("runtime_observation_status_clock_native","runtime_observation_legacy_status_clock_native")
    r("status5","legacy_helpers",p.text.count("status5"))
    r("native_operation","legacy_status_operation",p.text.count("native_operation"))
    r(" * Input: PJSTQ001 + wait/key_bytes/operation_bytes/0/0 (48 bytes), then key\n"
      " * and one exact PJONOQ01 status template. HIA owns the final HIAJOBQ1 flags,\n"
      " * original pre-acquisition order, window, elapsed age and 100 ms retry policy.\n"
      " * The actual immutable published cell supplies raw/lifecycle selections.\n",
      " * Public input is the complete PJOOQ001/PJOGR001 status frame, kind=2,\n"
      " * pool=0 and wait=0. Only the public factory supplies this typed frame.\n"
      " * Private PJLSQ001 + wait/key_bytes/template_bytes/0/0 (48 bytes), then\n"
      " * key and that same PJOOQ001 template, additionally exercises original\n"
      " * internal waits. Its key must equal record.idempotency_key (or empty).\n"
      " * HIA owns flags, pre-acquisition order, window, elapsed age and 100 ms\n"
      " * retry policy; only the private helper capability selects installed/env\n"
      " * roles. The process envp must be the one admitted by original startup.\n")
    return p.finish("header")
