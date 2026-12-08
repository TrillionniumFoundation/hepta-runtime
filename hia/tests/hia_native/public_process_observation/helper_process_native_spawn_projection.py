#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Test-only, exactly reversible five-site helper syscall observation."""
import hashlib

SOURCE = dict(bytes=36637,sha256="d12878f46e2ff1db624b401ee84782e0dfcfe7681104aca9873e07300ba01d3e")
SITES = (
    ("write",b"    mov rsi,rbx\n    mov eax,1\n    syscall\n"),
    ("socketpair",b"    lea r10,[rsp+32]\n    mov eax,53\n    syscall\n"),
    ("fork",b".Lhp_e_fork:\n    mov eax,57\n    syscall\n"),
    ("stream",b"    xor r9d,r9d\n    mov eax,ebx\n    syscall\n"),
    ("waitpid",b"    xor r10d,r10d\n    mov eax,61\n    syscall\n"),
)
MACRO = br"""/* Qualification-only syscall forwarding; absent from production. */
.macro HP_SPAWN_TEST_SYSCALL
    pushfq
    sub rsp,64
    mov [rsp],rax
    mov [rsp+8],rdi
    mov [rsp+16],rsi
    mov [rsp+24],rdx
    mov [rsp+32],r10
    mov [rsp+40],r8
    mov [rsp+48],r9
    mov rdi,rsp
    mov r11,rsp
    and rsp,-16
    sub rsp,16
    mov [rsp],r11
    call test_helper_spawn_syscall
    mov r11,[rsp]
    mov rsp,r11
    mov rdi,[rsp+8]
    mov rsi,[rsp+16]
    mov rdx,[rsp+24]
    mov r10,[rsp+32]
    mov r8,[rsp+40]
    mov r9,[rsp+48]
    add rsp,64
    popfq
.endm
"""

def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def derive(source):
    assert pin(source)==SOURCE
    changed=source;rows=[]
    assert b"HP_SPAWN_TEST_SYSCALL" not in source
    for name,before in SITES:
        after=before.replace(b"    syscall\n",b"    HP_SPAWN_TEST_SYSCALL\n")
        assert changed.count(before)==1 and after not in changed,name
        changed=changed.replace(before,after)
        rows.append(dict(site=name,before=pin(before),after=pin(after)))
    result=MACRO+changed
    inverse=result[len(MACRO):]
    for _name,before in reversed(SITES):
        after=before.replace(b"    syscall\n",b"    HP_SPAWN_TEST_SYSCALL\n")
        assert inverse.count(after)==1
        inverse=inverse.replace(after,before)
    assert inverse==source
    return result,dict(original=pin(source),derived=pin(result),macro=pin(MACRO),sites=rows,
        whole_source_inverse_exact=True,all_other_source_bytes_unchanged=True,
        original_clone_exit_and_stack_unmap_instructions_unchanged=True,
        production_source_changed=False,test_only=True)
