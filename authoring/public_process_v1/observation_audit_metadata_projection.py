#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact reversible metadata dispatch derivation of the admitted retained pump."""
import hashlib

RETAINED_PUMP={"bytes":32175,"sha256":"f179dc1909530cd7af33efbcf3b58bc0ad80e7ffe822f11a2e34a66eaa43dcc2"}
PATH_BEFORE=b"""ja_stat_path:
    cmp qword ptr [r14 + 56], 0
    jne ja_stat_intent_marker
    JA_U32 48
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call ja_path
    mov r12, rax
    mov rdi, [r14 + 40]
    mov esi, 144
    call ja_span
    mov rdx, rax
    mov edi, -100
    mov rsi, r12
    mov r10, [r14 + 48]
    mov eax, 262
    syscall
    jmp ja_kernel_return
"""
PATH_AFTER=b"""ja_stat_path:
    cmp qword ptr [r14 + 56], 0
    jne ja_stat_intent_marker
    JA_U32 48
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call ja_path
    mov rbp, rax
    mov rdi, [r14 + 40]
    mov esi, 144
    call ja_span
    mov r12, rax
    mov edx, 1
    cmp qword ptr [r14 + 48], 0
    je ja_observation_metadata_path
    cmp qword ptr [r14 + 48], 256
    jne ja_invoke_bad
    mov edx, 2
ja_observation_metadata_path:
    mov ecx, -100
    mov r8, rbp
    mov r9, [r14 + 32]
    jmp ja_observation_metadata
"""
FD_BEFORE=b"""ja_stat_fd:
    JA_ZEROS 40,3
    mov rdi, [r14 + 24]
    call ja_handle
    mov r12, rax
    mov rdi, [r14 + 32]
    mov esi, 144
    call ja_span
    mov rdi, r12
    mov rsi, rax
    mov eax, 5
    syscall
    jmp ja_kernel_return
"""
FD_AFTER=b"""ja_stat_fd:
    JA_ZEROS 40,3
    mov rdi, [r14 + 24]
    call ja_handle
    mov rbp, rax
    mov rdi, [r14 + 32]
    mov esi, 144
    call ja_span
    mov r12, rax
    xor edx, edx
    mov ecx, ebp
    xor r8d, r8d
    xor r9d, r9d
    jmp ja_observation_metadata
"""
REPLACEMENTS=(("ordinary-path-metadata",PATH_BEFORE,PATH_AFTER),
              ("borrowed-fd-metadata",FD_BEFORE,FD_AFTER))
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def derive(retained):
    if pin(retained)!=RETAINED_PUMP:raise ValueError("Complete retained pump differs")
    changed=retained
    for name,before,after in REPLACEMENTS:
        if changed.count(before)!=1 or after in changed:raise ValueError("Metadata anchor differs: "+name)
        changed=changed.replace(before,after)
    inverse=changed
    for name,before,after in reversed(REPLACEMENTS):
        if inverse.count(after)!=1:raise ValueError("Metadata inverse anchor differs: "+name)
        inverse=inverse.replace(after,before)
    if inverse!=retained:raise ValueError("Complete metadata inverse differs")
    return changed,{"schema":"hepta.runtime.retained-audit-metadata-projection.v1",
        "before":pin(retained),"after":pin(changed),"whole_inverse_exact":True,
        "replacements":[{"name":name,"before":before.decode(),"after":after.decode()}
            for name,before,after in REPLACEMENTS],
        "private_context_slots":{"metadata_image":288,"process_statx_cell":296},
        "original_generation_end":280,"original_canonical_context_start":512,
        "intent_marker_and_canonical_unchanged":True}
