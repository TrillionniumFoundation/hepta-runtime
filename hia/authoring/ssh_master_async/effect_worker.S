# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# This addition is assembled with the completely reversible original worker.
# All syscall work is selected by a fixed, bound native master actor.
.section .text
.global ssh_root_worker_bind_effects
.type ssh_root_worker_bind_effects,@function
ssh_root_worker_bind_effects:
    RW_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    call rw_identity
    test rax,rax
    jnz rw_return
    test r12,r12
    jz rw_bad
    cmp r13,1048576
    jne rw_bad
    mov rax,0x3130303046454d48
    cmp [r12],rax
    jne rw_bad
    cmp [r12+8],r12
    jne rw_bad
    cmp [r12+16],rbp
    jne rw_bad
    cmp qword ptr [r12+64],0
    jne rw_busy
    call rw_claim
    jne rw_busy
    cmp qword ptr [rbp+RW_ACCEPTING],1
    jne rw_busy_locked
    cmp qword ptr [rbp+RW_PENDING],0
    jne rw_busy_locked
    cmp qword ptr [rbp+RW_REQUESTED],0
    jne rw_busy_locked
    cmp qword ptr [rbp+RW_STOPPING],0
    jne rw_busy_locked
    cmp qword ptr [rbp+200],0
    jne rw_busy_locked
    cmp qword ptr [rbp+RW_EFFECT_CONTEXT],0
    jne rw_busy_locked
    # Reserve the parent's persistent claim while installing the actor.
    # A concurrent pure parent start either wins before this CAS (bind refuses)
    # or acquires zero only after the complete immutable actor is visible.
    xor eax,eax
    lock cmpxchg [rbp+200],r12
    jne rw_busy_locked
    mov [rbp+RW_EFFECT_CONTEXT],r12
    mov [rbp+RW_EFFECT_BYTES],r13
    mov qword ptr [rbp+200],0
    xor eax,eax
    jmp rw_unlock_return
.section .note.GNU-stack,"",@progbits
