# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Appended to the whole-inverse original owned worker plus master actor.
.section .text
.global ssh_root_worker_transfer_custody
.type ssh_root_worker_transfer_custody,@function
ssh_root_worker_transfer_custody:
    RW_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    mov r14,r8
    mov r15,r9
    call rw_identity
    test rax,rax
    jnz rw_return
    test r12,r12
    jz rw_bad
    cmp r13,1048576
    jne rw_bad
    test r14,r14
    jz rw_bad
    cmp [rbp+200],r14
    jne rw_bad
    cmp qword ptr [r14+40],1
    jne rw_busy
    call rw_claim
    jne rw_busy
    cmp qword ptr [rbp+RW_ACCEPTING],1
    jne rw_busy_locked
    cmp qword ptr [rbp+RW_PENDING],0
    jne rw_busy_locked
    cmp qword ptr [rbp+RW_STOPPING],0
    jne rw_busy_locked
    cmp qword ptr [rbp+RW_CUSTODY],0
    jne rw_busy_locked
    mov rax,[rbp+RW_REQUESTED]
    cmp rax,[rbp+RW_COMPLETED]
    jne rw_busy_locked
    cmp rax,[rbp+RW_RECEIVED]
    jne rw_busy_locked
    mov rdi,[rbp+RW_EFFECT_CONTEXT]
    test rdi,rdi
    jz rw_bad_locked
    mov rsi,[rbp+RW_EFFECT_BYTES]
    call ssh_master_effects_retireable
    test rax,rax
    jnz rw_unlock_return
    mov rdi,r12
    mov rsi,r13
    mov rdx,[rbp+RW_ROOT]
    mov ecx,57344
    mov r8,r14
    mov r9,r15
    call ssh_root_custody_accept
    test rax,rax
    jnz rw_unlock_return
    mov [rbp+RW_CUSTODY],r12
    mov [rbp+RW_CUSTODY_BYTES],r13
    xor eax,eax
    jmp rw_unlock_return
.section .note.GNU-stack,"",@progbits
