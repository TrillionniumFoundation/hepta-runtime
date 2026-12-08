# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Appended to the exact qualified parent. The complete original effect frame
# is compared under the same parent lock immediately before its original ack.
.section .text
.global ssh_master_root_bound_ack
.type ssh_master_root_bound_ack,@function
ssh_master_root_bound_ack:
    PA_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,r8
    mov r14,rcx
    mov r15,r9
    call pa_identity
    test rax,rax
    jnz pa_return
    test r15,r15
    jz pa_bad
    cmp r13,83072
    ja pa_bad
    test r13,r13
    jz .Lpa_bound_lock
    test r14,r14
    jz pa_bad
.Lpa_bound_lock:
    call pa_claim
    jne pa_busy
    cmp qword ptr [rbp+PA_STATUS],2
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_EFFECT],1
    je pa_bad_locked
    lea rsi,[rbp+PA_OUTPUT]
    mov rdi,r15
    mov ecx,83200/8
    cld
    repe cmpsq
    jne pa_bad_locked
    mov rsi,r14
    jmp pa_build_ack
.section .note.GNU-stack,"",@progbits
