# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Parent transfer is explicit and keeps the original failed terminal unchanged.
.section .text
.global ssh_master_root_transfer_custody
.type ssh_master_root_transfer_custody,@function
ssh_master_root_transfer_custody:
    PA_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    call pa_identity
    test rax,rax
    jnz pa_return
    test r12,r12
    jz pa_bad
    cmp r13,1048576
    jne pa_bad
    call pa_claim
    jne pa_busy
    cmp qword ptr [rbp+PA_STATUS],0
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_TICKET],0
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_CUSTODY],0
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_OUTPUT+8],2
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_OUTPUT+88],2
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_OUTPUT+72],1
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_OUTPUT+80],1
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_OUTPUT+224],-1
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_OUTPUT+232],-1
    jne pa_busy_locked
    mov rdi,[rbp+PA_WORKER]
    mov esi,16384
    mov rdx,r12
    mov rcx,r13
    mov r8,rbp
    mov r9,[rbp+PA_SPAN]
    call ssh_root_worker_transfer_custody
    test rax,rax
    jnz pa_unlock
    mov [rbp+PA_CUSTODY],r12
    mov [rbp+PA_CUSTODY_BYTES],r13
    xor eax,eax
    jmp pa_unlock
.section .note.GNU-stack,"",@progbits
