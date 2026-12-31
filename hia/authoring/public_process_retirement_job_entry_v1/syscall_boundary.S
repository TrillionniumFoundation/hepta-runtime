# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Fixed Linux x86-64 syscall ABI. HIA owns workflow and identity decisions.
.intel_syntax noprefix
.section .text
.global retirement_job_entry_owner
.type retirement_job_entry_owner,@function
.hidden retirement_job_entry_policy
retirement_job_entry_owner:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov r12, rdi
    mov r15, rsi
    mov r13, rdx
    mov rbx, rcx
    mov r14, r8
    mov [rbp-48], r9
    # Wrong extents go directly to the HIA size-refusal entry.
    cmp r15, 224
    jne .Lpolicy
    cmp rbx, 64
    jne .Lpolicy
    cmp r9, 768
    jne .Lpolicy
    mov rdi, r14
    xor eax, eax
    mov ecx, 96
    rep stosq
    mov rdi, r13
    mov ecx, 8
    rep stosq
.Lpolicy:
    mov rdi, r12
    mov rsi, r15
    mov rdx, r13
    mov rcx, rbx
    mov r8, r14
    mov r9, [rbp-48]
    call retirement_job_entry_policy
    cmp eax, 1
    jne .Lreturn
    mov rax, [r13]
    cmp rax, 1
    je .Lfstat
    cmp rax, 2
    je .Lstatat
    cmp rax, 3
    je .Leuid
    cmp rax, 4
    je .Lsync
    ud2
.Lfstat:
    mov rdi, [r14+56]
    lea rsi, [r14+128]
    mov eax, 5
    syscall
    jmp .Lobservation
.Lstatat:
    mov rdi, [r14+48]
    lea rsi, [r14+576]
    lea rdx, [r14+272]
    mov r10d, 256
    mov eax, 262
    syscall
    jmp .Lobservation
.Leuid:
    mov eax, 107
    syscall
    jmp .Lobservation
.Lsync:
    mov rdi, [r14+48]
    mov eax, 74
    syscall
.Lobservation:
    mov [r14+16], rax
    jmp .Lpolicy
.Lreturn:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.size retirement_job_entry_owner,.-retirement_job_entry_owner
.section .note.GNU-stack,"",@progbits
