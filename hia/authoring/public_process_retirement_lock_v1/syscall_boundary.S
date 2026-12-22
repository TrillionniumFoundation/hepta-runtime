# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Fixed Linux x86-64 syscall ABI; HIA owns path, flags and fd lifetime.
.intel_syntax noprefix
.section .text
.global retirement_lock_owner
.type retirement_lock_owner,@function
.hidden retirement_lock_policy
retirement_lock_owner:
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
    cmp r15, 64
    jne .Lpolicy
    cmp rbx, 96
    jne .Lpolicy
    cmp r9, 1024
    jne .Lpolicy
    mov rdi, r14
    xor eax, eax
    mov ecx, 128
    rep stosq
    mov rdi, r13
    mov ecx, 12
    rep stosq
.Lpolicy:
    mov rdi, r12
    mov rsi, r15
    mov rdx, r13
    mov rcx, rbx
    mov r8, r14
    mov r9, [rbp-48]
    call retirement_lock_policy
    cmp eax, 1
    jne .Lreturn
    mov rax, [r13]
    cmp rax, 1
    je .Lopen
    cmp rax, 2
    je .Lfstat
    cmp rax, 3
    je .Lstatat
    cmp rax, 4
    je .Leuid
    cmp rax, 5
    je .Lflock
    cmp rax, 6
    je .Lclose
    ud2
.Lopen:
    mov rdi, [r14+56]
    lea rsi, [r14+640]
    mov rdx, [r14+424]
    mov r10, [r14+432]
    mov eax, 257
    syscall
    jmp .Lobservation
.Lfstat:
    mov rdi, [r14+32]
    lea rsi, [r14+128]
    mov eax, 5
    syscall
    jmp .Lobservation
.Lstatat:
    mov rdi, [r14+56]
    lea rsi, [r14+640]
    lea rdx, [r14+272]
    mov r10d, 256
    mov eax, 262
    syscall
    jmp .Lobservation
.Leuid:
    mov eax, 107
    syscall
    jmp .Lobservation
.Lflock:
    mov rdi, [r14+32]
    mov rsi, [r14+416]
    mov eax, 73
    syscall
    jmp .Lobservation
.Lclose:
    mov rdi, [r14+32]
    mov eax, 3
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
.size retirement_lock_owner,.-retirement_lock_owner
.section .note.GNU-stack,"",@progbits
