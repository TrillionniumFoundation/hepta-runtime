# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Fixed Linux x86-64 syscall ABI. Directory parsing and workflow belong to HIA.
.intel_syntax noprefix
.section .text
.global retirement_namespace_owner
.type retirement_namespace_owner,@function
.hidden retirement_namespace_policy
retirement_namespace_owner:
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
    cmp rbx, 64
    jne .Lpolicy
    cmp r9, 4352
    jne .Lpolicy
    mov rdi, r14
    xor eax, eax
    mov ecx, 544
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
    call retirement_namespace_policy
    cmp eax, 1
    jne .Lreturn
    mov rax, [r13]
    cmp rax, 1
    je .Lopen
    cmp rax, 2
    je .Lread
    cmp rax, 3
    je .Lclose
    ud2
.Lopen:
    mov rdi, [r14+96]
    lea rsi, [r14+192]
    mov edx, 720896
    xor r10d, r10d
    mov eax, 257
    syscall
    jmp .Lobservation
.Lread:
    mov rdi, [r14+24]
    lea rsi, [r14+256]
    mov edx, 4096
    mov eax, 217
    syscall
    jmp .Lobservation
.Lclose:
    mov rdi, [r14+24]
    mov eax, 3
    syscall
.Lobservation:
    mov [r14+8], rax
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
.size retirement_namespace_owner,.-retirement_namespace_owner
.section .note.GNU-stack,"",@progbits
