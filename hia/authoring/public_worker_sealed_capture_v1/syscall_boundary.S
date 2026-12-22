# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Fixed Linux x86-64 syscall ABI; all policy and byte comparisons belong to HIA.
.intel_syntax noprefix
.section .text
.global worker_seal_owner
.type worker_seal_owner,@function
.hidden worker_seal_policy
worker_seal_owner:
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
    jb .Lpolicy
    cmp r15, 1048640
    ja .Lpolicy
    cmp rbx, 64
    jne .Lpolicy
    cmp r9, 2098176
    jne .Lpolicy
    mov rdi, r14
    xor eax, eax
    mov ecx, 262272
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
    call worker_seal_policy
    cmp eax, 1
    jne .Lreturn
    mov rax, [r13]
    cmp rax, 1
    je .Lcreate
    cmp rax, 2
    je .Lmode
    cmp rax, 3
    je .Lwrite
    cmp rax, 4
    je .Ladd
    cmp rax, 5
    je .Lget
    cmp rax, 6
    je .Lread
    cmp rax, 7
    je .Lseek
    cmp rax, 8
    je .Lclose
    ud2
.Lcreate:
    lea rdi, [r14+192]
    mov esi, 3
    mov eax, 319
    syscall
    jmp .Lobservation
.Lmode:
    mov rdi, [r14+24]
    mov rsi, [r14+96]
    mov eax, 91
    syscall
    jmp .Lobservation
.Lwrite:
    mov rdi, [r14+24]
    mov rax, [r14+40]
    lea rsi, [r14+512+rax]
    mov rdx, [r14+56]
    sub rdx, rax
    mov eax, 1
    syscall
    jmp .Lobservation
.Ladd:
    mov rdi, [r14+24]
    mov esi, 1033
    mov edx, 15
    mov eax, 72
    syscall
    jmp .Lobservation
.Lget:
    mov rdi, [r14+24]
    mov esi, 1034
    xor edx, edx
    mov eax, 72
    syscall
    jmp .Lobservation
.Lread:
    mov rdi, [r14+24]
    lea rsi, [r14+1049088]
    mov rdx, [r14+56]
    inc rdx
    xor r10d, r10d
    mov eax, 17
    syscall
    jmp .Lobservation
.Lseek:
    mov rdi, [r14+24]
    xor esi, esi
    xor edx, edx
    mov eax, 8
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
.size worker_seal_owner,.-worker_seal_owner
.section .note.GNU-stack,"",@progbits
