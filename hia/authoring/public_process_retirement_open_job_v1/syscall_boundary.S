# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Fixed syscall dispatch; HIA owns traversal, creation, validation and fd pins.
.intel_syntax noprefix
.section .text
.global retirement_open_job_owner
.type retirement_open_job_owner,@function
.hidden retirement_open_job_policy
retirement_open_job_owner:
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
    cmp r15, 33
    jb .Lpolicy
    cmp r15, 65568
    ja .Lpolicy
    lea rax, [r15*8-120]
    cmp rbx, rax
    jne .Lpolicy
    lea rax, [r15*2+1024]
    cmp r9, rax
    jne .Lpolicy
    mov rdi, r14
    mov rcx, r9
    xor eax, eax
    rep stosb
    mov rdi, r13
    mov rcx, rbx
    rep stosb
.Lpolicy:
    mov rdi, r12
    mov rsi, r15
    mov rdx, r13
    mov rcx, rbx
    mov r8, r14
    mov r9, [rbp-48]
    call retirement_open_job_policy
    cmp eax, 1
    jne .Lreturn
    mov rax, [r13]
    cmp rax, 1
    je .Lroot
    cmp rax, 2
    je .Lchild
    cmp rax, 3
    je .Lfstat
    cmp rax, 4
    je .Leuid
    cmp rax, 5
    je .Lmkdir
    cmp rax, 6
    je .Lsync
    cmp rax, 7
    je .Lchdir
    ud2
.Lroot:
    mov rdi, -100
    lea rsi, [r14+256]
    mov edx, 2818048
    xor r10d, r10d
    mov eax, 257
    syscall
    jmp .Lobservation
.Lchild:
    mov rdi, [r14+40]
    mov rsi, [r14+128]
    add rsi, r14
    mov rdx, [r14+136]
    xor r10d, r10d
    mov eax, 257
    syscall
    jmp .Lobservation
.Lfstat:
    mov rdi, [r14+40]
    lea rsi, [r14+512]
    mov eax, 5
    syscall
    jmp .Lobservation
.Leuid:
    mov eax, 107
    syscall
    jmp .Lobservation
.Lmkdir:
    mov rdi, [r14+40]
    mov rsi, [r14+128]
    add rsi, r14
    mov edx, 448
    mov eax, 258
    syscall
    jmp .Lobservation
.Lsync:
    mov rdi, [r14+40]
    mov eax, 74
    syscall
    jmp .Lobservation
.Lchdir:
    mov rdi, [r14+40]
    mov eax, 81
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
.size retirement_open_job_owner,.-retirement_open_job_owner
.section .note.GNU-stack,"",@progbits
