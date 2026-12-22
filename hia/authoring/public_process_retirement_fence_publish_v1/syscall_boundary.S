# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Fixed Linux x86-64 ABI only; HIA controls source snapshot, writes and fd lifetime.
.intel_syntax noprefix
.section .text
.global retirement_fence_publish_owner
.type retirement_fence_publish_owner,@function
.hidden retirement_fence_publish_policy
retirement_fence_publish_owner:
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
    cmp r15, 8256
    ja .Lpolicy
    cmp rbx, 128
    jne .Lpolicy
    cmp r9, 9216
    jne .Lpolicy
    mov rdi, r14
    xor eax, eax
    mov ecx, 1152
    rep stosq
    mov rdi, r13
    mov ecx, 16
    rep stosq
.Lpolicy:
    mov rdi, r12
    mov rsi, r15
    mov rdx, r13
    mov rcx, rbx
    mov r8, r14
    mov r9, [rbp-48]
    call retirement_fence_publish_policy
    cmp eax, 1
    jne .Lreturn
    mov rax, [r13]
    cmp rax, 1
    je .Lopen
    cmp rax, 2
    je .Lwrite
    cmp rax, 3
    je .Lfilesync
    cmp rax, 4
    je .Ldirsync
    cmp rax, 5
    je .Lretainedsync
    cmp rax, 6
    je .Llocksync
    cmp rax, 7
    je .Lclose
    ud2
.Lopen:
    mov rdi, [r14+56]
    lea rsi, [r14+256]
    mov rdx, [r14+192]
    mov r10, [r14+200]
    mov eax, 257
    syscall
    jmp .Lobservation
.Lwrite:
    mov rdi, [r14+32]
    lea rsi, [r14+576]
    add rsi, [r14+176]
    mov rdx, [r14+184]
    mov eax, 1
    syscall
    jmp .Lobservation
.Lfilesync:
    mov rdi, [r14+32]
    jmp .Lsync
.Ldirsync:
    mov rdi, [r14+56]
    jmp .Lsync
.Lretainedsync:
    mov rdi, [r14+64]
    jmp .Lsync
.Llocksync:
    mov rdi, [r14+72]
.Lsync:
    mov eax, 74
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
.size retirement_fence_publish_owner,.-retirement_fence_publish_owner
.section .note.GNU-stack,"",@progbits
