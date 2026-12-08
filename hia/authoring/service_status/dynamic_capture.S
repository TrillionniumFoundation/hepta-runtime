# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Physical capacity for one HIA-accepted append. No truncation or byte ceiling.
# request, stream identity (1 or 2), required total -> 0 or negative errno.
.global ssh_alloc
.global ssh_free
ssh_service_reserve:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r15, rdx
    cmp rsi, 1
    je .Lservice_stdout
    cmp rsi, 2
    jne .Lservice_invalid
    lea r12, [r12+R_STDERR]
    jmp .Lservice_capacity
.Lservice_stdout:
    lea r12, [r12+R_STDOUT]
.Lservice_capacity:
    mov rdi, [r12+8]
    cmp r15, rdi
    jbe .Lservice_ready
.Lservice_grow:
    shl rdi, 1
    jc .Lservice_resource
    test rdi, rdi
    jle .Lservice_resource
    cmp rdi, r15
    jb .Lservice_grow
    call ssh_alloc
    test rax, rax
    js .Lservice_return
    mov r13, rax
    mov r14, rdx
    mov rdi, rax
    mov rsi, [r12]
    mov rdx, [r12+16]
    call ssh_copy
    mov rdi, [r12]
    mov rsi, [r12+8]
    mov [r12], r13
    mov [r12+8], r14
    call ssh_free
.Lservice_ready:
    xor eax, eax
    jmp .Lservice_return
.Lservice_resource:
    mov rax, -12
    jmp .Lservice_return
.Lservice_invalid:
    mov rax, -71
.Lservice_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
