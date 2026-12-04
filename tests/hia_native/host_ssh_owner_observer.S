# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Qualification-only raw journal writer. No policy decisions or application callbacks.
.intel_syntax noprefix
.section .text
.global host_ssh_test_observer
host_ssh_test_observer:
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    mov rbx, rdx
.Lobserve_lock:
    xor eax, eax
    mov ecx, 1
    lock cmpxchg DWORD PTR [r12+8], ecx
    jz .Lobserve_locked
    pause
    jmp .Lobserve_lock
.Lobserve_locked:
    cmp QWORD PTR [r12+24], 0
    jne .Lobserve_unlock
    add QWORD PTR [r12+16], rbx
    inc QWORD PTR [r12+32]
.Lobserve_write:
    test rbx, rbx
    jz .Lobserve_unlock
    mov rdi, QWORD PTR [r12]
    mov rsi, r13
    mov rdx, rbx
    mov eax, 1
    syscall
    cmp rax, -4
    je .Lobserve_write
    test rax, rax
    jle .Lobserve_error
    add r13, rax
    sub rbx, rax
    jmp .Lobserve_write
.Lobserve_error:
    mov QWORD PTR [r12+24], rax
.Lobserve_unlock:
    mov DWORD PTR [r12+8], 0
    pop r13
    pop r12
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
