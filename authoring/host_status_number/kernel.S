/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Byte transport only. Numeric grammar, rounding and rendering are in HIA.
 */
.intel_syntax noprefix
.global _start
.section .text
_start:
    and rsp, -16
    xor r12d, r12d
.Lread:
    xor eax, eax
    xor edi, edi
    lea rsi, [rip+input]
    add rsi, r12
    mov edx, 8388641
    sub rdx, r12
    syscall
    cmp rax, -4
    je .Lread
    test rax, rax
    js .Lrefused
    jz .Lcall
    add r12, rax
    cmp r12, 8388640
    ja .Lrefused
    jmp .Lread
.Lcall:
    lea rdi, [rip+input]
    mov rsi, r12
    lea rdx, [rip+output]
    mov ecx, 256
    lea r8, [rip+workspace]
    mov r9d, 16384
    call native_image
    cmp rax, 256
    ja .Lrefused
    mov r13, rax
    xor r14d, r14d
.Lwrite:
    cmp r14, r13
    je .Lsuccess
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+output]
    add rsi, r14
    mov rdx, r13
    sub rdx, r14
    syscall
    cmp rax, -4
    je .Lwrite
    test rax, rax
    jle .Lrefused
    add r14, rax
    jmp .Lwrite
.Lsuccess:
    xor edi, edi
    mov eax, 60
    syscall
.Lrefused:
    mov edi, 65
    mov eax, 60
    syscall
.balign 16
native_image:
    .incbin "__HIA_IMAGE__"
.section .bss
.balign 4096
input:
    .skip 8388641
.balign 4096
output:
    .skip 256
.balign 4096
workspace:
    .skip 16384
.section .note.GNU-stack,"",@progbits
