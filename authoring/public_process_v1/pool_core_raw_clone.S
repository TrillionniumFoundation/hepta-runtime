// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
.intel_syntax noprefix
.text
.global pool_core_raw_clone
.hidden pool_core_raw_clone
.type pool_core_raw_clone,@function
pool_core_raw_clone:
    mov [rdi-16], rsi
    mov [rdi-8], rdx
    lea rsi, [rdi-16]
    mov rdx, rcx
    mov r10, rcx
    xor r8d, r8d
    mov edi, 0x350f00
    mov eax, 56
    syscall
    test rax, rax
    jz .Lpool_core_child
    ret
.Lpool_core_child:
    xor ebp, ebp
    pop rax
    pop rdi
    call rax
    xor edi, edi
    mov eax, 60
    syscall
    ud2
.size pool_core_raw_clone,.-pool_core_raw_clone
.section .note.GNU-stack,"",@progbits
