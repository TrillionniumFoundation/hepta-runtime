# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Physical lifetime of a caller's earlier original HIA Admission instance.
# The phase CAS, token publication, active checks and commit are HIA decisions.
.intel_syntax noprefix
.section .text
.equ X_MAGIC, 0x3130434e41435348
.equ X_BOUND, 32
.equ X_ENTRY_PRESENT, 40
.equ X_SELF, 80
.equ C_CANCEL_ALLOCATED, 3072
.equ C_CANCEL_FREED, 3080

# Capability methods require an already held reference for their full call.
ssh_cancellation_identity:
    test rdi, rdi
    jz .Lx_invalid
    mov rax, X_MAGIC
    cmp QWORD PTR [rdi], rax
    jne .Lx_invalid
    cmp QWORD PTR [rdi+X_SELF], rdi
    jne .Lx_invalid
    cmp QWORD PTR [rdi+R_REFS], 0
    je .Lx_invalid
    cmp QWORD PTR [rdi+R_CANCEL_PTR], 0
    jne .Lx_invalid
    cmp QWORD PTR [rdi+R_GENERATION], 0
    je .Lx_invalid
    lea rax, [rdi+R_ADM_WORK]
    cmp QWORD PTR [rdi+R_ADMISSION+24], rax
    jne .Lx_invalid
    mov rdi, QWORD PTR [rdi+R_CTX]
    jmp ssh_identity
.Lx_invalid:
    mov rax, -22
    ret

# cap, selected ctx, original options. No reference/Entry is consumed on error.
ssh_cancellation_match:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    call ssh_cancellation_identity
    test rax, rax
    jnz .Lx_match_return
    cmp QWORD PTR [r12+R_CTX], r13
    jne .Lx_match_invalid
    mov rax, QWORD PTR [r14+56]
    cmp QWORD PTR [r12+R_GENERATION], rax
    jne .Lx_match_invalid
    mov rax, QWORD PTR [r14]
    cmp QWORD PTR [r12+R_DEADLINE_LO], rax
    jne .Lx_match_invalid
    mov rax, QWORD PTR [r14+8]
    cmp QWORD PTR [r12+R_DEADLINE_HI], rax
    jne .Lx_match_invalid
    xor eax, eax
    cmp QWORD PTR [r14+16], 0
    setne al
    cmp QWORD PTR [r12+X_ENTRY_PRESENT], rax
    jne .Lx_match_invalid
    xor eax, eax
    jmp .Lx_match_return
.Lx_match_invalid:
    mov rax, -22
.Lx_match_return:
    pop r14
    pop r13
    pop r12
    ret

# new(ctx, original_options[64]): final two words must be zero. The Entry
# remains caller-owned; only its presence and the original deadline are bound.
.global ssh_direct_cancellation_new
ssh_direct_cancellation_new:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r14, rsi
    call ssh_identity
    test rax, rax
    jnz .Lx_new_return
    test r14, r14
    jz .Lx_new_invalid
    cmp QWORD PTR [r14+48], 0
    jne .Lx_new_invalid
    cmp QWORD PTR [r14+56], 0
    jne .Lx_new_invalid
    mov edi, R_BYTES
    call ssh_alloc
    test rax, rax
    js .Lx_new_return
    mov r13, rax
    mov rax, X_MAGIC
    mov QWORD PTR [r13], rax
    mov QWORD PTR [r13+R_CTX], r12
    mov QWORD PTR [r13+R_REFS], 1
    mov QWORD PTR [r13+X_SELF], r13
    mov rax, QWORD PTR [r14]
    mov QWORD PTR [r13+R_DEADLINE_LO], rax
    mov rax, QWORD PTR [r14+8]
    mov QWORD PTR [r13+R_DEADLINE_HI], rax
    xor eax, eax
    cmp QWORD PTR [r14+16], 0
    setne al
    mov QWORD PTR [r13+X_ENTRY_PRESENT], rax
    lock inc QWORD PTR [r12+C_CANCEL_ALLOCATED]
    mov rax, QWORD PTR [r12+C_GENERATION]
.Lx_new_generation:
    test rax, rax
    jz .Lx_new_exhausted
    cmp rax, -1
    je .Lx_new_exhausted
    lea rdx, [rax+1]
    lock cmpxchg QWORD PTR [r12+C_GENERATION], rdx
    jne .Lx_new_generation
    mov QWORD PTR [r13+R_GENERATION], rax
    lea rdi, [r13+R_ADMISSION]
    mov esi, 1
    lea rdx, [rip+ssh_hia_admission]
    lea rcx, [r13+R_ADM_WORK]
    mov r8d, 256
    lea r9, [r13+R_ADM_OUT]
    mov r10d, 320
    call ssh_policy_init
    mov rdi, r13
    xor esi, esi
    mov rdx, QWORD PTR [r13+X_ENTRY_PRESENT]
    xor ecx, ecx
    xor r8d, r8d
    xor r9d, r9d
    call ssh_admission
    cmp eax, 320
    jne .Lx_new_protocol
    test rdx, rdx
    jnz .Lx_new_protocol
    mov rax, r13
    jmp .Lx_new_return
.Lx_new_exhausted:
    mov rdi, r12
    call ssh_core_stop
    mov r14, -75
    jmp .Lx_new_free
.Lx_new_protocol:
    mov r14, -71
.Lx_new_free:
    lock inc QWORD PTR [r12+C_CANCEL_FREED]
    mov rdi, r13
    mov esi, R_BYTES
    call ssh_free
    mov rax, r14
    jmp .Lx_new_return
.Lx_new_invalid:
    mov rax, -22
.Lx_new_return:
    pop r14
    pop r13
    pop r12
    ret

.global ssh_direct_cancellation_retain
ssh_direct_cancellation_retain:
    push r12
    mov r12, rdi
    call ssh_cancellation_identity
    test rax, rax
    jnz .Lx_retain_return
    mov rax, QWORD PTR [r12+R_REFS]
.Lx_retain_loop:
    test rax, rax
    jz .Lx_retain_invalid
    cmp rax, -1
    je .Lx_retain_overflow
    lea rdx, [rax+1]
    lock cmpxchg QWORD PTR [r12+R_REFS], rdx
    jne .Lx_retain_loop
    xor eax, eax
    jmp .Lx_retain_return
.Lx_retain_invalid:
    mov rax, -22
    jmp .Lx_retain_return
.Lx_retain_overflow:
    mov rax, -75
.Lx_retain_return:
    pop r12
    ret

.global ssh_direct_cancellation_cancel
ssh_direct_cancellation_cancel:
    push r12
    mov r12, rdi
    call ssh_cancellation_identity
    test rax, rax
    jnz .Lx_cancel_return
    mov rdi, r12
    # Original op2 phase CAS and separate op3 token publication, including
    # the original observer delivery between them. No replacement boolean.
    call ssh_direct_cancel
.Lx_cancel_return:
    pop r12
    ret

.global ssh_direct_cancellation_release
ssh_direct_cancellation_release:
    push r12
    mov r12, rdi
    call ssh_cancellation_identity
    test rax, rax
    jnz .Lx_release_return
    lock dec QWORD PTR [r12+R_REFS]
    jnz .Lx_release_kept
    mov rax, QWORD PTR [r12+R_CTX]
    lock inc QWORD PTR [rax+C_CANCEL_FREED]
    mov QWORD PTR [r12], 0
    mov QWORD PTR [r12+X_SELF], 0
    mov rdi, r12
    mov esi, R_BYTES
    call ssh_free
    jmp .Lx_release_return
.Lx_release_kept:
    xor eax, eax
.Lx_release_return:
    pop r12
    ret

# view(cap, output[96]). The original HIA metadata lock makes this a physical
# snapshot; it never acknowledges an effect or synthesizes cancellation.
.global ssh_direct_cancellation_view
ssh_direct_cancellation_view:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    call ssh_cancellation_identity
    test rax, rax
    jnz .Lx_view_return
    test r13, r13
    jz .Lx_view_invalid
    lea rdi, [r12+R_ADMISSION]
    call ssh_lock
    mov rax, 0x313052434e435348
    mov QWORD PTR [r13], rax
    mov rax, QWORD PTR [r12+R_GENERATION]
    mov QWORD PTR [r13+8], rax
    mov rax, QWORD PTR [r12+R_CTX]
    mov QWORD PTR [r13+16], rax
    mov QWORD PTR [r13+24], r12
    mov rax, QWORD PTR [r12+X_BOUND]
    mov QWORD PTR [r13+32], rax
    mov rax, QWORD PTR [r12+R_REFS]
    mov QWORD PTR [r13+40], rax
    mov rax, QWORD PTR [r12+R_ADM_WORK+24]
    mov QWORD PTR [r13+48], rax
    mov rax, QWORD PTR [r12+R_ADM_WORK+32]
    mov QWORD PTR [r13+56], rax
    mov rax, QWORD PTR [r12+R_DEADLINE_LO]
    mov QWORD PTR [r13+64], rax
    mov rax, QWORD PTR [r12+R_DEADLINE_HI]
    mov QWORD PTR [r13+72], rax
    mov rax, QWORD PTR [r12+X_ENTRY_PRESENT]
    mov QWORD PTR [r13+80], rax
    mov QWORD PTR [r13+88], 0
    lea rdi, [r12+R_ADMISSION]
    call ssh_unlock
    xor eax, eax
    jmp .Lx_view_return
.Lx_view_invalid:
    mov rax, -22
.Lx_view_return:
    add rsp, 8
    pop r13
    pop r12
    ret
.section .note.GNU-stack,"",@progbits
