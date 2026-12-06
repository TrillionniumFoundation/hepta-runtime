/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Private SysV-to-original-extra-engine bridge. No owner decisions live here.
 */
.intel_syntax noprefix
.section .text
.global runtime_pool_profile_installed_config_query
.type runtime_pool_profile_installed_config_query, @function

/* SysV: rdi=actual extra engine, rsi=wire, rdx=wire bytes,
 *       rcx=&borrowed output, r8=&full u64 extent.
 * Original call: r15=engine, rdi/rsi=input borrow, r8=installed slot 11.
 */
runtime_pool_profile_installed_config_query:
    test rcx, rcx
    jz .Lconfig_zero_used
    mov qword ptr [rcx], 0
.Lconfig_zero_used:
    test r8, r8
    jz .Lconfig_validate_outputs
    mov qword ptr [r8], 0
.Lconfig_validate_outputs:
    test rcx, rcx
    jz .Lconfig_invalid
    test r8, r8
    jz .Lconfig_invalid
    test rdi, rdi
    jz .Lconfig_invalid
    test rsi, rsi
    jz .Lconfig_invalid
    cmp rdx, 24
    jb .Lconfig_invalid
    mov rax, rsi
    add rax, rdx
    jc .Lconfig_invalid
    mov rax, 0x3130514746435248 /* HRCFGQ01 */
    cmp qword ptr [rsi], rax
    jne .Lconfig_invalid
    mov rax, qword ptr [rsi + 8]
    cmp rax, 3
    je .Lconfig_operation_admitted
    cmp rax, 16
    jne .Lconfig_invalid
.Lconfig_operation_admitted:
    mov rax, rdx
    sub rax, 24
    cmp qword ptr [rsi + 16], rax
    jne .Lconfig_invalid
    mov rax, 0x3230474e45475248 /* HRGENG02 */
    cmp qword ptr [rdi + 40], rax
    jne .Lconfig_invalid
    cmp qword ptr [rdi + 24], 0
    je .Lconfig_invalid
    cmp qword ptr [rdi + 8], 0
    je .Lconfig_invalid

    /* Three pushes preserve SysV callee-saved registers and align rsp to 16
     * before the original call. No config-control or descriptor pointer is
     * cached across the original owner, which may relocate its own workspace.
     */
    push r15
    push r12
    push r13
    mov r15, rdi
    mov r12, rcx
    mov r13, r8
    mov rdi, rsi
    mov rsi, rdx
    mov r8d, 11
    call runtime_grow_owned

    /* Validate the entire register before exposing a uint32_t return. An
     * invalid high half must never truncate into an apparent successful call.
     */
    mov edx, eax
    cmp rax, rdx
    jne .Lconfig_invalid_saved
    cmp eax, 0xffff0000
    jae .Lconfig_return

    mov rdx, qword ptr [r15 + 8]
    test rdx, rdx
    jz .Lconfig_invalid_saved
    add rdx, 11 * 64
    jc .Lconfig_invalid_saved
    cmp qword ptr [rdx + 48], rax
    jne .Lconfig_invalid_saved
    mov r9, qword ptr [rdx + 56]
    cmp r9, qword ptr [rdx + 40]
    ja .Lconfig_invalid_saved
    test r9, r9
    jz .Lconfig_return
    mov rcx, qword ptr [rdx + 32]
    test rcx, rcx
    jz .Lconfig_invalid_saved
    mov r10, rcx
    add r10, r9
    jc .Lconfig_invalid_saved
    mov qword ptr [r12], rcx
    mov qword ptr [r13], r9
.Lconfig_return:
    pop r13
    pop r12
    pop r15
    ret
.Lconfig_invalid_saved:
    mov eax, 0xffffffff
    jmp .Lconfig_return
.Lconfig_invalid:
    mov eax, 0xffffffff
    ret
.size runtime_pool_profile_installed_config_query, .-runtime_pool_profile_installed_config_query

.section .note.GNU-stack,"",@progbits
