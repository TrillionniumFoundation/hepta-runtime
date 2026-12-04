/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Borrow only the complete installed typed arena owned by the original
 * configuration control. This boundary never reads a configuration path,
 * allocates replacement configuration, or changes descriptor ownership.
 *
 * Input: rdi=control, rsi=owner token, rdx=legacy token.
 * Success: rax=0, rdx=owner fd, rcx=legacy fd, r8=typed pointer,
 *          r9=typed extent, r10=workspace-relative typed offset, r11=workspace.
 * Failure: rax=-22. All output values are unusable on failure.
 */
.intel_syntax noprefix
.section .text
.global runtime_configuration_borrow_typed
runtime_configuration_borrow_typed:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov rbx,rdi
    call runtime_configuration_borrow_pair
    test rax,rax
    jnz rcbt_done
    mov r13,rdx
    mov r14,rcx
    mov r11,[rbx+1024]
    mov rbp,[rbx+1032]
    cmp rbp,9437440
    jb rcbt_invalid
    mov rax,r11
    add rax,rbp
    jc rcbt_invalid
    mov r9,[r11+32]
    cmp r9,128
    jb rcbt_invalid
    mov r12,[r11+65000]
    test r12,r12
    jnz rcbt_quantum
    mov r12d,1048576
rcbt_quantum:
    cmp r12,1048576
    jb rcbt_invalid
    lea rax,[r12-1]
    test r12,rax
    jnz rcbt_invalid
    mov rax,r12
    mov ecx,8
    mul rcx
    test rdx,rdx
    jnz rcbt_invalid
    add rax,1048832
    jc rcbt_invalid
    cmp rax,rbp
    ja rcbt_invalid
    mov rax,r12
    sub rax,24
    cmp r9,rax
    ja rcbt_invalid
    mov rax,r12
    mov ecx,2
    mul rcx
    test rdx,rdx
    jnz rcbt_invalid
    add rax,1048600
    jc rcbt_invalid
    mov r10,rax
    cmp r10,rbp
    ja rcbt_invalid
    sub rbp,r10
    cmp r9,rbp
    ja rcbt_invalid
    lea r8,[r11+r10]
    cmp [r8-8],r9
    jne rcbt_invalid
    mov rax,0x3130414746435248 /* HRCFGA01 */
    cmp [r8],rax
    jne rcbt_invalid
    cmp [r8+8],r9
    jne rcbt_invalid
    cmp qword ptr [r8+24],100
    jne rcbt_invalid
    mov r15,[r8+16]
    cmp r15,128
    jb rcbt_invalid
    mov rax,r9
    sub rax,64
    cmp r15,rax
    ja rcbt_invalid
    cmp qword ptr [r8+r15],100
    jne rcbt_invalid
    mov ecx,32
rcbt_reserved:
    cmp qword ptr [r8+rcx],0
    jne rcbt_invalid
    add rcx,8
    cmp rcx,128
    jb rcbt_reserved
    mov rdx,r13
    mov rcx,r14
    xor eax,eax
    jmp rcbt_done
rcbt_invalid:
    mov rax,-22
rcbt_done:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
