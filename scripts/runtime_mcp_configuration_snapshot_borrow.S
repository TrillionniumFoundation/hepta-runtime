/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Borrow only the exact installed capture already owned by the original
 * configuration control. This boundary never reads a configuration path,
 * allocates a replacement capture, or changes descriptor ownership.
 *
 * Input: rdi=control, rsi=owner token, rdx=legacy token.
 * Success: rax=0, rdx=owner fd, rcx=legacy fd, r8=raw pointer,
 *          r9=raw extent, r10=workspace-relative raw offset, r11=workspace.
 * Failure: rax=-22. All output values are unusable on failure.
 */
.intel_syntax noprefix
.section .text
.global runtime_configuration_borrow_snapshot
runtime_configuration_borrow_snapshot:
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
    jnz rcbs_done
    mov r13,rdx
    mov r14,rcx
    mov r11,[rbx+1024]
    mov rbp,[rbx+1032]
    cmp rbp,9437440
    jb rcbs_invalid
    mov rax,r11
    add rax,rbp
    jc rcbs_invalid
    cmp qword ptr [r11+65104],1
    jne rcbs_invalid
    mov r9,[r11+65096]
    test r9,r9
    jz rcbs_invalid
    mov r12,[r11+65000]
    test r12,r12
    jnz rcbs_quantum
    mov r12d,1048576
rcbs_quantum:
    cmp r12,1048576
    jb rcbs_invalid
    lea rax,[r12-1]
    test r12,rax
    jnz rcbs_invalid
    mov rax,r12
    mov ecx,8
    mul rcx
    test rdx,rdx
    jnz rcbs_invalid
    add rax,1048832
    jc rcbs_invalid
    cmp rax,rbp
    ja rcbs_invalid
    mov rax,r12
    sub rax,64
    cmp r9,rax
    ja rcbs_invalid
    mov rax,r12
    mov ecx,7
    mul rcx
    test rdx,rdx
    jnz rcbs_invalid
    add rax,1048624
    jc rcbs_invalid
    mov r10,rax
    cmp r10,rbp
    ja rcbs_invalid
    sub rbp,r10
    cmp r9,rbp
    ja rcbs_invalid
    lea r8,[r11+r10]
    mov rdx,r13
    mov rcx,r14
    xor eax,eax
    jmp rcbs_done
rcbs_invalid:
    mov rax,-22
rcbs_done:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
