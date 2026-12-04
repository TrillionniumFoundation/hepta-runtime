/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Mechanical byte and two-image call transport. Every schema/numeric decision
 * is in an admitted HIA image. No file, network, command or signal effects.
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
    lea rsi, [rip+input+32]
    add rsi, r12
    mov edx, 67108865
    sub rdx, r12
    syscall
    cmp rax, -4
    je .Lread
    test rax, rax
    js .Lrefused
    jz .Lbegin
    add r12, rax
    cmp r12, 67108864
    ja .Lrefused
    jmp .Lread
.Lbegin:
    lea rbx, [rip+input]
    mov rax, 0x3130303051524848
    mov [rbx], rax
    mov [rbx+8], r12
    mov qword ptr [rbx+16], 0
    mov qword ptr [rbx+24], 0
    lea r13, [r12+32]
.Lrender:
    lea rdi, [rip+input]
    mov rsi, r13
    lea rdx, [rip+output]
    mov ecx, 25165832
    lea r8, [rip+workspace]
    mov r9d, 2097152
    call render_image
    mov edx, 0xffffffdf
    cmp rax, rdx
    je .Lnumber
    cmp rax, 8388608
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
.Lnumber:
    lea rbx, [rip+output]
    mov rax, 0x3130303045524848
    cmp [rbx], rax
    jne .Lrefused
    mov r14, [rbx+8]
    test r14, r14
    jz .Lrefused
    cmp qword ptr [rbx+24], 0
    jne .Lrefused
    mov rsi, [rbx+16]
    cmp rsi, 32
    jb .Lrefused
    cmp rsi, 8388640
    ja .Lrefused
    lea rdi, [rbx+128]
    lea rdx, [rip+number_output]
    mov ecx, 256
    lea r8, [rip+number_workspace]
    mov r9d, 16384
    call number_image
    cmp rax, 32
    jb .Lrefused
    cmp rax, 256
    ja .Lrefused
    lea rbx, [rip+input]
    mov [rbx+16], r14
    mov [rbx+24], rax
    lea r13, [r12+32]
    add r13, rax
    lea rdi, [rbx+r12+32]
    lea rsi, [rip+number_output]
    mov rcx, rax
    rep movsb
    jmp .Lrender
.Lsuccess:
    xor edi, edi
    mov eax, 60
    syscall
.Lrefused:
    mov edi, 65
    mov eax, 60
    syscall
.balign 16
render_image:
    .incbin "__RENDER_IMAGE__"
.balign 16
number_image:
    .incbin "__NUMBER_IMAGE__"
.section .bss
.balign 4096
input:
    .skip 67109152
.balign 4096
output:
    .skip 25165832
.balign 4096
workspace:
    .skip 2097152
.balign 4096
number_output:
    .skip 256
.balign 4096
number_workspace:
    .skip 16384
.section .note.GNU-stack,"",@progbits
