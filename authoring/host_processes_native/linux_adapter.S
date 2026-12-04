/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Mechanical Linux x86-64 transport for one HIA-owned process-list invocation.
 * The adapter performs no directory parsing, sorting, identity, paging, text,
 * permission policy or JSON decisions. Those decisions are in the HIA image.
 */
.intel_syntax noprefix
.global _start
.section .text
_start:
    and rsp, -16
    xor r12d, r12d
.Linput:
    xor eax, eax
    xor edi, edi
    lea rsi, [rip+input]
    add rsi, r12
    mov edx, 33
    sub rdx, r12
    syscall
    cmp rax, -4
    je .Linput
    test rax, rax
    js .Lrefused
    jz .Linput_done
    add r12, rax
    cmp r12, 32
    ja .Lrefused
    jmp .Linput
.Linput_done:
    cmp r12, 32
    jne .Lrefused
.Lcall:
    lea rdi, [rip+input]
    mov rsi, r12
    lea rdx, [rip+output]
    mov ecx, 1048576
    lea r8, [rip+workspace]
    mov r9d, 18874368
    call native_image
    mov edx, 0xffffffdf
    cmp rax, rdx
    je .Leffect
    cmp rax, 1048576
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
.Leffect:
    lea rbx, [rip+output]
    mov rax, 0x31303030454e5048
    cmp [rbx], rax
    jne .Lrefused
    lea rbp, [rip+input]
    mov rax, 0x31303030414e5048
    mov [rbp], rax
    mov rax, [rbx+8]
    mov [rbp+8], rax
    mov rcx, [rbx+40]
    mov [rbp+16], rcx
    xor ecx, ecx
    mov [rbp+32], rcx
    mov [rbp+40], rcx
    mov [rbp+48], rcx
    mov [rbp+56], rcx
    mov r12d, 64
    cmp eax, 1
    je .Lopen
    cmp eax, 2
    je .Lread
    cmp eax, 3
    je .Lclose
    cmp eax, 4
    je .Ldents
    cmp eax, 5
    je .Lstat
    cmp eax, 6
    je .Lclock
    jmp .Lrefused
.Lopen:
    lea rdi, [rbx+128]
    mov ecx, 128
    xor eax, eax
    repne scasb
    jne .Lrefused
    mov eax, 257
    mov rdi, [rbx+16]
    lea rsi, [rbx+128]
    mov rdx, [rbx+24]
    mov r10, [rbx+32]
    syscall
    jmp .Lack
.Lread:
    xor eax, eax
    jmp .Lread_common
.Ldents:
    mov eax, 217
.Lread_common:
    mov rdx, [rbx+24]
    cmp rdx, 32768
    ja .Lrefused
    mov rdi, [rbx+16]
    lea rsi, [rbp+64]
    syscall
    test rax, rax
    js .Lack
    add r12, rax
    jmp .Lack
.Lclose:
    mov eax, 3
    mov rdi, [rbx+16]
    syscall
    jmp .Lack
.Lstat:
    mov eax, 5
    mov rdi, [rbx+16]
    lea rsi, [rbp+64]
    syscall
    test rax, rax
    jnz .Lack
    mov r12d, 208
    jmp .Lack
.Lclock:
    mov eax, 228
    xor edi, edi
    lea rsi, [rbp+64]
    syscall
    test rax, rax
    jnz .Lack
    mov r12d, 80
.Lack:
    mov [rbp+24], rax
    jmp .Lcall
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
    .skip 65536
.balign 4096
output:
    .skip 1048576
.balign 4096
workspace:
    .skip 18874368
.section .note.GNU-stack,"",@progbits
