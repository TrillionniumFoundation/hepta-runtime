# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Qualification-only observer: raw syscalls, no libc or thread-local state.
.intel_syntax noprefix
.section .text
.global root_worker_fixture_observe
.type root_worker_fixture_observe,@function
root_worker_fixture_observe:
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,16
    mov rbp,rdi
    mov r12,rsi
    mov r13,rdx
    mov [rsp],rdx
    mov eax,186
    syscall
    mov [rbp+56],rax
    inc qword ptr [rbp+48]
    mov r14,rsp
    mov r15d,8
.Lwf_size:
    mov rdi,[rbp]
    mov rsi,r14
    mov rdx,r15
    mov eax,1
    syscall
    cmp rax,-4
    je .Lwf_size
    test rax,rax
    jle .Lwf_error
    add r14,rax
    sub r15,rax
    jnz .Lwf_size
    mov r14,r12
    mov r15,r13
.Lwf_body:
    mov rdi,[rbp]
    mov rsi,r14
    mov rdx,r15
    mov eax,1
    syscall
    cmp rax,-4
    je .Lwf_body
    test rax,rax
    jle .Lwf_error
    add r14,rax
    sub r15,rax
    jnz .Lwf_body
    xor eax,eax
    lock xchg [rbp+16],rax
    test rax,rax
    jz .Lwf_return
    mov qword ptr [rbp+24],1
    lea rdi,[rbp+24]
    mov esi,129
    mov edx,1
    mov eax,202
    syscall
.Lwf_held:
    cmp qword ptr [rbp+32],0
    jne .Lwf_return
    lea rdi,[rbp+32]
    mov esi,128
    xor edx,edx
    xor r10d,r10d
    mov eax,202
    syscall
    jmp .Lwf_held
.Lwf_error:
    test rax,rax
    jnz .Lwf_errno
    mov rax,-5
.Lwf_errno:
    neg rax
    mov [rbp+40],rax
.Lwf_return:
    add rsp,16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret
.size root_worker_fixture_observe,.-root_worker_fixture_observe
.section .note.GNU-stack,"",@progbits
