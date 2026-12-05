# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Called only in the one original fork, with its exec-receipt pipe still open.
# HIA selects candidates and the shell action; this capsule performs execve.
ssh_exec_path:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov edi, 8256
    call ssh_alloc
    test rax, rax
    js .Lpath_return
    mov r13, rax
    mov r14, rdx
.Lpath_step:
    mov rdi, QWORD PTR [r12+R_COMMAND]
    mov rsi, QWORD PTR [r12+R_COMMAND_LEN]
    lea rdx, [r13+8192]
    mov ecx, 64
    mov r8, r13
    mov r9d, 8192
    call ssh_hia_exec_path
    cmp rax, 64
    jne .Lpath_protocol
    mov rax, 0x3130305258455348
    cmp QWORD PTR [r13+8192], rax
    jne .Lpath_protocol
    cmp QWORD PTR [r13+8192+56], 0
    jne .Lpath_protocol
    mov rax, QWORD PTR [r13+8192+8]
    test rax, rax
    jz .Lpath_terminal
    cmp rax, 2
    ja .Lpath_protocol
    mov rbx, QWORD PTR [r13+8192+16]
    mov rsi, QWORD PTR [r13+8192+24]
    test rsi, rsi
    jz .Lpath_input
    cmp rsi, 1
    jne .Lpath_protocol
    mov rbp, r13
    mov ecx, 8192
    jmp .Lpath_buffer
.Lpath_input:
    mov rbp, QWORD PTR [r12+R_COMMAND]
    mov rcx, QWORD PTR [r12+R_COMMAND_LEN]
.Lpath_buffer:
    mov rdx, QWORD PTR [r13+8192+32]
    cmp rdx, rcx
    jae .Lpath_protocol
    add rbp, rdx
    sub rcx, rdx
    mov rdx, QWORD PTR [r13+8192+40]
    cmp rdx, rcx
    jae .Lpath_protocol
    cmp BYTE PTR [rbp+rdx], 0
    jne .Lpath_protocol
    cmp rax, 2
    je .Lpath_shell
    mov rdi, rbp
    mov rsi, QWORD PTR [r12+R_ARGV]
    mov rdx, QWORD PTR [r12+R_ENVP]
    mov eax, 59
    syscall
    jmp .Lpath_receipt
.Lpath_shell:
    mov rax, QWORD PTR [r12+R_COMMAND]
    mov r15, QWORD PTR [rax+16]
    cmp r15, 2147483646
    jae .Lpath_protocol
    mov rdi, r15
    test rdi, rdi
    jnz .Lpath_shell_extent
    mov edi, 1
.Lpath_shell_extent:
    add rdi, 2
    shl rdi, 3
    call ssh_alloc
    test rax, rax
    js .Lpath_receipt
    mov QWORD PTR [rsp], rax
    mov QWORD PTR [rsp+8], rdx
    lea rcx, [rip+ssh_exec_shell_path]
    mov QWORD PTR [rax], rcx
    mov QWORD PTR [rax+8], rbp
    cmp r15, 1
    ja .Lpath_shell_copy
    mov QWORD PTR [rax+16], 0
    jmp .Lpath_shell_exec
.Lpath_shell_copy:
    lea rdi, [rax+16]
    mov rsi, QWORD PTR [r12+R_ARGV]
    add rsi, 8
    mov rdx, r15
    shl rdx, 3
    call ssh_copy
.Lpath_shell_exec:
    lea rdi, [rip+ssh_exec_shell_path]
    mov rsi, QWORD PTR [rsp]
    mov rdx, QWORD PTR [r12+R_ENVP]
    mov eax, 59
    syscall
    mov QWORD PTR [rsp+16], rax
    mov rdi, QWORD PTR [rsp]
    mov rsi, QWORD PTR [rsp+8]
    call ssh_free
    mov rax, QWORD PTR [rsp+16]
.Lpath_receipt:
    test rax, rax
    jns .Lpath_protocol
    neg rax
    cmp rax, 4095
    ja .Lpath_protocol
    mov QWORD PTR [r13+128], rbx
    mov QWORD PTR [r13+136], rax
    mov QWORD PTR [r13+144], 0
    jmp .Lpath_step
.Lpath_terminal:
    mov rax, QWORD PTR [r13+8192+48]
    cmp rax, 4095
    ja .Lpath_protocol
    test rax, rax
    jnz .Lpath_terminal_errno
    mov eax, 4096
.Lpath_terminal_errno:
    neg rax
    jmp .Lpath_finish
.Lpath_protocol:
    mov rax, -71
.Lpath_finish:
    mov QWORD PTR [rsp+16], rax
    mov rdi, r13
    mov rsi, r14
    call ssh_free
    mov rax, QWORD PTR [rsp+16]
.Lpath_return:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .rodata
ssh_exec_shell_path: .asciz "/bin/sh"
.section .text
