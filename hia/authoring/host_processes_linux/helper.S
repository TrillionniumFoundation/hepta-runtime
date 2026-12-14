# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Fixed Linux x86-64 carrier for the HIA-owned process-list protocol.
# HIA owns every process decision. This boundary reads one bounded frame,
# transports six HIA-requested kernel effects, and writes the HIA result.
.intel_syntax noprefix
.section .text
.global _start
.equ OUTPUT_CAP, 1048576
.equ WORK_CAP, 17825792
.equ EFFECT_CAP, 32768

_start:
    cmp qword ptr [rsp], 1
    jne hp_invalid
    and rsp, -16
    # There are no children. If the SSH parent dies, the kernel closes this
    # process's descriptors. Default signal actions remain in force.
    mov eax, 110
    syscall
    mov r12, rax
    mov edi, 1
    mov esi, 15
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    mov eax, 157
    syscall
    test rax, rax
    js hp_failure
    mov eax, 110
    syscall
    cmp rax, r12
    jne hp_failure
    xor r12d, r12d
hp_read_request:
    xor edi, edi
    lea rsi, [rip+hp_request]
    add rsi, r12
    mov edx, 33
    sub rdx, r12
    xor eax, eax
    syscall
    cmp rax, -4
    je hp_read_request
    test rax, rax
    js hp_failure
    jz hp_begin
    add r12, rax
    cmp r12, 32
    ja hp_invalid
    jmp hp_read_request
hp_begin:
    lea rdi, [rip+hp_request]
    mov rsi, r12
    jmp hp_invoke
hp_resume:
    lea rdi, [rip+hp_ack]
    mov rsi, [rip+hp_ack_size]
hp_invoke:
    lea rdx, [rip+hp_output]
    mov ecx, OUTPUT_CAP
    lea r8, [rip+hp_workspace]
    mov r9d, WORK_CAP
    call hp_hia_owner
    cmp eax, 0xffffffdf
    je hp_effect
    cmp eax, 0xffff0000
    jae hp_invalid
    cmp rax, OUTPUT_CAP
    ja hp_failure
    lea r12, [rip+hp_output]
    mov r13, rax
hp_write_result:
    test r13, r13
    jz hp_success
    mov edi, 1
    mov rsi, r12
    mov rdx, r13
    mov eax, 1
    syscall
    cmp rax, -4
    je hp_write_result
    test rax, rax
    jle hp_failure
    add r12, rax
    sub r13, rax
    jmp hp_write_result

hp_effect:
    mov rax, 0x31303030454e5048 # HPNE0001
    cmp [rip+hp_output], rax
    jne hp_failure
    lea rdi, [rip+hp_ack]
    xor eax, eax
    mov ecx, 64
    rep stosb
    mov rax, 0x31303030414e5048 # HPNA0001
    mov [rip+hp_ack], rax
    mov rax, [rip+hp_output+8]
    mov [rip+hp_ack+8], rax
    mov rdx, [rip+hp_output+40]
    mov [rip+hp_ack+16], rdx
    mov qword ptr [rip+hp_ack_size], 64
    cmp rax, 1
    je hp_openat
    cmp rax, 2
    je hp_read
    cmp rax, 3
    je hp_close
    cmp rax, 4
    je hp_getdents
    cmp rax, 5
    je hp_fstat
    cmp rax, 6
    je hp_clock
    jmp hp_failure
hp_openat:
    lea rdi, [rip+hp_output+128]
    xor eax, eax
    mov ecx, 384
    repne scasb
    jne hp_failure
    mov rdi, [rip+hp_output+16]
    lea rsi, [rip+hp_output+128]
    mov rdx, [rip+hp_output+24]
    mov r10, [rip+hp_output+32]
    mov eax, 257
    syscall
    jmp hp_ack_result
hp_read:
    mov eax, 0
    jmp hp_variable_effect
hp_getdents:
    mov eax, 217
hp_variable_effect:
    mov rdi, [rip+hp_output+16]
    lea rsi, [rip+hp_ack+64]
    mov rdx, [rip+hp_output+24]
    cmp rdx, EFFECT_CAP
    ja hp_failure
    syscall
    test rax, rax
    js hp_ack_result
    cmp rax, EFFECT_CAP
    ja hp_failure
    add [rip+hp_ack_size], rax
    jmp hp_ack_result
hp_close:
    mov rdi, [rip+hp_output+16]
    mov eax, 3
    syscall
    jmp hp_ack_result
hp_fstat:
    mov rdi, [rip+hp_output+16]
    lea rsi, [rip+hp_ack+64]
    mov eax, 5
    syscall
    test rax, rax
    js hp_ack_result
    mov qword ptr [rip+hp_ack_size], 208
    jmp hp_ack_result
hp_clock:
    mov rdi, [rip+hp_output+16]
    lea rsi, [rip+hp_ack+64]
    mov eax, 228
    syscall
    test rax, rax
    js hp_ack_result
    mov qword ptr [rip+hp_ack_size], 80
hp_ack_result:
    mov [rip+hp_ack+24], rax
    jmp hp_resume

hp_success:
    xor edi, edi
    jmp hp_exit
hp_invalid:
    mov edi, 64
    jmp hp_exit
hp_failure:
    mov edi, 75
hp_exit:
    mov eax, 231
    syscall
    ud2

.section .bss
.balign 16
hp_ack_size: .zero 8
hp_request: .zero 33
.balign 16
hp_ack: .zero EFFECT_CAP+64
.balign 16
hp_output: .zero OUTPUT_CAP
.balign 16
hp_workspace: .zero WORK_CAP
.section .note.GNU-stack,"",@progbits
