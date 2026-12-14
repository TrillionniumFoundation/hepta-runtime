/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 *
 * One-shot byte transport for the fixed HIA binary-upload parent operation.
 * Policy, file handling, encoding and diagnostic text are existing HIA owners.
 * This entry only owns stdin, native buffers, completed response publication
 * and process lifetime. No observer or request-selected capability is installed.
 */
.intel_syntax noprefix
.section .text
.global _start
.type _start, @function
_start:
    and rsp, -16
    cld
    /* The fixed bootstrap requires the helper to die with its original parent.
     * Arm before reading stdin and close the getppid/prctl race by rechecking. */
    mov eax, 110
    syscall
    cmp rax, 1
    jbe .Lbuh_fatal
    mov r12, rax
    mov edi, 1
    mov esi, 9
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    mov eax, 157
    syscall
    test rax, rax
    jnz .Lbuh_fatal
    mov eax, 110
    syscall
    cmp rax, r12
    jne .Lbuh_fatal
    mov edi, 4096
    call .Lbu_map
    cmp rax, -4095
    jae .Lbuh_fatal
    mov r15, rax
    lea rdi, [r15+8]
    mov esi, 65536
    call .Lbu_grow
    test eax, eax
    jnz .Lbuh_fatal
.Lbuh_input:
    mov rax, [r15+24]
    cmp rax, [r15+16]
    jb .Lbuh_read
    cmp rax, U_MAX_INPUT
    jae .Lbuh_limit
    lea rsi, [rax+rax]
    cmp rsi, U_MAX_INPUT
    jbe .Lbuh_input_grow
    mov esi, U_MAX_INPUT
.Lbuh_input_grow:
    lea rdi, [r15+8]
    call .Lbu_grow
    test eax, eax
    jnz .Lbuh_fatal
.Lbuh_read:
    xor edi, edi
    mov rsi, [r15+8]
    add rsi, [r15+24]
    mov rdx, [r15+16]
    sub rdx, [r15+24]
    xor eax, eax
    syscall
    cmp rax, -4
    je .Lbuh_read
    cmp rax, -4095
    jae .Lbuh_fatal
    test rax, rax
    jz .Lbuh_eof
    add [r15+24], rax
    jmp .Lbuh_input
.Lbuh_limit:
    xor edi, edi
    lea rsi, [r15+128]
    mov edx, 1
    xor eax, eax
    syscall
    cmp rax, -4
    je .Lbuh_limit
    test rax, rax
    jnz .Lbuh_fatal
.Lbuh_eof:
    cmp qword ptr [r15+24], 176
    jb .Lbuh_fatal
    mov r12, [r15+8]
    mov rax, 0x3130305150554248 /* HBUPQ001 */
    cmp [r12], rax
    jne .Lbuh_fatal
    cmp qword ptr [r12+8], 1
    jne .Lbuh_fatal
    cmp qword ptr [r12+16], 0
    jne .Lbuh_fatal
    mov rax, [r12+24]
    cmp rax, 1
    jb .Lbuh_fatal
    cmp rax, 3
    ja .Lbuh_fatal
    call hia_process_orphans_create
    cmp rax, -4095
    jae .Lbuh_fatal
    mov [r15+192], rax
    xor edi, edi
    xor esi, esi
    mov rdx, rax
    call binary_entropy_create
    cmp rax, -4095
    jae .Lbuh_fatal
    mov [r15+200], rax
    xor edi, edi
    xor esi, esi
    mov rdx, [r15+192]
    mov rcx, [r15+200]
    call binary_upload_parent_create
    cmp rax, -4095
    jae .Lbuh_fatal
    mov [r15], rax
    mov rdi, rax
    mov rsi, [r15+8]
    mov rdx, [r15+24]
    call binary_upload_parent_invoke
    cmp rax, 64
    jne .Lbuh_fatal
    mov r12, [r15]
    cmp qword ptr [r12+56], 2
    jne .Lbuh_fatal
    cmp qword ptr [r12+184], 0
    jne .Lbuh_fatal
    mov r13, [r12+104]
    mov r14, [r12+168]
    cmp r14, 64
    jb .Lbuh_fatal
    mov rax, 0x3130305250554248 /* HBUPR001 */
    cmp [r13], rax
    jne .Lbuh_fatal
    mov rax, [r13+56]
    add rax, 64
    jc .Lbuh_fatal
    cmp rax, r14
    jne .Lbuh_fatal
    cmp qword ptr [r13+8], 0
    je .Lbuh_success
    cmp qword ptr [r13+8], 3
    jne .Lbuh_fatal
    cmp r14, 128
    jb .Lbuh_fatal
    mov rax, 0x3130305252554248 /* HBURR001 */
    cmp [r13+64], rax
    je .Lbuh_raw_error
    lea rdi, [r15+48]
    mov esi, 12288
    call .Lbu_grow
    test eax, eax
    jnz .Lbuh_fatal
    lea rdi, [r15+32]
    mov esi, 4096
    call .Lbu_grow
    test eax, eax
    jnz .Lbuh_fatal
.Lbuh_format:
    inc qword ptr [r15+96]
    mov qword ptr [r15+104], 0
    lea rdi, [r13+64]
    lea rsi, [r14-64]
    mov rdx, [r15+32]
    mov rcx, [r15+40]
    mov r8, [r15+48]
    mov r9, [r15+56]
    call .Lbuh_error
    mov [r15+104], rax
    mov rax, [r15+104]
    cmp eax, 0xfffffffe
    je .Lbuh_format_grow
    test rax, rax
    jz .Lbuh_fatal
    cmp rax, [r15+40]
    ja .Lbuh_fatal
    mov [r15+88], rax
    mov rax, [r15+32]
    mov [r15+80], rax
    mov qword ptr [r15+64], 2
    mov qword ptr [r15+72], 1
    jmp .Lbuh_publish
.Lbuh_raw_error:
    /* The HIA error owner has already supplied the complete class prefix.
     * This branch checks the closed raw diagnostic frame, then publishes bytes. */
    cmp qword ptr [r13+72], 1
    jne .Lbuh_fatal
    cmp qword ptr [r13+88], 1
    jne .Lbuh_fatal
    mov rax, [r13+80]
    or rax, [r13+96]
    or rax, [r13+104]
    or rax, [r13+112]
    jnz .Lbuh_fatal
    lea rax, [r14-128]
    cmp [r13+120], rax
    jne .Lbuh_fatal
    mov [r15+88], rax
    lea rax, [r13+128]
    mov [r15+80], rax
    mov qword ptr [r15+64], 2
    mov qword ptr [r15+72], 1
    jmp .Lbuh_publish
.Lbuh_format_grow:
    mov rsi, [r15+40]
    cmp rsi, U_MAX_OUT
    jae .Lbuh_fatal
    add rsi, rsi
    lea rdi, [r15+32]
    call .Lbu_grow
    test eax, eax
    jnz .Lbuh_fatal
    jmp .Lbuh_format
.Lbuh_success:
    lea rax, [r13+64]
    mov [r15+80], rax
    mov rax, [r13+56]
    mov [r15+88], rax
    mov qword ptr [r15+64], 1
    mov qword ptr [r15+72], 0
.Lbuh_publish:
    mov rdi, [r15+64]
    mov rsi, [r15+80]
    mov rdx, [r15+88]
    call .Lbuh_write_all
    test rax, rax
    jnz .Lbuh_fatal
    mov byte ptr [r15+128], 10
    mov rdi, [r15+64]
    lea rsi, [r15+128]
    mov edx, 1
    call .Lbuh_write_all
    test rax, rax
    jnz .Lbuh_fatal
    mov rdi, [r15]
    call binary_upload_parent_release
    test eax, eax
    jnz .Lbuh_fatal
    mov rdi, [r15]
    call binary_upload_parent_destroy
    test eax, eax
    jnz .Lbuh_fatal
    mov qword ptr [r15], 0
    lea rdi, [r15+8]
    call .Lbuh_unmap_pair
    test rax, rax
    jnz .Lbuh_fatal
    lea rdi, [r15+32]
    call .Lbuh_unmap_pair
    test rax, rax
    jnz .Lbuh_fatal
    lea rdi, [r15+48]
    call .Lbuh_unmap_pair
    test rax, rax
    jnz .Lbuh_fatal
    mov r12, [r15+72]
    mov rdi, r15
    mov esi, 8192
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbuh_fatal
    mov rdi, r12
    mov eax, 60
    syscall
.Lbuh_fatal:
    mov edi, 111
    mov eax, 60
    syscall

.Lbuh_unmap_pair:
    push rbx
    mov rbx, rdi
    mov rdi, [rbx]
    test rdi, rdi
    jz .Lbuh_unmap_zero
    mov rsi, [rbx+8]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbuh_unmap_done
    mov qword ptr [rbx], 0
    mov qword ptr [rbx+8], 0
.Lbuh_unmap_zero:
    xor eax, eax
.Lbuh_unmap_done:
    pop rbx
    ret

.Lbuh_write_all:
    push rbx
    push r12
    push r13
    push r14
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    xor r14d, r14d
.Lbuh_write_loop:
    cmp r14, r13
    je .Lbuh_write_success
    mov rdi, rbx
    lea rsi, [r12+r14]
    mov rdx, r13
    sub rdx, r14
    mov eax, 1
    syscall
    cmp rax, -4
    je .Lbuh_write_loop
    test rax, rax
    jz .Lbuh_write_zero
    cmp rax, -4095
    jae .Lbuh_write_done
    add r14, rax
    jmp .Lbuh_write_loop
.Lbuh_write_zero:
    mov rax, -5
    jmp .Lbuh_write_done
.Lbuh_write_success:
    xor eax, eax
.Lbuh_write_done:
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.Lbuh_error:
    .byte 0xe9
.global binary_upload_stdio_error_call_displacement
binary_upload_stdio_error_call_displacement:
    .long 0

