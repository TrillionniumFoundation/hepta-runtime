/* Copyright 2026 Muvon Un Limited
 * SPDX-License-Identifier: Apache-2.0
 * Fixed synchronous binary-read capability. All binary-read policy is HIA.
 * Immutable image entries and the journal callback are trusted graph bindings.
 */
.intel_syntax noprefix
.section .text
.macro B_ENTER
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
.endm
.macro B_LEAVE
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.endm
.equ B_MAGIC, 0x3130494344524248
.equ B_INVALID, 0xffffffff
.equ B_BUSY, 0xfffffffd
.equ B_RESOURCE, 0xfffffffc
.equ B_MAX_WORK, 268435456
.equ B_MAX_OUT, 134217728
.equ B_MAX_INPUT, 134217728
.equ B_REPLY_CAP, 2101248
.equ B_CHILD_OUT, 1400832

/* rdi nonzero page-aligned capacity; return a zeroed RW arena plus an inaccessible
 * final guard page. No input bytes select a mapping or a code entry. */
.Lbrd_map:
    test rdi, rdi
    jz .Lbrd_map_bad
    test rdi, 4095
    jnz .Lbrd_map_bad
    cmp rdi, B_MAX_WORK
    ja .Lbrd_map_bad
    push rbx
    mov rbx, rdi
    lea rsi, [rdi+4096]
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .Lbrd_map_done
    push rax
    lea rdi, [rax+rbx]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    jnz .Lbrd_map_guard_failed
    pop rax
    jmp .Lbrd_map_done
.Lbrd_map_guard_failed:
    pop rdi
    lea rsi, [rbx+4096]
    mov eax, 11
    syscall
    mov rax, -12
.Lbrd_map_done:
    pop rbx
    ret
.Lbrd_map_bad:
    mov rax, -22
    ret

/* Grow a pointer/capacity pair in a private context. rdi points to the pair,
 * rsi is the required extent. Every old byte is copied, the extension is zero.
 * The old mapping is retired only after allocation and copy are complete. */
.Lbrd_grow:
    B_ENTER
    mov r12, rdi
    mov r13, rsi
    test r13, r13
    jz .Lbrd_grow_bad
    cmp r13, B_MAX_WORK
    ja .Lbrd_grow_bad
    add r13, 4095
    jc .Lbrd_grow_bad
    and r13, -4096
    cmp r13, [r12+8]
    jbe .Lbrd_grow_ok
    mov rdi, r13
    call .Lbrd_map
    cmp rax, -4095
    jae .Lbrd_grow_resource
    mov r14, rax
    mov rdi, rax
    mov rsi, [r12]
    mov rcx, [r12+8]
    test rcx, rcx
    jz .Lbrd_grow_install
    test rsi, rsi
    jz .Lbrd_grow_new_failed
    rep movsb
    mov rdi, [r12]
    mov rsi, [r12+8]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbrd_grow_new_failed
.Lbrd_grow_install:
    mov [r12], r14
    mov [r12+8], r13
.Lbrd_grow_ok:
    xor eax, eax
    jmp .Lbrd_grow_done
.Lbrd_grow_new_failed:
    mov rdi, r14
    lea rsi, [r13+4096]
    mov eax, 11
    syscall
.Lbrd_grow_resource:
    mov eax, B_RESOURCE
    jmp .Lbrd_grow_done
.Lbrd_grow_bad:
    mov eax, B_INVALID
.Lbrd_grow_done:
    B_LEAVE


/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 *
 * One-shot byte transport for the fixed HIA complete inode operation.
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
    jbe .Linstdio_fatal
    mov r12, rax
    mov edi, 1
    mov esi, 9
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    mov eax, 157
    syscall
    test rax, rax
    jnz .Linstdio_fatal
    mov eax, 110
    syscall
    cmp rax, r12
    jne .Linstdio_fatal
    mov edi, 4096
    call .Lbrd_map
    cmp rax, -4095
    jae .Linstdio_fatal
    mov r15, rax
    lea rdi, [r15+8]
    mov esi, 65536
    call .Lbrd_grow
    test eax, eax
    jnz .Linstdio_fatal
.Linstdio_input:
    mov rax, [r15+24]
    cmp rax, [r15+16]
    jb .Linstdio_read
    cmp rax, B_MAX_INPUT
    jae .Linstdio_limit
    lea rsi, [rax+rax]
    cmp rsi, B_MAX_INPUT
    jbe .Linstdio_input_grow
    mov esi, B_MAX_INPUT
.Linstdio_input_grow:
    lea rdi, [r15+8]
    call .Lbrd_grow
    test eax, eax
    jnz .Linstdio_fatal
.Linstdio_read:
    xor edi, edi
    mov rsi, [r15+8]
    add rsi, [r15+24]
    mov rdx, [r15+16]
    sub rdx, [r15+24]
    xor eax, eax
    syscall
    cmp rax, -4
    je .Linstdio_read
    cmp rax, -4095
    jae .Linstdio_fatal
    test rax, rax
    jz .Linstdio_eof
    add [r15+24], rax
    jmp .Linstdio_input
.Linstdio_limit:
    xor edi, edi
    lea rsi, [r15+128]
    mov edx, 1
    xor eax, eax
    syscall
    cmp rax, -4
    je .Linstdio_limit
    test rax, rax
    jnz .Linstdio_fatal
.Linstdio_eof:
    cmp qword ptr [r15+24], 256
    jb .Linstdio_fatal
    mov r12, [r15+8]
    mov rax, 0x313051414d4e4948 /* HINMAQ01 */
    cmp [r12], rax
    jne .Linstdio_fatal
    cmp qword ptr [r12+8], 1
    jne .Linstdio_fatal
    cmp qword ptr [r12+16], 0
    jne .Linstdio_fatal
    call inode_main_process_orphans_create
    cmp rax, -4095
    jae .Linstdio_fatal
    mov [r15+192], rax
    xor edi, edi
    xor esi, esi
    mov rdx, rax
    call inode_main_entropy_create
    cmp rax, -4095
    jae .Linstdio_fatal
    mov [r15+200], rax
    xor edi, edi
    xor esi, esi
    mov rdx, [r15+192]
    mov rcx, [r15+200]
    call inode_main_create
    mov edx, 0xffffffff
    cmp rax, rdx
    jbe .Linstdio_fatal
    mov [r15], rax
    mov rdi, rax
    mov rsi, [r15+8]
    mov rdx, [r15+24]
    call inode_main_invoke
    cmp rax, 64
    jne .Linstdio_fatal
    mov rdi, [r15]
    call inode_main_output
    mov edx, 0xffffffff
    cmp rax, rdx
    jbe .Linstdio_fatal
    mov r13, rax
    mov rdi, [r15]
    call inode_main_output_length
    mov r14, rax
    mov edx, 0xffff0000
    cmp r14, rdx
    jae .Linstdio_fatal
    cmp r14, 64
    jb .Linstdio_fatal
    mov rax, 0x313052414d4e4948 /* HINMAR01 */
    cmp [r13], rax
    jne .Linstdio_fatal
    mov rax, [r13+56]
    add rax, 64
    jc .Linstdio_fatal
    cmp rax, r14
    jne .Linstdio_fatal
    cmp qword ptr [r13+8], 0
    je .Linstdio_success
    cmp qword ptr [r13+8], 3
    jne .Linstdio_fatal
    cmp r14, 128
    jb .Linstdio_fatal
    mov rax, 0x3130305252554248 /* HBURR001 */
    cmp [r13+64], rax
    je .Linstdio_raw_error
    lea rdi, [r15+48]
    mov esi, 12288
    call .Lbrd_grow
    test eax, eax
    jnz .Linstdio_fatal
    lea rdi, [r15+32]
    mov esi, 4096
    call .Lbrd_grow
    test eax, eax
    jnz .Linstdio_fatal
.Linstdio_format:
    inc qword ptr [r15+96]
    mov qword ptr [r15+104], 0
    lea rdi, [r13+64]
    lea rsi, [r14-64]
    mov rdx, [r15+32]
    mov rcx, [r15+40]
    mov r8, [r15+48]
    mov r9, [r15+56]
    call .Linstdio_error
    mov [r15+104], rax
    mov rax, [r15+104]
    cmp eax, 0xfffffffe
    je .Linstdio_format_grow
    test rax, rax
    jz .Linstdio_fatal
    cmp rax, [r15+40]
    ja .Linstdio_fatal
    mov [r15+88], rax
    mov rax, [r15+32]
    mov [r15+80], rax
    mov qword ptr [r15+64], 2
    mov qword ptr [r15+72], 1
    jmp .Linstdio_publish
.Linstdio_raw_error:
    cmp qword ptr [r13+72], 1
    jne .Linstdio_fatal
    cmp qword ptr [r13+88], 1
    jne .Linstdio_fatal
    mov rax, [r13+80]
    or rax, [r13+96]
    or rax, [r13+104]
    or rax, [r13+112]
    jnz .Linstdio_fatal
    lea rax, [r14-128]
    cmp [r13+120], rax
    jne .Linstdio_fatal
    mov [r15+88], rax
    lea rax, [r13+128]
    mov [r15+80], rax
    mov qword ptr [r15+64], 2
    mov qword ptr [r15+72], 1
    jmp .Linstdio_publish
.Linstdio_format_grow:
    mov rsi, [r15+40]
    cmp rsi, B_MAX_OUT
    jae .Linstdio_fatal
    add rsi, rsi
    lea rdi, [r15+32]
    call .Lbrd_grow
    test eax, eax
    jnz .Linstdio_fatal
    jmp .Linstdio_format
.Linstdio_success:
    lea rax, [r13+64]
    mov [r15+80], rax
    mov rax, [r13+56]
    mov [r15+88], rax
    mov qword ptr [r15+64], 1
    mov qword ptr [r15+72], 0
.Linstdio_publish:
    mov rdi, [r15+64]
    mov rsi, [r15+80]
    mov rdx, [r15+88]
    call .Linstdio_write_all
    test rax, rax
    jnz .Linstdio_fatal
    mov byte ptr [r15+128], 10
    mov rdi, [r15+64]
    lea rsi, [r15+128]
    mov edx, 1
    call .Linstdio_write_all
    test rax, rax
    jnz .Linstdio_fatal
    mov rdi, [r15]
    call inode_main_release
    test eax, eax
    jnz .Linstdio_fatal
    mov rdi, [r15]
    call inode_main_destroy
    test eax, eax
    jnz .Linstdio_fatal
    mov qword ptr [r15], 0
    lea rdi, [r15+8]
    call .Linstdio_unmap_pair
    test rax, rax
    jnz .Linstdio_fatal
    lea rdi, [r15+32]
    call .Linstdio_unmap_pair
    test rax, rax
    jnz .Linstdio_fatal
    lea rdi, [r15+48]
    call .Linstdio_unmap_pair
    test rax, rax
    jnz .Linstdio_fatal
    mov r12, [r15+72]
    mov rdi, r15
    mov esi, 8192
    mov eax, 11
    syscall
    test rax, rax
    jnz .Linstdio_fatal
    mov rdi, r12
    mov eax, 60
    syscall
.Linstdio_fatal:
    mov edi, 111
    mov eax, 60
    syscall

.Linstdio_unmap_pair:
    push rbx
    mov rbx, rdi
    mov rdi, [rbx]
    test rdi, rdi
    jz .Linstdio_unmap_zero
    mov rsi, [rbx+8]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Linstdio_unmap_done
    mov qword ptr [rbx], 0
    mov qword ptr [rbx+8], 0
.Linstdio_unmap_zero:
    xor eax, eax
.Linstdio_unmap_done:
    pop rbx
    ret

.Linstdio_write_all:
    push rbx
    push r12
    push r13
    push r14
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    xor r14d, r14d
.Linstdio_write_loop:
    cmp r14, r13
    je .Linstdio_write_success
    mov rdi, rbx
    lea rsi, [r12+r14]
    mov rdx, r13
    sub rdx, r14
    mov eax, 1
    syscall
    cmp rax, -4
    je .Linstdio_write_loop
    test rax, rax
    jz .Linstdio_write_zero
    cmp rax, -4095
    jae .Linstdio_write_done
    add r14, rax
    jmp .Linstdio_write_loop
.Linstdio_write_zero:
    mov rax, -5
    jmp .Linstdio_write_done
.Linstdio_write_success:
    xor eax, eax
.Linstdio_write_done:
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.Linstdio_error:
    jmp inode_stdio_error


.section .text
    .byte 0xe9
.global inode_stdio_main_blob_displacement
inode_stdio_main_blob_displacement:
.Linstdio_blob_displacement:
    .long 0

.global inode_main_create
.type inode_main_create,@function
inode_main_create:
    lea r11,[rip+.Linstdio_blob_displacement]
    movsxd rax,dword ptr [r11]
    lea r11,[r11+rax+4]
    lea r11,[r11+2880]
    jmp r11
.size inode_main_create,.-inode_main_create

.global inode_main_invoke
.type inode_main_invoke,@function
inode_main_invoke:
    lea r11,[rip+.Linstdio_blob_displacement]
    movsxd rax,dword ptr [r11]
    lea r11,[r11+rax+4]
    lea r11,[r11+3066]
    jmp r11
.size inode_main_invoke,.-inode_main_invoke

.global inode_main_output
.type inode_main_output,@function
inode_main_output:
    lea r11,[rip+.Linstdio_blob_displacement]
    movsxd rax,dword ptr [r11]
    lea r11,[r11+rax+4]
    lea r11,[r11+3370]
    jmp r11
.size inode_main_output,.-inode_main_output

.global inode_main_output_length
.type inode_main_output_length,@function
inode_main_output_length:
    lea r11,[rip+.Linstdio_blob_displacement]
    movsxd rax,dword ptr [r11]
    lea r11,[r11+rax+4]
    lea r11,[r11+3438]
    jmp r11
.size inode_main_output_length,.-inode_main_output_length

.global inode_main_release
.type inode_main_release,@function
inode_main_release:
    lea r11,[rip+.Linstdio_blob_displacement]
    movsxd rax,dword ptr [r11]
    lea r11,[r11+rax+4]
    lea r11,[r11+3506]
    jmp r11
.size inode_main_release,.-inode_main_release

.global inode_main_destroy
.type inode_main_destroy,@function
inode_main_destroy:
    lea r11,[rip+.Linstdio_blob_displacement]
    movsxd rax,dword ptr [r11]
    lea r11,[r11+rax+4]
    lea r11,[r11+3598]
    jmp r11
.size inode_main_destroy,.-inode_main_destroy

.global inode_main_process_orphans_create
.type inode_main_process_orphans_create,@function
inode_main_process_orphans_create:
    lea r11,[rip+.Linstdio_blob_displacement]
    movsxd rax,dword ptr [r11]
    lea r11,[r11+rax+4]
    lea r11,[r11+18921]
    jmp r11
.size inode_main_process_orphans_create,.-inode_main_process_orphans_create

.global inode_main_entropy_create
.type inode_main_entropy_create,@function
inode_main_entropy_create:
    lea r11,[rip+.Linstdio_blob_displacement]
    movsxd rax,dword ptr [r11]
    lea r11,[r11+rax+4]
    lea r11,[r11+18946]
    jmp r11
.size inode_main_entropy_create,.-inode_main_entropy_create

.global inode_stdio_error
.type inode_stdio_error,@function
inode_stdio_error:
    lea r11,[rip+.Linstdio_blob_displacement]
    movsxd rax,dword ptr [r11]
    lea r11,[r11+rax+4]
    lea r11,[r11+18486]
    jmp r11
.size inode_stdio_error,.-inode_stdio_error

.section .note.GNU-stack,"",@progbits
