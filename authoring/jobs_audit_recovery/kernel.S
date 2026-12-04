// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
/* Fixed Linux x86-64 effect boundary for the offline HIA audit recovery.
 * The caller lends fd 3. No filesystem path is read from argv or the wire.
 * HIA owns the policy, all namespace checks and every write-order decision. */
.intel_syntax noprefix
.equ FRAME_BYTES,128
.equ WORK_BYTES,16384
.equ RESPONSE_MAGIC,0x3130575252414948  /* HIARRW01 */
.text
.global _start
_start:
    cmp qword ptr [rsp], 1
    jne invalid
    lea r12, [rip + request]
    xor r13d, r13d
read_frame:
    xor eax, eax
    xor edi, edi
    lea rsi, [r12 + r13]
    mov edx, FRAME_BYTES
    sub rdx, r13
    syscall
    cmp rax, -4
    je read_frame
    test rax, rax
    jle invalid
    add r13, rax
    cmp r13, FRAME_BYTES
    jb read_frame
read_eof:
    xor eax, eax
    xor edi, edi
    lea rsi, [rip + trailing]
    mov edx, 1
    syscall
    cmp rax, -4
    je read_eof
    test rax, rax
    jne invalid
    and rsp, -16
    lea r14, [rip + action]
    lea r15, [rip + work]
    mov qword ptr [r15 + 16], 3

advance:
    mov rdi, r12
    mov esi, FRAME_BYTES
    mov rdx, r14
    mov ecx, FRAME_BYTES
    mov r8, r15
    mov r9d, WORK_BYTES
    call recovery_image
    cmp eax, 16
    je effect
    cmp eax, 17
    je advance
    cmp eax, 2
    je refusal
    cmp eax, 4
    ja invalid
    mov rbx, RESPONSE_MAGIC
    cmp [r14], rbx
    jne invalid
    cmp [r14 + 8], rax
    jne invalid
    xor r13d, r13d
    cmp eax, 4
    jne start_reply
    mov r13d, 3
    jmp start_reply

refusal:
    /* Refusal need not expose any unfinished effect frame or untrusted data. */
    xor eax, eax
    mov ecx, FRAME_BYTES / 8
    mov rdi, r14
    rep stosq
    mov rbx, RESPONSE_MAGIC
    mov [r14], rbx
    mov qword ptr [r14 + 8], 2
    mov r13d, 2
start_reply:
    xor r12d, r12d
write_reply:
    mov eax, 1
    mov edi, 1
    lea rsi, [r14 + r12]
    mov edx, FRAME_BYTES
    sub rdx, r12
    syscall
    cmp rax, -4
    je write_reply
    test rax, rax
    jle invalid
    add r12, rax
    cmp r12, FRAME_BYTES
    jb write_reply
    mov edi, r13d
    jmp exit

/* Effect registers follow the Linux syscall ABI. The trusted HIA image only
 * receives offsets into its own work buffer, never arbitrary host addresses. */
effect:
    cmp qword ptr [r14 + 40], 0
    jne invalid
    cmp qword ptr [r14 + 48], 0
    jne invalid
    mov rax, [r14]
    mov rdi, [r14 + 8]
    mov rsi, [r14 + 16]
    mov rdx, [r14 + 24]
    mov r10, [r14 + 32]
    xor r8d, r8d
    xor r9d, r9d
    cmp eax, 107                      /* geteuid */
    je uid_only
    cmp rdi, 3
    jb invalid
    cmp rdi, 0x7fffffff
    ja invalid
    cmp eax, 257                      /* openat */
    je path_at
    cmp eax, 262                      /* newfstatat */
    je named_stat
    cmp eax, 5                        /* fstat */
    je descriptor_stat
    cmp eax, 17                       /* pread64 */
    je positioned_io
    cmp eax, 18                       /* pwrite64 */
    je positioned_io
    cmp eax, 73                       /* flock */
    je flock_only
    cmp eax, 74                       /* fsync */
    je no_more_arguments
    cmp eax, 75                       /* fdatasync */
    je no_more_arguments
    cmp eax, 77                       /* ftruncate */
    je scalar_effect
    jmp invalid
uid_only:
    test rdi, rdi
    jne invalid
    jmp no_more_arguments
flock_only:
    cmp rsi, 6
    jne invalid
    jmp scalar_effect
no_more_arguments:
    test rsi, rsi
    jne invalid
scalar_effect:
    test rdx, rdx
    jne invalid
    test r10, r10
    jne invalid
    cmp qword ptr [r14 + 56], 0
    jne invalid
    jmp run_effect
descriptor_stat:
    cmp qword ptr [r14 + 56], 12
    jne invalid
    cmp rsi, WORK_BYTES - 144
    ja invalid
    test rdx, rdx
    jne invalid
    test r10, r10
    jne invalid
    add rsi, r15
    jmp run_effect
named_stat:
    cmp qword ptr [r14 + 56], 60
    jne invalid
    cmp rdx, WORK_BYTES - 144
    ja invalid
    cmp r10, 256
    jne invalid
    add rdx, r15
    jmp checked_name
path_at:
    cmp qword ptr [r14 + 56], 12
    jne invalid
checked_name:
    cmp rsi, 256
    jb invalid
    cmp rsi, 384
    ja invalid
    add rsi, r15
    /* Names are literals and the only synthesized name is a local sidecar.
     * The mechanics reject path separators and require an in-buffer NUL. */
    xor ecx, ecx
check_name_byte:
    mov bl, [rsi + rcx]
    test bl, bl
    jz run_effect
    cmp bl, 47
    je invalid
    inc ecx
    cmp ecx, 128
    jb check_name_byte
    jmp invalid
positioned_io:
    cmp qword ptr [r14 + 56], 12
    jne invalid
    cmp rsi, 4096
    jb invalid
    test rdx, rdx
    jz invalid
    cmp rdx, 4096
    ja invalid
    lea rcx, [rsi + rdx]
    cmp rcx, 12288
    ja invalid
    test r10, r10
    js invalid
    add rsi, r15
run_effect:
    syscall
    mov [r15 + 8], rax
    jmp advance
invalid:
    mov edi, 65
exit:
    mov eax, 60
    syscall
    ud2

.balign 16
recovery_image:
    .incbin "module.image.bin"

.bss
.balign 16
request: .skip FRAME_BYTES
trailing: .skip 1
.balign 16
action: .skip FRAME_BYTES
work: .skip WORK_BYTES

.section .note.GNU-stack,"",@progbits
