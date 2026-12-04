// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
/* Fixed Linux x86-64 effect boundary for the offline HIA audit recovery.
 * The caller lends fd 3. No filesystem path is read from argv or the wire.
 * HIA owns the policy, all namespace checks and every write-order decision. */
.intel_syntax noprefix
.equ FRAME_BYTES,128
.equ WORK_BYTES,16384
.ifdef AUDIT_PERSIST
.equ RESPONSE_MAGIC,0x3130575045414948  /* HIAEPW01 */
.else
.ifdef AUDIT_INSPECTION
.ifdef AUDIT_EXPORT
.equ RESPONSE_MAGIC,0x3130574645414948  /* HIAEFW01 */
.else
.equ RESPONSE_MAGIC,0x3130575249414948  /* HIAIRW01 */
.endif
.else
.equ RESPONSE_MAGIC,0x3130575252414948  /* HIARRW01 */
.endif
.endif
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
.ifdef AUDIT_INSPECTION
.ifdef AUDIT_EXPORT
    test eax, eax
.else
    cmp eax, 8
.endif
.else
    cmp eax, 4
.endif
    ja invalid
    mov rbx, RESPONSE_MAGIC
    cmp [r14], rbx
    jne invalid
    cmp [r14 + 8], rax
    jne invalid
    xor r13d, r13d
.ifdef AUDIT_INSPECTION
    jmp start_reply
.else
    cmp eax, 4
    jne start_reply
    mov r13d, 3
    jmp start_reply
.endif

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
.ifdef AUDIT_PERSIST
.include "persist_effect.S"
.else
.ifdef AUDIT_INSPECTION
.include "inspect_effect.S"
.else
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
    je sync_audit_directory
    cmp eax, 75                       /* fdatasync */
    je sync_audit_file
    cmp eax, 77                       /* ftruncate */
    je truncate_audit
    jmp invalid
uid_only:
    test rdi, rdi
    jne invalid
    jmp no_more_arguments
flock_only:
    cmp rdi, [r15 + 40]
    jne invalid
    cmp rsi, 6
    jne invalid
    jmp scalar_effect
sync_audit_directory:
    cmp rdi, [r15 + 32]
    jne invalid
    jmp no_more_arguments
sync_audit_file:
    cmp rdi, [r15 + 40]
    je no_more_arguments
    cmp rdi, [r15 + 80]
    jne invalid
    jmp no_more_arguments
truncate_audit:
    cmp rdi, [r15 + 40]
    jne invalid
    cmp qword ptr [r15 + 184], 1
    jne invalid
    cmp rsi, [r15 + 56]
    jne invalid
    cmp rsi, [r15 + 48]
    jae invalid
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
    cmp rdi, 3
    je stat_buffer
    cmp rdi, [r15 + 32]
    je stat_buffer
    cmp rdi, [r15 + 40]
    je stat_buffer
    cmp rdi, [r15 + 80]
    jne invalid
stat_buffer:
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
    je audit_name
    cmp rdi, [r15 + 32]
    jne invalid
    cmp rsi, 272
    je sink_name
    cmp rsi, 288
    je sidecar_name
    cmp rsi, 384
    jne invalid
    cmp eax, 262
    jne invalid
    lea rbx, [rip + marker_literal]
    jmp fixed_name
audit_name:
    cmp rdi, 3
    jne invalid
    lea rbx, [rip + audit_literal]
    cmp eax, 262
    je fixed_name
    cmp rdx, 720896                   /* directory, nofollow, cloexec */
    jne invalid
    jmp mode_zero
sink_name:
    lea rbx, [rip + sink_literal]
    cmp eax, 262
    je fixed_name
    cmp rdx, 657410                   /* read/write, nonblock, nofollow, cloexec */
    jne invalid
mode_zero:
    test r10, r10
    jne invalid
fixed_name:
    add rsi, r15
    xor ecx, ecx
literal_byte:
    mov r8b, [rbx + rcx]
    cmp [rsi + rcx], r8b
    jne invalid
    inc ecx
    test r8b, r8b
    jne literal_byte
    jmp run_effect
sidecar_name:
    cmp eax, 262
    je check_sidecar
    cmp rdx, 657408                   /* read-only snapshot */
    je sidecar_read
    cmp rdx, 657474                   /* prepare may create a private snapshot */
    jne invalid
    cmp r10, 384
    jne invalid
    jmp check_sidecar
sidecar_read:
    test r10, r10
    jne invalid
check_sidecar:
    add rsi, r15
    lea rbx, [rip + sidecar_literal]
    xor ecx, ecx
sidecar_prefix_byte:
    mov r8b, [rbx + rcx]
    cmp [rsi + rcx], r8b
    jne invalid
    inc ecx
    cmp ecx, 20
    jb sidecar_prefix_byte
    lea rbx, [rsi + 20]
    mov r11d, 4
sidecar_group:
    mov ecx, 16
sidecar_hex:
    mov r8b, [rbx]
    cmp r8b, '0'
    jb invalid
    cmp r8b, '9'
    jbe next_hex
    cmp r8b, 'a'
    jb invalid
    cmp r8b, 'f'
    ja invalid
next_hex:
    inc rbx
    dec ecx
    jnz sidecar_hex
    cmp byte ptr [rbx], '-'
    jne invalid
    inc rbx
    dec r11d
    jnz sidecar_group
    cmp byte ptr [rbx], 0
    jne invalid
    jmp run_effect
positioned_io:
    cmp rdi, [r15 + 80]
    je positioned_buffer
    cmp eax, 17
    jne invalid
    cmp rdi, [r15 + 40]
    jne invalid
positioned_buffer:
    cmp qword ptr [r14 + 56], 12
    jne invalid
    cmp rsi, 4096
    jb invalid
    cmp rsi, 12288
    jae invalid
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
    xor r8d, r8d
    syscall
    mov [r15 + 8], rax
    jmp advance
.endif
.endif
invalid:
    mov edi, 65
exit:
    mov eax, 60
    syscall
    ud2

audit_literal: .asciz "audit"
sink_literal: .asciz "events.jsonl"
marker_literal: .asciz ".hia-intent.active"
.ifdef AUDIT_INSPECTION
reservation_literal: .ascii ".hia-intent-"
.else
sidecar_literal: .ascii ".events-recovery-v1-"
.endif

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
