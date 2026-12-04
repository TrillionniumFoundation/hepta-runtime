// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
/* Mechanical read-only boundary for the inspector. The recovery effect
 * dispatcher is not linked into this executable. Offset arguments are
 * checked before translating them to work-memory pointers. */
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
    cmp eax, 107                       /* geteuid */
    je inspect_uid
    cmp rdi, 3
    jb invalid
    cmp rdi, 0x7fffffff
    ja invalid
    cmp eax, 257                       /* openat */
    je inspect_path
    cmp eax, 262                       /* newfstatat */
    je inspect_path
    cmp eax, 5                         /* fstat */
    je inspect_fstat
    cmp eax, 73                        /* flock */
    je inspect_flock
    cmp eax, 217                       /* getdents64 */
    je inspect_getdents
    cmp eax, 17                        /* pread64 */
    je inspect_read
    jmp invalid

inspect_uid:
    test rdi, rdi
    jne invalid
    test rsi, rsi
    jne invalid
    jmp inspect_scalar

inspect_flock:
    cmp rdi, [r15 + 40]
    jne invalid
    cmp rsi, 6                         /* LOCK_EX | LOCK_NB */
    jne invalid
inspect_scalar:
    test rdx, rdx
    jne invalid
    test r10, r10
    jne invalid
    cmp qword ptr [r14 + 56], 0
    jne invalid
    jmp inspect_syscall

inspect_fstat:
    cmp rdi, 3
    je inspect_fstat_buffer
    cmp rdi, [r15 + 32]
    je inspect_fstat_buffer
    cmp rdi, [r15 + 40]
    je inspect_fstat_buffer
    cmp rdi, [r15 + 80]
    jne invalid
inspect_fstat_buffer:
    cmp rsi, 512
    je inspect_fstat_pointer
    cmp rsi, 656
    je inspect_fstat_pointer
    cmp rsi, 944
    jne invalid
inspect_fstat_pointer:
    add rsi, r15
    cmp qword ptr [r14 + 56], 12
    jne invalid
    jmp inspect_scalar_pointer

inspect_getdents:
    cmp rdi, [r15 + 32]
    jne invalid
    cmp rsi, 12288
    jne invalid
    cmp rdx, 4096
    jne invalid
    test r10, r10
    jne invalid
    jmp inspect_memory

inspect_read:
    cmp rdi, [r15 + 40]
    je inspect_stream_read
    cmp rdi, [r15 + 80]
    jne invalid
    cmp rsi, 1792
    jb invalid
    cmp rsi, 1920
    jae invalid
    mov ecx, 1920
    cmp r10, 127
    ja invalid
    jmp inspect_read_length
inspect_stream_read:
    cmp rsi, 4096
    jb invalid
    cmp rsi, 8192
    jae invalid
    mov ecx, 8192
    test r10, r10
    js invalid
inspect_read_length:
    test rdx, rdx
    jz invalid
    sub rcx, rsi
    cmp rdx, rcx
    ja invalid
inspect_memory:
    add rsi, r15
    cmp qword ptr [r14 + 56], 12
    jne invalid
    jmp inspect_syscall

inspect_scalar_pointer:
    test rdx, rdx
    jne invalid
    test r10, r10
    jne invalid
    jmp inspect_syscall

inspect_path:
    cmp rsi, 256
    je inspect_audit_name
    cmp rdi, [r15 + 32]
    jne invalid
    cmp rsi, 272
    je inspect_sink_name
    cmp rsi, 384
    je inspect_marker_name
    cmp rsi, 2048
    jne invalid
    cmp eax, 262                       /* Cannot open a name from getdents. */
    jne invalid
    add rsi, r15
    lea rbx, [rip + reservation_literal]
    xor ecx, ecx
inspect_name_prefix:
    mov r8b, [rbx + rcx]
    cmp [rsi + rcx], r8b
    jne invalid
    inc ecx
    cmp ecx, 12
    jb inspect_name_prefix
inspect_name_suffix:
    cmp ecx, 216
    jae invalid
    mov r8b, [rsi + rcx]
    inc ecx
    cmp r8b, 47                        /* absolute paths and descent impossible */
    je invalid
    test r8b, r8b
    jne inspect_name_suffix
    jmp inspect_path_stat

inspect_audit_name:
    cmp rdi, 3
    jne invalid
    lea rbx, [rip + audit_literal]
    mov ecx, 720896                    /* directory, nofollow, cloexec */
    jmp inspect_fixed_name
inspect_sink_name:
    lea rbx, [rip + sink_literal]
    jmp inspect_readonly_name
inspect_marker_name:
    lea rbx, [rip + marker_literal]
inspect_readonly_name:
    mov ecx, 657408                    /* read-only, nonblock, nofollow, cloexec */
inspect_fixed_name:
    add rsi, r15
    xor r11d, r11d
inspect_literal_byte:
    mov r8b, [rbx + r11]
    cmp [rsi + r11], r8b
    jne invalid
    inc r11d
    test r8b, r8b
    jne inspect_literal_byte
    cmp eax, 262
    je inspect_path_stat
    cmp rdx, rcx
    jne invalid
    test r10, r10
    jne invalid
    cmp qword ptr [r14 + 56], 12
    jne invalid
    jmp inspect_syscall

inspect_path_stat:
    cmp rdx, 944
    je inspect_stat_flags
    cmp rdx, 1152
    jne invalid
inspect_stat_flags:
    cmp qword ptr [r14 + 56], 60
    jne invalid
    cmp r10, 256                       /* nofollow */
    jne invalid
    add rdx, r15
inspect_syscall:
    xor r8d, r8d
    syscall
    mov [r15 + 8], rax
    jmp advance
