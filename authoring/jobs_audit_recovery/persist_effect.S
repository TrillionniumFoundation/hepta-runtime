// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
/* Fixed custody effects: fd 3 is the destination directory; fd 4 is
 * only read. Names are fixed and never travel over the caller wire. */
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
    je custody_uid
    cmp rdi, 3
    jb invalid
    cmp rdi, 0x7fffffff
    ja invalid
    cmp eax, 5                         /* fstat */
    je custody_fstat
    cmp eax, 72                        /* fcntl: seals readback only */
    je custody_seals
    cmp eax, 73                        /* flock: directory only */
    je custody_lock
    cmp eax, 74                        /* fsync */
    je custody_sync
    cmp eax, 257                       /* openat */
    je custody_open
    cmp eax, 262                       /* newfstatat */
    je custody_stat
    cmp eax, 316                       /* renameat2, no replace */
    je custody_publish
    cmp eax, 17                        /* pread64 */
    je custody_io
    cmp eax, 18                        /* pwrite64 */
    je custody_io
    jmp invalid
custody_uid:
    test rdi, rdi
    jne invalid
    jmp custody_scalar
custody_seals:
    cmp rdi, 4
    jne invalid
    cmp rsi, 1034                      /* F_GET_SEALS */
    jne invalid
    jmp custody_scalar_value
custody_lock:
    cmp rdi, [r15 + 32]
    jne invalid
    cmp rsi, 6
    jne invalid
    jmp custody_scalar_value
custody_sync:
    cmp rdi, [r15 + 32]
    je custody_scalar
    cmp rdi, [r15 + 40]
    jne invalid
custody_scalar:
    test rsi, rsi
    jne invalid
custody_scalar_value:
    cmp qword ptr [r14 + 56], 0
    jne invalid
    test rdx, rdx
    jne invalid
    test r10, r10
    jne invalid
    jmp custody_run
custody_fstat:
    cmp rdi, 3
    je custody_statbuf
    cmp rdi, 4
    je custody_statbuf
    cmp rdi, [r15 + 32]
    je custody_statbuf
    cmp rdi, [r15 + 40]
    jne invalid
custody_statbuf:
    cmp qword ptr [r14 + 56], 12
    jne invalid
    cmp rsi, 512
    jb invalid
    cmp rsi, 1088
    ja invalid
    test rdx, rdx
    jne invalid
    test r10, r10
    jne invalid
    add rsi, r15
    jmp custody_run
custody_open:
    cmp qword ptr [r14 + 56], 12
    jne invalid
    cmp rsi, 304
    je custody_open_directory
    cmp rdi, [r15 + 32]
    jne invalid
    cmp rsi, 288
    je custody_open_pending
    cmp rsi, 256
    jne invalid
    cmp rdx, 657408                    /* O_RDONLY | NONBLOCK | NOFOLLOW | CLOEXEC */
    jne invalid
    test r10, r10
    jne invalid
    lea rsi, [rip + custody_final_literal]
    jmp custody_run
custody_open_directory:
    cmp rdi, 3
    jne invalid
    cmp rdx, 720896                    /* O_DIRECTORY | NOFOLLOW | CLOEXEC */
    jne invalid
    lea rsi, [rip + custody_dot_literal]
    jmp custody_mode_zero
custody_open_pending:
    lea rsi, [rip + custody_pending_literal]
    cmp rdx, 657410                    /* O_RDWR with the same guards */
    je custody_mode_zero
    cmp rdx, 657602                    /* plus O_CREAT | O_EXCL */
    jne invalid
    cmp r10, 384
    jne invalid
    jmp custody_run
custody_mode_zero:
    test r10, r10
    jne invalid
    jmp custody_run
custody_stat:
    cmp rdi, [r15 + 32]
    jne invalid
    cmp qword ptr [r14 + 56], 60
    jne invalid
    cmp rdx, 944                      /* CHECK_STAT */
    jne invalid
    cmp r10, 256                      /* AT_SYMLINK_NOFOLLOW */
    jne invalid
    add rdx, r15
    cmp rsi, 256
    je custody_stat_final
    cmp rsi, 288
    jne invalid
    lea rsi, [rip + custody_pending_literal]
    jmp custody_run
custody_stat_final:
    lea rsi, [rip + custody_final_literal]
    jmp custody_run
custody_publish:
    cmp qword ptr [r14 + 56], 204
    jne invalid
    cmp rdi, [r15 + 32]
    jne invalid
    cmp rdx, rdi
    jne invalid
    cmp rsi, 288
    jne invalid
    cmp r10, 256
    jne invalid
    lea rsi, [rip + custody_pending_literal]
    lea r10, [rip + custody_final_literal]
    mov r8d, 1                        /* RENAME_NOREPLACE */
    jmp custody_run
custody_io:
    cmp rdi, 4
    jne custody_io_destination
    cmp eax, 17
    jne invalid
    jmp custody_iobuf
custody_io_destination:
    cmp rdi, [r15 + 40]
    jne invalid
custody_iobuf:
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
custody_run:
    syscall
    mov [r15 + 8], rax
    jmp advance
custody_final_literal: .asciz "archive.hiaeva"
custody_pending_literal: .asciz ".archive.hiaeva.pending"
custody_dot_literal: .asciz "."
