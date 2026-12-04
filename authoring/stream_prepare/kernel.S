// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
/* Linux x86-64 adapter: fixed read-only syscalls, borrowed fd 3, and pinned
 * native HIA hash/JSON callables. Session and process policy stays in HIA. */
.intel_syntax noprefix
.equ HEADER,24
.equ KEY_CAP,256
.equ PID_CAP,64
.equ REQUEST_CAP,HEADER+KEY_CAP+PID_CAP*8
.equ MAX,262144
.equ BODY,16384
.equ RAW,32768
.equ VALUE,RAW+MAX
.equ WORK,VALUE+32+MAX
.equ JSON_WORK,64*1024*1024
.equ SHA_WORK,1088
.equ CLOCK,448
.equ PROC_BOOT,512
.equ SESSION,640
.equ HASH_BUFFER,840
.equ DIGEST,1120
.equ PROC_PATH,1160
.equ BASE,1184
.equ RECORD,1208
.equ STAT,1280
.equ POST,1440
.equ BASE_STAT,1600
.equ JOB_STAT,1760
.equ RECORD_STAT,1920
.equ PROC_STAT_A,4096
.equ PROC_STAT_B,8192
.equ PROC_STATUS,12288
.equ BASE_FD,120
.equ JOB_FD,128
.equ RECORD_FD,136
.equ M_STAT_A_LEN,168
.equ M_STAT_B_LEN,176
.equ M_STATUS_LEN,184
.text
.global _start
_start:
    cmp qword ptr [rsp], 1
    jne invalid
    and rsp, -16
    lea r12, [rip + request]
    lea r14, [rip + action]
    lea r15, [rip + work]
    mov ebx, HEADER
    xor r13d, r13d
read_frame:
    xor eax, eax
    xor edi, edi
    lea rsi, [r12 + r13]
    mov rdx, rbx
    sub rdx, r13
    syscall
    cmp rax, -4
    je read_frame
    test rax, rax
    jle invalid
    add r13, rax
    cmp r13, rbx
    jb read_frame
    cmp ebx, HEADER
    jne read_eof
    mov rax, [r12 + 8]
    cmp rax, KEY_CAP
    ja invalid
    mov rcx, [r12 + 16]
    cmp rcx, PID_CAP
    ja invalid
    add rax, HEADER
    lea rbx, [rax + rcx * 8]
    cmp rbx, HEADER
    jne read_frame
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
advance:
    mov rdi, r12
    mov rsi, rbx
    mov rdx, r14
    mov ecx, 64
    mov r8, r15
    mov r9d, WORK
    call prepare_image
    cmp eax, 16
    je effect
    movabs rcx, 0x3130525053484948  /* HIHSPR01 */
    cmp [r14], rcx
    jne invalid
    cmp [r14 + 8], rax
    jne invalid
    test eax, eax
    jz output
    cmp eax, 2
    jne invalid
    cmp qword ptr [r14 + 24], 0
    jne invalid
output:
    mov r13d, eax
    mov rbx, [r14 + 24]
    cmp rbx, RAW - BODY
    ja invalid
    mov rsi, r14
    mov edx, 40
    call write_all
    lea rsi, [r15 + BODY]
    mov rdx, rbx
    call write_all
    mov edi, r13d
    jmp finish

effect:
    mov rdi, [r14 + 8]
    mov rsi, [r14 + 16]
    mov rdx, [r14 + 24]
    mov r10, [r14 + 32]
    cmp qword ptr [r14], 1
    je get_uid
    cmp qword ptr [r14], 2
    je monotonic
    cmp qword ptr [r14], 3
    je open_proc
    cmp qword ptr [r14], 4
    je probe_pid
    cmp qword ptr [r14], 5
    je hash_bytes
    cmp qword ptr [r14], 6
    je stat_fd
    cmp qword ptr [r14], 7
    je open_state
    cmp qword ptr [r14], 8
    je read_record
    cmp qword ptr [r14], 9
    je json_value
    cmp qword ptr [r14], 10
    je read_boot
    cmp qword ptr [r14], 11
    je stat_named
    jmp invalid
get_uid:
    mov eax, 102
    jmp call_os
monotonic:
    mov edi, 1
    lea rsi, [r15 + CLOCK]
    mov eax, 228
    jmp call_os
open_proc:
    mov edi, -100
    lea rsi, [rip + proc_root_name]
    mov edx, 720896                 /* O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC */
    xor r10d, r10d
    mov eax, 257
    syscall
    test rax, rax
    js effect_result
    mov [rip + proc_fd], eax
    mov edi, eax
    lea rsi, [r15 + POST]
    mov eax, 138                    /* fstatfs */
    syscall
    test rax, rax
    js effect_result
    cmp qword ptr [r15 + POST], 0x9fa0
    jne no_proc
read_boot:
    mov edi, [rip + proc_fd]
    cmp edi, 3
    jb invalid
    lea rsi, [rip + proc_boot_name]
    lea rdx, [r15 + PROC_BOOT]
    mov r10d, 64
    call proc_read
    jmp effect_result
no_proc:
    mov rax, -22
    jmp effect_result
probe_pid:
    cmp rdi, 1
    ja invalid
    mov dword ptr [rip + identity_mode], edi
    mov edi, [rip + proc_fd]
    cmp edi, 3
    jb invalid
    lea rsi, [r15 + PROC_PATH]
    xor ecx, ecx
validate_pid_path:
    mov al, [rsi + rcx]
    test al, al
    jz open_pid
    cmp ecx, 10
    jae invalid
    cmp al, '0'
    jb invalid
    cmp al, '9'
    ja invalid
    inc ecx
    jmp validate_pid_path
open_pid:
    test ecx, ecx
    jz invalid
    mov edx, 720896
    xor r10d, r10d
    mov eax, 257
    syscall
    test rax, rax
    js effect_result
    mov [rip + pid_fd], eax
    mov edi, eax
    lea rsi, [rip + proc_stat_name]
    lea rdx, [r15 + PROC_STAT_A]
    mov r10d, 4096
    call proc_read
    test rax, rax
    jle finish_pid
    mov [r15 + M_STAT_A_LEN], rax
    cmp dword ptr [rip + identity_mode], 0
    je second_stat
    mov edi, [rip + pid_fd]
    lea rsi, [rip + proc_status_name]
    lea rdx, [r15 + PROC_STATUS]
    mov r10d, 4096
    call proc_read
    test rax, rax
    jle finish_pid
    mov [r15 + M_STATUS_LEN], rax
second_stat:
    mov edi, [rip + pid_fd]
    lea rsi, [rip + proc_stat_name]
    lea rdx, [r15 + PROC_STAT_B]
    mov r10d, 4096
    call proc_read
    test rax, rax
    jle finish_pid
    mov [r15 + M_STAT_B_LEN], rax
    xor eax, eax
    jmp close_pid
finish_pid:
    test rax, rax
    jnz close_pid
    mov rax, -5
close_pid:
    mov r8, rax
    mov edi, [rip + pid_fd]
    mov eax, 3
    syscall
    mov rax, r8
    jmp effect_result
hash_bytes:
    cmp rdi, KEY_CAP
    ja invalid
    test rdi, rdi
    jz invalid
    mov rsi, rdi
    lea rdi, [r15 + HASH_BUFFER]
    lea rdx, [r15 + DIGEST]
    mov ecx, 32
    lea r8, [rip + sha_work]
    mov r9d, SHA_WORK
    call sha_image
    jmp effect_result

stat_fd:
    cmp rsi, STAT
    je stat_controller
    cmp rsi, BASE_STAT
    je stat_base
    cmp rsi, JOB_STAT
    je stat_job
    cmp rsi, RECORD_STAT
    je stat_record
    cmp rsi, POST
    jne invalid
stat_record:
    cmp rdi, [r15 + RECORD_FD]
    jne invalid
    jmp stat_ready
stat_controller:
    cmp rdi, 3
    jne invalid
    jmp stat_ready
stat_base:
    cmp rdi, [r15 + BASE_FD]
    jne invalid
    jmp stat_ready
stat_job:
    cmp rdi, [r15 + JOB_FD]
    jne invalid
stat_ready:
    add rsi, r15
    mov eax, 5
    jmp call_os
validate_name:
    /* HIA derives SESSION from SHA-256. No caller path reaches this edge. */
    cmp rsi, BASE
    je base_name
    cmp rsi, SESSION
    je session_name
    cmp rsi, RECORD
    jne invalid
    cmp rdi, [r15 + JOB_FD]
    jne invalid
    ret
base_name:
    cmp rdi, 3
    jne invalid
    ret
session_name:
    cmp rdi, [r15 + BASE_FD]
    jne invalid
    ret
open_state:
    call validate_name
    mov edx, 657408                 /* O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC */
    cmp rsi, RECORD
    je open_ready
    mov edx, 720896
open_ready:
    add rsi, r15
    xor r10d, r10d
    mov eax, 257
    jmp call_os
stat_named:
    call validate_name
    add rsi, r15
    lea rdx, [r15 + POST]
    mov r10d, 256                  /* AT_SYMLINK_NOFOLLOW */
    mov eax, 262
    jmp call_os
read_record:
    cmp rdi, [r15 + RECORD_FD]
    jne invalid
    cmp r10, MAX
    jae invalid
    lea rax, [r10 + RAW]
    cmp rsi, rax
    jne invalid
    mov eax, MAX
    sub rax, r10
    cmp rdx, rax
    ja invalid
    test rdx, rdx
    jz invalid
    add rsi, r15
    mov eax, 17                    /* pread64 */
    jmp call_os
json_value:
    cmp rdi, 24
    jbe invalid
    cmp rdi, 24 + MAX
    ja invalid
    mov rsi, rdi
    lea rdi, [r15 + RAW - 24]
    lea rdx, [r15 + VALUE]
    mov ecx, 32 + MAX
    lea r8, [rip + json_work]
    mov r9d, JSON_WORK
    call json_image
    jmp effect_result
call_os:
    xor r8d, r8d
    xor r9d, r9d
    syscall
effect_result:
    mov [r15 + 8], rax
    jmp advance

write_all:
    test rdx, rdx
    jz written
    mov eax, 1
    mov edi, 1
    syscall
    cmp rax, -4
    je write_all
    test rax, rax
    jle invalid
    add rsi, rax
    sub rdx, rax
    jmp write_all
written:
    ret
invalid:
    mov edi, 64
finish:
    mov eax, 60
    syscall
    ud2

/* The original retained proc reader remains byte-for-byte source bound. */
.include "proc-read.inc"

.section .rodata
proc_root_name: .asciz "/proc"
proc_boot_name: .asciz "sys/kernel/random/boot_id"
proc_stat_name: .asciz "stat"
proc_status_name: .asciz "status"
.section .text.prepare,"ax",@progbits
.p2align 4
prepare_image: .incbin "prepare.bin"
.section .text.json,"ax",@progbits
.p2align 4
json_image: .incbin "json.bin"
.section .text.sha,"ax",@progbits
.p2align 4
sha_image: .incbin "sha.bin"
.bss
.p2align 4
request: .skip REQUEST_CAP
trailing: .skip 1
.p2align 4
action: .skip 64
work: .skip WORK
.p2align 4
json_work: .skip JSON_WORK
.p2align 4
sha_work: .skip SHA_WORK
.p2align 2
proc_fd: .skip 4
pid_fd: .skip 4
identity_mode: .skip 4
.section .note.GNU-stack,"",@progbits
