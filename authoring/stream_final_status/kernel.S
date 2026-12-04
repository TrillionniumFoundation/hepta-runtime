// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
/* Mechanical Linux x86-64 ABI carrier. Only a borrowed controller dirfd and
 * stdin/stdout are available; the HIA owner controls snapshot acceptance. */
.intel_syntax noprefix
.equ FRAME,80
.equ MAX,262144
.equ RAW,4096
.equ VALUE,RAW+MAX
.equ WORK,VALUE+32+MAX
.equ JSON_WORK,64*1024*1024
.equ BASE,256
.equ SESSION,288
.equ RECORD,368
.equ FINAL,392
.equ STAT,512
.equ POST,656
.equ JOB_STAT,800
.equ BASE_STAT,944
.equ REQUEST_STAT,1088
.text
.global _start
_start:
    cmp qword ptr [rsp], 1
    jne invalid
    and rsp, -16
    lea r12, [rip + request]
    lea r14, [rip + action]
    lea r15, [rip + work]
    xor r13d, r13d
read_frame:
    xor eax, eax
    xor edi, edi
    lea rsi, [r12 + r13]
    mov edx, FRAME
    sub rdx, r13
    syscall
    cmp rax, -4
    je read_frame
    test rax, rax
    jle invalid
    add r13, rax
    cmp r13, FRAME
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
advance:
    mov rdi, r12
    mov esi, FRAME
    mov rdx, r14
    mov ecx, 64
    mov r8, r15
    mov r9d, WORK
    call status_image
    cmp eax, 16
    je effect
    mov rbx, 0x3130525353484948      /* HIHSSR01 */
    cmp [r14], rbx
    jne invalid
    cmp [r14 + 8], rax
    jne invalid
    cmp eax, 3
    ja invalid
    mov r13d, eax
    mov rbx, [r14 + 24]
    cmp rbx, MAX
    ja invalid
    test eax, eax
    jz success
    test rbx, rbx
    jnz invalid
success:
    mov rsi, r14
    mov edx, 32
    call write_all
    lea rsi, [r15 + VALUE + 32]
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
    cmp qword ptr [r14], 6
    je json_value
    cmp rdi, 3
    jb invalid
    cmp rdi, 0x7fffffff
    ja invalid
    cmp qword ptr [r14], 2
    je fd_stat
    cmp qword ptr [r14], 3
    je open_directory
    cmp qword ptr [r14], 4
    je open_record
    cmp qword ptr [r14], 5
    je name_stat
    cmp qword ptr [r14], 7
    je read_record
    jmp invalid
get_uid:
    mov eax, 102                    /* getuid; the legacy broker uses real UID */
    jmp call_os
fd_stat:
    cmp rdi, 3
    je stat_buffer
    cmp rdi, [r15 + 24]
    je stat_buffer
    cmp rdi, [r15 + 32]
    je stat_buffer
    cmp rdi, [r15 + 48]
    jne invalid
stat_buffer:
    cmp rsi, STAT
    je stat_ready
    cmp rsi, POST
    je stat_ready
    cmp rsi, JOB_STAT
    je stat_ready
    cmp rsi, BASE_STAT
    je stat_ready
    cmp rsi, REQUEST_STAT
    jne invalid
stat_ready:
    add rsi, r15
    mov eax, 5
    jmp call_os
open_directory:
    call directory_path
    mov edx, 720896                 /* O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC */
    jmp path_open
open_record:
    call record_path
    mov edx, 657408                 /* O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC */
path_open:
    mov eax, 257
    xor r10d, r10d
    add rsi, r15
    jmp call_os
directory_path:
    cmp rsi, BASE
    jne session_path
    cmp rdi, 3
    jne invalid
    ret
session_path:
    cmp rsi, SESSION
    jne invalid
    cmp rdi, [r15 + 24]
    jne invalid
    ret
record_path:
    cmp rdi, [r15 + 32]
    jne invalid
    cmp rsi, RECORD
    je record_ready
    cmp rsi, FINAL
    jne invalid
record_ready:
    ret
name_stat:
    cmp rsi, SESSION
    je named_directory
    cmp rsi, BASE
    je named_directory
    call record_path
    jmp named_buffer
named_directory:
    call directory_path
named_buffer:
    cmp rdx, POST
    jne invalid
    add rsi, r15
    add rdx, r15
    mov r10d, 256                   /* AT_SYMLINK_NOFOLLOW */
    mov eax, 262
    jmp call_os
read_record:
    cmp rdi, [r15 + 48]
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
    mov eax, 17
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

.section .text.status,"ax",@progbits
.p2align 4
status_image:
    .incbin "status.bin"
.section .text.json,"ax",@progbits
.p2align 4
json_image:
    .incbin "json.bin"
.bss
.p2align 4
request: .skip FRAME
trailing: .skip 1
.p2align 4
action: .skip 64
work: .skip WORK
.p2align 4
json_work: .skip JSON_WORK
.section .note.GNU-stack,"",@progbits
