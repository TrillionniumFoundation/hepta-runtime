/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Fixed Linux x86-64 syscall translation for the HIA JobRecord reader.
 * All file acceptance, read limits, transitions, parser admission and identity
 * decisions are made by the two bound HIA images. No hosted runtime is used.
 */
.intel_syntax noprefix
.section .text
.global _start
.equ WORK, 268435456
.equ OUTPUT, 134217728
.equ CHILD_OUTPUT, 8388608
.equ PENDING, 0xfffffff0

_start:
    cmp QWORD PTR [rsp], 2
    jne usage
    mov rsi, QWORD PTR [rsp+16]
    mov rdi, -100
    mov edx, 720896
    xor r10d, r10d
    mov eax, 257
    syscall
    test rax, rax
    js root_error
    mov QWORD PTR [rip+directory_fd], rax
    mov edi, WORK
    call allocate
    mov QWORD PTR [rip+workspace], rax
    mov edi, OUTPUT
    call allocate
    mov QWORD PTR [rip+output], rax
    mov edi, WORK
    call allocate
    mov QWORD PTR [rip+child_workspace], rax

next_request:
    mov QWORD PTR [rip+file_fd], -1
    lea rdi, [rip+frame_length]
    mov esi, 8
    call read_exact
    test eax, eax
    jz clean_exit
    cmp eax, 1
    jne invalid_frame
    mov rax, QWORD PTR [rip+frame_length]
    cmp rax, 33
    jb invalid_frame
    cmp rax, 160
    ja invalid_frame
    lea rdi, [rip+frame]
    mov rsi, rax
    call read_exact
    cmp eax, 1
    jne invalid_frame
    mov rdi, QWORD PTR [rip+workspace]
    call discard_work
    mov rdi, QWORD PTR [rip+child_workspace]
    call discard_work

advance:
    lea rdi, [rip+frame]
    mov rsi, QWORD PTR [rip+frame_length]
    mov rdx, QWORD PTR [rip+output]
    mov ecx, OUTPUT
    mov r8, QWORD PTR [rip+workspace]
    mov r9d, WORK
    call owner_image
    cmp eax, PENDING
    jne terminal
    mov rbx, QWORD PTR [rip+workspace]
    movabs rax, 0x31304341524a5048
    cmp QWORD PTR [rbx+256], rax
    jne broken_action
    mov rax, QWORD PTR [rbx+264]
    test rax, rax
    jz broken_action
    cmp rax, QWORD PTR [rbx+8]
    jne broken_action
    cmp QWORD PTR [rbx+304], 0
    jne broken_action
    mov rax, QWORD PTR [rbx+272]
    cmp rax, QWORD PTR [rbx]
    jne broken_action
    cmp rax, 1
    je stat_before
    cmp rax, 2
    je open_record
    cmp rax, 3
    je stat_opened
    cmp rax, 4
    je read_record
    cmp rax, 5
    je stat_after
    cmp rax, 6
    je stat_named
    cmp rax, 7
    je decode_record
    cmp rax, 8
    je close_record
    jmp broken_action

stat_before:
    mov edx, 2048
    jmp named_stat
stat_named:
    mov edx, 2528
named_stat:
    cmp QWORD PTR [rbx+280], rdx
    jne broken_action
    cmp QWORD PTR [rbx+288], 144
    jne broken_action
    cmp QWORD PTR [rbx+296], 0
    jne broken_action
    add rdx, rbx
    mov rdi, QWORD PTR [rip+directory_fd]
    lea rsi, [rbx+512]
    mov r10d, 256
    mov eax, 262
    syscall
    jmp acknowledge

open_record:
    cmp QWORD PTR [rip+file_fd], -1
    jne broken_action
    cmp QWORD PTR [rbx+280], 512
    jne broken_action
    mov rax, QWORD PTR [rbx+64]
    cmp rax, 128
    ja broken_action
    test rax, rax
    jz broken_action
    add rax, 5
    cmp QWORD PTR [rbx+288], rax
    jne broken_action
    cmp QWORD PTR [rbx+296], 657408
    jne broken_action
    mov rdi, QWORD PTR [rip+directory_fd]
    lea rsi, [rbx+512]
    mov edx, 657408
    xor r10d, r10d
    mov eax, 257
    syscall
    test rax, rax
    js acknowledge
    mov QWORD PTR [rip+file_fd], rax
    jmp acknowledge

stat_opened:
    mov esi, 2208
    jmp descriptor_stat
stat_after:
    mov esi, 2368
descriptor_stat:
    cmp QWORD PTR [rbx+280], rsi
    jne broken_action
    cmp QWORD PTR [rbx+288], 144
    jne broken_action
    cmp QWORD PTR [rbx+296], 0
    jne broken_action
    add rsi, rbx
    mov rdi, QWORD PTR [rip+file_fd]
    test rdi, rdi
    js broken_action
    mov eax, 5
    syscall
    test rax, rax
    jne acknowledge
    cmp QWORD PTR [rbx+272], 3
    jne acknowledge
    mov eax, 107
    syscall
    mov QWORD PTR [rbx+320], rax
    xor eax, eax
    jmp acknowledge

read_record:
    mov rax, QWORD PTR [rbx+24]
    cmp rax, 4194304
    ja broken_action
    lea rsi, [rax+4136]
    cmp QWORD PTR [rbx+280], rsi
    jne broken_action
    mov edx, 4194305
    sub rdx, rax
    cmp QWORD PTR [rbx+288], rdx
    jne broken_action
    cmp QWORD PTR [rbx+296], 0
    jne broken_action
    add rsi, rbx
    mov rdi, QWORD PTR [rip+file_fd]
    test rdi, rdi
    js broken_action
    xor eax, eax
    syscall
    jmp acknowledge

decode_record:
    cmp QWORD PTR [rbx+280], 4096
    jne broken_action
    cmp QWORD PTR [rbx+296], CHILD_OUTPUT
    jne broken_action
    mov rax, QWORD PTR [rbx+24]
    cmp rax, 4194304
    ja broken_action
    lea rsi, [rax+40]
    cmp QWORD PTR [rbx+288], rsi
    jne broken_action
    lea rdi, [rbx+4096]
    lea rdx, [rbx+CHILD_OUTPUT]
    mov ecx, OUTPUT
    mov r8, QWORD PTR [rip+child_workspace]
    mov r9d, WORK
    call record_image
    mov eax, eax
    mov rbx, QWORD PTR [rip+workspace]
    jmp acknowledge

close_record:
    cmp QWORD PTR [rbx+280], 0
    jne broken_action
    cmp QWORD PTR [rbx+288], 0
    jne broken_action
    cmp QWORD PTR [rbx+296], 0
    jne broken_action
    mov rdi, QWORD PTR [rip+file_fd]
    test rdi, rdi
    js broken_action
    mov QWORD PTR [rip+file_fd], -1
    mov eax, 3
    syscall

acknowledge:
    mov QWORD PTR [rbx+312], rax
    mov rax, QWORD PTR [rbx+264]
    mov QWORD PTR [rbx+304], rax
    jmp advance

terminal:
    mov eax, eax
    cmp QWORD PTR [rip+file_fd], -1
    jne broken_action
    mov QWORD PTR [rip+reply], rax
    mov rbx, QWORD PTR [rip+workspace]
    mov rdx, QWORD PTR [rbx+48]
    mov QWORD PTR [rip+reply+8], rdx
    xor edx, edx
    cmp rax, OUTPUT
    ja refused
    mov rdx, rax
refused:
    mov QWORD PTR [rip+reply+16], rdx
    lea rdi, [rip+reply]
    mov esi, 24
    call write_exact
    mov rsi, QWORD PTR [rip+reply+16]
    test rsi, rsi
    jz next_request
    mov rdi, QWORD PTR [rip+output]
    call write_exact
    jmp next_request

/* Complete framed IO. EINTR is the sole automatic retry; short reads/writes
 * advance the actual extent. EOF is clean only before the next length word. */
read_exact:
    push rbx
    push r12
    mov rbx, rdi
    mov r12, rsi
    xor r8d, r8d
read_again:
    xor edi, edi
    lea rsi, [rbx+r8]
    mov rdx, r12
    sub rdx, r8
    xor eax, eax
    syscall
    cmp rax, -4
    je read_again
    test rax, rax
    js read_bad
    jz read_eof
    add r8, rax
    cmp r8, r12
    jb read_again
    mov eax, 1
    jmp read_done
read_eof:
    xor eax, eax
    test r8, r8
    jz read_done
read_bad:
    mov eax, -1
read_done:
    pop r12
    pop rbx
    ret

write_exact:
    push rbx
    push r12
    mov rbx, rdi
    mov r12, rsi
    xor r8d, r8d
write_again:
    mov edi, 1
    lea rsi, [rbx+r8]
    mov rdx, r12
    sub rdx, r8
    mov eax, 1
    syscall
    cmp rax, -4
    je write_again
    test rax, rax
    jle output_error
    add r8, rax
    cmp r8, r12
    jb write_again
    pop r12
    pop rbx
    ret

allocate:
    mov esi, edi
    xor edi, edi
    mov edx, 3
    mov r10d, 34
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae memory_error
    ret

discard_work:
    mov esi, WORK
    mov edx, 4
    mov eax, 28
    syscall
    test rax, rax
    jnz memory_error
    ret

clean_exit:
    xor edi, edi
    jmp exit_now
usage:
    mov edi, 64
    jmp exit_now
invalid_frame:
    mov edi, 65
    jmp exit_now
broken_action:
    mov edi, 70
    jmp exit_now
memory_error:
    mov edi, 71
    jmp exit_now
root_error:
    mov edi, 73
    jmp exit_now
output_error:
    mov edi, 74
exit_now:
    mov eax, 60
    syscall
    ud2

.balign 16
owner_image:
.incbin "owner.image.bin"
.balign 16
record_image:
.incbin "record.image.bin"

.section .bss
.balign 16
directory_fd: .skip 8
file_fd: .skip 8
workspace: .skip 8
output: .skip 8
child_workspace: .skip 8
frame_length: .skip 8
reply: .skip 24
frame: .skip 160
.section .note.GNU-stack,"",@progbits
