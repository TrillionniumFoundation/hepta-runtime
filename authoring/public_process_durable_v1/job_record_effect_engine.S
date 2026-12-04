/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Closed Linux descriptor effects for the unchanged HIA JobRecord reader.
 *
 * create(workspace, capacity, borrowed_directory), step(context),
 * child_ack(context, result), destroy(context).
 * The admitted dispatcher owns the directory and serializes each context.
 * No public descriptor, root path, parser, policy or process launcher exists
 * here. All eight action shapes and the original 4 MiB record limit are fixed.
 *
 * Context: magic 0, workspace 8, capacity 16, borrowed directory 24,
 * owned file 32, sequence 40, pending 48, six captured action words 64..111.
 * Pending 1 is a synchronous kernel operation, 2 the fixed HIA record child.
 */
.intel_syntax noprefix
.section .text
.macro SAVE
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 sub rsp, 8
.endm
.macro RESTORE
 add rsp, 8
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
 ret
.endm
.equ CONTEXT, 0x3130474e524a5048 /* HPJRNG01 */
.equ ACTION, 0x31304341524a5048  /* HPJRAC01 */
.equ OWNER_STATE, 0x31305453524a5048 /* HPJRST01 */
.equ MAX_WORK, 268435456
.equ MIN_WORK, 142606336
.equ MAX_RECORD, 4194304
.equ CHILD_OUTPUT, 8388608
.equ OUTPUT_CAPACITY, 134217728
.global process_job_record_effect_create
.global process_job_record_effect_step
.global process_job_record_effect_child_ack
.global process_job_record_effect_destroy

process_job_record_effect_create:
 SAVE
 mov r13, rdi
 mov r14, rsi
 mov r15, rdx
 test r13, r13
 jz .Lcreate_bad
 cmp r14, MIN_WORK
 jb .Lcreate_bad
 cmp r14, MAX_WORK
 ja .Lcreate_bad
 mov rax, r13
 add rax, r14
 jc .Lcreate_bad
 test r15, r15
 js .Lcreate_bad
 cmp r15, 0x7fffffff
 ja .Lcreate_bad
 xor edi, edi
 mov esi, 4096
 mov edx, 3
 mov r10d, 0x22
 mov r8, -1
 xor r9d, r9d
 mov eax, 9
 syscall
 cmp rax, -4095
 jae .Lcreate_done
 mov rdx, CONTEXT
 mov [rax], rdx
 mov [rax+8], r13
 mov [rax+16], r14
 mov [rax+24], r15
 mov qword ptr [rax+32], -1
 jmp .Lcreate_done
.Lcreate_bad:
 mov rax, -22
.Lcreate_done:
 RESTORE

process_job_record_effect_step:
 SAVE
 mov r12, rdi
 mov rax, CONTEXT
 cmp [r12], rax
 jne .Linvalid
 cmp qword ptr [r12+48], 0
 jne .Lbusy
 mov r13, [r12+8]
 lea r14, [r13+256]
 mov rax, OWNER_STATE
 cmp [r13+96], rax
 jne .Linvalid
 cmp qword ptr [r13+80], 1
 jne .Linvalid
 mov rax, ACTION
 cmp [r14], rax
 jne .Linvalid
 mov rax, [r12+40]
 add rax, 1
 jc .Linvalid
 cmp [r14+8], rax
 jne .Linvalid
 cmp [r13+8], rax
 jne .Linvalid
 xor ecx, ecx
.Lcheck_issued:
 mov rax, [r14+rcx]
 cmp rax, [r13+rcx+128]
 jne .Linvalid
 add ecx, 8
 cmp ecx, 48
 jb .Lcheck_issued
 mov rax, [r14+48]
 or rax, [r14+56]
 or rax, [r14+64]
 or rax, [r14+72]
 or rax, [r14+80]
 or rax, [r14+88]
 jnz .Linvalid
 mov rax, [r14+16]
 cmp [r13], rax
 jne .Linvalid
 cmp rax, 1
 je .Lstat_before
 cmp rax, 2
 je .Lopen_record
 cmp rax, 3
 je .Lstat_opened
 cmp rax, 4
 je .Lread_record
 cmp rax, 5
 je .Lstat_after
 cmp rax, 6
 je .Lstat_named
 cmp rax, 7
 je .Ldecode_record
 cmp rax, 8
 je .Lclose_record
 jmp .Linvalid

.Lstat_before:
 cmp qword ptr [r12+32], -1
 jne .Linvalid
 mov ebx, 2048
 jmp .Lnamed_stat
.Lstat_named:
 cmp qword ptr [r12+32], 0
 jl .Linvalid
 mov ebx, 2528
.Lnamed_stat:
 cmp [r14+24], rbx
 jne .Linvalid
 cmp qword ptr [r14+32], 144
 jne .Linvalid
 cmp qword ptr [r14+40], 0
 jne .Linvalid
 call .Lname
 test eax, eax
 jnz .Linvalid
 call .Lbegin
 mov rdi, [r12+24]
 lea rsi, [r13+512]
 lea rdx, [r13+rbx]
 mov r10d, 256
 mov eax, 262
 syscall
 jmp .Lcomplete

.Lopen_record:
 cmp qword ptr [r12+32], -1
 jne .Linvalid
 cmp qword ptr [r14+24], 512
 jne .Linvalid
 cmp qword ptr [r14+40], 657408
 jne .Linvalid
 call .Lname
 test eax, eax
 jnz .Linvalid
 mov rax, [r13+64]
 add rax, 5
 cmp [r14+32], rax
 jne .Linvalid
 call .Lbegin
 mov rdi, [r12+24]
 lea rsi, [r13+512]
 mov edx, 657408
 xor r10d, r10d
 mov eax, 257
 syscall
 test rax, rax
 js .Lcomplete
 mov [r12+32], rax
 jmp .Lcomplete

.Lstat_opened:
 mov ebx, 2208
 jmp .Ldescriptor_stat
.Lstat_after:
 mov ebx, 2368
.Ldescriptor_stat:
 cmp qword ptr [r12+32], 0
 jl .Linvalid
 cmp [r14+24], rbx
 jne .Linvalid
 cmp qword ptr [r14+32], 144
 jne .Linvalid
 cmp qword ptr [r14+40], 0
 jne .Linvalid
 call .Lbegin
 mov rdi, [r12+32]
 lea rsi, [r13+rbx]
 mov eax, 5
 syscall
 test rax, rax
 jnz .Lcomplete
 cmp qword ptr [r14+16], 3
 jne .Lcomplete
 mov eax, 107
 syscall
 mov [r14+64], rax
 xor eax, eax
 jmp .Lcomplete

.Lread_record:
 cmp qword ptr [r12+32], 0
 jl .Linvalid
 cmp qword ptr [r14+40], 0
 jne .Linvalid
 mov rax, [r13+24]
 cmp rax, MAX_RECORD
 ja .Linvalid
 lea rbx, [rax+4136]
 cmp [r14+24], rbx
 jne .Linvalid
 mov r15d, MAX_RECORD+1
 sub r15, rax
 cmp [r14+32], r15
 jne .Linvalid
 call .Lbegin
 mov rdi, [r12+32]
 lea rsi, [r13+rbx]
 mov rdx, r15
 xor eax, eax
 syscall
 jmp .Lcomplete

.Ldecode_record:
 cmp qword ptr [r12+32], 0
 jl .Linvalid
 cmp qword ptr [r14+24], 4096
 jne .Linvalid
 cmp qword ptr [r14+40], CHILD_OUTPUT
 jne .Linvalid
 mov rax, [r13+24]
 cmp rax, MAX_RECORD
 ja .Linvalid
 add rax, 40
 cmp [r14+32], rax
 jne .Linvalid
 call .Lbegin
 mov qword ptr [r12+48], 2
 mov eax, 1
 jmp .Ldone

.Lclose_record:
 cmp qword ptr [r12+32], 0
 jl .Linvalid
 mov rax, [r14+24]
 or rax, [r14+32]
 or rax, [r14+40]
 jnz .Linvalid
 call .Lbegin
 mov rdi, [r12+32]
 mov qword ptr [r12+32], -1
 mov eax, 3
 syscall
 jmp .Lcomplete

.Lname:
 mov rcx, [r13+64]
 test rcx, rcx
 jz .Lname_bad
 cmp rcx, 128
 ja .Lname_bad
 cmp [r13+1032], rcx
 jne .Lname_bad
 lea rsi, [r13+512]
.Lname_next:
 mov al, [rsi]
 cmp al, [rsi+544]
 jne .Lname_bad
 cmp al, '0'
 jb .Lname_other
 cmp al, '9'
 jbe .Lname_ok
 cmp al, 'A'
 jb .Lname_other
 cmp al, 'Z'
 jbe .Lname_ok
 cmp al, 'a'
 jb .Lname_other
 cmp al, 'z'
 jbe .Lname_ok
.Lname_other:
 cmp al, '.'
 je .Lname_ok
 cmp al, '_'
 je .Lname_ok
 cmp al, '-'
 je .Lname_ok
 cmp al, '@'
 jne .Lname_bad
.Lname_ok:
 inc rsi
 dec rcx
 jnz .Lname_next
 mov rax, 0x6e6f736a2e
 cmp [rsi], rax
 jne .Lname_bad
 xor eax, eax
 ret
.Lname_bad:
 mov eax, 1
 ret

.Lbegin:
 mov rax, [r14+8]
 mov [r12+40], rax
 mov qword ptr [r12+48], 1
 xor ecx, ecx
.Lcapture:
 mov rax, [r14+rcx]
 mov [r12+rcx+64], rax
 add ecx, 8
 cmp ecx, 48
 jb .Lcapture
 ret

.Lcomplete:
 mov [r14+56], rax
 mov rax, [r12+40]
 mov [r14+48], rax
 mov qword ptr [r12+48], 0
 xor eax, eax
 jmp .Ldone
.Lbusy:
 mov rax, -16
 jmp .Ldone
.Linvalid:
 mov rax, -22
.Ldone:
 RESTORE

process_job_record_effect_child_ack:
 SAVE
 mov r12, rdi
 mov rbx, rsi
 mov rax, CONTEXT
 cmp [r12], rax
 jne .Linvalid
 cmp qword ptr [r12+48], 2
 jne .Linvalid
 mov eax, ebx
 cmp rax, rbx
 jne .Linvalid
 mov r13, [r12+8]
 lea r14, [r13+256]
 mov rax, OWNER_STATE
 cmp [r13+96], rax
 jne .Linvalid
 cmp qword ptr [r13+80], 1
 jne .Linvalid
 cmp qword ptr [r13], 7
 jne .Linvalid
 xor ecx, ecx
.Lcheck_child:
 mov rax, [r14+rcx]
 cmp rax, [r12+rcx+64]
 jne .Linvalid
 add ecx, 8
 cmp ecx, 48
 jb .Lcheck_child
 mov rax, [r14+48]
 or rax, [r14+56]
 or rax, [r14+64]
 or rax, [r14+72]
 or rax, [r14+80]
 or rax, [r14+88]
 jnz .Linvalid
 cmp qword ptr [r14+16], 7
 jne .Linvalid
 mov rax, [r12+40]
 cmp [r14+8], rax
 jne .Linvalid
 mov [r14+48], rax
 mov [r14+56], rbx
 mov qword ptr [r12+48], 0
 xor eax, eax
 jmp .Ldone

process_job_record_effect_destroy:
 SAVE
 mov r12, rdi
 mov rax, CONTEXT
 cmp [r12], rax
 jne .Linvalid
 cmp qword ptr [r12+48], 0
 jne .Lbusy
 xor ebx, ebx
 mov rdi, [r12+32]
 test rdi, rdi
 js .Ldestroy_context
 mov qword ptr [r12+32], -1
 mov eax, 3
 syscall
 mov rbx, rax
.Ldestroy_context:
 mov qword ptr [r12], 0
 mov rdi, r12
 mov esi, 4096
 mov eax, 11
 syscall
 test rax, rax
 jnz .Lretained
 mov rax, rbx
 jmp .Ldone
.Lretained:
 mov rdx, CONTEXT
 mov [r12], rdx
 jmp .Ldone
.section .note.GNU-stack,"",@progbits
