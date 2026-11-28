/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 *
 * Private Linux x86-64 JobRecord reader descriptor effects.
 * The HIA owner controls ordering, pathname, metadata policy, extent and parser.
 * This fixed bridge owns only a duplicated trusted directory and one read FD.
 * Neither a descriptor nor a context pointer is a public MCP argument.
 *
 * create(workspace, capacity, private_directory) -> context or negative errno
 * step(context) -> 0 (effect ACK), 1 (exact parser child), negative error
 * child_ack(context, result, errno) -> 0, once after the synchronous child
 * destroy(context) -> 0; pending child must first complete or be canceled
 *
 * context: magic0, work8, cap16, sequence24, pending32, dir40, file48,
 * fenced56, saved action128..191, stat scratch256..399.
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
.equ CONTEXT_MAGIC, 0x31304e45524a5048 /* HPJREN01 */
.equ STATE_MAGIC, 0x31305349524a5048   /* HPJRIS01 */
.equ ACTION_MAGIC, 0x31304146524a5048  /* HPJRFA01 */
.equ WORK_MINIMUM, 8396864
.equ CANON_START, 4198464
.equ CANON_CAPACITY, 4198400
.global process_job_read_create
.global process_job_read_step
.global process_job_read_child_ack
.global process_job_read_destroy

process_job_read_create:
 SAVE
 mov r12, rdi
 mov r13, rsi
 mov r14, rdx
 test r12, r12
 jz .Lcreate_bad
 cmp r13, WORK_MINIMUM
 jb .Lcreate_bad
 cmp r13, 33554432
 ja .Lcreate_bad
 mov rax, r12
 add rax, r13
 jc .Lcreate_bad
 test r14, r14
 js .Lcreate_bad
 cmp r14, 0x7fffffff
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
 mov rbx, rax
 mov rdx, CONTEXT_MAGIC
 mov [rbx], rdx
 mov [rbx+8], r12
 mov [rbx+16], r13
 mov qword ptr [rbx+40], -1
 mov qword ptr [rbx+48], -1
 mov rdi, r14
 mov esi, 1030 /* F_DUPFD_CLOEXEC */
 mov edx, 3
 mov eax, 72
 syscall
 cmp rax, -4095
 jae .Lcreate_free
 mov [rbx+40], rax
 mov rdi, rax
 lea rsi, [rbx+256]
 mov eax, 5
 syscall
 test rax, rax
 js .Lcreate_close
 mov eax, [rbx+280]
 and eax, 0xf000
 cmp eax, 0x4000
 jne .Lcreate_notdir
 mov rax, rbx
 jmp .Lcreate_done
.Lcreate_notdir:
 mov rax, -20
.Lcreate_close:
 mov r15, rax
 mov rdi, [rbx+40]
 mov eax, 3
 syscall
 mov rax, r15
.Lcreate_free:
 mov r15, rax
 mov rdi, rbx
 mov esi, 4096
 mov eax, 11
 syscall
 mov rax, r15
 jmp .Lcreate_done
.Lcreate_bad:
 mov rax, -22
.Lcreate_done:
 RESTORE

process_job_read_step:
 SAVE
 mov r12, rdi
 test r12, r12
 jz .Lbad_no_context
 mov rax, CONTEXT_MAGIC
 cmp [r12], rax
 jne .Lbad_no_context
 cmp qword ptr [r12+56], 0
 jne .Lbad_no_context
 cmp qword ptr [r12+32], 0
 jne .Lbusy
 mov r13, [r12+8]
 lea r14, [r13+256]
 mov rax, STATE_MAGIC
 cmp [r13], rax
 jne .Lfence
 mov rax, ACTION_MAGIC
 cmp [r14], rax
 jne .Lfence
 mov rax, [r12+24]
 add rax, 1
 jc .Lfence
 cmp [r14+8], rax
 jne .Lfence
 mov rax, [r14+64]
 or rax, [r14+72]
 or rax, [r14+80]
 or rax, [r14+88]
 jnz .Lfence
 mov rax, [r14+16]
 cmp rax, 1
 je .Lpathstat
 cmp rax, 2
 je .Lopen
 cmp rax, 3
 je .Lfstat
 cmp rax, 4
 je .Lread
 cmp rax, 5
 je .Lclose
 cmp rax, 100
 je .Lchild
 jmp .Lfence

.Lpathstat:
 cmp qword ptr [r14+24], 0
 jne .Lfence
 mov rax, [r14+32]
 cmp rax, 512
 je .Lpathstat_span
 cmp rax, 800
 jne .Lfence
.Lpathstat_span:
 cmp qword ptr [r14+40], 88
 jne .Lfence
 cmp qword ptr [r14+48], 2048
 jne .Lfence
 mov rcx, [r14+56]
 lea rdi, [r13+2048]
 call .Lname
 test rax, rax
 jnz .Lfence
 call .Lreserve
 mov rdi, [r12+40]
 lea rsi, [r13+2048]
 lea rdx, [r12+256]
 mov r10d, 0x100 /* AT_SYMLINK_NOFOLLOW */
 mov eax, 262
 syscall
 test rax, rax
 js .Lkernel_done
 call .Lmetadata
 xor eax, eax
 jmp .Lkernel_done

.Lopen:
 cmp qword ptr [r14+24], 1
 jne .Lfence
 cmp qword ptr [r12+48], -1
 jne .Lfence
 cmp qword ptr [r14+32], 2048
 jne .Lfence
 cmp qword ptr [r14+48], 0xa0800
 jne .Lfence
 cmp qword ptr [r14+56], 0
 jne .Lfence
 mov rcx, [r14+40]
 lea rdi, [r13+2048]
 call .Lname
 test rax, rax
 jnz .Lfence
 call .Lreserve
 mov rdi, [r12+40]
 lea rsi, [r13+2048]
 mov edx, 0xa0800 /* RDONLY|NOFOLLOW|CLOEXEC|NONBLOCK */
 xor r10d, r10d
 mov eax, 257
 syscall
 test rax, rax
 js .Lkernel_done
 mov [r12+48], rax
 xor eax, eax
 jmp .Lkernel_done

.Lfstat:
 cmp qword ptr [r14+24], 1
 jne .Lfence
 cmp qword ptr [r12+48], 0
 jl .Lfence
 mov rax, [r14+32]
 cmp rax, 608
 je .Lfstat_span
 cmp rax, 704
 jne .Lfence
.Lfstat_span:
 cmp qword ptr [r14+40], 88
 jne .Lfence
 mov rax, [r14+48]
 or rax, [r14+56]
 jnz .Lfence
 call .Lreserve
 mov rdi, [r12+48]
 lea rsi, [r12+256]
 mov eax, 5
 syscall
 test rax, rax
 js .Lkernel_done
 call .Lmetadata
 xor eax, eax
 jmp .Lkernel_done

.Lread:
 cmp qword ptr [r14+24], 1
 jne .Lfence
 cmp qword ptr [r12+48], 0
 jl .Lfence
 mov rax, [r14+48]
 or rax, [r14+56]
 jnz .Lfence
 mov rsi, [r14+32]
 cmp rsi, 4136
 jb .Lfence
 mov rdx, [r14+40]
 test rdx, rdx
 jz .Lfence
 cmp rdx, 65536
 ja .Lfence
 mov rax, rsi
 add rax, rdx
 jc .Lfence
 cmp rax, 4198441
 ja .Lfence
 call .Lreserve
 mov rdi, [r12+48]
 mov rsi, [r14+32]
 add rsi, r13
 mov rdx, [r14+40]
 xor eax, eax
 syscall
 jmp .Lkernel_done

.Lclose:
 cmp qword ptr [r14+24], 1
 jne .Lfence
 cmp qword ptr [r12+48], 0
 jl .Lfence
 mov rax, [r14+32]
 or rax, [r14+40]
 or rax, [r14+48]
 or rax, [r14+56]
 jnz .Lfence
 call .Lreserve
 mov rdi, [r12+48]
 mov qword ptr [r12+48], -1
 mov eax, 3
 syscall
 jmp .Lkernel_done

.Lchild:
 cmp qword ptr [r14+24], 0
 jne .Lfence
 cmp qword ptr [r12+48], 0
 jl .Lfence
 cmp qword ptr [r14+32], 4096
 jne .Lfence
 mov rax, [r14+40]
 cmp rax, 40
 jb .Lfence
 cmp rax, 4194344
 ja .Lfence
 cmp qword ptr [r14+48], CANON_START
 jne .Lfence
 cmp qword ptr [r14+56], CANON_CAPACITY
 jne .Lfence
 call .Lreserve
 mov qword ptr [r12+32], 1
 mov eax, 1
 jmp .Ldone

/* Capture before a syscall/child; never repeat a consumed sequence. */
.Lreserve:
 mov rax, [r14+8]
 mov [r12+24], rax
 lea rdi, [r12+128]
 mov rsi, r14
 mov ecx, 8
 rep movsq
 ret

/* NUL-terminated relative single basename, exact extent. */
.Lname:
 test rcx, rcx
 jz .Lname_bad
 cmp rcx, 133
 ja .Lname_bad
 cmp byte ptr [rdi+rcx], 0
 jne .Lname_bad
 xor edx, edx
.Lname_loop:
 movzx eax, byte ptr [rdi+rdx]
 test al, al
 jz .Lname_bad
 cmp al, 47
 je .Lname_bad
 inc rdx
 cmp rdx, rcx
 jb .Lname_loop
 xor eax, eax
 ret
.Lname_bad:
 mov rax, -22
 ret

/* Convert the kernel's complete stat fields; policy stays in HIA. */
.Lmetadata:
 mov rbx, [r14+32]
 add rbx, r13
 mov rax, [r12+256]
 mov [rbx], rax
 mov rax, [r12+264]
 mov [rbx+8], rax
 mov eax, [r12+280]
 mov [rbx+16], rax
 mov eax, [r12+284]
 mov [rbx+24], rax
 mov rax, [r12+272]
 mov [rbx+32], rax
 mov rax, [r12+304]
 mov [rbx+40], rax
 mov rax, [r12+344]
 mov [rbx+48], rax
 mov rax, [r12+352]
 mov [rbx+56], rax
 mov rax, [r12+360]
 mov [rbx+64], rax
 mov rax, [r12+368]
 mov [rbx+72], rax
 mov eax, 107 /* geteuid */
 syscall
 mov [rbx+80], rax
 ret

.Lkernel_done:
 xor edx, edx
 test rax, rax
 jns .Lwrite_ack
 mov rdx, rax
 neg rdx
 xor eax, eax
.Lwrite_ack:
 mov rcx, [r12+24]
 mov [r14+64], rcx
 mov [r14+72], rax
 mov [r14+80], rdx
 mov qword ptr [r14+88], 0
 xor eax, eax
 jmp .Ldone
.Lfence:
 mov qword ptr [r12+56], 1
.Lbad_no_context:
 mov rax, -22
 jmp .Ldone
.Lbusy:
 mov rax, -16
.Ldone:
 RESTORE

process_job_read_child_ack:
 SAVE
 mov r12, rdi
 mov r15, rsi
 mov rbx, rdx
 test r12, r12
 jz .Lack_bad
 mov rax, CONTEXT_MAGIC
 cmp [r12], rax
 jne .Lack_bad
 cmp qword ptr [r12+56], 0
 jne .Lack_bad
 cmp qword ptr [r12+32], 1
 jne .Lack_bad
 mov r13, [r12+8]
 lea r14, [r13+256]
 mov rsi, r14
 lea rdi, [r12+128]
 mov ecx, 8
 repe cmpsq
 jne .Lack_fence
 mov rax, [r14+64]
 or rax, [r14+72]
 or rax, [r14+80]
 or rax, [r14+88]
 jnz .Lack_fence
 mov qword ptr [r12+32], 0
 mov rax, r15
 mov rdx, rbx
 jmp .Lwrite_ack
.Lack_fence:
 mov qword ptr [r12+56], 1
.Lack_bad:
 mov rax, -22
 RESTORE

process_job_read_destroy:
 SAVE
 mov r12, rdi
 test r12, r12
 jz .Ldestroy_bad
 mov rax, CONTEXT_MAGIC
 cmp [r12], rax
 jne .Ldestroy_bad
 cmp qword ptr [r12+32], 0
 jne .Ldestroy_busy
 mov qword ptr [r12], 0
 mov rdi, [r12+48]
 test rdi, rdi
 js .Ldestroy_root
 mov qword ptr [r12+48], -1
 mov eax, 3
 syscall
.Ldestroy_root:
 mov rdi, [r12+40]
 test rdi, rdi
 js .Ldestroy_unmap
 mov qword ptr [r12+40], -1
 mov eax, 3
 syscall
.Ldestroy_unmap:
 mov rdi, r12
 mov esi, 4096
 mov eax, 11
 syscall
 jmp .Ldestroy_done
.Ldestroy_busy:
 mov rax, -16
 jmp .Ldestroy_done
.Ldestroy_bad:
 mov rax, -22
.Ldestroy_done:
 RESTORE
.section .note.GNU-stack,"",@progbits
