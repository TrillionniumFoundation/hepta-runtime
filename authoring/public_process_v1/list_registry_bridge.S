# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Mechanical Linux effect and native-child transport. All filesystem policy,
# records, filtering, ordering and public response decisions remain in HIA.
# A step performs at most one declared directory/child action. Cancellation
# between steps closes only this context's directory descriptor.
# Context, 192 bytes (all pointers and capacities are caller-owned):
# 0 entry,8 input,16 input_size,24 output,32 output_cap,40 work,48 work_cap;
# 56 io_entry,64 io_work,72 io_cap;80 record_entry,88 record_work,96 record_cap;
# 104 rows_entry,112 rows_work,120 rows_cap;128 errno_entry,136 errno_work,
# 144 errno_cap;152 owned_fd,160 sequence,168 owner,176 pending_action,184 zero.
# init requires owner zero; abort seals owner zero. HGRWM001 kind 3 asks the
# caller to grow its rows workspace without replaying the outstanding action.
.intel_syntax noprefix
.section .text
.protected runtime_process_record_io_call
.global runtime_process_list_registry_init
.type runtime_process_list_registry_init,@function
runtime_process_list_registry_init:
    cmp qword ptr [rdi+168],0
    jne .Lregistry_init_invalid
    mov qword ptr [rdi+152],-1
    mov qword ptr [rdi+160],0
    mov rax,0x31304347524a50
    mov [rdi+168],rax
    mov qword ptr [rdi+176],0
    mov qword ptr [rdi+184],0
    xor eax,eax
    ret
.Lregistry_init_invalid:
    mov eax,0xffffffff
    ret
.size runtime_process_list_registry_init,.-runtime_process_list_registry_init

.global runtime_process_list_registry_abort
.type runtime_process_list_registry_abort,@function
runtime_process_list_registry_abort:
    mov rax,0x31304347524a50
    cmp [rdi+168],rax
    jne .Lregistry_abort_invalid
    mov rdx,rdi
    mov rdi,[rdx+152]
    mov qword ptr [rdx+152],-1
    mov qword ptr [rdx+168],0
    mov qword ptr [rdx+176],0
    cmp rdi,-1
    je .Lregistry_abort_done
    mov eax,3
    syscall
.Lregistry_abort_done:
    xor eax,eax
    ret
.Lregistry_abort_invalid:
    mov eax,0xffffffff
    ret
.size runtime_process_list_registry_abort,.-runtime_process_list_registry_abort

.global runtime_process_list_registry_step
.type runtime_process_list_registry_step,@function
runtime_process_list_registry_step:
    push rbp
    mov rbp,rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,24
    mov r12,rdi
    mov rax,0x31304347524a50
    cmp [r12+168],rax
    jne .Lregistry_invalid_without_owner
    cmp qword ptr [r12+184],0
    jne .Lregistry_invalid
    cmp qword ptr [r12+176],0
    jne .Lregistry_dispatch
    mov rdi,[r12+8]
    mov rsi,[r12+16]
    mov rdx,[r12+24]
    mov rcx,[r12+32]
    mov r8,[r12+40]
    mov r9,[r12+48]
    call qword ptr [r12]
    mov edx,0xfffffff0
    cmp rax,rdx
    je .Lregistry_set_pending
    mov edx,0xffffffd0
    cmp rax,rdx
    je .Lregistry_return
    cmp qword ptr [r12+152],-1
    jne .Lregistry_invalid
    jmp .Lregistry_return
.Lregistry_set_pending:
    mov qword ptr [r12+176],1
.Lregistry_dispatch:
    cmp qword ptr [r12+176],1
    jne .Lregistry_invalid
    mov r13,[r12+40]
    mov r15,[r12+48]
    cmp r15,352
    jb .Lregistry_invalid
    lea r14,[r13+256]
    mov rax,0x3154434147524a50
    cmp [r14],rax
    jne .Lregistry_invalid
    mov rax,[r14+24]
    or rax,[r14+64]
    or rax,[r14+72]
    or rax,[r14+80]
    or rax,[r14+88]
    jne .Lregistry_invalid
    mov rax,[r12+160]
    add rax,1
    jc .Lregistry_invalid
    cmp rax,[r14+8]
    jne .Lregistry_invalid
    mov rbx,[r14+32]
    cmp rbx,r15
    ja .Lregistry_invalid
    mov rax,r15
    sub rax,rbx
    cmp [r14+40],rax
    ja .Lregistry_invalid
    mov rax,[r14+16]
    cmp rax,1
    je .Lregistry_mkdir
    cmp rax,2
    je .Lregistry_stat
    cmp rax,3
    je .Lregistry_open
    cmp rax,4
    je .Lregistry_getdents
    cmp rax,5
    je .Lregistry_close
    cmp rax,6
    je .Lregistry_io
    cmp rax,7
    je .Lregistry_record
    cmp rax,9
    je .Lregistry_rows
    cmp rax,10
    je .Lregistry_errno
    jmp .Lregistry_invalid

.Lregistry_path:
    mov rax,rbx
    add rax,[r14+40]
    jc .Lregistry_path_invalid
    cmp rax,r15
    jae .Lregistry_path_invalid
    cmp byte ptr [r13+rax],0
    jne .Lregistry_path_invalid
    xor eax,eax
    ret
.Lregistry_path_invalid:
    mov eax,1
    ret
.Lregistry_mkdir:
    cmp qword ptr [r13+8],1
    jne .Lregistry_invalid
    cmp qword ptr [r14+48],511
    jne .Lregistry_invalid
    cmp qword ptr [r14+56],0
    jne .Lregistry_invalid
    call .Lregistry_path
    test eax,eax
    jnz .Lregistry_invalid
    lea rdi,[r13+rbx]
    mov esi,511
    mov eax,83
    syscall
    jmp .Lregistry_syscall_ack
.Lregistry_stat:
    cmp qword ptr [r13+8],2
    jne .Lregistry_invalid
    cmp qword ptr [r14+48],512
    jne .Lregistry_invalid
    cmp qword ptr [r14+56],160
    jne .Lregistry_invalid
    cmp r15,672
    jb .Lregistry_invalid
    call .Lregistry_path
    test eax,eax
    jnz .Lregistry_invalid
    lea rdi,[r13+512]
    xor eax,eax
    mov ecx,20
    rep stosq
    lea rdi,[r13+rbx]
    lea rsi,[r13+512]
    mov eax,4
    syscall
    jmp .Lregistry_syscall_ack
.Lregistry_open:
    cmp qword ptr [r13+8],3
    jne .Lregistry_invalid
    cmp qword ptr [r12+152],-1
    jne .Lregistry_invalid
    cmp qword ptr [r14+48],591872
    jne .Lregistry_invalid
    cmp qword ptr [r14+56],0
    jne .Lregistry_invalid
    call .Lregistry_path
    test eax,eax
    jnz .Lregistry_invalid
    lea rdi,[r13+rbx]
    mov esi,591872
    xor edx,edx
    mov eax,2
    syscall
    test rax,rax
    js .Lregistry_syscall_ack
    mov [r12+152],rax
    mov eax,1
    jmp .Lregistry_syscall_ack
.Lregistry_getdents:
    cmp qword ptr [r13+8],4
    jne .Lregistry_invalid
    cmp qword ptr [r12+152],-1
    je .Lregistry_invalid
    cmp qword ptr [r14+40],65536
    jne .Lregistry_invalid
    cmp qword ptr [r14+48],0
    jne .Lregistry_invalid
    cmp qword ptr [r14+56],65536
    jne .Lregistry_invalid
    mov rdi,[r12+152]
    lea rsi,[r13+rbx]
    mov edx,65536
    mov eax,217
    syscall
    jmp .Lregistry_syscall_ack
.Lregistry_close:
    mov rax,[r13+8]
    cmp rax,5
    je .Lregistry_close_phase
    cmp rax,90
    jne .Lregistry_invalid
.Lregistry_close_phase:
    cmp qword ptr [r12+152],-1
    je .Lregistry_invalid
    mov rax,rbx
    or rax,[r14+40]
    or rax,[r14+48]
    or rax,[r14+56]
    jne .Lregistry_invalid
    mov rdi,[r12+152]
    mov qword ptr [r12+152],-1
    mov eax,3
    syscall
    jmp .Lregistry_syscall_ack
.Lregistry_io:
    cmp qword ptr [r13+8],6
    jne .Lregistry_invalid
    cmp qword ptr [r14+48],4096
    jne .Lregistry_invalid
    cmp qword ptr [r14+56],4195328
    jne .Lregistry_invalid
    cmp r15,4199424
    jb .Lregistry_invalid
    mov rdi,[r12+56]
    lea rsi,[r13+rbx]
    mov rdx,[r14+40]
    lea rcx,[r13+4096]
    mov r8d,4195328
    mov r9,[r12+64]
    sub rsp,16
    mov rax,[r12+72]
    mov [rsp],rax
    call runtime_process_record_io_call
    add rsp,16
    jmp .Lregistry_child_ack
.Lregistry_record:
    cmp qword ptr [r13+8],7
    jne .Lregistry_invalid
    cmp qword ptr [r14+48],4199424
    jne .Lregistry_invalid
    cmp qword ptr [r14+56],4195328
    jne .Lregistry_invalid
    cmp r15,8394752
    jb .Lregistry_invalid
    lea rdi,[r13+rbx]
    mov rsi,[r14+40]
    lea rdx,[r13+4199424]
    mov ecx,4195328
    mov r8,[r12+88]
    mov r9,[r12+96]
    call qword ptr [r12+80]
    jmp .Lregistry_child_ack
.Lregistry_rows:
    cmp qword ptr [r13+8],9
    jne .Lregistry_invalid
    cmp qword ptr [r12+152],-1
    jne .Lregistry_invalid
    cmp qword ptr [r14+48],0
    jne .Lregistry_invalid
    mov rax,[r14+56]
    cmp rax,[r12+120]
    ja .Lregistry_rows_grow
    lea rdi,[r13+rbx]
    mov rsi,[r14+40]
    mov rdx,[r12+24]
    mov rcx,[r12+32]
    mov r8,[r12+112]
    mov r9,[r12+120]
    call qword ptr [r12+104]
    jmp .Lregistry_child_ack
.Lregistry_rows_grow:
    cmp qword ptr [r12+32],32
    jb .Lregistry_invalid
    mov rdx,[r12+24]
    mov rcx,0x3130304d57524748
    mov [rdx],rcx
    mov qword ptr [rdx+8],3
    mov [rdx+16],rax
    mov qword ptr [rdx+24],0
    mov eax,0xffffffd0
    jmp .Lregistry_return
.Lregistry_errno:
    cmp qword ptr [r13+8],10
    jne .Lregistry_invalid
    cmp qword ptr [r14+40],16
    jne .Lregistry_invalid
    cmp qword ptr [r14+48],4199424
    jne .Lregistry_invalid
    cmp qword ptr [r14+56],4096
    jne .Lregistry_invalid
    cmp r15,4203520
    jb .Lregistry_invalid
    lea rdi,[r13+rbx]
    mov esi,16
    lea rdx,[r13+4199424]
    mov ecx,4096
    mov r8,[r12+136]
    mov r9,[r12+144]
    call qword ptr [r12+128]
.Lregistry_child_ack:
    xor edx,edx
    jmp .Lregistry_ack
.Lregistry_syscall_ack:
    xor edx,edx
    test rax,rax
    jns .Lregistry_ack
    neg rax
    mov rdx,rax
    xor eax,eax
.Lregistry_ack:
    mov [r14+72],rax
    mov [r14+80],rdx
    mov rax,[r14+8]
    mov [r14+64],rax
    mov [r12+160],rax
    mov qword ptr [r12+176],0
    mov eax,0xfffffff0
    jmp .Lregistry_return
.Lregistry_invalid:
    mov rdi,[r12+152]
    mov qword ptr [r12+152],-1
    mov qword ptr [r12+176],0
    cmp rdi,-1
    je .Lregistry_invalid_without_owner
    mov eax,3
    syscall
.Lregistry_invalid_without_owner:
    mov eax,0xffffffff
.Lregistry_return:
    add rsp,24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.size runtime_process_list_registry_step,.-runtime_process_list_registry_step
.section .note.GNU-stack,"",@progbits
