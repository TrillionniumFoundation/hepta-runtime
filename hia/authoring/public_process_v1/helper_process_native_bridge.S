/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Mechanical Linux x86-64 carrier for the unchanged four helper HIA images.
 * Every process decision, retry, deadline, result and registry transition is
 * requested by those images. This file contains no libc/TLS or static storage.
 * Private request memory and guarded raw-thread stacks have distinct owners. */
.intel_syntax noprefix
.section .text
.equ HP_INVALID,0xffffffff
.equ HP_SHORT,0xfffffffe
.equ HP_RESOURCE,0xfffffffc
.equ HP_FAULT,0xfffffff9
.equ HP_WAIT,0xffffffdf
.equ HP_GROW,0xffffffd0
.equ HP_WORK,256
.equ HP_WORK_BYTES,12288
.equ HP_ANSWER,12544
.equ HP_REPLY,12672
.equ HP_REQUEST_BYTES,16384
.equ HP_REGISTRY_BYTES,4096
.equ HP_STACK_USABLE,8388608
.equ HP_STACK_BYTES,8396800
.macro HP_ENTER bytes
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,\bytes
.endm
.macro HP_LEAVE bytes
    add rsp,\bytes
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro HP_EXPORT name
    .globl \name
    .hidden \name
    .type \name,@function
\name:
.endm

/* mmap zero-filled RW bytes; rdi=size, rax=address or zero. */
.Lhp_map:
    mov rsi,rdi
    xor edi,edi
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jb .Lhp_map_done
    xor eax,eax
.Lhp_map_done:
    ret

/* Original realloc byte preservation, without allocator metadata. Each span
 * carries the actual mapping length. rdi=old,rsi=old length,rdx=new length. */
.Lhp_remap:
    HP_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov rdi,rdx
    call .Lhp_map
    test rax,rax
    jz .Lhp_remap_done
    mov r15,rax
    test r12,r12
    jz .Lhp_remap_return
    mov rdi,rax
    mov rsi,r12
    mov rcx,r13
    cmp rcx,r14
    cmova rcx,r14
    rep movsb
    mov rdi,r12
    mov rsi,r13
    mov eax,11
    syscall
.Lhp_remap_return:
    mov rax,r15
.Lhp_remap_done:
    HP_LEAVE 8

/* Private acquire/release mutex. EINTR and spurious wake recheck the atomic
 * word. Nothing in this primitive decides a HIA cancellation or retry. */
.Lhp_lock:
    xor eax,eax
    mov edx,1
    lock cmpxchg dword ptr [rdi],edx
    jz .Lhp_lock_return
.Lhp_lock_loop:
    mov eax,2
    xchg dword ptr [rdi],eax
    test eax,eax
    jz .Lhp_lock_return
    mov esi,128
    mov edx,2
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
    mov eax,202
    syscall
    jmp .Lhp_lock_loop
.Lhp_lock_return:
    ret
.Lhp_unlock:
    xor eax,eax
    xchg dword ptr [rdi],eax
    cmp eax,2
    jne .Lhp_unlock_return
    mov esi,129
    mov edx,1
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
    mov eax,202
    syscall
.Lhp_unlock_return:
    ret

/* rdi=registry, rsi=operation, rdx=id, rcx=uncertain, r8=64-byte result.
 * Caller holds the registry mutex. Exact HIA status and growth protocol. */
.Lhp_registry_call:
    HP_ENTER 56
    mov r12,rdi
    mov r13,r8
    mov rax,0x3130305152474850
    mov [rsp],rax
    mov [rsp+8],rsi
    mov [rsp+16],rdx
    mov [rsp+24],rcx
    mov qword ptr [rsp+32],0
.Lhp_registry_call_loop:
    mov rdi,rsp
    mov esi,40
    mov rdx,r13
    mov ecx,64
    mov r8,[r12+40]
    mov r9,[r12+48]
    call qword ptr [r12+8]
    cmp rax,64
    jne .Lhp_registry_call_growth
    mov rdx,0x3130305252474850
    cmp [r13],rdx
    jne .Lhp_registry_fault
    cmp qword ptr [r13+56],0
    jne .Lhp_registry_fault
    xor eax,eax
    jmp .Lhp_registry_done
.Lhp_registry_call_growth:
    mov edx,HP_GROW
    cmp rax,rdx
    jne .Lhp_registry_fault
    mov rdx,0x3130304752474850
    cmp [r13],rdx
    jne .Lhp_registry_fault
    mov r14,[r13+8]
    cmp r14,[r12+48]
    jbe .Lhp_registry_fault
    mov rdi,[r12+40]
    mov rsi,[r12+48]
    mov rdx,r14
    call .Lhp_remap
    test rax,rax
    jz .Lhp_registry_resource
    mov [r12+40],rax
    mov [r12+48],r14
    jmp .Lhp_registry_call_loop
.Lhp_registry_resource:
    mov eax,HP_RESOURCE
    jmp .Lhp_registry_done
.Lhp_registry_fault:
    mov eax,HP_FAULT
.Lhp_registry_done:
    HP_LEAVE 56

.Lhp_registry_release:
    lock sub dword ptr [rdi+64],1
    jnz .Lhp_registry_release_return
    HP_ENTER 8
    mov r12,rdi
    mov rdi,[r12+40]
    mov rsi,[r12+48]
    mov eax,11
    syscall
    mov rdi,r12
    mov esi,HP_REGISTRY_BYTES
    mov eax,11
    syscall
    HP_LEAVE 8
.Lhp_registry_release_return:
    ret

.Lhp_request_release:
    lock sub dword ptr [rdi+72],1
    jnz .Lhp_request_release_return
    HP_ENTER 8
    mov r12,rdi
    lea r13,[r12+128]
    mov ebx,2
.Lhp_request_release_stream:
    mov rdi,[r13]
    test rdi,rdi
    jz .Lhp_request_release_next
    mov rsi,[r13+16]
    mov eax,11
    syscall
.Lhp_request_release_next:
    add r13,24
    dec ebx
    jnz .Lhp_request_release_stream
    mov rdi,[r12+48]
    mov rsi,[r12+56]
    mov eax,11
    syscall
    cmp dword ptr [r12+88],0
    je .Lhp_request_release_map
    mov rdi,[r12]
    call .Lhp_registry_release
.Lhp_request_release_map:
    mov rdi,r12
    mov esi,HP_REQUEST_BYTES
    mov eax,11
    syscall
    HP_LEAVE 8
.Lhp_request_release_return:
    ret

/* Freeze policy and identities come from the HIA registry. */
.Lhp_registry_freeze_locked:
    HP_ENTER 72
    mov r12,rdi
    mov esi,2
    xor edx,edx
    xor ecx,ecx
    mov r8,rsp
    call .Lhp_registry_call
    test eax,eax
    jnz .Lhp_registry_freeze_done
    cmp qword ptr [rsp+8],0
    jne .Lhp_registry_freeze_fault
    mov rdx,[r12+56]
.Lhp_registry_freeze_loop:
    test rdx,rdx
    jz .Lhp_registry_freeze_done
    mov dword ptr [rdx+76],1
    mov rdx,[rdx+40]
    jmp .Lhp_registry_freeze_loop
.Lhp_registry_freeze_fault:
    mov eax,HP_FAULT
.Lhp_registry_freeze_done:
    HP_LEAVE 72

/* rdi=registry,rsi=input size. Independent owned request and input maps. */
.Lhp_request_new:
    HP_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov edi,HP_REQUEST_BYTES
    call .Lhp_map
    test rax,rax
    jz .Lhp_request_new_done
    mov r14,rax
    mov rdi,r13
    call .Lhp_map
    test rax,rax
    jz .Lhp_request_new_fail
    mov [r14+48],rax
    mov [r14+56],r13
    mov qword ptr [r14+64],HP_REQUEST_BYTES
    mov [r14],r12
    lea rdi,[r14+8]
    mov rsi,r12
    mov ecx,32
    rep movsb
    mov dword ptr [r14+72],1
.ifdef HIA_HELPER_NATIVE_OBSERVED
    lea rdi,[r12+32]
    call .Lhp_lock
    mov rax,[r12+72]
    mov [r14+176],rax
    mov rax,[r12+80]
    mov [r14+184],rax
    lea rdi,[r12+32]
    call .Lhp_unlock
.endif
    mov rax,r14
    jmp .Lhp_request_new_done
.Lhp_request_new_fail:
    mov rdi,r14
    mov esi,HP_REQUEST_BYTES
    mov eax,11
    syscall
    xor eax,eax
.Lhp_request_new_done:
    HP_LEAVE 8

.Lhp_post:
    HP_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    cmp rdx,64
    jb .Lhp_post_fault
    cmp rdx,1024
    ja .Lhp_post_fault
    cmp rsi,HP_WORK_BYTES
    ja .Lhp_post_fault
    mov eax,HP_WORK_BYTES
    sub rax,rsi
    cmp rdx,rax
    ja .Lhp_post_fault
    lea r13,[r12+r13+HP_WORK]
    mov rax,0x3130305352504850
    cmp [r13],rax
    jne .Lhp_post_fault
    lea rax,[r14-64]
    cmp [r13+48],rax
    jne .Lhp_post_fault
    cmp qword ptr [r13+56],1
    ja .Lhp_post_fault
    cmp qword ptr [r13+8],0
    jne .Lhp_post_error
    mov rax,[r13+32]
    cmp rax,[r12+136]
    jne .Lhp_post_fault
    mov rax,[r13+40]
    cmp rax,[r12+160]
    jne .Lhp_post_fault
    jmp .Lhp_post_lock
.Lhp_post_error:
    mov rax,[r13+32]
    or rax,[r13+40]
    jnz .Lhp_post_fault
.Lhp_post_lock:
    lea rdi,[r12+108]
    call .Lhp_lock
    cmp dword ptr [r12+96],0
    jne .Lhp_post_unlock_fault
    lea rdi,[r12+HP_REPLY]
    mov rsi,r13
    mov rcx,r14
    rep movsb
    mov [r12+112],r14
    mov dword ptr [r12+96],1
    lea rdi,[r12+108]
    call .Lhp_unlock
    xor eax,eax
    jmp .Lhp_post_done
.Lhp_post_unlock_fault:
    lea rdi,[r12+108]
    call .Lhp_unlock
.Lhp_post_fault:
    mov eax,HP_FAULT
.Lhp_post_done:
    HP_LEAVE 8

/* Full effect dispatcher follows; result storage is {errno,v0,v1,v2}. */
.Lhp_mechanical:
    HP_ENTER 1288
    mov r12,rdi
    mov r13,[r12+HP_ANSWER+8]
    mov r14,[r12+HP_ANSWER+16]
    lea r15,[r12+HP_ANSWER+24]
    lea rdi,[r12+HP_ANSWER+72]
    mov ecx,7
    xor eax,eax
.Lhp_effect_reserved:
    or rax,[rdi]
    add rdi,8
    dec ecx
    jnz .Lhp_effect_reserved
    test rax,rax
    jnz .Lhp_mechanical_fault
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov qword ptr [rsp+24],0
.ifdef HIA_HELPER_NATIVE_OBSERVED
    cmp qword ptr [r12+176],0
    je .Lhp_observe_done
    cmp dword ptr [r12+100],0
    jne .Lhp_observe_done
    lea rdi,[rsp+64]
    xor eax,eax
    mov ecx,14
    rep stosq
    mov [rsp+64],r13
    mov [rsp+72],r14
    lea rdi,[rsp+80]
    mov rsi,r15
    mov ecx,48
    rep movsb
    lea rax,[r12+HP_WORK]
    mov [rsp+160],rax
    mov qword ptr [rsp+168],HP_WORK_BYTES
    mov rdi,[r12+184]
    lea rsi,[rsp+64]
    call qword ptr [r12+176]
    test eax,eax
    js .Lhp_mechanical_fault
    jz .Lhp_observe_done
    mov rax,[rsp+128]
    mov [rsp],rax
    mov rax,[rsp+136]
    mov [rsp+8],rax
    mov rax,[rsp+144]
    mov [rsp+16],rax
    mov rax,[rsp+152]
    mov [rsp+24],rax
    jmp .Lhp_ack
.Lhp_observe_done:
.endif
    lea rax,[r13-1]
    cmp rax,38
    ja .Lhp_mechanical_fault
    lea rdx,[rip+.Lhp_dispatch]
    movsxd rax,dword ptr [rdx+rax*4]
    add rax,rdx
    jmp rax
.Lhp_dispatch:
    .long .Lhp_e_clock-.Lhp_dispatch
    .long .Lhp_e_dupfd-.Lhp_dispatch
    .long .Lhp_e_register-.Lhp_dispatch
    .long .Lhp_e_thread-.Lhp_dispatch
    .long .Lhp_e_cancel-.Lhp_dispatch
    .long .Lhp_e_fcntl-.Lhp_dispatch
    .long .Lhp_e_memfd-.Lhp_dispatch
    .long .Lhp_e_write-.Lhp_dispatch
    .long .Lhp_e_mode-.Lhp_dispatch
    .long .Lhp_e_lseek-.Lhp_dispatch
    .long .Lhp_e_pid-.Lhp_dispatch
    .long .Lhp_e_pipe-.Lhp_dispatch
    .long .Lhp_e_null-.Lhp_dispatch
    .long .Lhp_e_socketpair-.Lhp_dispatch
    .long .Lhp_e_fork-.Lhp_dispatch
    .long .Lhp_e_close-.Lhp_dispatch
    .long .Lhp_e_dup2-.Lhp_dispatch
    .long .Lhp_e_setpgid-.Lhp_dispatch
    .long .Lhp_e_sigpipe-.Lhp_dispatch
    .long .Lhp_e_pdeath-.Lhp_dispatch
    .long .Lhp_e_exec-.Lhp_dispatch
    .long .Lhp_e_send-.Lhp_dispatch
    .long .Lhp_e_exit-.Lhp_dispatch
    .long .Lhp_e_recv-.Lhp_dispatch
    .long .Lhp_e_waitpid-.Lhp_dispatch
    .long .Lhp_e_waitid-.Lhp_dispatch
    .long .Lhp_e_kill-.Lhp_dispatch
    .long .Lhp_e_poll-.Lhp_dispatch
    .long .Lhp_e_read-.Lhp_dispatch
    .long .Lhp_e_reserve-.Lhp_dispatch
    .long .Lhp_e_append-.Lhp_dispatch
    .long .Lhp_e_sleep-.Lhp_dispatch
    .long .Lhp_e_post-.Lhp_dispatch
    .long .Lhp_e_discard-.Lhp_dispatch
    .long .Lhp_e_unregister-.Lhp_dispatch
    .long .Lhp_e_regfreeze-.Lhp_dispatch
    .long .Lhp_e_regsnapshot-.Lhp_dispatch
    .long .Lhp_e_format-.Lhp_dispatch
    .long .Lhp_e_abort-.Lhp_dispatch

.Lhp_e_clock:
    mov edi,1
    lea rsi,[rsp+32]
    mov eax,228
    syscall
    test rax,rax
    js .Lhp_sys_error
    mov rax,[rsp+32]
    mov [rsp+8],rax
    mov rax,[rsp+40]
    mov [rsp+16],rax
    jmp .Lhp_ack
.Lhp_e_dupfd:
    mov rax,[r15]
    call .Lhp_descriptor
    mov ebx,eax
    mov rax,[r15+8]
    call .Lhp_descriptor
    movsxd rdx,eax
    mov edi,ebx
    mov esi,1030
    mov eax,72
    syscall
    jmp .Lhp_sys_value
.Lhp_e_register:
    mov rbx,[r12]
    lea rdi,[rbx+32]
    call .Lhp_lock
    mov rdi,rbx
    xor esi,esi
    xor edx,edx
    xor ecx,ecx
    lea r8,[rsp+32]
    call .Lhp_registry_call
    test eax,eax
    jz .Lhp_register_result
    mov edx,22
    cmp eax,HP_RESOURCE
    mov eax,12
    cmove edx,eax
    mov [rsp],rdx
    jmp .Lhp_register_unlock
.Lhp_register_result:
    mov rax,[rsp+48]
    mov [rsp+8],rax
    mov rdx,[rsp+40]
    mov [rsp+16],rdx
    test rdx,rdx
    jnz .Lhp_register_unlock
    mov [r12+120],rax
    mov dword ptr [r12+84],1
    mov rax,[rbx+56]
    mov [r12+40],rax
    mov [rbx+56],r12
    lock add dword ptr [rbx+64],1
    mov dword ptr [r12+88],1
.Lhp_register_unlock:
    lea rdi,[rbx+32]
    call .Lhp_unlock
    jmp .Lhp_ack
.Lhp_e_thread:
    mov eax,1
    jmp .Lhp_mechanical_done
.Lhp_e_cancel:
    mov eax,[r12+76]
    mov [rsp+8],rax
    jmp .Lhp_ack
.Lhp_e_fcntl:
    mov rax,[r15]
    call .Lhp_descriptor
    mov edi,eax
    mov esi,[r15+8]
    mov rdx,[r15+16]
    mov eax,72
    syscall
    jmp .Lhp_sys_value
.Lhp_e_memfd:
    lea rdi,[rip+.Lhp_memfd_name]
    mov esi,3
    mov eax,319
    syscall
    jmp .Lhp_sys_value
.Lhp_e_write:
    mov rax,[r15+8]
    cmp rax,1
    ja .Lhp_mechanical_fault
    lea rbx,[r12+HP_WORK]
    mov ebp,HP_WORK_BYTES
    test rax,rax
    jnz .Lhp_write_span
    mov rbx,[r12+48]
    mov rbp,[r12+56]
.Lhp_write_span:
    mov rax,[r15+16]
    cmp rax,rbp
    ja .Lhp_mechanical_fault
    sub rbp,rax
    mov rdx,[r15+24]
    test rdx,rdx
    js .Lhp_mechanical_fault
    cmp rdx,rbp
    ja .Lhp_mechanical_fault
    add rbx,rax
    mov rax,[r15]
    call .Lhp_descriptor
    mov edi,eax
    mov rsi,rbx
    mov eax,1
    syscall
    jmp .Lhp_sys_value
.Lhp_e_mode:
    mov rax,[r15]
    call .Lhp_descriptor
    mov edi,eax
    mov esi,[r15+8]
    mov eax,91
    syscall
    jmp .Lhp_sys_status
.Lhp_e_lseek:
    mov rax,[r15]
    call .Lhp_descriptor
    mov edi,eax
    mov rsi,[r15+8]
    mov edx,[r15+16]
    mov eax,8
    syscall
    jmp .Lhp_sys_value
.Lhp_e_pid:
    mov eax,39
    cmp qword ptr [r15],0
    je .Lhp_pid_call
    mov eax,110
.Lhp_pid_call:
    syscall
    mov [rsp+8],rax
    jmp .Lhp_ack
.Lhp_e_pipe:
    lea rdi,[rsp+32]
    mov esi,524288
    mov eax,293
    syscall
    jmp .Lhp_fds_result
.Lhp_e_null:
    mov edi,-100
    lea rsi,[rip+.Lhp_dev_null]
    mov edx,524289
    xor r10d,r10d
    mov eax,257
    syscall
    jmp .Lhp_sys_value
.Lhp_e_socketpair:
    mov edi,1
    mov esi,524293
    xor edx,edx
    lea r10,[rsp+32]
    mov eax,53
    syscall
.Lhp_fds_result:
    test rax,rax
    js .Lhp_sys_error
    mov eax,[rsp+32]
    mov [rsp+8],rax
    mov eax,[rsp+36]
    mov [rsp+16],rax
    jmp .Lhp_ack
.Lhp_e_fork:
    mov eax,57
    syscall
    test rax,rax
    js .Lhp_sys_error
    jnz .Lhp_fork_parent
    mov dword ptr [r12+100],1
.Lhp_fork_parent:
    mov [rsp+8],rax
    jmp .Lhp_ack
.Lhp_e_close:
    mov rax,[r15]
    cmp rax,-1
    je .Lhp_ack
    call .Lhp_descriptor
    mov edi,eax
    mov eax,3
    syscall
    jmp .Lhp_sys_status
.Lhp_e_dup2:
    mov rax,[r15]
    call .Lhp_descriptor
    mov ebx,eax
    mov rax,[r15+8]
    call .Lhp_descriptor
    mov esi,eax
    mov edi,ebx
    mov eax,33
    syscall
    jmp .Lhp_sys_value
.Lhp_e_setpgid:
    mov edi,[r15]
    mov esi,[r15+8]
    mov eax,109
    syscall
    jmp .Lhp_sys_status
.Lhp_e_sigpipe:
    mov qword ptr [rsp+32],0
    mov qword ptr [rsp+40],0x14000000
    lea rax,[rip+.Lhp_sigreturn]
    mov [rsp+48],rax
    mov qword ptr [rsp+56],4096
    mov edi,13
    lea rsi,[rsp+32]
    xor edx,edx
    mov r10d,8
    mov eax,13
    syscall
    jmp .Lhp_sys_status
.Lhp_e_pdeath:
    mov edi,1
    mov rsi,[r15]
    xor edx,edx
    xor r10d,r10d
    xor r8d,r8d
    mov eax,157
    syscall
    jmp .Lhp_sys_status
.Lhp_e_exec:
    cmp qword ptr [r15],1
    ja .Lhp_mechanical_fault
    mov rax,[r15+8]
    cmp rax,HP_WORK_BYTES-64
    ja .Lhp_mechanical_fault
    lea rbx,[r12+rax+HP_WORK]
    mov rdi,rbx
    xor eax,eax
    mov ecx,64
    repne scasb
    jne .Lhp_mechanical_fault
    mov qword ptr [rsp+56],0
    lea rdx,[rsp+56]
    lea rsi,[rsp+32]
    mov rdi,rbx
    mov [rsp+32],rbx
    mov qword ptr [rsp+40],0
    cmp qword ptr [r15],0
    je .Lhp_exec_call
    lea rdi,[rip+.Lhp_shell]
    mov [rsp+32],rdi
    mov [rsp+40],rbx
    mov qword ptr [rsp+48],0
.Lhp_exec_call:
    mov eax,59
    syscall
    jmp .Lhp_sys_error
.Lhp_e_send:
    mov ebx,1
    jmp .Lhp_stream_syscall
.Lhp_e_recv:
    mov ebx,45
    jmp .Lhp_stream_syscall
.Lhp_e_read:
    xor ebx,ebx
.Lhp_stream_syscall:
    mov rax,[r15+8]
    cmp rax,HP_WORK_BYTES
    ja .Lhp_mechanical_fault
    mov ecx,HP_WORK_BYTES
    sub rcx,rax
    mov rdx,[r15+16]
    test rdx,rdx
    js .Lhp_mechanical_fault
    cmp rdx,rcx
    ja .Lhp_mechanical_fault
    lea rsi,[r12+rax+HP_WORK]
    mov rax,[r15]
    call .Lhp_descriptor
    mov edi,eax
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
    mov eax,ebx
    syscall
    jmp .Lhp_sys_value
.Lhp_e_exit:
    mov edi,[r15]
    mov eax,231
    syscall
    ud2
.Lhp_e_waitpid:
    mov dword ptr [rsp+32],0
    mov edi,[r15]
    lea rsi,[rsp+32]
    mov edx,[r15+8]
    xor r10d,r10d
    mov eax,61
    syscall
    test rax,rax
    js .Lhp_sys_error
    mov [rsp+8],rax
    mov eax,[rsp+32]
    mov [rsp+16],rax
    jmp .Lhp_ack
.Lhp_e_waitid:
    lea rdi,[rsp+32]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov edi,1
    mov esi,[r15]
    lea rdx,[rsp+32]
    mov r10d,0x1000005
    xor r8d,r8d
    mov eax,247
    syscall
    test rax,rax
    js .Lhp_sys_error
    movsxd rax,dword ptr [rsp+48]
    mov [rsp+8],rax
    jmp .Lhp_ack
.Lhp_e_kill:
    mov edi,[r15]
    neg edi
    mov esi,[r15+8]
    mov eax,62
    syscall
    jmp .Lhp_sys_status
.Lhp_e_poll:
    cmp qword ptr [r15+16],2147483647
    ja .Lhp_mechanical_fault
    mov rax,[r15]
    call .Lhp_descriptor
    mov [rsp+32],eax
    mov dword ptr [rsp+36],1
    mov rax,[r15+8]
    call .Lhp_descriptor
    mov [rsp+40],eax
    mov dword ptr [rsp+44],1
    lea rdi,[rsp+32]
    mov esi,2
    mov edx,[r15+16]
    mov eax,7
    syscall
    test rax,rax
    js .Lhp_sys_error
    mov [rsp+8],rax
    movzx eax,word ptr [rsp+38]
    mov [rsp+16],rax
    movzx eax,word ptr [rsp+46]
    mov [rsp+24],rax
    jmp .Lhp_ack
.Lhp_e_reserve:
    mov rax,[r15]
    cmp rax,1
    ja .Lhp_mechanical_fault
    lea rax,[rax+rax*2]
    lea rbx,[r12+rax*8+128]
    mov rbp,[r15+8]
    cmp rbp,[rbx+16]
    jbe .Lhp_ack
    mov rdi,[rbx]
    mov rsi,[rbx+16]
    mov rdx,rbp
    call .Lhp_remap
    test rax,rax
    jz .Lhp_reserve_resource
    mov [rbx],rax
    mov [rbx+16],rbp
    jmp .Lhp_ack
.Lhp_reserve_resource:
    mov qword ptr [rsp],12
    jmp .Lhp_ack
.Lhp_e_append:
    mov rax,[r15]
    cmp rax,1
    ja .Lhp_mechanical_fault
    lea rax,[rax+rax*2]
    lea rbx,[r12+rax*8+128]
    mov rax,[r15+8]
    cmp rax,HP_WORK_BYTES
    ja .Lhp_mechanical_fault
    mov edx,HP_WORK_BYTES
    sub rdx,rax
    mov rbp,[r15+16]
    cmp rbp,rdx
    ja .Lhp_mechanical_fault
    mov rdx,[rbx+16]
    sub rdx,[rbx+8]
    cmp rbp,rdx
    ja .Lhp_mechanical_fault
    lea rsi,[r12+rax+HP_WORK]
    mov rdi,[rbx]
    add rdi,[rbx+8]
    mov rcx,rbp
    rep movsb
    add [rbx+8],rbp
    jmp .Lhp_ack
.Lhp_e_sleep:
    mov rax,[r15]
    mov [rsp+32],rax
    mov rax,[r15+8]
    mov [rsp+40],rax
    mov qword ptr [rsp+48],0
    mov qword ptr [rsp+56],0
    lea rdi,[rsp+32]
    lea rsi,[rsp+48]
    mov eax,35
    syscall
    test rax,rax
    jns .Lhp_ack
    neg rax
    mov [rsp],rax
    mov rax,[rsp+48]
    mov [rsp+8],rax
    mov rax,[rsp+56]
    mov [rsp+16],rax
    jmp .Lhp_ack
.Lhp_e_post:
    mov rdi,r12
    mov rsi,[r15]
    mov rdx,[r15+8]
    call .Lhp_post
    test eax,eax
    jnz .Lhp_mechanical_fault
    jmp .Lhp_ack
.Lhp_e_discard:
    lea rbx,[r12+128]
    mov ebp,2
.Lhp_discard_loop:
    mov rdi,[rbx]
    test rdi,rdi
    jz .Lhp_discard_zero
    mov rsi,[rbx+16]
    mov eax,11
    syscall
.Lhp_discard_zero:
    mov qword ptr [rbx],0
    mov qword ptr [rbx+8],0
    mov qword ptr [rbx+16],0
    add rbx,24
    dec ebp
    jnz .Lhp_discard_loop
    jmp .Lhp_ack
.Lhp_e_unregister:
    mov rbx,[r12]
    lea rdi,[rbx+32]
    call .Lhp_lock
    mov rdi,rbx
    mov esi,1
    mov rdx,[r15]
    mov rcx,[r15+8]
    lea r8,[rsp+32]
    call .Lhp_registry_call
    test eax,eax
    jnz .Lhp_unregister_fault
    cmp qword ptr [rsp+40],0
    jne .Lhp_unregister_fault
    mov rax,[rsp+48]
    cmp rax,[r12+120]
    jne .Lhp_unregister_fault
    cmp dword ptr [r12+84],0
    je .Lhp_unregister_fault
    lea rbp,[rbx+56]
.Lhp_unregister_find:
    mov rax,[rbp]
    test rax,rax
    jz .Lhp_unregister_fault
    cmp rax,r12
    je .Lhp_unregister_found
    lea rbp,[rax+40]
    jmp .Lhp_unregister_find
.Lhp_unregister_found:
    mov rax,[r12+40]
    mov [rbp],rax
    mov dword ptr [r12+84],0
    mov qword ptr [r12+40],0
    lea rdi,[rbx+32]
    call .Lhp_unlock
    jmp .Lhp_ack
.Lhp_unregister_fault:
    lea rdi,[rbx+32]
    call .Lhp_unlock
    jmp .Lhp_mechanical_fault
.Lhp_e_regfreeze:
    mov rbx,[r12]
    lea rdi,[rbx+32]
    call .Lhp_lock
    mov rdi,rbx
    call .Lhp_registry_freeze_locked
    mov ebp,eax
    lea rdi,[rbx+32]
    call .Lhp_unlock
    test ebp,ebp
    jnz .Lhp_mechanical_fault
    jmp .Lhp_ack
.Lhp_e_regsnapshot:
    mov rbx,[r12]
    lea rdi,[rbx+32]
    call .Lhp_lock
    mov rdi,rbx
    mov esi,3
    xor edx,edx
    xor ecx,ecx
    lea r8,[rsp+32]
    call .Lhp_registry_call
    mov ebp,eax
    lea rdi,[rbx+32]
    call .Lhp_unlock
    test ebp,ebp
    jnz .Lhp_mechanical_fault
    cmp qword ptr [rsp+40],0
    jne .Lhp_mechanical_fault
    mov rax,[rsp+64]
    mov [rsp+8],rax
    mov rax,[rsp+72]
    mov [rsp+16],rax
    mov rax,[rsp+56]
    mov [rsp+24],rax
    jmp .Lhp_ack
.Lhp_e_format:
    mov rax,[r15]
    cmp rax,HP_WORK_BYTES
    ja .Lhp_mechanical_fault
    mov edx,HP_WORK_BYTES
    sub rdx,rax
    cmp [r15+8],rdx
    ja .Lhp_mechanical_fault
    mov rax,[r15+16]
    cmp rax,HP_WORK_BYTES
    ja .Lhp_mechanical_fault
    mov edx,HP_WORK_BYTES
    sub rdx,rax
    cmp [r15+24],rdx
    ja .Lhp_mechanical_fault
    lea rdi,[rsp+256]
    xor eax,eax
    mov ecx,128
    rep stosq
    mov rdi,[r15]
    lea rdi,[r12+rdi+HP_WORK]
    mov rsi,[r15+8]
    mov rdx,[r15+16]
    lea rdx,[r12+rdx+HP_WORK]
    mov rcx,[r15+24]
    lea r8,[rsp+256]
    mov r9d,1024
    call qword ptr [r12+32]
    mov [rsp+8],rax
    jmp .Lhp_ack
.Lhp_e_abort:
    cmp dword ptr [r12+100],0
    je .Lhp_mechanical_fault
    call .Lhp_abort_child
    ud2
.Lhp_sys_value:
    cmp rax,-4095
    jae .Lhp_sys_error
    mov [rsp+8],rax
    jmp .Lhp_ack
.Lhp_sys_status:
    test rax,rax
    jns .Lhp_ack
.Lhp_sys_error:
    neg rax
    mov [rsp],rax
.Lhp_ack:
    lea rdi,[r12+HP_WORK+1024]
    xor eax,eax
    mov ecx,8
    rep stosq
    lea rdx,[r12+HP_WORK+1024]
    mov rax,0x3130304b41504850
    mov [rdx],rax
    mov [rdx+8],r14
    mov [rdx+16],r13
    mov rax,[rsp]
    mov [rdx+24],rax
    mov rax,[rsp+8]
    mov [rdx+32],rax
    mov rax,[rsp+16]
    mov [rdx+40],rax
    mov rax,[rsp+24]
    mov [rdx+48],rax
    xor eax,eax
    jmp .Lhp_mechanical_done
.Lhp_mechanical_fault:
    mov eax,-1
.Lhp_mechanical_done:
    HP_LEAVE 1288

.Lhp_descriptor:
    cmp rax,2147483647
    jbe .Lhp_descriptor_return
    mov eax,-1
.Lhp_descriptor_return:
    ret

/* Executed only in the one post-fork child. There are no surviving sibling
 * threads or libc disposition locks in that address space. Preserve inherited
 * SIGABRT on the first raise, then force default/unblocked termination if a
 * handler returned, the signal was ignored, or it was originally blocked. */
.Lhp_abort_child:
    sub rsp,72
    mov eax,39
    syscall
    mov ebx,eax
    mov eax,186
    syscall
    mov ebp,eax
    mov edi,ebx
    mov esi,ebp
    mov edx,6
    mov eax,234
    syscall
    mov qword ptr [rsp],-1
    xor edi,edi
    mov rsi,rsp
    xor edx,edx
    mov r10d,8
    mov eax,14
    syscall
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0x4000000
    lea rax,[rip+.Lhp_sigreturn]
    mov [rsp+24],rax
    mov qword ptr [rsp+32],-1
    mov edi,6
    lea rsi,[rsp+8]
    xor edx,edx
    mov r10d,8
    mov eax,13
    syscall
    mov edi,ebx
    mov esi,ebp
    mov edx,6
    mov eax,234
    syscall
    mov qword ptr [rsp],32
    mov edi,1
    mov rsi,rsp
    xor edx,edx
    mov r10d,8
    mov eax,14
    syscall
    hlt
    mov edi,127
    mov eax,231
    syscall
    ud2
.Lhp_sigreturn:
    mov eax,15
    syscall
    ud2
.Lhp_memfd_name:
    .asciz "hia-helper-frame"
.Lhp_dev_null:
    .asciz "/dev/null"
.Lhp_shell:
    .asciz "/bin/sh"

/* A broken admitted ABI cannot discard a registered child or advertise a
 * successful reap. Keep its worker and registry ownership exactly as before. */
.Lhp_retain_fault:
    cmp dword ptr [rdi+100],0
    jne .Lhp_child_fault_exit
    mov dword ptr [rdi+80],1
    mov rax,[rdi]
    mov dword ptr [rax+68],1
    cmp dword ptr [rdi+84],0
    je .Lhp_retain_fault_return
    sub rsp,24
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],20000000
.Lhp_retain_fault_loop:
    mov rdi,rsp
    xor esi,esi
    mov eax,35
    syscall
    jmp .Lhp_retain_fault_loop
.Lhp_child_fault_exit:
    mov edi,101
    mov eax,231
    syscall
    ud2
.Lhp_retain_fault_return:
    ret

.Lhp_drive:
    HP_ENTER 8
    mov r12,rdi
.Lhp_drive_loop:
    mov rax,[r12+8]
    cmp dword ptr [r12+104],0
    je .Lhp_drive_image
    mov rax,[r12+24]
.Lhp_drive_image:
    mov rdi,[r12+48]
    mov rsi,[r12+56]
    lea rdx,[r12+HP_ANSWER]
    mov ecx,128
    lea r8,[r12+HP_WORK]
    mov r9d,HP_WORK_BYTES
    call rax
    cmp rax,64
    jne .Lhp_drive_effect
    mov rdx,0x3130304e44504850
    cmp [r12+HP_ANSWER],rdx
    jne .Lhp_drive_fault
    xor eax,eax
    jmp .Lhp_drive_done
.Lhp_drive_effect:
    cmp rax,128
    jne .Lhp_drive_fault
    mov rdx,0x3130304645504850
    cmp [r12+HP_ANSWER],rdx
    jne .Lhp_drive_fault
    mov rdi,r12
    call .Lhp_mechanical
    test eax,eax
    js .Lhp_drive_fault
    jz .Lhp_drive_loop
    jmp .Lhp_drive_done
.Lhp_drive_fault:
    mov rdi,r12
    call .Lhp_retain_fault
    mov eax,-1
.Lhp_drive_done:
    HP_LEAVE 8

/* Start's E_THREAD acknowledgement. No effect is repeated on spawn failure. */
.Lhp_ack_thread:
    mov r8,rdi
    mov r9,rsi
    mov rdx,[r8+HP_ANSWER+16]
    lea rdi,[r8+HP_WORK+1024]
    xor eax,eax
    mov ecx,8
    rep stosq
    lea rdi,[r8+HP_WORK+1024]
    mov rax,0x3130304b41504850
    mov [rdi],rax
    mov [rdi+8],rdx
    mov qword ptr [rdi+16],4
    mov [rdi+24],r9
    ret

/* Detached native thread. Separate guard pages bound its stack. Allocation or
 * clone ENOMEM is the original pthread_create EAGAIN failure class; other raw
 * spawn errno values remain intact. No thread-local libc state is touched. */
.Lhp_spawn:
    HP_ENTER 8
    mov r12,rdi
    xor edi,edi
    mov esi,HP_STACK_BYTES
    xor edx,edx
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lhp_spawn_map_error
    mov r13,rax
    lea rdi,[rax+4096]
    mov esi,HP_STACK_USABLE
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    js .Lhp_spawn_protect_error
    mov [r12+192],r13
    mov qword ptr [r12+200],HP_STACK_BYTES
    lock add dword ptr [r12+72],1
    mov dword ptr [r12+92],1
    mov edi,0x50f00
    lea rsi,[r13+4096+HP_STACK_USABLE]
    xor edx,edx
    xor r10d,r10d
    xor r8d,r8d
    mov eax,56
    syscall
    test rax,rax
    jz .Lhp_worker_entry
    js .Lhp_spawn_clone_error
    mov [r12+208],rax
    xor eax,eax
    jmp .Lhp_spawn_done
.Lhp_spawn_clone_error:
    neg rax
    mov r14,rax
    mov dword ptr [r12+92],0
    mov qword ptr [r12+192],0
    mov qword ptr [r12+200],0
    mov rdi,r12
    call .Lhp_request_release
    jmp .Lhp_spawn_unmap
.Lhp_spawn_protect_error:
    neg rax
    mov r14,rax
.Lhp_spawn_unmap:
    mov rdi,r13
    mov esi,HP_STACK_BYTES
    mov eax,11
    syscall
    mov rax,r14
    jmp .Lhp_spawn_errno
.Lhp_spawn_map_error:
    neg rax
.Lhp_spawn_errno:
    cmp eax,12
    jne .Lhp_spawn_done
    mov eax,11
.Lhp_spawn_done:
    HP_LEAVE 8

/* The child begins on the new stack with r12 retaining the request. A caller
 * can drop after start returns; the extra reference remains until this path.
 * Capture stack ownership before request_release can unmap the last reference.
 * After unmapping the stack, only registers and the exit syscall are used. */
.Lhp_worker_entry:
    mov edi,15
    lea rsi,[rip+.Lhp_thread_name]
    xor edx,edx
    xor r10d,r10d
    xor r8d,r8d
    mov eax,157
    syscall
    mov rdi,r12
    call .Lhp_drive
    test eax,eax
    jz .Lhp_worker_release
    mov rdi,r12
    call .Lhp_retain_fault
.Lhp_worker_release:
    mov r14,[r12+192]
    mov r15,[r12+200]
    mov rdi,r12
    call .Lhp_request_release
    mov rdi,r14
    mov rsi,r15
    mov eax,11
    syscall
    xor edi,edi
    mov eax,60
    syscall
    ud2
.Lhp_thread_name:
    .asciz "hia-native-help"

HP_EXPORT runtime_helper_registry_new_native
    test rdi,rdi
    jz .Lhp_registry_new_null
    cmp qword ptr [rdi],0
    je .Lhp_registry_new_null
    cmp qword ptr [rdi+8],0
    je .Lhp_registry_new_null
    cmp qword ptr [rdi+16],0
    je .Lhp_registry_new_null
    cmp qword ptr [rdi+24],0
    je .Lhp_registry_new_null
    HP_ENTER 72
    mov r12,rdi
    mov edi,HP_REGISTRY_BYTES
    call .Lhp_map
    test rax,rax
    jz .Lhp_registry_new_done
    mov r13,rax
    mov edi,128
    call .Lhp_map
    test rax,rax
    jz .Lhp_registry_new_work_fail
    mov [r13+40],rax
    mov qword ptr [r13+48],128
    mov rdi,r13
    mov rsi,r12
    mov ecx,32
    rep movsb
    mov dword ptr [r13+64],1
    mov rdi,r13
    mov esi,3
    xor edx,edx
    xor ecx,ecx
    mov r8,rsp
    call .Lhp_registry_call
    test eax,eax
    jnz .Lhp_registry_new_admission_fail
    cmp qword ptr [rsp+8],0
    jne .Lhp_registry_new_admission_fail
    mov rax,r13
    jmp .Lhp_registry_new_done
.Lhp_registry_new_admission_fail:
    mov rdi,r13
    call .Lhp_registry_release
    xor eax,eax
    jmp .Lhp_registry_new_done
.Lhp_registry_new_work_fail:
    mov rdi,r13
    mov esi,HP_REGISTRY_BYTES
    mov eax,11
    syscall
    xor eax,eax
.Lhp_registry_new_done:
    HP_LEAVE 72
.Lhp_registry_new_null:
    xor eax,eax
    ret

HP_EXPORT runtime_helper_snapshot_native
    test rdi,rdi
    jz .Lhp_invalid
    test rsi,rsi
    jz .Lhp_invalid
    HP_ENTER 72
    mov r12,rdi
    mov r13,rsi
    lea rdi,[r12+32]
    call .Lhp_lock
    mov rdi,r12
    mov esi,3
    xor edx,edx
    xor ecx,ecx
    mov r8,rsp
    call .Lhp_registry_call
    mov ebx,eax
    lea rdi,[r12+32]
    call .Lhp_unlock
    mov eax,ebx
    test eax,eax
    jnz .Lhp_snapshot_done
    cmp qword ptr [rsp+8],0
    jne .Lhp_snapshot_fault
    mov rax,[rsp+24]
    mov [r13],rax
    mov rax,[rsp+32]
    mov [r13+8],rax
    mov rax,[rsp+40]
    mov [r13+16],rax
    mov rax,[rsp+48]
    mov [r13+24],rax
    xor eax,eax
    jmp .Lhp_snapshot_done
.Lhp_snapshot_fault:
    mov eax,HP_FAULT
.Lhp_snapshot_done:
    HP_LEAVE 72

HP_EXPORT runtime_helper_registry_free_native
    test rdi,rdi
    jz .Lhp_invalid
    HP_ENTER 40
    mov r12,rdi
    mov rsi,rsp
    call runtime_helper_snapshot_native
    test eax,eax
    jnz .Lhp_registry_free_done
    cmp qword ptr [rsp+8],0
    jne .Lhp_registry_free_wait
    mov rdi,r12
    call .Lhp_registry_release
    xor eax,eax
    jmp .Lhp_registry_free_done
.Lhp_registry_free_wait:
    mov eax,HP_WAIT
.Lhp_registry_free_done:
    HP_LEAVE 40

HP_EXPORT runtime_helper_freeze_native
    test rdi,rdi
    jz .Lhp_invalid
    HP_ENTER 8
    mov r12,rdi
    lea rdi,[r12+32]
    call .Lhp_lock
    mov rdi,r12
    call .Lhp_registry_freeze_locked
    mov ebx,eax
    lea rdi,[r12+32]
    call .Lhp_unlock
    mov eax,ebx
    HP_LEAVE 8

HP_EXPORT runtime_helper_start_native
    test rdi,rdi
    jz .Lhp_invalid
    test r8,r8
    jz .Lhp_invalid
    test r9,r9
    jz .Lhp_invalid
    cmp qword ptr [rsp+8],0
    je .Lhp_invalid
    test esi,esi
    js .Lhp_invalid
    test rdx,rdx
    jnz .Lhp_start_frame_ok
    test rcx,rcx
    jnz .Lhp_invalid
.Lhp_start_frame_ok:
    mov rax,-97
    cmp rcx,rax
    ja .Lhp_invalid
    mov rax,[rsp+8]
    HP_ENTER 56
    mov [rsp],rax
    mov [rsp+8],r9
    mov r12,rdi
    mov ebx,esi
    mov r13,rdx
    mov r14,rcx
    mov r15,r8
    mov qword ptr [r9],0
    mov rdi,rax
    xor eax,eax
    mov ecx,6
    rep stosq
    mov rdi,r12
    lea rsi,[r14+96]
    call .Lhp_request_new
    test rax,rax
    jz .Lhp_start_resource
    mov r12,rax
    mov rdi,[r12+48]
    mov rax,0x3130305152504850
    mov [rdi],rax
    mov [rdi+8],rbx
    mov [rdi+16],r14
    mov rax,[r15]
    mov [rdi+24],rax
    mov rax,[r15+8]
    mov [rdi+32],rax
    mov rax,[r15+16]
    mov [rdi+40],rax
    mov rax,[r15+24]
    mov [rdi+48],rax
    mov rax,[r15+32]
    mov [rdi+56],rax
    add rdi,96
    mov rsi,r13
    mov rcx,r14
    rep movsb
    mov rdi,r12
    call .Lhp_drive
    cmp eax,1
    jne .Lhp_start_immediate
    mov rdi,r12
    xor esi,esi
    call .Lhp_ack_thread
    mov rdi,r12
    call .Lhp_spawn
    test eax,eax
    jnz .Lhp_start_spawn_failed
    mov rdx,[rsp+8]
    mov [rdx],r12
    xor eax,eax
    jmp .Lhp_start_done
.Lhp_start_spawn_failed:
    mov esi,eax
    mov rdi,r12
    call .Lhp_ack_thread
    mov rdi,r12
    call .Lhp_drive
.Lhp_start_immediate:
    test eax,eax
    jnz .Lhp_start_fault
    mov rdx,[rsp+8]
    mov [rdx],r12
    mov rdi,r12
    mov rsi,[rsp]
    call runtime_helper_poll_native
    jmp .Lhp_start_done
.Lhp_start_fault:
    mov rdi,r12
    call .Lhp_request_release
    mov eax,HP_FAULT
    jmp .Lhp_start_done
.Lhp_start_resource:
    mov eax,HP_RESOURCE
.Lhp_start_done:
    HP_LEAVE 56

HP_EXPORT runtime_helper_poll_native
    test rdi,rdi
    jz .Lhp_invalid
    test rsi,rsi
    jz .Lhp_invalid
    HP_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov rdi,rsi
    xor eax,eax
    mov ecx,6
    rep stosq
    cmp dword ptr [r12+80],0
    jne .Lhp_poll_fault
    lea rdi,[r12+108]
    call .Lhp_lock
    mov ebx,HP_WAIT
    cmp dword ptr [r12+96],0
    je .Lhp_poll_unlock
    lea rax,[r12+HP_REPLY]
    mov [r13],rax
    mov rax,[r12+112]
    mov [r13+8],rax
    mov rax,[r12+128]
    mov [r13+16],rax
    mov rax,[r12+HP_REPLY+32]
    mov [r13+24],rax
    mov rax,[r12+152]
    mov [r13+32],rax
    mov rax,[r12+HP_REPLY+40]
    mov [r13+40],rax
    mov ebx,64
.Lhp_poll_unlock:
    lea rdi,[r12+108]
    call .Lhp_unlock
    mov eax,ebx
    jmp .Lhp_poll_done
.Lhp_poll_fault:
    mov eax,HP_FAULT
.Lhp_poll_done:
    HP_LEAVE 8

HP_EXPORT runtime_helper_result_native
    test rdi,rdi
    jz .Lhp_invalid
    test rcx,rcx
    jz .Lhp_invalid
    test rsi,rsi
    jnz .Lhp_result_pointer_ok
    test rdx,rdx
    jnz .Lhp_invalid
.Lhp_result_pointer_ok:
    HP_ENTER 56
    mov r12,rsi
    mov r13,rdx
    mov r14,rcx
    mov qword ptr [r14],0
    mov rsi,rsp
    call runtime_helper_poll_native
    cmp eax,64
    jne .Lhp_result_done
    mov r15,[rsp+8]
    add r15,[rsp+24]
    add r15,[rsp+40]
    cmp r13,r15
    jb .Lhp_result_short
    mov rdi,r12
    mov rsi,[rsp]
    mov rcx,[rsp+8]
    rep movsb
    mov rsi,[rsp+16]
    mov rcx,[rsp+24]
    rep movsb
    mov rsi,[rsp+32]
    mov rcx,[rsp+40]
    rep movsb
    mov [r14],r15
    mov eax,64
    jmp .Lhp_result_done
.Lhp_result_short:
    mov eax,HP_SHORT
.Lhp_result_done:
    HP_LEAVE 56

HP_EXPORT runtime_helper_cancel_native
    test rdi,rdi
    jz .Lhp_invalid
    mov dword ptr [rdi+76],1
    xor eax,eax
    ret

HP_EXPORT runtime_helper_drop_native
    test rdi,rdi
    jz .Lhp_invalid
    HP_ENTER 8
    mov dword ptr [rdi+76],1
    call .Lhp_request_release
    xor eax,eax
    HP_LEAVE 8

HP_EXPORT runtime_helper_shutdown_native
    test rdi,rdi
    jz .Lhp_invalid
    test rcx,rcx
    jz .Lhp_invalid
    test rsi,rsi
    jnz .Lhp_shutdown_pointer_ok
    test rdx,rdx
    jnz .Lhp_invalid
.Lhp_shutdown_pointer_ok:
    mov qword ptr [rcx],0
    cmp rdx,1024
    jb .Lhp_short
    HP_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov esi,64
    call .Lhp_request_new
    test rax,rax
    jz .Lhp_shutdown_resource
    mov r12,rax
    mov dword ptr [r12+104],1
    mov rdi,[r12+48]
    mov rax,0x3130305144534850
    mov [rdi],rax
    mov rdi,r12
    call .Lhp_drive
    test eax,eax
    jnz .Lhp_shutdown_fault
    mov rdi,r12
    mov rsi,r13
    mov rdx,r14
    mov rcx,r15
    call runtime_helper_result_native
    mov ebx,eax
    jmp .Lhp_shutdown_release
.Lhp_shutdown_fault:
    mov ebx,HP_FAULT
.Lhp_shutdown_release:
    mov rdi,r12
    call .Lhp_request_release
    mov eax,ebx
    jmp .Lhp_shutdown_done
.Lhp_shutdown_resource:
    mov eax,HP_RESOURCE
.Lhp_shutdown_done:
    HP_LEAVE 8

.ifdef HIA_HELPER_NATIVE_OBSERVED
HP_EXPORT runtime_helper_observe_native
    test rdi,rdi
    jz .Lhp_invalid
    HP_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    lea rdi,[r12+32]
    call .Lhp_lock
    cmp qword ptr [r12+56],0
    jne .Lhp_observe_busy
    mov [r12+72],r13
    mov [r12+80],r14
    xor ebx,ebx
    jmp .Lhp_observe_unlock
.Lhp_observe_busy:
    mov ebx,HP_WAIT
.Lhp_observe_unlock:
    lea rdi,[r12+32]
    call .Lhp_unlock
    mov eax,ebx
    HP_LEAVE 8
.endif
.Lhp_short:
    mov eax,HP_SHORT
    ret
.Lhp_invalid:
    mov eax,HP_INVALID
    ret
.section .note.GNU-stack,"",@progbits
