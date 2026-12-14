/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Fixed slot74: one owned SSH caller future. HIA owns the argv, payload,
 * protocol and result; this bridge owns the request's physical mappings. */
.intel_syntax noprefix
.section .text
.global runtime_health_public_owned
runtime_health_public_owned:
    xor edx,edx
    jmp hhp_entry
.global runtime_health_public_resume
runtime_health_public_resume:
    cmp rdx,2
    je hhp_entry
    cmp rdx,3
    je hhp_entry
    mov eax,0xffffffff
    ret
hhp_entry:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    sub rsp,48
    mov [rsp],rdi
    mov [rsp+8],rsi
    mov [rsp+16],rdx
    mov rbx,[r15+8]
    add rbx,84*64
    lea rbp,[r15+512+84*64]
    cmp qword ptr [rbp+8],0
    jne hhp_invalid
    test rdx,rdx
    jnz hhp_resume
    cmp qword ptr [rbp],0
    jne hhp_invalid
    mov qword ptr [rbp],1
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
    mov edi,1
    lea rsi,[rsp+24]
    mov eax,228
    syscall
    test rax,rax
    jnz hhp_resource_active
    mov r14,[r15+496]
    test r14,r14
    jz hhp_invalid_active
    mov r13,[r14]
    test r13,r13
    jnz hhp_hub
    mov rdi,[r15+480] /* Original process envp, supplied only by the host. */
    test rdi,rdi
    jz hhp_invalid_active
    mov rax,[r15]
    mov rsi,[rax+84*8]
    xor edx,edx
    mov rcx,[rax+86*8]
    xor r8d,r8d
    call runtime_health_hub_create
    cmp rax,-4095
    jae hhp_resource_active
    test rax,rax
    jz hhp_invalid_active
    mov r13,rax
    mov [r14],rax
hhp_hub:
    mov r12,[rbx+8]
    test r12,r12
    jnz hhp_reset
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae hhp_resource_active
    mov r12,rax
    mov [rbx+8],rax
    mov qword ptr [rbx+16],4096
    bts qword ptr [r15+RG_WORK_HIGH],20
    jmp hhp_start
hhp_reset:
    cmp qword ptr [rbx+16],4096
    jne hhp_invalid_active
    cmp qword ptr [r12+8],1
    je hhp_invalid_active
    mov rdi,r12
    call runtime_health_request_reset
    test rax,rax
    jnz hhp_invalid_active
hhp_start:
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov rdi,r12
    mov rsi,r13
    mov rdx,[rsp]
    mov rcx,[rsp+8]
    mov r8,[rsp+24]
    mov r9,[rsp+32]
    inc qword ptr [r15+128]
    call runtime_health_request_start
    test rax,rax
    jnz hhp_resource_active
    mov [r12+456],r15
    jmp hhp_poll
hhp_resume:
    cmp qword ptr [rbp],1
    jne hhp_invalid
    mov eax,0xffffffdf
    cmp [rbx+48],rax
    jne hhp_invalid
    cmp qword ptr [rbx+56],0
    jne hhp_invalid
    mov r12,[rbx+8]
    test r12,r12
    jz hhp_invalid
    cmp qword ptr [rbx+16],4096
    jne hhp_invalid
    cmp [r12+456],r15
    jne hhp_invalid
    mov rax,[rsp]
    cmp [r12+48],rax
    jne hhp_invalid
    mov rax,[rsp+8]
    cmp [r12+56],rax
    jne hhp_invalid
    cmp qword ptr [rsp+16],3
    je hhp_drop
hhp_poll:
    mov rdi,r12
    call runtime_health_request_poll
    cmp rax,1
    je hhp_wait
    test rax,rax
    jnz hhp_resource_active
    cmp qword ptr [r12+8],2
    jne hhp_invalid_active
    mov rax,[r12+224]
    test rax,rax
    jz hhp_invalid_active
    mov [rbx+32],rax
    mov rax,[r12+232]
    mov [rbx+40],rax
    mov rcx,[r12+448]
    cmp rcx,128
    jb hhp_invalid_active
    cmp rcx,rax
    ja hhp_invalid_active
    mov [rbx+56],rcx
    mov eax,128
    mov [rbx+48],rax
    jmp hhp_complete
hhp_drop:
    mov rdi,r12
    call runtime_health_request_drop
    test rax,rax
    jnz hhp_invalid_active
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov eax,0xfffffff7 /* Original private handler-future destruction. */
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp hhp_complete
hhp_wait:
    mov eax,0xffffffdf
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp hhp_done
hhp_resource_active:
    mov eax,0xfffffffc
    jmp hhp_error
hhp_invalid_active:
    mov eax,0xffffffff
hhp_error:
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
hhp_complete:
    mov qword ptr [rbp],0
    jmp hhp_done
hhp_invalid:
    mov eax,0xffffffff
hhp_done:
    add rsp,48
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

/* Original process singleton lives until process exit, like its source owner.
 * This entry is called only after every service has dropped its handlers. */
runtime_health_public_close:
    mov rdi,[rdi] /* Trusted process-owned singleton cell. */
    test rdi,rdi
    jz hhp_closed
    jmp runtime_health_hub_shutdown
hhp_closed:
    xor eax,eax
    ret

/* Engine destruction settles every local mapping before the control arena. */
runtime_health_public_destroy:
    push rbx
    mov rbx,[r15+8]
    add rbx,84*64
    mov rdi,[rbx+8]
    test rdi,rdi
    jz hhp_destroyed
    cmp qword ptr [rdi+8],1
    je hhp_destroy_invalid
    call runtime_health_request_reset
    test rax,rax
    jnz hhp_destroy_return
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
hhp_destroyed:
    xor eax,eax
    jmp hhp_destroy_return
hhp_destroy_invalid:
    mov rax,-22
hhp_destroy_return:
    pop rbx
    ret

