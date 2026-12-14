/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * One public request borrows a real HIA body and its per-request owners from
 * the installed process factory. The original two-node detached ownership
 * protocol is retained. Polling and output delivery never resubmit a child.
 * Actual caller drop retains shared audit/helper workers through their owners. */
.intel_syntax noprefix
.section .text
.equ OBPUB_CONTEXT,512
.equ OBPUB_PAIR,135
.equ OBPUB_BODY,136
.equ OBPUB_WORK_BIT,8

/* The bundle's first word is its actual body request. The factory owns
 * every per-request child and its exclusive borrows until successful free. */
runtime_observation_request_start:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    mov r12,rdi
    mov [r12+48],rsi
    mov [r12+56],rdx
    mov [r12+456],r15
    mov qword ptr [r12+8],1
    mov rax,0x31305458434f4a50 /* PJOCXT01 */
    mov [r12],rax
    mov rdi,r15
    call runtime_observation_process_request_new
    test rax,rax
    jz pob_start_resource
    mov [r12+OBPUB_CONTEXT],rax
    mov rdi,[rax]
    test rdi,rdi
    jz pob_start_invalid
    mov rsi,[r12+48]
    mov rdx,[r12+56]
    call runtime_observation_body_start_native
    mov eax,eax /* Declared uint32_t API. */
    test eax,eax
    jz pob_start_done
    cmp eax,0xffff0000
    jae pob_start_settled
pob_start_invalid:
    mov eax,0xffffffff
    jmp pob_start_settled
pob_start_resource:
    mov eax,0xfffffffc
pob_start_settled:
    mov [r12+440],rax
    mov qword ptr [r12+448],0
    mov qword ptr [r12+224],0
    mov qword ptr [r12+232],0
    mov qword ptr [r12+8],2
    xor eax,eax
pob_start_done:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

runtime_observation_request_poll:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    sub rsp,32
    mov r12,rdi
    cmp [r12+456],r15
    jne pob_poll_invalid
    cmp qword ptr [r12+8],2
    je pob_poll_ready
    cmp qword ptr [r12+8],1
    jne pob_poll_invalid
    mov rax,[r12+OBPUB_CONTEXT]
    test rax,rax
    jz pob_poll_invalid
    mov rdi,[rax]
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov rsi,rsp
    call runtime_observation_body_poll_native
    mov eax,eax
    cmp eax,0xffffffdf
    je pob_poll_pending
    cmp [rsp+16],rax
    jne pob_poll_invalid
    cmp eax,32
    je pob_poll_result
    cmp eax,0xffff0000
    jb pob_poll_invalid
    mov rcx,[rsp]
    or rcx,[rsp+8]
    jnz pob_poll_invalid
    mov [r12+440],rax
    mov qword ptr [r12+448],0
    mov qword ptr [r12+224],0
    mov qword ptr [r12+232],0
    jmp pob_poll_settled
pob_poll_result:
    mov rbx,[rsp]
    test rbx,rbx
    jz pob_poll_invalid
    mov rdx,[rsp+8]
    cmp rdx,32
    jb pob_poll_invalid
    mov rax,rbx
    add rax,rdx
    jc pob_poll_invalid
    mov rax,0x31303052574f4a50 /* PJOWR001 */
    cmp [rbx],rax
    jne pob_poll_invalid
    cmp qword ptr [rbx+8],3
    ja pob_poll_invalid
    cmp qword ptr [rbx+16],0
    jne pob_poll_invalid
    mov rax,[rbx+24]
    add rax,32
    jc pob_poll_invalid
    cmp rax,rdx
    jne pob_poll_invalid
    mov [r12+224],rbx
    mov [r12+232],rdx
    mov [r12+448],rdx
    mov qword ptr [r12+440],32
pob_poll_settled:
    mov qword ptr [r12+8],2
pob_poll_ready:
    xor eax,eax
    jmp pob_poll_done
pob_poll_pending:
    mov rax,[rsp]
    or rax,[rsp+8]
    or rax,[rsp+16]
    jnz pob_poll_invalid
    mov eax,1
    jmp pob_poll_done
pob_poll_invalid:
    mov rax,-22
pob_poll_done:
    add rsp,32
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

runtime_observation_request_drop:
    push rbx
    mov rbx,rdi
    cmp [rbx+456],r15
    jne pob_drop_invalid
    cmp qword ptr [rbx+8],1
    je pob_drop_admitted
    cmp qword ptr [rbx+8],2
    jne pob_drop_invalid
pob_drop_admitted:
    mov rax,[rbx+OBPUB_CONTEXT]
    test rax,rax
    jz pob_drop_settled
    mov rdi,[rax]
    call runtime_observation_body_drop_native
    test eax,eax
    jnz pob_drop_invalid
pob_drop_settled:
    mov qword ptr [rbx+8],3
    mov eax,0xfffffff7
    mov [rbx+440],rax
    mov qword ptr [rbx+448],0
    mov qword ptr [rbx+224],0
    mov qword ptr [rbx+232],0
    xor eax,eax
    jmp pob_drop_done
pob_drop_invalid:
    mov rax,-22
pob_drop_done:
    pop rbx
    ret

runtime_observation_request_reset:
    push rbx
    mov rbx,rdi
    cmp qword ptr [rbx+8],1
    je pob_reset_invalid
    mov rdi,[rbx+OBPUB_CONTEXT]
    test rdi,rdi
    jz pob_reset_zero
    call runtime_observation_process_request_free
    test rax,rax
    jnz pob_reset_done
    mov qword ptr [rbx+OBPUB_CONTEXT],0
pob_reset_zero:
    mov rdi,rbx
    xor eax,eax
    mov ecx,512
    cld
    rep stosq
    jmp pob_reset_done
pob_reset_invalid:
    mov rax,-22
pob_reset_done:
    pop rbx
    ret

.global runtime_observation_public_owned
runtime_observation_public_owned:
    xor edx,edx
    jmp pob_public_entry
.global runtime_observation_public_resume
runtime_observation_public_resume:
    cmp rdx,2
    je pob_public_entry
    cmp rdx,3
    je pob_public_entry
    mov eax,0xffffffff
    ret
pob_public_entry:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    sub rsp,32
    mov [rsp],rdi
    mov [rsp+8],rsi
    mov [rsp+16],rdx
    mov rbx,[r15+8]
    add rbx,136*64
    lea rbp,[r15+512+136*64]
    cmp qword ptr [rbp+8],0
    jne pob_public_invalid
    test rdx,rdx
    jnz pob_public_resume
    cmp qword ptr [rbp],0
    jne pob_public_invalid
    mov qword ptr [rbp],1
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
    mov r12,[rbx+8]
    test r12,r12
    jnz pob_public_reset
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae pob_public_resource_without_context
    mov r12,rax
    mov [rbx+8],rax
    mov qword ptr [rbx+16],4096
    bts qword ptr [r15+RG_WORK_HIGH+8],8
    jmp pob_public_start
pob_public_reset:
    cmp qword ptr [rbx+16],4096
    jne pob_public_invalid_active
    mov rdi,r12
    call runtime_observation_request_reset
    test rax,rax
    jnz pob_public_invalid_active
pob_public_start:
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov rdi,r12
    mov rsi,[rsp]
    mov rdx,[rsp+8]
    inc qword ptr [r15+128]
    call runtime_observation_request_start
    test rax,rax
    jnz pob_public_invalid_active
    jmp pob_public_poll
pob_public_resume:
    cmp qword ptr [rbp],1
    jne pob_public_invalid
    mov eax,0xffffffdf
    cmp [rbx+48],rax
    jne pob_public_invalid
    cmp qword ptr [rbx+56],0
    jne pob_public_invalid
    mov r12,[rbx+8]
    test r12,r12
    jz pob_public_invalid
    cmp qword ptr [rbx+16],4096
    jne pob_public_invalid
    cmp [r12+456],r15
    jne pob_public_invalid
    mov rax,[rsp]
    cmp [r12+48],rax
    jne pob_public_invalid
    mov rax,[rsp+8]
    cmp [r12+56],rax
    jne pob_public_invalid
    cmp qword ptr [rsp+16],3
    je pob_public_drop
pob_public_poll:
    mov rdi,r12
    call runtime_observation_request_poll
    cmp rax,1
    je pob_public_wait
    test rax,rax
    jnz pob_public_invalid_active
    cmp qword ptr [r12+8],2
    jne pob_public_invalid_active
    mov rax,[r12+224]
    mov [rbx+32],rax
    mov rax,[r12+232]
    mov [rbx+40],rax
    mov rcx,[r12+448]
    cmp rcx,rax
    ja pob_public_invalid_active
    mov [rbx+56],rcx
    mov rax,[r12+440]
    mov [rbx+48],rax
    jmp pob_public_complete
pob_public_drop:
    mov rdi,r12
    call runtime_observation_request_drop
    test rax,rax
    jnz pob_public_invalid_active
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov eax,0xfffffff7
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp pob_public_complete
pob_public_wait:
    mov eax,0xffffffdf
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp pob_public_done
pob_public_resource_without_context:
    mov eax,0xfffffffc
    jmp pob_public_error
pob_public_invalid_active:
    mov eax,0xffffffff
pob_public_error:
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
pob_public_complete:
    mov qword ptr [rbp],0
    jmp pob_public_done
pob_public_invalid:
    mov eax,0xffffffff
pob_public_done:
    add rsp,32
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

runtime_observation_public_destroy:
    push rbx
    mov rbx,[r15+8]
    add rbx,136*64
    mov rdi,[rbx+8]
    test rdi,rdi
    jz pob_public_destroyed
    call runtime_observation_request_reset
    test rax,rax
    jnz pob_public_destroy_done
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
pob_public_destroyed:
    xor eax,eax
pob_public_destroy_done:
    pop rbx
    ret

/* The actual body owns its guarded maps; the factory frees its exclusive children. */
