/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Fixed slot101: one owned certificate future. HIA owns types, certificate arithmetic,
 * business errors, permits and result; this bridge owns physical mappings. */
.intel_syntax noprefix
.section .text
.global runtime_certificate_public_owned
runtime_certificate_public_owned:
    xor edx,edx
    jmp crp_entry
.global runtime_certificate_public_resume
runtime_certificate_public_resume:
    cmp rdx,2
    je crp_entry
    cmp rdx,3
    je crp_entry
    mov eax,0xffffffff
    ret
crp_entry:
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
    add rbx,101*64
    lea rbp,[r15+512+101*64]
    cmp qword ptr [rbp+8],0
    jne crp_invalid
    test rdx,rdx
    jnz crp_resume
    cmp qword ptr [rbp],0
    jne crp_invalid
    mov qword ptr [rbp],1
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
    mov r14,[r15+RG_CERT_HUB]
    test r14,r14
    jz crp_invalid_active
    cmp qword ptr [r14],0
    je crp_invalid_active
    mov r13,r14
crp_hub:
    mov r12,[rbx+8]
    test r12,r12
    jnz crp_reset
    mov edi,32768
    call view_allocate
    cmp rax,-4095
    jae crp_resource_active
    mov r12,rax
    mov [rbx+8],rax
    mov qword ptr [rbx+16],32768
    bts qword ptr [r15+RG_WORK_HIGH],37
    jmp crp_start
crp_reset:
    cmp qword ptr [rbx+16],32768
    jne crp_invalid_active
    cmp qword ptr [r12+8],1
    je crp_invalid_active
    mov rdi,r12
    call runtime_certificate_request_reset
    test rax,rax
    jnz crp_invalid_active
crp_start:
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov rdi,r12
    mov rsi,r13
    mov rdx,[rsp]
    mov rcx,[rsp+8]
    mov r8,r15
    inc qword ptr [r15+128]
    call runtime_certificate_request_start
    test rax,rax
    jnz crp_resource_active
    jmp crp_poll
crp_resume:
    cmp qword ptr [rbp],1
    jne crp_invalid
    mov eax,0xffffffdf
    cmp [rbx+48],rax
    jne crp_invalid
    cmp qword ptr [rbx+56],0
    jne crp_invalid
    mov r12,[rbx+8]
    test r12,r12
    jz crp_invalid
    cmp qword ptr [rbx+16],32768
    jne crp_invalid
    cmp [r12+24],r15
    jne crp_invalid
    mov rax,[rsp]
    cmp [r12+32],rax
    jne crp_invalid
    mov rax,[rsp+8]
    cmp [r12+40],rax
    jne crp_invalid
    mov rax,[r15+RG_CERT_HUB]
    cmp [r12+16],rax
    jne crp_invalid
    cmp qword ptr [rsp+16],3
    je crp_drop
crp_poll:
    mov rdi,r12
    call runtime_certificate_request_poll
    cmp rax,1
    je crp_wait
    test rax,rax
    jnz crp_resource_active
    cmp qword ptr [r12+8],2
    jne crp_invalid_active
    mov rax,[r12+64]
    test rax,rax
    jz crp_invalid_active
    mov [rbx+32],rax
    mov rax,[r12+72]
    mov [rbx+40],rax
    mov rcx,[r12+88]
    cmp rcx,64
    jb crp_invalid_active
    cmp rcx,rax
    ja crp_invalid_active
    mov [rbx+56],rcx
    mov eax,64
    mov [rbx+48],rax
    jmp crp_complete
crp_drop:
    mov rdi,r12
    call runtime_certificate_request_drop
    test rax,rax
    jnz crp_invalid_active
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov eax,0xfffffff7 /* Original private handler-future destruction. */
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp crp_complete
crp_wait:
    mov eax,0xffffffdf
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp crp_done
crp_resource_active:
    mov eax,0xfffffffc
    jmp crp_error
crp_invalid_active:
    mov eax,0xffffffff
crp_error:
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
crp_complete:
    mov qword ptr [rbp],0
    jmp crp_done
crp_invalid:
    mov eax,0xffffffff
crp_done:
    add rsp,32
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

/* Engine destruction settles every local mapping before the control arena. */
runtime_certificate_public_destroy:
    push rbx
    mov rbx,[r15+8]
    add rbx,101*64
    mov rdi,[rbx+8]
    test rdi,rdi
    jz crp_destroyed
    cmp qword ptr [rdi+8],1
    je crp_destroy_invalid
    call runtime_certificate_request_reset
    test rax,rax
    jnz crp_destroy_return
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
crp_destroyed:
    xor eax,eax
    jmp crp_destroy_return
crp_destroy_invalid:
    mov rax,-22
crp_destroy_return:
    pop rbx
    ret


/* Fixed compiled exports of the HIA-packed two-image port. */
.macro CERT_JUMP name
.global runtime_certificate_\name
runtime_certificate_\name:
runtime_certificate_\name\()_flat:
    mov rax,[rip+runtime_certificate_port_image]
    add rax,CPX_\name
    jmp rax
.endm
CERT_JUMP hub_create
CERT_JUMP hub_service
CERT_JUMP hub_wake_fd
CERT_JUMP hub_close
CERT_JUMP hub_destroy
CERT_JUMP request_start
CERT_JUMP request_poll
CERT_JUMP request_drop
CERT_JUMP request_reset

.global runtime_certificate_hub_bind
runtime_certificate_hub_bind:
    push rbx
    push r12
    push r13
    mov r12,rdi
    mov r13,rsi
    test r13,r13
    jz crp_bind_bad
    cmp qword ptr [r13+RG_CERT_HUB],0
    jne crp_bind_bad
    mov rax,[rip+runtime_certificate_port_image]
    add rax,CPX_hub_bind
    call rax
    test rax,rax
    jnz crp_bind_return
    mov [r13+RG_CERT_HUB],r12
    jmp crp_bind_return
crp_bind_bad:
    mov rax,-22
crp_bind_return:
    pop r13
    pop r12
    pop rbx
    ret

.global runtime_certificate_hub_unbind
runtime_certificate_hub_unbind:
    push rbx
    push r12
    push r13
    mov r12,rdi
    mov r13,rsi
    test r13,r13
    jz crp_unbind_bad
    cmp [r13+RG_CERT_HUB],r12
    jne crp_unbind_bad
    cmp qword ptr [r13+512+101*64],0
    jne crp_unbind_bad
    cmp qword ptr [r13+520+101*64],0
    jne crp_unbind_bad
    mov rax,[rip+runtime_certificate_port_image]
    add rax,CPX_hub_unbind
    call rax
    test rax,rax
    jnz crp_unbind_return
    mov qword ptr [r13+RG_CERT_HUB],0
    jmp crp_unbind_return
crp_unbind_bad:
    mov rax,-22
crp_unbind_return:
    pop r13
    pop r12
    pop rbx
    ret

/* Fixed exported names also bind the original public packer's local aliases. */
.global runtime_certificate_hub_create
.global runtime_certificate_hub_service
.global runtime_certificate_hub_wake_fd
.global runtime_certificate_hub_close
.global runtime_certificate_hub_destroy
.global runtime_certificate_request_start
.global runtime_certificate_request_poll
.global runtime_certificate_request_drop
.global runtime_certificate_request_reset
.balign 8
runtime_certificate_port_image:
    .zero 8 /* Complete bound HIA-packed certificate port ELF. */
