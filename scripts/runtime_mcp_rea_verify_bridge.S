/* Copyright 2026 TrillionniumFoundation. SPDX-License-Identifier: Apache-2.0
 * One request-owned native REA future. The immutable private table contains
 * actual compiled/lowered/emitted images. Only HIA decides application results.
 * The body owns its real thread and descriptors; only kernel join permits drop.
 */
.intel_syntax noprefix
.section .text
.equ RVP_MAGIC,0x3130434257565248 /* HRVWBC01 */
.global runtime_rea_verify_owned
.global rea_verify_dispatch
runtime_rea_verify_owned:
rea_verify_dispatch:
    xor edx,edx
    jmp rvp_entry
.global runtime_rea_verify_resume
runtime_rea_verify_resume:
    cmp rdx,2
    je rvp_entry
    cmp rdx,3
    je rvp_entry
    mov eax,0xffffffff
    ret
rvp_entry:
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
    add rbx,108*64
    lea rbp,[r15+512+108*64]
    cmp qword ptr [rbp+8],0
    jne rvp_invalid
    test rdx,rdx
    jnz rvp_resume
    cmp qword ptr [rbp],0
    jne rvp_invalid
    mov qword ptr [rbp],1
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
    mov r12,[rbx+8]
    test r12,r12
    jnz rvp_reset
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae rvp_resource_active
    mov r12,rax
    mov [rbx+8],rax
    mov qword ptr [rbx+16],4096
    bts qword ptr [r15+RG_WORK_HIGH],44
    jmp rvp_initialize
rvp_reset:
    cmp qword ptr [rbx+16],4096
    jne rvp_invalid_active
    mov rdi,r12
    call runtime_rea_verify_request_reset
    test rax,rax
    jnz rvp_invalid_active
rvp_initialize:
    mov rax,RVP_MAGIC
    mov [r12],rax
    mov [r12+456],r15
    mov rax,[rsp]
    mov [r12+48],rax
    mov rax,[rsp+8]
    mov [r12+56],rax
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    lea r13,[rip+runtime_rea_verify_images]
    mov rax,[r13]
    test rax,rax
    jz rvp_invalid_active
    cmp [rbx],rax
    jne rvp_invalid_active
    mov [r12+464],rax
    mov rax,0x3130305442565248 /* HRVBT001 */
    mov [r12+512],rax
    mov qword ptr [r12+520],1
    mov rax,[r13+8] /* actual file HIA */
    mov [r12+528],rax
    mov rax,[r13+16] /* actual HIA-emitted descriptor capability */
    lea rdx,[rax+RVFD_CREATE]
    mov [r12+536],rdx
    lea rdx,[rax+RVFD_STEP]
    mov [r12+544],rdx
    lea rdx,[rax+RVFD_DESTROY]
    mov [r12+552],rdx
    mov rax,[r13+24]
    mov [r12+560],rax
    mov rax,[r13+32]
    mov [r12+568],rax
    mov rax,[r13+40]
    mov [r12+576],rax
    mov rax,[r13+48]
    lea rdx,[rax+RVFLOW_CREATE]
    mov [r12+584],rdx
    lea rdx,[rax+RVFLOW_STEP]
    mov [r12+592],rdx
    lea rdx,[rax+RVFLOW_RESULT]
    mov [r12+600],rdx
    lea rdx,[rax+RVFLOW_READ_TEXT]
    mov [r12+608],rdx
    lea rdx,[rax+RVFLOW_DESTROY]
    mov [r12+616],rdx
    mov rax,[r13+56]
    mov [r12+624],rax
    mov qword ptr [r12+632],0
    mov rax,[r13+64]
    mov [r12+640],rax
    mov rax,[r13+72]
    mov [r12+648],rax
    mov rax,[r13+80]
    mov [r12+656],rax
    mov rax,[r13+88]
    mov [r12+664],rax
    mov rax,[r13+96]
    mov [r12+672],rax
    mov rax,[r13+32]
    mov [r12+680],rax
    mov rdi,[rsp]
    mov rsi,[rsp+8]
    lea rdx,[r12+512]
    mov rax,[r12+464]
    add rax,RVB_CREATE
    inc qword ptr [r15+128]
    call rax
    cmp rax,-4095
    jae rvp_resource_active
    test rax,rax
    jz rvp_invalid_active
    mov [r12+16],rax
    mov qword ptr [r12+8],1
    mov rsi,[r15+RG_REA_WAKE]
    test rsi,rsi
    jz rvp_resource_release
    dec rsi
    cmp rsi,0x7fffffff
    ja rvp_resource_release
    mov rdi,rax
    mov rax,[r12+464]
    add rax,RVB_START
    call rax
    test rax,rax
    jnz rvp_resource_release
    /* Always detach the first CALL, including a child that completed early. */
    jmp rvp_wait
rvp_resume:
    cmp qword ptr [rbp],1
    jne rvp_invalid
    mov eax,0xffffffdf
    cmp [rbx+48],rax
    jne rvp_invalid
    cmp qword ptr [rbx+56],0
    jne rvp_invalid
    mov r12,[rbx+8]
    test r12,r12
    jz rvp_invalid
    cmp qword ptr [rbx+16],4096
    jne rvp_invalid
    mov rax,RVP_MAGIC
    cmp [r12],rax
    jne rvp_invalid
    cmp qword ptr [r12+8],1
    jne rvp_invalid
    cmp [r12+456],r15
    jne rvp_invalid
    mov rax,[rsp]
    cmp [r12+48],rax
    jne rvp_invalid
    mov rax,[rsp+8]
    cmp [r12+56],rax
    jne rvp_invalid
    cmp qword ptr [r12+16],0
    je rvp_invalid
    cmp qword ptr [rsp+16],3
    jne rvp_poll
    mov rdi,[r12+16]
    mov rax,[r12+464]
    add rax,RVB_CANCEL
    call rax
    test rax,rax
    jnz rvp_invalid_active
rvp_poll:
    mov rdi,r12
    call runtime_rea_verify_request_poll
    test rax,rax
    jz rvp_wait
    cmp rax,2
    ja rvp_invalid_active
    cmp qword ptr [rsp+16],3
    je rvp_drop
    cmp rax,1
    jne rvp_invalid_active
    mov rdi,[r12+16]
    lea rsi,[r12+768]
    mov edx,64
    mov rax,[r12+464]
    add rax,RVB_STATE
    call rax
    cmp rax,64
    jne rvp_invalid_active
    mov rax,[r12+776]
    dec rax
    cmp rax,1
    ja rvp_resource_release
    cmp qword ptr [r12+824],0 /* real kernel TID has cleared */
    jne rvp_invalid_active
    mov r14,[r12+808]
    add r14,32
    jc rvp_resource_release
    mov rdi,r14
    add rdi,4095
    jc rvp_resource_release
    and rdi,-4096
    test rdi,rdi
    jz rvp_resource_release
    js rvp_resource_release
    mov [rsp+24],rdi
    call view_allocate
    cmp rax,-4095
    jae rvp_resource_release
    mov [r12+224],rax
    mov rdx,[rsp+24]
    mov [r12+232],rdx
    mov rdi,[r12+16]
    mov rsi,rax
    mov rdx,r14
    mov rax,[r12+464]
    add rax,RVB_RESULT
    call rax
    cmp rax,r14
    jne rvp_invalid_active
    mov r13,[r12+224]
    mov rax,0x3130305242565248 /* HRVBR001 */
    cmp [r13],rax
    jne rvp_invalid_active
    cmp qword ptr [r13+8],1
    ja rvp_invalid_active
    cmp qword ptr [r13+16],0
    jne rvp_invalid_active
    mov rax,r14
    sub rax,32
    cmp [r13+24],rax
    jne rvp_invalid_active
    mov rdi,[r12+16]
    mov rax,[r12+464]
    add rax,RVB_DESTROY
    call rax
    test rax,rax
    jnz rvp_invalid_active
    mov qword ptr [r12+16],0
    mov [r12+448],r14
    mov qword ptr [r12+8],2
    mov [rbx+32],r13
    mov rax,[r12+232]
    mov [rbx+40],rax
    mov [rbx+56],r14
    mov eax,32
    mov [rbx+48],rax
    jmp rvp_complete
rvp_drop:
    mov rdi,[r12+16]
    mov rax,[r12+464]
    add rax,RVB_DESTROY
    call rax
    test rax,rax
    jnz rvp_invalid_active
    mov qword ptr [r12+16],0
    mov qword ptr [r12+8],3
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov eax,0xfffffff7
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp rvp_complete
rvp_wait:
    mov eax,0xffffffdf
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp rvp_done
rvp_resource_release:
    mov rdi,[r12+16]
    test rdi,rdi
    jz rvp_resource_active
    mov rax,[r12+464]
    add rax,RVB_DESTROY
    call rax
    test rax,rax
    jnz rvp_invalid_active
    mov qword ptr [r12+16],0
rvp_resource_active:
    test r12,r12
    jz rvp_resource_code
    mov qword ptr [r12+8],4
rvp_resource_code:
    mov eax,0xfffffffc
    jmp rvp_error
rvp_invalid_active:
    mov eax,0xffffffff
rvp_error:
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
rvp_complete:
    mov qword ptr [rbp],0
    jmp rvp_done
rvp_invalid:
    mov eax,0xffffffff
rvp_done:
    add rsp,48
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

/* Return 0 running, 1 joined, 2 joined after actual cancellation. */
runtime_rea_verify_request_poll:
    mov rax,RVP_MAGIC
    cmp [rdi],rax
    jne rvp_poll_invalid
    cmp qword ptr [rdi+8],1
    jne rvp_poll_invalid
    mov rax,[rdi+464]
    test rax,rax
    jz rvp_poll_invalid
    mov rdi,[rdi+16]
    test rdi,rdi
    jz rvp_poll_invalid
    add rax,RVB_POLL
    jmp rax
rvp_poll_invalid:
    mov rax,-22
    ret

/* A terminal wrapper retains only a guarded, immutable public-result borrow. */
runtime_rea_verify_request_reset:
    push rbx
    mov rbx,rdi
    mov rax,[rbx]
    test rax,rax
    jz rvp_reset_zero
    mov rdx,RVP_MAGIC
    cmp rax,rdx
    jne rvp_reset_invalid
    cmp qword ptr [rbx+16],0
    jne rvp_reset_invalid
    cmp qword ptr [rbx+8],1
    je rvp_reset_invalid
    mov rdi,[rbx+224]
    test rdi,rdi
    jz rvp_reset_zero
    mov rsi,[rbx+232]
    add rsi,4096
    jc rvp_reset_invalid
    mov eax,11
    syscall
    test rax,rax
    jnz rvp_reset_done
rvp_reset_zero:
    mov rdi,rbx
    mov ecx,512
    xor eax,eax
    cld
    rep stosq
    jmp rvp_reset_done
rvp_reset_invalid:
    mov rax,-22
rvp_reset_done:
    pop rbx
    ret

runtime_rea_verify_public_destroy:
    push rbx
    mov rbx,[r15+8]
    add rbx,108*64
    mov rdi,[rbx+8]
    test rdi,rdi
    jz rvp_destroyed
    call runtime_rea_verify_request_reset
    test rax,rax
    jnz rvp_destroy_return
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
rvp_destroyed:
    xor eax,eax
rvp_destroy_return:
    pop rbx
    ret

.balign 8
runtime_rea_verify_images:
    .zero 104 /* body,file,fd,UniqueJson,numeric,finish,flowcap,error,flow,record,canonical,SHA,JS */
