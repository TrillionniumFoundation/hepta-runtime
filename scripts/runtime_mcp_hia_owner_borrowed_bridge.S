/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Fixed slot102. Complete service policy is HIA; this boundary owns only
 * physical mappings and the exact request future's borrowed buffers. */
.intel_syntax noprefix
.section .text
.global runtime_hia_public_owned
runtime_hia_public_owned:
    xor edx,edx
    jmp rhp_entry
.global runtime_hia_public_resume
runtime_hia_public_resume:
    cmp rdx,2
    je rhp_entry
    cmp rdx,3
    je rhp_entry
    mov eax,0xffffffff
    ret
rhp_entry:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    sub rsp,128
    mov [rsp],rdi
    mov [rsp+8],rsi
    mov [rsp+16],rdx
    mov rbx,[r15+8]
    add rbx,102*64
    lea rbp,[r15+512+102*64]
    cmp qword ptr [rbp+8],0
    jne rhp_invalid
    test rdx,rdx
    jnz rhp_resume
    cmp qword ptr [rbp],0
    jne rhp_invalid
    mov qword ptr [rbp],1
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
    mov r14,[r15+RG_HIA_HUB]
    test r14,r14
    jz rhp_invalid_active
    mov r13,[r14]
    test r13,r13
    jnz rhp_hub
    mov rax,[r15+24]
    test rax,rax
    jz rhp_invalid_active
    mov rax,[rax+CG_HIA_ADMIN]
    test rax,rax
    jz rhp_invalid_active
    lea rcx,[rax+32768]
    mov rdx,0x3130524d44415248 /* HRADMR01 */
    cmp [rcx],rdx
    jne rhp_invalid_active
    mov rdx,[rcx+24]
    add rdx,rax
    mov [rsp+88],rdx
    mov rdx,[rcx+32]
    mov [rsp+96],rdx
    mov rdx,[rcx+40]
    add rdx,rax
    mov [rsp+104],rdx
    mov rdx,[rcx+48]
    mov [rsp+112],rdx
    mov qword ptr [rsp+120],0
    mov rax,0x3130464342554848 /* HHUBCF01 */
    mov [rsp+32],rax
    lea rax,[rip+runtime_hia_owner_images]
    mov rdx,[rax]
    mov [rsp+40],rdx
    mov qword ptr [rsp+48],HIA_SERVICE_BYTES
    mov rdx,[rax+8]
    mov [rsp+56],rdx
    mov rdx,[rax+16]
    mov [rsp+64],rdx
    mov rdx,[rax+24]
    mov [rsp+72],rdx
    mov rdx,[r15+480]
    test rdx,rdx
    jz rhp_invalid_active
    mov [rsp+80],rdx
    lea rdi,[rsp+32]
    mov esi,96
    call runtime_hia_hub_create
    cmp rax,-4095
    jae rhp_resource_active
    test rax,rax
    jz rhp_invalid_active
    mov r13,rax
    mov [r14],rax
rhp_hub:
    mov r12,[rbx+8]
    test r12,r12
    jnz rhp_reset
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae rhp_resource_active
    mov r12,rax
    mov [rbx+8],rax
    mov qword ptr [rbx+16],4096
    bts qword ptr [r15+RG_WORK_HIGH],38
    jmp rhp_start
rhp_reset:
    cmp qword ptr [rbx+16],4096
    jne rhp_invalid_active
    cmp qword ptr [r12+8],1
    je rhp_invalid_active
    mov rdi,r12
    call runtime_hia_request_reset
    test rax,rax
    jnz rhp_invalid_active
rhp_start:
    /* Token-to-descriptor translation uses only the same installed config
     * control and its original private registry. Caller bytes remain intact. */
    cmp qword ptr [rsp+8],144
    jb rhp_invalid_active
    mov rsi,[rsp]
    mov rax,0x31305148594c5248 /* HRLYHQ01 */
    cmp [rsi],rax
    jne rhp_invalid_active
    cmp qword ptr [rsi+8],3
    je rhp_borrowed_snapshot
    cmp qword ptr [rsi+8],2
    jne rhp_invalid_active
    mov rdi,[r15+24]
    mov rdx,[rsi+48]
    mov rsi,[rsi+40]
    call runtime_configuration_borrow_pair
    test rax,rax
    jnz rhp_invalid_active
    jmp rhp_borrowed_pair_ready
rhp_borrowed_snapshot:
    mov rdi,[r15+24]
    mov rdx,[rsi+48]
    mov rsi,[rsi+40]
    call runtime_configuration_borrow_snapshot
    test rax,rax
    jnz rhp_invalid_active
    mov rsi,[rsp]
    cmp r9,[rsi+24]
    jne rhp_invalid_active
    cmp r10,[rsi+64]
    jne rhp_invalid_active
    mov [rsp+32],rdx
    mov [rsp+40],rcx
    mov [rsp+48],r8
    mov [rsp+56],r9
    mov [rsp+64],r10
rhp_borrowed_pair_ready:
    mov rax,0x3158544342554848 /* HHUBCTX1 */
    cmp [r13],rax
    jne rhp_invalid_active
    /* Reject lexical reentry before changing any trusted hub metadata. */
    cmp qword ptr [r13+48],0
    jne rhp_invalid_active
    mov r10,[r13+8]
    test r10,r10
    jz rhp_invalid_active
    mov rdi,[rsp]
    cmp qword ptr [rdi+8],3
    jne rhp_borrowed_metadata
    mov rax,[r15+24]
    mov [r13+64],rax
    mov rax,[rdi+40]
    mov [r13+72],rax
    mov rax,[rdi+48]
    mov [r13+80],rax
    mov rax,[rsp+48]
    mov [r13+88],rax
    mov rax,[rsp+56]
    mov [r13+96],rax
    mov [r10+32984],rax
    mov rax,[rsp+64]
    mov [r13+104],rax
    mov [r10+32992],rax
    mov rdx,[rsp+32]
    mov [r13+112],rdx
    mov rcx,[rsp+40]
    mov [r13+120],rcx
    mov rax,0x3130534246435248 /* HRCFBS01 */
    mov [r10+32976],rax
rhp_borrowed_metadata:
    mov [r10+32960],rdx
    mov [r10+32968],rcx
    mov rax,[rdi+40]
    mov [r10+32944],rax
    mov rax,[rdi+48]
    mov [r10+32952],rax
    mov rax,0x3130524246435248 /* HRCFBR01 */
    mov [r10+32936],rax
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov [r12+456],r15
    mov rdi,r12
    mov rsi,r13
    mov rdx,[rsp]
    mov rcx,[rsp+8]
    inc qword ptr [r15+128]
    call runtime_hia_request_start
    test rax,rax
    jnz rhp_mechanical_error
    jmp rhp_observe
rhp_resume:
    cmp qword ptr [rbp],1
    jne rhp_invalid
    mov eax,0xffffffdf
    cmp [rbx+48],rax
    jne rhp_invalid
    cmp qword ptr [rbx+56],0
    jne rhp_invalid
    mov r12,[rbx+8]
    test r12,r12
    jz rhp_invalid
    cmp qword ptr [rbx+16],4096
    jne rhp_invalid
    cmp [r12+456],r15
    jne rhp_invalid
    mov rax,[rsp]
    cmp [r12+48],rax
    jne rhp_invalid
    mov rax,[rsp+8]
    cmp [r12+56],rax
    jne rhp_invalid
    cmp qword ptr [rsp+16],3
    je rhp_drop
    mov rdi,r12
    call runtime_hia_request_poll
    cmp rax,1
    je rhp_wait
    test rax,rax
    jnz rhp_mechanical_error
    jmp rhp_observe
rhp_drop:
    mov rdi,r12
    call runtime_hia_request_drop
    cmp rax,1
    je rhp_wait
    test rax,rax
    jnz rhp_mechanical_error
rhp_observe:
    cmp qword ptr [r12+8],1
    je rhp_wait
    cmp qword ptr [r12+8],2
    jne rhp_invalid_active
    mov rax,[r12+464]
    mov rcx,[r12+448]
    cmp eax,0xffff0000
    jae rhp_policy_error
    cmp rax,64
    jne rhp_invalid_active
    cmp rcx,64
    jb rhp_invalid_active
    cmp rcx,[r12+232]
    ja rhp_invalid_active
    mov rdx,[r12+224]
    test rdx,rdx
    jz rhp_invalid_active
    mov rax,0x3130535243545248 /* HRTCRS01 */
    cmp [rdx],rax
    jne rhp_invalid_active
    cmp qword ptr [rdx+8],1
    ja rhp_invalid_active
    cmp qword ptr [rdx+16],1
    ja rhp_invalid_active
    mov rax,[rdx+24]
    dec rax
    cmp rax,1
    ja rhp_invalid_active
    cmp qword ptr [rdx+32],64
    jne rhp_invalid_active
    mov rax,[rdx+40]
    add rax,64
    jc rhp_invalid_active
    cmp rax,rcx
    jne rhp_invalid_active
    mov rax,[rdx+48]
    or rax,[rdx+56]
    jnz rhp_invalid_active
    mov [rbx+32],rdx
    mov rax,[r12+232]
    mov [rbx+40],rax
    mov [rbx+56],rcx
    mov eax,64
    mov [rbx+48],rax
    jmp rhp_complete
rhp_policy_error:
    test rcx,rcx
    jnz rhp_invalid_active
    cmp eax,0xfffffff7
    jne rhp_policy_code
    cmp qword ptr [rsp+16],3
    jne rhp_invalid_active
rhp_policy_code:
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp rhp_complete
rhp_mechanical_error:
    /* An admitted future is still owned after a transient boundary failure.
     * It can be polled or dropped; no terminal receipt is invented here. */
    cmp qword ptr [r12+8],1
    je rhp_wait
    jmp rhp_resource_active
rhp_wait:
    mov eax,0xffffffdf
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp rhp_done
rhp_resource_active:
    mov eax,0xfffffffc
    jmp rhp_error
rhp_invalid_active:
    mov eax,0xffffffff
rhp_error:
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
rhp_complete:
    mov qword ptr [rbp],0
    jmp rhp_done
rhp_invalid:
    mov eax,0xffffffff
rhp_done:
    add rsp,128
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.global runtime_hia_public_close
runtime_hia_public_close:
    mov rdi,[rdi]
    test rdi,rdi
    jz rhp_closed
    jmp runtime_hia_hub_shutdown
rhp_closed:
    xor eax,eax
    ret

.global runtime_hia_public_release
runtime_hia_public_release:
    push rbx
    mov rbx,rdi
    mov rdi,[rbx]
    test rdi,rdi
    jz rhp_released
    call runtime_hia_hub_destroy
    test rax,rax
    jnz rhp_release_done
    mov qword ptr [rbx],0
rhp_released:
    xor eax,eax
rhp_release_done:
    pop rbx
    ret

.global runtime_hia_public_destroy
runtime_hia_public_destroy:
    push rbx
    mov rbx,[r15+8]
    add rbx,102*64
    mov rdi,[rbx+8]
    test rdi,rdi
    jz rhp_destroyed
    cmp qword ptr [rdi+8],1
    je rhp_destroy_invalid
    call runtime_hia_request_reset
    test rax,rax
    jnz rhp_destroy_return
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
rhp_destroyed:
    xor eax,eax
    jmp rhp_destroy_return
rhp_destroy_invalid:
    mov rax,-22
rhp_destroy_return:
    pop rbx
    ret

.balign 8
runtime_hia_owner_images:
    .zero 32 /* sealed service ELF, HIA policy, HIA JSON, HIA SHA */
