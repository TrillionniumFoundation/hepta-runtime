/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0.
 * Slot 110 is a persistent owned Process future. Tokens are resolved only by
 * the complete installed configuration pair authority. The whole native hub
 * independently proves inherited directory and lock inode custody (OWN03).
 * No compiler, Python, Rust, shell, business JSON or command parsing here. */
.intel_syntax noprefix
.section .text
.global runtime_process_public_owned
runtime_process_public_owned:
    xor edx,edx
    jmp p110_entry
.global runtime_process_public_resume
runtime_process_public_resume:
    cmp rdx,2
    je p110_entry
    cmp rdx,3
    je p110_entry
    mov eax,0xffffffff
    ret
p110_entry:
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
    add rbx,110*64
    lea rbp,[r15+512+110*64]
    cmp qword ptr [rbp+8],0
    jne p110_invalid
    test rdx,rdx
    jnz p110_resume
    cmp qword ptr [rbp],0
    jne p110_invalid
    cmp rsi,80
    jb p110_invalid
    mov rax,0x3130305157525048 /* HPRWQ001: complete predecessor */
    cmp [rdi],rax
    je p110_recovery_request_admitted
    mov rax,0x3230305157525048 /* HPRWQ002: complete explicit recovery */
    cmp [rdi],rax
    je p110_recovery_request_admitted
    mov rax,0x3330305157525048 /* HPRWQ003: complete local record */
    cmp [rdi],rax
    je p110_recovery_request_admitted
    mov rax,0x3430305157525048 /* HPRWQ004: captured-record observation */
    cmp [rdi],rax
    jne p110_invalid
p110_recovery_request_admitted:
    cmp qword ptr [rdi+8],1
    jne p110_invalid
    mov r13,[r15+RG_PROCESS_HUB]
    test r13,r13
    jz p110_invalid
    mov rax,[r15+24]
    cmp [r13+72],rax
    jne p110_invalid
    mov rsi,[rdi+48]
    mov rdx,[rdi+56]
    mov rdi,rax
    call runtime_configuration_borrow_pair
    test rax,rax
    jnz p110_invalid
    mov [rsp+24],rdx /* actual parent owner FD, including descriptor 2 */
    mov [rsp+32],rcx /* actual parent legacy FD */
    mov qword ptr [rbp],1
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
    mov r12,[rbx+8]
    test r12,r12
    jnz p110_reset
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae p110_resource_active
    mov r12,rax
    mov [rbx+8],rax
    mov qword ptr [rbx+16],4096
    bts qword ptr [r15+RG_WORK_HIGH],46
    jmp p110_start
p110_reset:
    cmp qword ptr [rbx+16],4096
    jne p110_invalid_active
    cmp qword ptr [r12],0
    je p110_start
    cmp qword ptr [r12+8],1
    je p110_invalid_active
    mov rdi,r12
    call runtime_process_public_request_reset
    test rax,rax
    jnz p110_invalid_active
p110_start:
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov [r12+456],r15
    mov rdi,r12
    mov rsi,r13
    mov rdx,[rsp]
    mov rcx,[rsp+8]
    mov r8,[rsp+24]
    mov r9,[rsp+32]
    inc qword ptr [r15+128]
    call runtime_process_public_request_start
    test rax,rax
    jnz p110_resource_active
    mov rax,[r15+24]
    mov [r12+480],rax
    mov [r12+488],r13
    jmp p110_poll
p110_resume:
    cmp qword ptr [rbp],1
    jne p110_invalid
    mov eax,0xffffffdf
    cmp [rbx+48],rax
    jne p110_invalid
    cmp qword ptr [rbx+56],0
    jne p110_invalid
    mov r12,[rbx+8]
    test r12,r12
    jz p110_invalid
    cmp qword ptr [rbx+16],4096
    jne p110_invalid
    cmp qword ptr [r12+8],1
    jne p110_invalid
    cmp [r12+456],r15
    jne p110_invalid
    mov rax,[rsp]
    cmp [r12+48],rax
    jne p110_invalid
    mov rax,[rsp+8]
    cmp [r12+56],rax
    jne p110_invalid
    mov rax,[r15+24]
    cmp [r12+480],rax
    jne p110_invalid
    mov r13,[r15+RG_PROCESS_HUB]
    test r13,r13
    jz p110_invalid
    cmp [r12+488],r13
    jne p110_invalid
    cmp [r12+496],r13
    jne p110_invalid
    mov rax,[r13+24]
    cmp [r12+16],rax
    jne p110_invalid
    cmp qword ptr [rsp+16],3
    je p110_drop
p110_poll:
    mov rdi,r12
    call runtime_process_public_request_poll
    cmp rax,1
    je p110_wait
    test rax,rax
    jnz p110_invalid_active
    jmp p110_terminal
p110_drop:
    mov rdi,r12
    call runtime_process_public_request_drop
    cmp rax,1
    je p110_wait
    test rax,rax
    jnz p110_invalid_active
p110_terminal:
    cmp qword ptr [r12+8],2
    jne p110_invalid_active
    mov rax,[r12+464]
    cmp rax,32
    je p110_response
    mov ecx,0xfffffff7
    cmp rax,rcx
    je p110_empty
    mov ecx,0xfffffffc
    cmp rax,rcx
    jne p110_invalid_active
p110_empty:
    cmp qword ptr [r12+448],0
    jne p110_invalid_active
    cmp qword ptr [r12+432],0
    jne p110_quarantine_terminal
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov qword ptr [rbx+56],0
    mov [rbx+48],rax
    jmp p110_complete
p110_quarantine_terminal:
    /* The caller has a complete failure, but the actual cleanup owner may
     * retain a quarantined node. Engine destruction/reset still refuses. */
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov qword ptr [rbx+56],0
    mov [rbx+48],rax
    jmp p110_complete
p110_response:
    mov r14,[r12+224]
    test r14,r14
    jz p110_invalid_active
    mov rcx,[r12+448]
    cmp rcx,32
    jb p110_invalid_active
    cmp rcx,[r12+232]
    ja p110_invalid_active
    mov rax,0x3130305242525048 /* HPRBR001 */
    cmp [r14],rax
    jne p110_invalid_active
    cmp qword ptr [r14+8],1
    jbe p110_record_kind_admitted
    cmp qword ptr [r14+8],2
    jne p110_invalid_active
    cmp qword ptr [r12+56],80
    jb p110_invalid_active
    mov rax,[r12+48]
    test rax,rax
    jz p110_invalid_active
    mov rdx,0x3330305157525048 /* original immutable HPRWQ003 */
    cmp [rax],rdx
    jne p110_invalid_active
p110_record_kind_admitted:
    cmp qword ptr [r14+24],0
    jne p110_invalid_active
    mov rax,[r14+16]
    add rax,32
    jc p110_invalid_active
    cmp rax,rcx
    jne p110_invalid_active
    cmp qword ptr [r12+432],0
    jne p110_invalid_active
    mov [rbx+32],r14
    mov rax,[r12+232]
    mov [rbx+40],rax
    mov [rbx+56],rcx
    mov eax,32
    mov [rbx+48],rax
    jmp p110_complete
p110_wait:
    cmp qword ptr [r12+8],1
    jne p110_invalid_active
    mov eax,0xffffffdf
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp p110_done
p110_resource_active:
    mov eax,0xfffffffc
    jmp p110_fail
p110_invalid_active:
    mov eax,0xffffffff
p110_fail:
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
p110_complete:
    mov qword ptr [rbp],0
    jmp p110_done
p110_invalid:
    mov eax,0xffffffff
p110_done:
    add rsp,48
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.global runtime_process_public_destroy
runtime_process_public_destroy:
    push rbx
    mov rbx,[r15+8]
    add rbx,110*64
    mov rdi,[rbx+8]
    test rdi,rdi
    jz p110_destroy_clear
    cmp qword ptr [rdi],0
    je p110_destroy_clear
    cmp qword ptr [rdi+8],1
    je p110_destroy_busy
    cmp qword ptr [rdi+432],0
    jne p110_destroy_busy
    call runtime_process_public_request_reset
    test rax,rax
    jnz p110_destroy_done
p110_destroy_clear:
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
    xor eax,eax
    jmp p110_destroy_done
p110_destroy_busy:
    mov rax,-16
p110_destroy_done:
    pop rbx
    ret

.global runtime_process_hub_create
runtime_process_hub_create:
    mov r9,[rip+runtime_process_component_image]
    jmp runtime_process_public_hub_create
.global runtime_process_hub_ready
runtime_process_hub_ready:
    jmp runtime_process_public_hub_ready
.global runtime_process_hub_close
runtime_process_hub_close:
    jmp runtime_process_public_hub_close
.global runtime_process_hub_destroy
runtime_process_hub_destroy:
    jmp runtime_process_public_hub_destroy
.global runtime_process_request_poll
runtime_process_request_poll:
    jmp runtime_process_public_request_poll
.global runtime_process_request_drop
runtime_process_request_drop:
    jmp runtime_process_public_request_drop
.global runtime_process_request_reset
runtime_process_request_reset:
    jmp runtime_process_public_request_reset

.global runtime_process_hub_bind
runtime_process_hub_bind:
    push rbx
    push r12
    sub rsp,8
    mov rbx,rdi
    mov r12,rsi
    test r12,r12
    jz p110_bind_bad
    cmp qword ptr [r12+RG_PROCESS_HUB],0
    jne p110_bind_bad
    call process_public_cell
    test rax,rax
    jnz p110_bind_done
    mov rdi,rbx
    call process_public_cell_lock
    cmp qword ptr [rbx+40],0
    jne p110_bind_unlock_bad
    cmp qword ptr [rbx+32],-1
    je p110_bind_unlock_bad
    mov rax,[r12+24]
    test rax,rax
    jz p110_bind_unlock_bad
    cmp qword ptr [rbx+72],0
    je p110_bind_authority
    cmp [rbx+72],rax
    jne p110_bind_unlock_bad
p110_bind_authority:
    mov [rbx+72],rax
    inc qword ptr [rbx+32]
    mov [r12+RG_PROCESS_HUB],rbx
    xor eax,eax
    jmp p110_bind_unlock
p110_bind_unlock_bad:
    mov rax,-22
p110_bind_unlock:
    mov qword ptr [rbx+48],0
    jmp p110_bind_done
p110_bind_bad:
    mov rax,-22
p110_bind_done:
    add rsp,8
    pop r12
    pop rbx
    ret

.global runtime_process_hub_unbind
runtime_process_hub_unbind:
    push rbx
    push r12
    sub rsp,8
    mov rbx,rdi
    mov r12,rsi
    test r12,r12
    jz p110_unbind_bad
    cmp [r12+RG_PROCESS_HUB],rbx
    jne p110_unbind_bad
    cmp qword ptr [r12+512+110*64],0
    jne p110_unbind_bad
    cmp qword ptr [r12+520+110*64],0
    jne p110_unbind_bad
    mov rax,[r12+8]
    mov rax,[rax+110*64+8]
    test rax,rax
    jz p110_unbind_idle
    /* A terminal future still owns its cell through +496 until reset.
     * Unbind cannot authorize cell destruction while that borrow exists. */
    cmp qword ptr [rax],0
    jne p110_unbind_bad
    cmp qword ptr [rax+8],1
    je p110_unbind_bad
    cmp qword ptr [rax+432],0
    jne p110_unbind_bad
p110_unbind_idle:
    mov rdi,rbx
    call runtime_process_public_hub_release
    test rax,rax
    jnz p110_unbind_done
    mov qword ptr [r12+RG_PROCESS_HUB],0
    jmp p110_unbind_done
p110_unbind_bad:
    mov rax,-22
p110_unbind_done:
    add rsp,8
    pop r12
    pop rbx
    ret

.balign 8
.global runtime_process_component_image
runtime_process_component_image:
    .zero 8 /* Complete fixed HIA ELF; copied to its own original RX/RW layout. */
.section .note.GNU-stack,"",@progbits
