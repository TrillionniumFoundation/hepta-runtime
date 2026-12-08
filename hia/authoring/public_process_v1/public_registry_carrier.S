/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * One request owns its native registry state, six mappings and directory FD.
 * Every poll executes at most one native step. All file, record, filtering,
 * ordering and result decisions remain in the five separately compiled HIA
 * images. The fixed boundary only allocates, delivers and destroys ownership. */
.intel_syntax noprefix
.section .text
.equ PL_CONTEXT,512
.equ PL_PAIR,128
.equ PL_BODY,129
.equ PL_WORK_BIT,1

runtime_process_list_request_start:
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
    mov rax,0x31305458434c4a50 /* PJLCXT01 */
    mov [r12],rax
    lea r13,[r12+PL_CONTEXT]
    mov [r13+8],rsi
    mov [r13+16],rdx
    mov rbx,[r15]
    mov rax,[rbx+129*8]
    mov [r13],rax
    mov rax,[rbx+131*8]
    mov [r13+56],rax
    mov rax,[rbx+132*8]
    mov [r13+80],rax
    mov rax,[rbx+133*8]
    mov [r13+104],rax
    mov rax,[rbx+134*8]
    mov [r13+128],rax
    lea r14,[rip+process_list_allocation_table]
    xor ebp,ebp
pl_start_allocate:
    mov rdi,[r14+8]
    call view_allocate
    cmp rax,-4095
    jae pl_start_resource
    mov rcx,[r14]
    mov [r13+rcx],rax
    mov rdx,[r14+8]
    mov [r13+rcx+8],rdx
    add r14,16
    inc ebp
    cmp ebp,6
    jb pl_start_allocate
    mov rax,[r13+24]
    mov [r12+224],rax
    mov rax,[r13+32]
    mov [r12+232],rax
    mov rdi,r13
    call runtime_process_list_registry_init
    test rax,rax
    jnz pl_start_invalid
    xor eax,eax
    jmp pl_start_done
pl_start_resource:
    mov eax,0xfffffffc
    jmp pl_start_settled
pl_start_invalid:
    mov eax,0xffffffff
pl_start_settled:
    mov [r12+440],rax
    mov qword ptr [r12+448],0
    mov qword ptr [r12+8],2
    xor eax,eax
pl_start_done:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

runtime_process_list_request_poll:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    mov r12,rdi
    cmp [r12+456],r15
    jne pl_poll_invalid
    cmp qword ptr [r12+8],2
    je pl_poll_ready
    cmp qword ptr [r12+8],1
    jne pl_poll_invalid
    lea r13,[r12+PL_CONTEXT]
    mov rdi,r13
    call runtime_process_list_registry_step
    cmp eax,0xfffffff0
    je pl_poll_pending
    cmp eax,0xffffffd0
    je pl_poll_grow
    cmp eax,32
    je pl_poll_result
    cmp eax,0xffffffff
    je pl_poll_settled
    mov eax,0xfffffffc
pl_poll_settled:
    mov [r12+440],rax
    mov qword ptr [r12+448],0
pl_poll_seal_owner:
    cmp qword ptr [r13+168],0
    je pl_poll_settled_state
    mov rdi,r13
    call runtime_process_list_registry_abort
    test rax,rax
    jnz pl_poll_invalid
pl_poll_settled_state:
    mov qword ptr [r12+8],2
    jmp pl_poll_ready
pl_poll_result:
    mov rbx,[r13+24]
    cmp qword ptr [r13+32],32
    jb pl_poll_bad_result
    mov rax,0x31304d4746435248 /* HRCFGM01 */
    cmp [rbx],rax
    jne pl_poll_bad_result
    cmp qword ptr [rbx+8],1
    ja pl_poll_bad_result
    cmp qword ptr [rbx+16],0
    jne pl_poll_bad_result
    mov rax,[rbx+24]
    add rax,32
    jc pl_poll_bad_result
    cmp rax,[r13+32]
    ja pl_poll_bad_result
    mov [r12+448],rax
    mov qword ptr [r12+440],32
    jmp pl_poll_seal_owner
pl_poll_bad_result:
    mov eax,0xffffffff
    jmp pl_poll_settled
pl_poll_grow:
    mov rbx,[r13+24]
    cmp qword ptr [r13+32],32
    jb pl_poll_bad_result
    mov rax,0x3130304d57524748 /* HGRWM001 */
    cmp [rbx],rax
    jne pl_poll_bad_result
    cmp qword ptr [rbx+24],0
    jne pl_poll_bad_result
    mov rax,[rbx+8]
    mov ebp,40
    cmp rax,1
    je pl_poll_growth_field
    mov ebp,24
    cmp rax,2
    je pl_poll_growth_field
    mov ebp,112
    cmp rax,3
    jne pl_poll_bad_result
pl_poll_growth_field:
    mov rdx,[rbx+16]
    cmp rdx,[r13+rbp+8]
    jbe pl_poll_bad_result
    mov rax,[r13+rbp+8]
    add rax,rax
    jc pl_poll_growth_round
    cmp rdx,rax
    cmovb rdx,rax
pl_poll_growth_round:
    add rdx,4095
    jc pl_poll_resource
    and rdx,-4096
    test rdx,rdx
    jle pl_poll_resource
    mov r14,rdx
    mov rdi,[r13+rbp]
    mov rsi,[r13+rbp+8]
    call view_resize
    cmp rax,-4095
    jae pl_poll_resource
    mov [r13+rbp],rax
    mov [r13+rbp+8],r14
    cmp ebp,24
    jne pl_poll_pending
    mov [r12+224],rax
    mov [r12+232],r14
pl_poll_pending:
    mov eax,1
    jmp pl_poll_done
pl_poll_resource:
    mov eax,0xfffffffc
    jmp pl_poll_settled
pl_poll_ready:
    xor eax,eax
    jmp pl_poll_done
pl_poll_invalid:
    mov rax,-22
pl_poll_done:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

runtime_process_list_request_drop:
    push rbx
    mov rbx,rdi
    cmp [rbx+456],r15
    jne pl_drop_invalid
    cmp qword ptr [rbx+8],1
    je pl_drop_admitted
    cmp qword ptr [rbx+8],2
    jne pl_drop_invalid
pl_drop_admitted:
    cmp qword ptr [rbx+PL_CONTEXT+168],0
    je pl_drop_settled
    lea rdi,[rbx+PL_CONTEXT]
    call runtime_process_list_registry_abort
    test rax,rax
    jnz pl_drop_done
pl_drop_settled:
    mov qword ptr [rbx+8],3
    mov eax,0xfffffff7
    mov [rbx+440],rax
    mov qword ptr [rbx+448],0
    xor eax,eax
    jmp pl_drop_done
pl_drop_invalid:
    mov rax,-22
pl_drop_done:
    pop rbx
    ret

runtime_process_list_request_reset:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    mov r12,rdi
    cmp qword ptr [r12+8],1
    je pl_reset_invalid
    cmp qword ptr [r12+PL_CONTEXT+168],0
    jne pl_reset_invalid
    lea r13,[r12+PL_CONTEXT]
    lea r14,[rip+process_list_allocation_table]
    xor ebp,ebp
pl_reset_mapping:
    mov rbx,[r14]
    mov rdi,[r13+rbx]
    test rdi,rdi
    jz pl_reset_next
    mov rsi,[r13+rbx+8]
    test rsi,rsi
    jz pl_reset_invalid
    add rsi,4096
    jc pl_reset_invalid
    mov eax,11
    syscall
    test rax,rax
    jnz pl_reset_done
    mov qword ptr [r13+rbx],0
    mov qword ptr [r13+rbx+8],0
pl_reset_next:
    add r14,16
    inc ebp
    cmp ebp,6
    jb pl_reset_mapping
    mov rdi,r12
    xor eax,eax
    mov ecx,512
    rep stosq
    jmp pl_reset_done
pl_reset_invalid:
    mov rax,-22
pl_reset_done:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.global runtime_process_list_public_owned
runtime_process_list_public_owned:
    xor edx,edx
    jmp pl_public_entry
.global runtime_process_list_public_resume
runtime_process_list_public_resume:
    cmp rdx,2
    je pl_public_entry
    cmp rdx,3
    je pl_public_entry
    mov eax,0xffffffff
    ret
pl_public_entry:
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
    add rbx,129*64
    lea rbp,[r15+512+129*64]
    cmp qword ptr [rbp+8],0
    jne pl_public_invalid
    test rdx,rdx
    jnz pl_public_resume
    cmp qword ptr [rbp],0
    jne pl_public_invalid
    mov qword ptr [rbp],1
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
    mov r12,[rbx+8]
    test r12,r12
    jnz pl_public_reset
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae pl_public_resource_without_context
    mov r12,rax
    mov [rbx+8],rax
    mov qword ptr [rbx+16],4096
    bts qword ptr [r15+RG_WORK_HIGH+8],1
    jmp pl_public_start
pl_public_reset:
    cmp qword ptr [rbx+16],4096
    jne pl_public_invalid_active
    mov rdi,r12
    call runtime_process_list_request_reset
    test rax,rax
    jnz pl_public_invalid_active
pl_public_start:
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov rdi,r12
    mov rsi,[rsp]
    mov rdx,[rsp+8]
    inc qword ptr [r15+128]
    call runtime_process_list_request_start
    test rax,rax
    jnz pl_public_invalid_active
    jmp pl_public_poll
pl_public_resume:
    cmp qword ptr [rbp],1
    jne pl_public_invalid
    mov eax,0xffffffdf
    cmp [rbx+48],rax
    jne pl_public_invalid
    cmp qword ptr [rbx+56],0
    jne pl_public_invalid
    mov r12,[rbx+8]
    test r12,r12
    jz pl_public_invalid
    cmp qword ptr [rbx+16],4096
    jne pl_public_invalid
    cmp [r12+456],r15
    jne pl_public_invalid
    mov rax,[rsp]
    cmp [r12+48],rax
    jne pl_public_invalid
    mov rax,[rsp+8]
    cmp [r12+56],rax
    jne pl_public_invalid
    cmp qword ptr [rsp+16],3
    je pl_public_drop
pl_public_poll:
    mov rdi,r12
    call runtime_process_list_request_poll
    cmp rax,1
    je pl_public_wait
    test rax,rax
    jnz pl_public_invalid_active
    cmp qword ptr [r12+8],2
    jne pl_public_invalid_active
    mov rax,[r12+224]
    mov [rbx+32],rax
    mov rax,[r12+232]
    mov [rbx+40],rax
    mov rcx,[r12+448]
    cmp rcx,rax
    ja pl_public_invalid_active
    mov [rbx+56],rcx
    mov rax,[r12+440]
    mov [rbx+48],rax
    jmp pl_public_complete
pl_public_drop:
    mov rdi,r12
    call runtime_process_list_request_drop
    test rax,rax
    jnz pl_public_invalid_active
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov eax,0xfffffff7
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp pl_public_complete
pl_public_wait:
    mov eax,0xffffffdf
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp pl_public_done
pl_public_resource_without_context:
    mov eax,0xfffffffc
    jmp pl_public_error
pl_public_invalid_active:
    mov eax,0xffffffff
pl_public_error:
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
pl_public_complete:
    mov qword ptr [rbp],0
    jmp pl_public_done
pl_public_invalid:
    mov eax,0xffffffff
pl_public_done:
    add rsp,32
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

runtime_process_list_public_destroy:
    push rbx
    mov rbx,[r15+8]
    add rbx,129*64
    mov rdi,[rbx+8]
    test rdi,rdi
    jz pl_public_destroyed
    call runtime_process_list_request_reset
    test rax,rax
    jnz pl_public_destroy_done
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
pl_public_destroyed:
    xor eax,eax
pl_public_destroy_done:
    pop rbx
    ret

.balign 8
process_list_allocation_table:
    .quad 40,4096
    .quad 24,4096
    .quad 64,8388608
    .quad 88,4263936
    .quad 112,4096
    .quad 136,4096
