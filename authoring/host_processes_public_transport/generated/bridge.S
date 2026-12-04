.intel_syntax noprefix
.section .text
.global runtime_processes_public_owned
runtime_processes_public_owned:
runtime_processes_public_owned_flat:
    xor edx,edx
    jmp ppcp_entry
.global runtime_processes_public_resume
runtime_processes_public_resume:
runtime_processes_public_resume_flat:
    cmp rdx,2
    je ppcp_entry
    cmp rdx,3
    je ppcp_entry
    mov eax,0xffffffff
    ret
ppcp_entry:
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
    add rbx,HP_CAPTURE_SLOT*64
    lea rbp,[r15+512+HP_CAPTURE_SLOT*64]
    cmp qword ptr [rbp+8],0
    jne ppcp_invalid
    test rdx,rdx
    jnz ppcp_resume
    cmp qword ptr [rbp],0
    jne ppcp_invalid
    mov qword ptr [rbp],1
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
    /* The qualified transport starts its own fixed20s clock before preparation. */
    mov r14,[r15+HP_PROCESS_CELL]
    test r14,r14
    jz ppcp_invalid_active
    mov r13,[r14]
    test r13,r13
    jnz ppcp_hub
    mov rdi,[r15+480] /* Original process envp, supplied only by the host. */
    test rdi,rdi
    jz ppcp_invalid_active
    mov rax,[r15]
    mov rsi,[rax+HP_CAPTURE_SLOT*8]
    mov rdx,[rax+HP_BOOTSTRAP_SLOT*8]
    mov rcx,[rax+HP_WIRE_SLOT*8]
    mov r8,[rax+HP_HELPER_SLOT*8]
    call host_processes_hub_create
    cmp rax,-4095
    jae ppcp_resource_active
    test rax,rax
    jz ppcp_invalid_active
    mov r13,rax
    mov [r14],rax
ppcp_hub:
    mov r12,[rbx+8]
    test r12,r12
    jnz ppcp_reset
    mov edi,4096
    call view_allocate_flat
    cmp rax,-4095
    jae ppcp_resource_active
    mov r12,rax
    mov [rbx+8],rax
    mov qword ptr [rbx+16],4096
    bts qword ptr [r15+HP_WORK_WORD],HP_CAPTURE_BIT
    jmp ppcp_start
ppcp_reset:
    cmp qword ptr [rbx+16],4096
    jne ppcp_invalid_active
    cmp qword ptr [r12+8],1
    je ppcp_invalid_active
    mov rdi,r12
    call host_processes_request_reset
    test rax,rax
    jnz ppcp_invalid_active
ppcp_start:
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov rdi,r12
    mov rsi,r13
    mov rdx,[rsp]
    mov rcx,[rsp+8]
    /* Qualified start takes context, hub, borrowed request and extent. */
    inc qword ptr [r15+128]
    call host_processes_request_start
    test rax,rax
    jnz ppcp_resource_active
    mov [r12+456],r15
    jmp ppcp_poll
ppcp_resume:
    cmp qword ptr [rbp],1
    jne ppcp_invalid
    mov eax,0xffffffdf
    cmp [rbx+48],rax
    jne ppcp_invalid
    cmp qword ptr [rbx+56],0
    jne ppcp_invalid
    mov r12,[rbx+8]
    test r12,r12
    jz ppcp_invalid
    cmp qword ptr [rbx+16],4096
    jne ppcp_invalid
    cmp [r12+456],r15
    jne ppcp_invalid
    mov rax,[rsp]
    cmp [r12+48],rax
    jne ppcp_invalid
    mov rax,[rsp+8]
    cmp [r12+56],rax
    jne ppcp_invalid
    cmp qword ptr [rsp+16],3
    je ppcp_drop
ppcp_poll:
    mov rdi,r12
    call host_processes_request_poll
    cmp rax,1
    je ppcp_wait
    test rax,rax
    jnz ppcp_resource_active
    cmp qword ptr [r12+8],2
    jne ppcp_invalid_active
    mov rax,[r12+224]
    test rax,rax
    jz ppcp_invalid_active
    mov [rbx+32],rax
    mov rax,[r12+232]
    mov [rbx+40],rax
    mov rcx,[r12+448]
    cmp rcx,64
    jb ppcp_invalid_active
    cmp rcx,rax
    ja ppcp_invalid_active
    mov [rbx+56],rcx
    mov eax,64
    mov [rbx+48],rax
    jmp ppcp_complete
ppcp_drop:
    mov rdi,r12
    call host_processes_request_drop
    test rax,rax
    jz ppcp_drop_consumed
    /* Release consumed its reference even if final physical cleanup failed. */
    cmp qword ptr [r12+8],3
    jne ppcp_invalid_active
    cmp qword ptr [r12+24],0
    jne ppcp_invalid_active
    /* Context+464 retains the exact release errno until final reset. */
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    jmp ppcp_resource_active
ppcp_drop_consumed:
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov eax,0xfffffff7 /* Original private handler-future destruction. */
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp ppcp_complete
ppcp_wait:
    mov eax,0xffffffdf
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    jmp ppcp_done
ppcp_resource_active:
    mov eax,0xfffffffc
    jmp ppcp_error
ppcp_invalid_active:
    mov eax,0xffffffff
ppcp_error:
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
ppcp_complete:
    mov qword ptr [rbp],0
    jmp ppcp_done
ppcp_invalid:
    mov eax,0xffffffff
ppcp_done:
    add rsp,48
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

/* Original process singleton lives until process exit, like its source owner.
 * This entry is called only after every service has dropped its handlers. */
runtime_processes_public_close:
    mov rdi,[rdi] /* Trusted process-owned singleton cell. */
    test rdi,rdi
    jz ppcp_closed
    jmp host_processes_hub_shutdown
ppcp_closed:
    xor eax,eax
    ret

/* Engine destruction settles every local mapping before the control arena. */
runtime_processes_public_destroy:
    push rbx
    mov rbx,[r15+8]
    add rbx,HP_CAPTURE_SLOT*64
    mov rdi,[rbx+8]
    test rdi,rdi
    jz ppcp_destroyed
    cmp qword ptr [rdi+8],1
    je ppcp_destroy_invalid
    call host_processes_request_reset
    test rax,rax
    jnz ppcp_destroy_return
    mov qword ptr [rbx+32],0
    mov qword ptr [rbx+40],0
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
ppcp_destroyed:
    xor eax,eax
    jmp ppcp_destroy_return
ppcp_destroy_invalid:
    mov rax,-22
ppcp_destroy_return:
    pop rbx
    ret
