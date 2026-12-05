.intel_syntax noprefix
.section .text
.equ PPS_MASK,(1<<HP_GATEWAY_BIT)|(1<<HP_CAPTURE_BIT) /* high ownership bits9 and10: slots73 and74 */
.equ PPS_OUTPUT,1<<HP_GATEWAY_BIT /* slot84's capture is borrowed from its owned context */

pump_processes_detach:
    PM_SAVE
    mov rbp,rdi
    mov rax,[rbp+PN_HP_CONTEXT]
    or rax,[rbp+PN_HP_WORKMAP]
    or rax,[rbp+PN_HP_OUTMAP]
    jnz public_span_fail
    mov r13,[r15+8]
    add r13,HP_GATEWAY_SLOT*64
    mov rax,[r13+64+8]
    test rax,rax
    jnz pps_detach_present
    cmp qword ptr [rbp+PN_HP_ACTIVE],0
    jne public_span_fail
    jmp pps_detach_done
pps_detach_present:
    cmp [rax+456],r15
    jne public_span_fail
    mov rdx,[rax+432]
    test rdx,rdx
    jz pps_detach_bind
    cmp rdx,rbp
    jne public_span_fail
pps_detach_bind:
    mov [rax+432],rbp
    cmp qword ptr [rbp+PN_HP_ACTIVE],1
    je pps_detach_waiting
    cmp qword ptr [rbp+PN_HP_ACTIVE],0
    jne public_span_fail
    cmp qword ptr [rax+8],2
    je pps_detach_state
    cmp qword ptr [rax+8],3
    jne public_span_fail
    jmp pps_detach_state
pps_detach_waiting:
    cmp qword ptr [rax+8],1
    jne public_span_fail
pps_detach_state:
    mov [rbp+PN_HP_CONTEXT],rax
    mov rax,[r15+HP_WORK_WORD]
    mov rdx,PPS_MASK
    and rax,rdx
    cmp rax,rdx
    jne public_span_fail
    mov [rbp+PN_HP_WORKMAP],rax
    mov rax,[r15+HP_OUTPUT_WORD]
    mov rdx,PPS_MASK
    and rax,rdx
    mov rdx,PPS_OUTPUT
    cmp rax,rdx
    jne public_span_fail
    mov [rbp+PN_HP_OUTMAP],rax
    lea r14,[r15+512+HP_GATEWAY_SLOT*64]
    xor ebx,ebx
pps_detach_slot:
    cmp qword ptr [rbp+PN_HP_ACTIVE],0
    je pps_detach_idle
    cmp qword ptr [r14],1
    jne public_span_fail
    test ebx,ebx
    jnz pps_detach_body
    cmp qword ptr [r14+8],2
    jne public_span_fail
    cmp qword ptr [r14+24],HP_CAPTURE_SLOT
    jne public_span_fail
    mov eax,0xffffffdf
    cmp [r14+48],rax
    jne public_span_fail
    cmp qword ptr [r14+56],0
    jne public_span_fail
    jmp pps_detach_wait_result
pps_detach_body:
    cmp qword ptr [r14+8],0
    jne public_span_fail
pps_detach_wait_result:
    mov eax,0xffffffdf
    cmp [r13+48],rax
    jne public_span_fail
    cmp qword ptr [r13+56],0
    jne public_span_fail
    jmp pps_detach_copy
pps_detach_idle:
    mov rax,[r14]
    or rax,[r14+8]
    jnz public_span_fail
pps_detach_copy:
    mov rax,rbx
    shl rax,6
    lea rdi,[rbp+rax+PN_HP_DESCRIPTORS]
    mov rsi,r13
    mov ecx,8
    rep movsq
    mov rax,rbx
    shl rax,6
    lea rdi,[rbp+rax+PN_HP_CONTINUATIONS]
    mov rsi,r14
    mov ecx,8
    rep movsq
    lea rdi,[r13+8]
    xor eax,eax
    mov ecx,7
    rep stosq
    mov rdi,r14
    mov ecx,8
    rep stosq
    add r13,64
    add r14,64
    inc ebx
    cmp ebx,2
    jb pps_detach_slot
    mov rax,~PPS_MASK
    and qword ptr [r15+HP_WORK_WORD],rax
    mov rax,~PPS_MASK
    and qword ptr [r15+HP_OUTPUT_WORD],rax
pps_detach_done:
    PM_RETURN

/* Only settled preflight rows can remain in the shared engine. */
pump_processes_clear_idle:
    PM_SAVE
    mov r13,[r15+8]
    add r13,HP_GATEWAY_SLOT*64
    lea r14,[r15+512+HP_GATEWAY_SLOT*64]
    mov rax,[r14]
    or rax,[r14+8]
    or rax,[r14+64]
    or rax,[r14+72]
    jnz public_span_fail
    mov rax,[r13+64+8]
    or rax,[r13+64+16]
    or rax,[r13+64+32]
    or rax,[r13+64+40]
    jnz public_span_fail
    bt qword ptr [r15+HP_WORK_WORD],HP_CAPTURE_BIT
    jc public_span_fail
    bt qword ptr [r15+HP_OUTPUT_WORD],HP_CAPTURE_BIT
    jc public_span_fail
    bt qword ptr [r15+HP_WORK_WORD],HP_GATEWAY_BIT
    jnc pps_idle_output
    mov rdi,[r13+8]
    test rdi,rdi
    jz public_span_fail
    mov rsi,[r13+16]
    add rsi,4096
    jc public_span_fail
    mov eax,11
    syscall
    test rax,rax
    jnz public_span_fail
    btr qword ptr [r15+HP_WORK_WORD],HP_GATEWAY_BIT
pps_idle_output:
    bt qword ptr [r15+HP_OUTPUT_WORD],HP_GATEWAY_BIT
    jnc pps_idle_clear
    mov rdi,[r13+32]
    test rdi,rdi
    jz public_span_fail
    mov rsi,[r13+40]
    add rsi,4096
    jc public_span_fail
    mov eax,11
    syscall
    test rax,rax
    jnz public_span_fail
    btr qword ptr [r15+HP_OUTPUT_WORD],HP_GATEWAY_BIT
pps_idle_clear:
    lea rdi,[r13+8]
    mov ecx,7
    xor eax,eax
    rep stosq
    lea rdi,[r13+64+8]
    mov ecx,7
    rep stosq
    mov rdi,r14
    mov ecx,16
    rep stosq
    PM_RETURN

pump_processes_restore:
    PM_SAVE
    mov rbp,rdi
    mov rax,[rbp+PN_HP_CONTEXT]
    test rax,rax
    jnz pps_restore_present
    cmp qword ptr [rbp+PN_HP_ACTIVE],0
    jne public_span_fail
    jmp pps_restore_done
pps_restore_present:
    cmp qword ptr [rbp+PN_HP_ACTIVE],1
    jne public_span_fail
    cmp [rax+432],rbp
    jne public_span_fail
    cmp [rax+456],r15
    jne public_span_fail
    mov rax,PPS_MASK
    cmp qword ptr [rbp+PN_HP_WORKMAP],rax
    jne public_span_fail
    mov rax,PPS_OUTPUT
    cmp qword ptr [rbp+PN_HP_OUTMAP],rax
    jne public_span_fail
    call pump_processes_clear_idle
    mov r13,[r15+8]
    add r13,HP_GATEWAY_SLOT*64
    lea r14,[r15+512+HP_GATEWAY_SLOT*64]
    xor ebx,ebx
pps_restore_slot:
    mov rax,rbx
    shl rax,6
    lea rsi,[rbp+rax+PN_HP_DESCRIPTORS]
    mov rax,[rsi]
    cmp [r13],rax
    jne public_span_fail
    mov rdi,r13
    mov ecx,8
    rep movsq
    mov rax,rbx
    shl rax,6
    lea rsi,[rbp+rax+PN_HP_CONTINUATIONS]
    mov rdi,r14
    mov ecx,8
    rep movsq
    add r13,64
    add r14,64
    inc ebx
    cmp ebx,2
    jb pps_restore_slot
    mov rax,PPS_MASK
    or qword ptr [r15+HP_WORK_WORD],rax
    mov rax,PPS_OUTPUT
    or qword ptr [r15+HP_OUTPUT_WORD],rax
    mov qword ptr [rbp+PN_HP_CONTEXT],0
    mov qword ptr [rbp+PN_HP_WORKMAP],0
    mov qword ptr [rbp+PN_HP_OUTMAP],0
pps_restore_done:
    PM_RETURN

pump_processes_pending:
    PM_SAVE
    mov rbp,rdi
    cmp qword ptr [rbp+PN_HP_ACTIVE],1
    jne public_span_fail
    cmp qword ptr [rbp+PN_OWNERSHIP],3
    jne public_span_fail
    cmp qword ptr [rbp+PN_GENERATION],0
    je public_span_fail
    cmp qword ptr [rbp+PN_BOOTSTRAP],0
    jne public_span_fail
    mov rax,[rbp+PN_HP_CONTEXT]
    test rax,rax
    jz public_span_fail
    cmp [rax+432],rbp
    jne public_span_fail
    cmp [rax+456],r15
    jne public_span_fail
    cmp qword ptr [rax+8],1
    jne public_span_fail
    cmp qword ptr [rbp+PN_CONTINUATION],1
    jne public_span_fail
    cmp qword ptr [rbp+PN_CONTINUATION+8],2
    jne public_span_fail
    cmp qword ptr [rbp+PN_CONTINUATION+24],HP_GATEWAY_SLOT
    jne public_span_fail
    mov eax,0xffffffdf
    cmp [rbp+PN_DESCRIPTOR+48],rax
    jne public_span_fail
    cmp qword ptr [rbp+PN_DESCRIPTOR+56],0
    jne public_span_fail
    mov rax,[rbp+PN_DESCRIPTOR+24]
    test rax,rax
    jz public_span_fail
    cmp [rbp+PN_CONTINUATION+16],rax
    jne public_span_fail
    cmp qword ptr [rbp+PN_STATE],1
    je pps_pending_existing
    cmp qword ptr [rbp+PN_STATE],0
    jne public_span_fail
    mov [rbp+PN_SEQUENCE],rax
    mov qword ptr [rbp+PN_STATE],1
    inc qword ptr [r12+PM_PENDING]
    jz public_span_fail
    jmp pps_pending_done
pps_pending_existing:
    cmp [rbp+PN_SEQUENCE],rax
    jne public_span_fail
pps_pending_done:
    mov qword ptr [rbp+PN_KIND],HP_PENDING_KIND /* Actual owned-read WAIT; no public reply. */
    mov qword ptr [rbp+PN_EXTENT],0
    PM_RETURN

pump_resume_processes:
    PM_SAVE
    mov rbp,rdi
    mov r13,rsi
    cmp qword ptr [rbp+PN_HP_ACTIVE],1
    jne public_span_fail
    cmp r13,2
    je pps_resume_wake
    cmp r13,3
    jne public_span_fail
    cmp qword ptr [r12+PM_PHASE],3
    jb public_span_fail
    cmp qword ptr [rbp+PN_FUTURE_DROPPED],1
    jne public_span_fail
    jmp pps_resume_install
pps_resume_wake:
    cmp qword ptr [r12+PM_PHASE],3
    jae public_span_fail
    mov rax,[rbp+PN_HP_CONTEXT]
    test rax,rax
    jz public_span_fail
    cmp qword ptr [rax+8],2
    jne public_span_fail
pps_resume_install:
    mov rdi,rbp
    call pump_restore_frontend
    mov [r12+PM_CURRENT],rbp
    mov rdi,[rbp+PN_INPUT]
    mov rsi,[rbp+PN_INPUT_LENGTH]
    mov r8d,18
    mov r9,r13
    call runtime_grow_suspended_flat
    cmp eax,0xffffffdf
    je pps_resume_wait
    cmp eax,64
    jne public_span_fail
    mov qword ptr [rbp+PN_HP_ACTIVE],0
    cmp qword ptr [r12+PM_PENDING],0
    je public_span_fail
    dec qword ptr [r12+PM_PENDING]
    jmp pps_resume_detach
pps_resume_wait:
    cmp r13,2
    jne public_span_fail
pps_resume_detach:
    mov rdi,rbp
    call pump_detach_frontend
    mov rdi,rbp
    call pump_handle_frontend
    mov qword ptr [r12+PM_CURRENT],0
    PM_RETURN

/* Poll observes the same original caller future. A timer tick alone cannot
 * complete a child, replay submit, or advance its HIA continuation. */
pump_processes_poll:
    PM_SAVE
    cmp qword ptr [r12+PM_PHASE],3
    jae pps_service_done
    mov rbp,[r12+PM_ALL]
pps_service_next:
    test rbp,rbp
    jz pps_service_done
    mov r14,[rbp+PN_NEXT]
    cmp qword ptr [rbp+PN_STATE],1
    jne pps_service_advance
    cmp qword ptr [rbp+PN_HP_ACTIVE],1
    jne pps_service_advance
    mov rdi,[rbp+PN_HP_CONTEXT]
    test rdi,rdi
    jz public_span_fail
    cmp [rdi+432],rbp
    jne public_span_fail
    cmp [rdi+456],r15
    jne public_span_fail
    call host_processes_request_poll
    cmp rax,1
    je pps_service_advance
    test rax,rax
    jnz public_span_fail
    mov rdi,rbp
    mov esi,2
    call pump_resume_node
pps_service_advance:
    mov rbp,r14
    jmp pps_service_next
pps_service_done:
    PM_RETURN

pump_processes_retire:
    PM_SAVE
    mov rbp,rdi
    cmp qword ptr [rbp+PN_HP_ACTIVE],0
    jne public_span_fail
    mov rdi,[rbp+PN_HP_CONTEXT]
    test rdi,rdi
    jz pps_retire_done
    mov rax,PPS_MASK
    cmp qword ptr [rbp+PN_HP_WORKMAP],rax
    jne public_span_fail
    mov rax,PPS_OUTPUT
    cmp qword ptr [rbp+PN_HP_OUTMAP],rax
    jne public_span_fail
    cmp [rdi+432],rbp
    jne public_span_fail
    cmp [rdi+456],r15
    jne public_span_fail
    cmp qword ptr [rdi+8],2
    je pps_retire_admitted
    cmp qword ptr [rdi+8],3
    jne public_span_fail
pps_retire_admitted:
    call host_processes_request_reset
    test rax,rax
    jnz public_span_fail
    lea r13,[rbp+PN_HP_DESCRIPTORS]
    lea r14,[rbp+PN_HP_CONTINUATIONS]
    xor ebx,ebx
pps_retire_slot:
    mov rax,[r14]
    or rax,[r14+8]
    jnz public_span_fail
    mov rdi,[r13+8]
    test rdi,rdi
    jz public_span_fail
    mov rsi,[r13+16]
    add rsi,4096
    jc public_span_fail
    mov eax,11
    syscall
    test rax,rax
    jnz public_span_fail
    test ebx,ebx
    jnz pps_retire_advance
    mov rdi,[r13+32]
    test rdi,rdi
    jz public_span_fail
    mov rsi,[r13+40]
    add rsi,4096
    jc public_span_fail
    mov eax,11
    syscall
    test rax,rax
    jnz public_span_fail
pps_retire_advance:
    add r13,64
    add r14,64
    inc ebx
    cmp ebx,2
    jb pps_retire_slot
    mov qword ptr [rbp+PN_HP_CONTEXT],0
    mov qword ptr [rbp+PN_HP_WORKMAP],0
    mov qword ptr [rbp+PN_HP_OUTMAP],0
pps_retire_done:
    PM_RETURN

pump_close_processes:
    PM_SAVE
pps_close_again:
    lea rdi,[r12+PM_PROCESSES_HUB]
    call runtime_processes_public_close
    test rax,rax
    jz pps_close_done
    cmp rax,1
    jne public_span_fail
    call pump_wait
    jmp pps_close_again
pps_close_done:
    xor eax,eax
    PM_RETURN
