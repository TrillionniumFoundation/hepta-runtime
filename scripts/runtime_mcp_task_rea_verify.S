/* The real REA owner yields only for an actual unfinished descriptor worker.
 * A pending return never fabricates a child completion or a CPU yield point.
 * The task holds both caller and body rows; no file/arena borrow is shared with
 * another request. Context-token notification retains the original future;
 * actual post-close future destruction invokes the real owner destructor. */
.intel_syntax noprefix
.section .text
.equ PN_RV_ACTIVE,3888
.equ PN_RV_STORAGE,3896
.equ PRV_MAGIC,0x3145444f4e565248 /* HRVNODE1 */
.equ PRV_WORK,0x40000000000 /* slot106 */
.equ PRV_MASK,0x140000000000 /* slots106 and108 */

/* r13 fixed slot106 or108 -> r14 descriptor, rdx continuation. */
prv_row:
    mov rax,r13
    shl rax,6
    mov r14,[r15+8]
    add r14,rax
    lea rdx,[r15+rax+512]
    ret

pump_rea_verify_detach:
    PM_SAVE
    mov rbp,rdi
    mov rbx,[rbp+PN_RV_STORAGE]
    test rbx,rbx
    jnz prv_detach_existing
    cmp qword ptr [rbp+PN_RV_ACTIVE],0
    je prv_detach_done
    cmp qword ptr [rbp+PN_RV_ACTIVE],1
    jne public_span_fail
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae public_span_fail
    mov rbx,rax
    mov [rbp+PN_RV_STORAGE],rax
    mov rax,PRV_MAGIC
    mov [rbx],rax
    mov [rbx+8],rbp
    mov [rbx+16],r15
prv_detach_existing:
    mov rax,PRV_MAGIC
    cmp [rbx],rax
    jne public_span_fail
    cmp [rbx+8],rbp
    jne public_span_fail
    cmp [rbx+16],r15
    jne public_span_fail
    cmp qword ptr [rbx+24],0
    jne public_span_fail
    mov rax,[r15+RG_WORK_HIGH]
    mov rcx,PRV_MASK
    and rax,rcx
    mov rdx,PRV_WORK
    cmp rax,rdx
    jne public_span_fail
    mov [rbx+32],rax
    mov rax,[r15+RG_OUTPUT_HIGH]
    and rax,rcx
    test rax,rdx
    jz public_span_fail
    mov [rbx+40],rax
    mov r13d,106
prv_detach_row:
    call prv_row
    cmp qword ptr [rbp+PN_RV_ACTIVE],0
    je prv_detach_settled
    cmp qword ptr [rdx],1
    jne public_span_fail
    cmp r13,106
    jne prv_detach_body
    cmp qword ptr [rdx+8],2
    jne public_span_fail
    cmp qword ptr [rdx+24],108
    jne public_span_fail
    mov eax,0xffffffdf
    cmp [rdx+48],rax
    jne public_span_fail
    cmp qword ptr [rdx+56],0
    jne public_span_fail
    jmp prv_detach_pending_result
prv_detach_body:
    cmp qword ptr [rdx+8],0
    jne public_span_fail
    mov rax,[r14+8]
    test rax,rax
    jz public_span_fail
    cmp qword ptr [r14+16],0
    jne public_span_fail
    cmp qword ptr [rax+40],0
    jne public_span_fail
prv_detach_pending_result:
    mov eax,0xffffffdf
    cmp [r14+48],rax
    jne public_span_fail
    cmp qword ptr [r14+56],0
    jne public_span_fail
    jmp prv_detach_copy
prv_detach_settled:
    mov rax,[rdx]
    or rax,[rdx+8]
    jnz public_span_fail
    cmp r13,108
    jne prv_detach_copy
    cmp qword ptr [r14+8],0
    jne public_span_fail
prv_detach_copy:
    mov rax,r13
    sub rax,106
    shl rax,5
    lea rdi,[rbx+rax+64]
    mov rsi,r14
    mov ecx,8
    rep movsq
    lea rdi,[rbx+rax+192]
    mov rsi,rdx
    mov ecx,8
    rep movsq
    lea rdi,[r14+8]
    xor eax,eax
    mov ecx,7
    rep stosq
    mov rdi,rdx
    mov ecx,8
    rep stosq
    add r13,2
    cmp r13,108
    jbe prv_detach_row
    mov rax,PRV_MASK
    not rax
    and [r15+RG_WORK_HIGH],rax
    and [r15+RG_OUTPUT_HIGH],rax
    mov qword ptr [rbx+24],1
prv_detach_done:
    PM_RETURN

/* Only complete idle buffers can be displaced by a restored retained task. */
pump_rea_verify_clear_idle:
    PM_SAVE
    mov r13d,106
prv_idle_row:
    call prv_row
    mov rax,[rdx]
    or rax,[rdx+8]
    jnz public_span_fail
    mov rbp,rdx
    mov rbx,r13
    sub rbx,64
    cmp r13,108
    jne prv_idle_work
    mov rax,[r14+8]
    or rax,[r14+16]
    jnz public_span_fail
    bt qword ptr [r15+RG_WORK_HIGH],rbx
    jc public_span_fail
prv_idle_work:
    bt qword ptr [r15+RG_WORK_HIGH],rbx
    jnc prv_idle_output
    mov rdi,[r14+8]
    test rdi,rdi
    jz public_span_fail
    mov rsi,[r14+16]
    add rsi,4096
    jc public_span_fail
    mov eax,11
    syscall
    test rax,rax
    jnz public_span_fail
    btr qword ptr [r15+RG_WORK_HIGH],rbx
prv_idle_output:
    bt qword ptr [r15+RG_OUTPUT_HIGH],rbx
    jnc prv_idle_zero
    mov rdi,[r14+32]
    test rdi,rdi
    jz public_span_fail
    mov rsi,[r14+40]
    add rsi,4096
    jc public_span_fail
    mov eax,11
    syscall
    test rax,rax
    jnz public_span_fail
    btr qword ptr [r15+RG_OUTPUT_HIGH],rbx
prv_idle_zero:
    lea rdi,[r14+8]
    mov ecx,7
    xor eax,eax
    rep stosq
    mov rdi,rbp
    mov ecx,8
    rep stosq
    add r13,2
    cmp r13,108
    jbe prv_idle_row
    PM_RETURN

pump_rea_verify_restore:
    PM_SAVE
    mov rbp,rdi
    mov rbx,[rbp+PN_RV_STORAGE]
    test rbx,rbx
    jnz prv_restore_present
    cmp qword ptr [rbp+PN_RV_ACTIVE],0
    jne public_span_fail
    jmp prv_restore_done
prv_restore_present:
    cmp qword ptr [rbp+PN_RV_ACTIVE],1
    jne public_span_fail
    cmp qword ptr [rbx+24],1
    jne public_span_fail
    cmp [rbx+8],rbp
    jne public_span_fail
    cmp [rbx+16],r15
    jne public_span_fail
    call pump_rea_verify_clear_idle
    mov r13d,106
prv_restore_row:
    call prv_row
    mov rax,r13
    sub rax,106
    shl rax,5
    lea rsi,[rbx+rax+64]
    mov rcx,[rsi]
    cmp [r14],rcx
    jne public_span_fail
    mov rdi,r14
    mov ecx,8
    rep movsq
    lea rsi,[rbx+rax+192]
    mov rdi,rdx
    mov ecx,8
    rep movsq
    add r13,2
    cmp r13,108
    jbe prv_restore_row
    mov rax,[rbx+32]
    or [r15+RG_WORK_HIGH],rax
    mov rax,[rbx+40]
    or [r15+RG_OUTPUT_HIGH],rax
    mov qword ptr [rbx+24],0
prv_restore_done:
    PM_RETURN

pump_rea_verify_pending:
    PM_SAVE
    mov rbp,rdi
    cmp qword ptr [rbp+PN_RV_ACTIVE],1
    jne public_span_fail
    cmp qword ptr [rbp+PN_OWNERSHIP],3
    jne public_span_fail
    cmp qword ptr [rbp+PN_GENERATION],0
    je public_span_fail
    cmp qword ptr [rbp+PN_BOOTSTRAP],0
    jne public_span_fail
    mov rbx,[rbp+PN_RV_STORAGE]
    test rbx,rbx
    jz public_span_fail
    cmp qword ptr [rbx+24],1
    jne public_span_fail
    cmp qword ptr [rbp+PN_CONTINUATION],1
    jne public_span_fail
    cmp qword ptr [rbp+PN_CONTINUATION+8],2
    jne public_span_fail
    cmp qword ptr [rbp+PN_CONTINUATION+24],106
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
    je prv_pending_existing
    cmp qword ptr [rbp+PN_STATE],0
    jne public_span_fail
    mov [rbp+PN_SEQUENCE],rax
    mov qword ptr [rbp+PN_STATE],1
    inc qword ptr [r12+PM_PENDING]
    jz public_span_fail
    jmp prv_pending_done
prv_pending_existing:
    cmp [rbp+PN_SEQUENCE],rax
    jne public_span_fail
prv_pending_done:
    mov qword ptr [rbp+PN_KIND],10
    mov qword ptr [rbp+PN_EXTENT],0
    PM_RETURN

pump_resume_rea_verify:
    PM_SAVE
    mov rbp,rdi
    mov r13,rsi
    cmp qword ptr [rbp+PN_RV_ACTIVE],1
    jne public_span_fail
    cmp r13,2
    je prv_resume_step
    cmp r13,3
    jne public_span_fail
    cmp qword ptr [r12+PM_PHASE],3
    jb public_span_fail
    cmp qword ptr [rbp+PN_FUTURE_DROPPED],1
    jne public_span_fail
    jmp prv_resume_install
prv_resume_step:
    cmp qword ptr [r12+PM_PHASE],3
    jae public_span_fail
prv_resume_install:
    mov rdi,rbp
    call pump_restore_frontend
    mov [r12+PM_CURRENT],rbp
    mov rdi,[rbp+PN_INPUT]
    mov rsi,[rbp+PN_INPUT_LENGTH]
    mov r8d,18
    mov r9,r13
    call runtime_grow_suspended
    cmp eax,0xffffffdf
    je prv_resume_pending
    cmp eax,64
    jne public_span_fail
    mov qword ptr [rbp+PN_RV_ACTIVE],0
    cmp qword ptr [r12+PM_PENDING],0
    je public_span_fail
    dec qword ptr [r12+PM_PENDING]
    jmp prv_resume_detach
prv_resume_pending:
    cmp r13,2
    jne public_span_fail
prv_resume_detach:
    mov rdi,rbp
    call pump_detach_frontend
    mov rdi,rbp
    call pump_handle_frontend
    mov qword ptr [r12+PM_CURRENT],0
    PM_RETURN

pump_service_rea_verify:
    PM_SAVE
    call runtime_rea_verify_workers_service
    test rax,rax
    jnz public_span_fail
    cmp qword ptr [r12+PM_PHASE],3
    jae prv_service_done
    mov rbp,[r12+PM_ALL]
prv_service_next:
    test rbp,rbp
    jz prv_service_done
    mov r14,[rbp+PN_NEXT]
    cmp qword ptr [rbp+PN_STATE],1
    jne prv_service_advance
    cmp qword ptr [rbp+PN_RV_ACTIVE],1
    jne prv_service_advance
    mov rax,[rbp+PN_RV_STORAGE]
    test rax,rax
    jz public_span_fail
    cmp qword ptr [rax+24],1
    jne public_span_fail
    mov rax,[rax+128+8]
    test rax,rax
    jz public_span_fail
    cmp qword ptr [rax+312],1
    jne public_span_fail
    mov rdi,[rax+320]
    test rdi,rdi
    jz public_span_fail
    call runtime_rea_verify_worker_poll
    test rax,rax
    js public_span_fail
    jnz prv_service_advance
    mov rdi,rbp
    mov esi,2
    call pump_resume_node
prv_service_advance:
    mov rbp,r14
    jmp prv_service_next
prv_service_done:
    PM_RETURN

/* A published worker still needs wait4. poll(0) is used only for that actual
 * retirement window; a still-blocked descriptor uses the real wake eventfd. */
pump_rea_verify_runnable:
    xor eax,eax
    cmp qword ptr [r12+PM_PHASE],3
    jae prv_runnable_done
    mov rcx,[r12+PM_ALL]
prv_runnable_next:
    test rcx,rcx
    jz prv_runnable_done
    cmp qword ptr [rcx+PN_STATE],1
    jne prv_runnable_advance
    cmp qword ptr [rcx+PN_RV_ACTIVE],1
    jne prv_runnable_advance
    mov rax,[rcx+PN_RV_STORAGE]
    test rax,rax
    jz public_span_fail
    mov rax,[rax+128+8]
    test rax,rax
    jz public_span_fail
    mov rax,[rax+320]
    test rax,rax
    jz public_span_fail
    cmp qword ptr [rax+72],2
    jne prv_runnable_advance
    mov eax,1
    ret
prv_runnable_advance:
    mov rcx,[rcx+PN_NEXT]
    jmp prv_runnable_next
prv_runnable_done:
    xor eax,eax
    ret

pump_rea_verify_retire:
    PM_SAVE
    mov rbp,rdi
    cmp qword ptr [rbp+PN_RV_ACTIVE],0
    jne public_span_fail
    mov rbx,[rbp+PN_RV_STORAGE]
    test rbx,rbx
    jz prv_retire_done
    cmp qword ptr [rbx+24],1
    jne public_span_fail
    cmp [rbx+8],rbp
    jne public_span_fail
    cmp [rbx+16],r15
    jne public_span_fail
    mov rax,[rbx+128+8]
    or rax,[rbx+128+16]
    jnz public_span_fail /* Destroyed or transferred to the actual IO worker. */
    mov r13d,106
prv_retire_row:
    mov rax,r13
    sub rax,106
    shl rax,5
    lea r14,[rbx+rax+64]
    lea rdx,[rbx+rax+192]
    mov rax,[rdx]
    or rax,[rdx+8]
    jnz public_span_fail
    mov rcx,r13
    sub rcx,64
    bt qword ptr [rbx+32],rcx
    jnc prv_retire_output
    mov rdi,[r14+8]
    mov rsi,[r14+16]
    add rsi,4096
    jc public_span_fail
    mov eax,11
    syscall
    test rax,rax
    jnz public_span_fail
    mov rcx,r13
    sub rcx,64
    btr qword ptr [rbx+32],rcx
prv_retire_output:
    mov rcx,r13
    sub rcx,64
    bt qword ptr [rbx+40],rcx
    jnc prv_retire_next
    mov rdi,[r14+32]
    mov rsi,[r14+40]
    add rsi,4096
    jc public_span_fail
    mov eax,11
    syscall
    test rax,rax
    jnz public_span_fail
    mov rcx,r13
    sub rcx,64
    btr qword ptr [rbx+40],rcx
prv_retire_next:
    add r13,2
    cmp r13,108
    jbe prv_retire_row
    mov rdi,rbx
    mov esi,8192
    mov eax,11
    syscall
    test rax,rax
    jnz public_span_fail
    mov qword ptr [rbp+PN_RV_STORAGE],0
prv_retire_done:
    PM_RETURN
