/* Copyright 2026 TrillionniumFoundation. SPDX-License-Identifier: Apache-2.0
 * Four exact private REA rows travel with one original public handler future.
 * The retained state owns the real thread through its body wrapper; completed
 * params and roots are retained too, so another request cannot replace them.
 */
.intel_syntax noprefix
.section .text
.equ PV_MAGIC,0x3130305453565248 /* HRVST001 */
.equ PV_MASK,0x1e0000000000 /* slots105..108 */
.equ PV_OUTPUT,0x0e0000000000 /* slot108 output is a wrapper-owned loan */
.equ PV_BYTES,4096
.equ PV_DESC,64
.equ PV_CONT,320

pump_rea_verify_detach:
    PM_SAVE
    sub rsp,16
    mov rbp,rdi
    mov r13,[r15+8]
    add r13,105*64
    mov rax,[r13+3*64+8]
    test rax,rax
    jnz pv_detach_present
    cmp qword ptr [rbp+PN_V_ACTIVE],0
    jne public_span_fail
    cmp qword ptr [rbp+PN_V_STORAGE],0
    jne public_span_fail
    jmp pv_detach_done
pv_detach_present:
    mov rdx,RVP_MAGIC
    cmp [rax],rdx
    jne public_span_fail
    cmp [rax+456],r15
    jne public_span_fail
    mov rdx,[rax+432]
    test rdx,rdx
    jz pv_detach_bind
    cmp rdx,rbp
    jne public_span_fail
pv_detach_bind:
    mov [rax+432],rbp
    mov [rsp+8],rax
    cmp qword ptr [rbp+PN_V_ACTIVE],1
    je pv_detach_live
    cmp qword ptr [rbp+PN_V_ACTIVE],0
    jne public_span_fail
    cmp qword ptr [rax+8],2
    je pv_detach_storage
    cmp qword ptr [rax+8],3
    jne public_span_fail
    jmp pv_detach_storage
pv_detach_live:
    cmp qword ptr [rax+8],1
    jne public_span_fail
pv_detach_storage:
    mov rax,[rbp+PN_V_STORAGE]
    test rax,rax
    jnz pv_detach_existing
    mov edi,PV_BYTES
    call view_allocate
    cmp rax,-4095
    jae public_span_fail
    mov [rbp+PN_V_STORAGE],rax
    mov rdx,PV_MAGIC
    mov [rax],rdx
    mov [rax+8],r15
    mov [rax+16],rbp
    jmp pv_detach_admit_storage
pv_detach_existing:
    mov rdx,PV_MAGIC
    cmp [rax],rdx
    jne public_span_fail
    cmp [rax+8],r15
    jne public_span_fail
    cmp [rax+16],rbp
    jne public_span_fail
    cmp qword ptr [rax+48],0
    jne public_span_fail
pv_detach_admit_storage:
    mov [rsp],rax
    mov rdx,[rsp+8]
    mov [rax+24],rdx
    mov rdx,PV_MASK
    mov rcx,[r15+RG_WORK_HIGH]
    and rcx,rdx
    cmp rcx,rdx
    jne public_span_fail
    mov [rax+32],rcx
    mov rcx,[r15+RG_OUTPUT_HIGH]
    and rcx,rdx
    mov rdx,PV_OUTPUT
    cmp rcx,rdx
    jne public_span_fail
    mov [rax+40],rcx
    lea r14,[r15+512+105*64]
    xor ebx,ebx
pv_detach_slot:
    cmp qword ptr [rbp+PN_V_ACTIVE],0
    je pv_detach_settled
    test ebx,ebx
    jz pv_detach_gateway
    cmp ebx,3
    je pv_detach_body
pv_detach_settled:
    mov rax,[r14]
    or rax,[r14+8]
    jnz public_span_fail
    jmp pv_detach_copy
pv_detach_gateway:
    cmp qword ptr [r14],1
    jne public_span_fail
    cmp qword ptr [r14+8],2
    jne public_span_fail
    cmp qword ptr [r14+24],108
    jne public_span_fail
    mov rax,[r14+16]
    test rax,rax
    jz public_span_fail
    cmp [r13+24],rax
    jne public_span_fail
    mov eax,0xffffffdf
    cmp [r14+48],rax
    jne public_span_fail
    cmp qword ptr [r14+56],0
    jne public_span_fail
    jmp pv_detach_wait_result
pv_detach_body:
    cmp qword ptr [r14],1
    jne public_span_fail
    cmp qword ptr [r14+8],0
    jne public_span_fail
pv_detach_wait_result:
    mov eax,0xffffffdf
    cmp [r13+48],rax
    jne public_span_fail
    cmp qword ptr [r13+56],0
    jne public_span_fail
pv_detach_copy:
    mov rax,rbx
    shl rax,6
    add rax,[rsp]
    lea rdi,[rax+PV_DESC]
    mov rsi,r13
    mov ecx,8
    cld
    rep movsq
    mov rax,rbx
    shl rax,6
    add rax,[rsp]
    lea rdi,[rax+PV_CONT]
    mov rsi,r14
    mov ecx,8
    rep movsq
    lea rdi,[r13+8]
    mov ecx,7
    xor eax,eax
    rep stosq
    mov rdi,r14
    mov ecx,8
    rep stosq
    add r13,64
    add r14,64
    inc ebx
    cmp ebx,4
    jb pv_detach_slot
    mov rax,PV_MASK
    not rax
    and [r15+RG_WORK_HIGH],rax
    and [r15+RG_OUTPUT_HIGH],rax
    mov rax,[rsp]
    mov qword ptr [rax+48],1
pv_detach_done:
    add rsp,16
    PM_RETURN

/* Only completed preflight rows may remain in the shared engine. Body work
 * must already have moved to its request owner, so no live thread is freed. */
pump_rea_verify_clear_idle:
    PM_SAVE
    mov r13,[r15+8]
    add r13,105*64
    lea r14,[r15+512+105*64]
    xor ebx,ebx
pv_idle_admit:
    mov rax,[r14]
    or rax,[r14+8]
    jnz public_span_fail
    add r14,64
    inc ebx
    cmp ebx,4
    jb pv_idle_admit
    mov rax,[r13+3*64+8]
    or rax,[r13+3*64+16]
    or rax,[r13+3*64+32]
    or rax,[r13+3*64+40]
    jnz public_span_fail
    bt qword ptr [r15+RG_WORK_HIGH],44
    jc public_span_fail
    bt qword ptr [r15+RG_OUTPUT_HIGH],44
    jc public_span_fail
    xor ebx,ebx
    mov r14d,41
pv_idle_slot:
    bt [r15+RG_WORK_HIGH],r14
    jnc pv_idle_work_absent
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
    btr [r15+RG_WORK_HIGH],r14
    jmp pv_idle_output
pv_idle_work_absent:
    mov rax,[r13+8]
    or rax,[r13+16]
    jnz public_span_fail
pv_idle_output:
    bt [r15+RG_OUTPUT_HIGH],r14
    jnc pv_idle_output_absent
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
    btr [r15+RG_OUTPUT_HIGH],r14
    jmp pv_idle_clear
pv_idle_output_absent:
    mov rax,[r13+32]
    or rax,[r13+40]
    jnz public_span_fail
pv_idle_clear:
    lea rdi,[r13+8]
    mov ecx,7
    xor eax,eax
    cld
    rep stosq
    add r13,64
    inc ebx
    inc r14
    cmp ebx,3
    jb pv_idle_slot
    lea rdi,[r15+512+105*64]
    mov ecx,32
    xor eax,eax
    rep stosq
    PM_RETURN

pump_rea_verify_restore:
    PM_SAVE
    sub rsp,16
    mov rbp,rdi
    mov rax,[rbp+PN_V_STORAGE]
    test rax,rax
    jnz pv_restore_present
    cmp qword ptr [rbp+PN_V_ACTIVE],0
    jne public_span_fail
    jmp pv_restore_done
pv_restore_present:
    mov [rsp],rax
    mov rdx,PV_MAGIC
    cmp [rax],rdx
    jne public_span_fail
    cmp [rax+8],r15
    jne public_span_fail
    cmp [rax+16],rbp
    jne public_span_fail
    cmp qword ptr [rax+48],1
    jne public_span_fail
    cmp qword ptr [rbp+PN_V_ACTIVE],1
    jne public_span_fail
    mov rdx,PV_MASK
    cmp [rax+32],rdx
    jne public_span_fail
    mov rdx,PV_OUTPUT
    cmp [rax+40],rdx
    jne public_span_fail
    mov rax,[rax+24]
    test rax,rax
    jz public_span_fail
    cmp [rax+432],rbp
    jne public_span_fail
    cmp [rax+456],r15
    jne public_span_fail
    call pump_rea_verify_clear_idle
    mov r13,[r15+8]
    add r13,105*64
    lea r14,[r15+512+105*64]
    xor ebx,ebx
pv_restore_slot:
    mov rax,rbx
    shl rax,6
    add rax,[rsp]
    lea rsi,[rax+PV_DESC]
    mov rax,[rsi]
    cmp [r13],rax
    jne public_span_fail
    mov rdi,r13
    mov ecx,8
    cld
    rep movsq
    mov rax,rbx
    shl rax,6
    add rax,[rsp]
    lea rsi,[rax+PV_CONT]
    mov rdi,r14
    mov ecx,8
    rep movsq
    add r13,64
    add r14,64
    inc ebx
    cmp ebx,4
    jb pv_restore_slot
    mov rax,PV_MASK
    or [r15+RG_WORK_HIGH],rax
    mov rax,PV_OUTPUT
    or [r15+RG_OUTPUT_HIGH],rax
    mov rax,[rsp]
    mov qword ptr [rax+48],0
pv_restore_done:
    add rsp,16
    PM_RETURN

pump_rea_verify_pending:
    PM_SAVE
    mov rbp,rdi
    cmp qword ptr [rbp+PN_V_ACTIVE],1
    jne public_span_fail
    cmp qword ptr [rbp+PN_OWNERSHIP],3
    jne public_span_fail
    cmp qword ptr [rbp+PN_GENERATION],0
    je public_span_fail
    cmp qword ptr [rbp+PN_BOOTSTRAP],0
    jne public_span_fail
    mov rax,[rbp+PN_V_STORAGE]
    test rax,rax
    jz public_span_fail
    cmp qword ptr [rax+48],1
    jne public_span_fail
    mov rax,[rax+24]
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
    cmp qword ptr [rbp+PN_CONTINUATION+24],105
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
    je pv_pending_existing
    cmp qword ptr [rbp+PN_STATE],0
    jne public_span_fail
    mov [rbp+PN_SEQUENCE],rax
    mov qword ptr [rbp+PN_STATE],1
    inc qword ptr [r12+PM_PENDING]
    jz public_span_fail
    jmp pv_pending_done
pv_pending_existing:
    cmp [rbp+PN_SEQUENCE],rax
    jne public_span_fail
pv_pending_done:
    mov qword ptr [rbp+PN_KIND],10
    mov qword ptr [rbp+PN_EXTENT],0
    PM_RETURN

pump_resume_rea_verify:
    PM_SAVE
    mov rbp,rdi
    mov r13,rsi
    cmp qword ptr [rbp+PN_V_ACTIVE],1
    jne public_span_fail
    cmp r13,2
    je pv_resume_wake
    cmp r13,3
    jne public_span_fail
    cmp qword ptr [r12+PM_PHASE],3
    jb public_span_fail
    cmp qword ptr [rbp+PN_FUTURE_DROPPED],1
    jne public_span_fail
    jmp pv_resume_install
pv_resume_wake:
    cmp qword ptr [r12+PM_PHASE],3
    jae public_span_fail
    mov rax,[rbp+PN_V_STORAGE]
    test rax,rax
    jz public_span_fail
    mov rdi,[rax+24]
    call runtime_rea_verify_request_poll
    cmp rax,1
    jne public_span_fail
pv_resume_install:
    mov rdi,rbp
    call pump_restore_frontend
    mov [r12+PM_CURRENT],rbp
    mov rdi,[rbp+PN_INPUT]
    mov rsi,[rbp+PN_INPUT_LENGTH]
    mov r8d,18
    mov r9,r13
    call runtime_grow_suspended
    cmp eax,0xffffffdf
    je pv_resume_detach
    cmp eax,64
    jne public_span_fail
    mov qword ptr [rbp+PN_V_ACTIVE],0
    cmp qword ptr [r12+PM_PENDING],0
    je public_span_fail
    dec qword ptr [r12+PM_PENDING]
pv_resume_detach:
    mov rdi,rbp
    call pump_detach_frontend
    mov rdi,rbp
    call pump_handle_frontend
    mov qword ptr [r12+PM_CURRENT],0
    /* Future destruction may wait for a real running thread. Retain every
     * mapping and let the original finite port wait observe kernel completion. */
    cmp r13,3
    jne pv_resume_done
    cmp qword ptr [r12+PM_PENDING],0
    je pv_resume_done
    call pump_wait
pv_resume_done:
    PM_RETURN

pump_service_rea_verify:
    PM_SAVE
    cmp qword ptr [r12+PM_PHASE],3
    jae pv_service_done
    mov rbp,[r12+PM_ALL]
pv_service_next:
    test rbp,rbp
    jz pv_service_done
    mov r14,[rbp+PN_NEXT]
    cmp qword ptr [rbp+PN_STATE],1
    jne pv_service_advance
    cmp qword ptr [rbp+PN_V_ACTIVE],1
    jne pv_service_advance
    mov rax,[rbp+PN_V_STORAGE]
    test rax,rax
    jz public_span_fail
    cmp qword ptr [rax+48],1
    jne public_span_fail
    mov rdi,[rax+24]
    test rdi,rdi
    jz public_span_fail
    cmp [rdi+432],rbp
    jne public_span_fail
    cmp [rdi+456],r15
    jne public_span_fail
    call runtime_rea_verify_request_poll
    test rax,rax
    jz pv_service_advance
    cmp rax,1
    jne public_span_fail
    mov rdi,rbp
    mov esi,2
    call pump_resume_node
pv_service_advance:
    mov rbp,r14
    jmp pv_service_next
pv_service_done:
    PM_RETURN

pump_rea_verify_retire:
    PM_SAVE
    sub rsp,16
    mov rbp,rdi
    cmp qword ptr [rbp+PN_V_ACTIVE],0
    jne public_span_fail
    mov rax,[rbp+PN_V_STORAGE]
    test rax,rax
    jz pv_retire_done
    mov [rsp],rax
    mov rdx,PV_MAGIC
    cmp [rax],rdx
    jne public_span_fail
    cmp [rax+8],r15
    jne public_span_fail
    cmp [rax+16],rbp
    jne public_span_fail
    cmp qword ptr [rax+48],1
    jne public_span_fail
    mov rdx,PV_MASK
    cmp [rax+32],rdx
    jne public_span_fail
    mov rdx,PV_OUTPUT
    cmp [rax+40],rdx
    jne public_span_fail
    mov rdi,[rax+24]
    test rdi,rdi
    jz public_span_fail
    cmp [rdi+432],rbp
    jne public_span_fail
    cmp [rdi+456],r15
    jne public_span_fail
    cmp qword ptr [rdi+16],0
    jne public_span_fail
    cmp qword ptr [rdi+8],2
    je pv_retire_admitted
    cmp qword ptr [rdi+8],3
    jne public_span_fail
pv_retire_admitted:
    call runtime_rea_verify_request_reset
    test rax,rax
    jnz public_span_fail
    mov rax,[rsp]
    lea r13,[rax+PV_DESC]
    lea r14,[rax+PV_CONT]
    xor ebx,ebx
pv_retire_slot:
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
    cmp ebx,3
    je pv_retire_advance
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
pv_retire_advance:
    add r13,64
    add r14,64
    inc ebx
    cmp ebx,4
    jb pv_retire_slot
    mov rdi,[rsp]
    mov esi,PV_BYTES+4096
    mov eax,11
    syscall
    test rax,rax
    jnz public_span_fail
    mov qword ptr [rbp+PN_V_STORAGE],0
pv_retire_done:
    add rsp,16
    PM_RETURN
