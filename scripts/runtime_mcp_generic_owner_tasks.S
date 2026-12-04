/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Request-owned successor rows are moved as complete descriptors, continuation
 * records and ownership bitmaps. Policy and syscall plans remain in HIA owners. */
.intel_syntax noprefix
.section .text
.equ PG_FIRST,98
.equ PG_COUNT,11
.equ PG_MASK,35167192219648 /* ((1<<11)-1)<<34: slots98..108 */
.equ PG_DESCRIPTORS,64
.equ PG_CONTINUATIONS,768

/* rbp=node, rdi=owned future, edx=exact installed leaf. */
pg_future_admit:
    test rdi,rdi
    jz public_span_fail
    cmp edx,101
    je pg_future_certificate
    cmp edx,102
    je pg_future_hia
.if HIA_HAVE_HOST
    cmp edx,108
    je pg_future_hia
.endif
    jmp public_span_fail
pg_future_certificate:
.if HIA_HAVE_CERTIFICATE
    cmp [rdi+24],r15
    jne public_span_fail
    mov [rdi+456],r15
    jmp pg_future_node
.else
    jmp public_span_fail
.endif
pg_future_hia:
    cmp [rdi+456],r15
    jne public_span_fail
pg_future_node:
    mov rax,[rdi+432]
    test rax,rax
    jz pg_future_bind
    cmp rax,rbp
    jne public_span_fail
pg_future_bind:
    mov [rdi+432],rbp
    mov rax,[rdi+8]
    cmp rax,1
    je pg_future_admitted
    cmp rax,2
    jne public_span_fail
pg_future_admitted:
    ret

pg_future_poll:
    cmp edx,102
    je runtime_hia_request_poll
.if HIA_HAVE_CERTIFICATE
    cmp edx,101
    je runtime_certificate_request_poll
.endif
.if HIA_HAVE_HOST
    cmp edx,108
    je runtime_host_request_poll
.endif
    mov rax,-22
    ret
pg_future_reset:
    cmp edx,102
    je runtime_hia_request_reset
.if HIA_HAVE_CERTIFICATE
    cmp edx,101
    je runtime_certificate_request_reset
.endif
.if HIA_HAVE_HOST
    cmp edx,108
    je runtime_host_request_reset
.endif
    mov rax,-22
    ret

pump_generic_detach:
    PM_SAVE
    mov rbp,rdi
    mov rax,[r15+RG_WORK_HIGH]
    or rax,[r15+RG_OUTPUT_HIGH]
    mov rcx,PG_MASK
    and rax,rcx
    jnz pg_detach_present
    cmp qword ptr [rbp+PN_G_ACTIVE],0
    jne public_span_fail
    jmp pg_detach_done
pg_detach_present:
    mov r14,[rbp+PN_G_STORAGE]
    test r14,r14
    jnz pg_detach_existing
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae public_span_fail
    mov r14,rax
    mov [rbp+PN_G_STORAGE],rax
    mov rax,0x3130545347525348 /* HSRGST01 */
    mov [r14],rax
    mov qword ptr [r14+24],PG_COUNT
pg_detach_existing:
    cmp qword ptr [r14+56],0
    jne public_span_fail
    mov rcx,PG_MASK
    mov rax,[r15+RG_WORK_HIGH]
    and rax,rcx
    mov [r14+8],rax
    mov rax,[r15+RG_OUTPUT_HIGH]
    and rax,rcx
    mov [r14+16],rax
    mov qword ptr [r14+32],0
    mov qword ptr [r14+40],0
    mov qword ptr [r14+48],0
    cmp qword ptr [rbp+PN_G_ACTIVE],1
    jne pg_detach_idle_start
    mov rax,[r15+512+98*64+24]
    cmp rax,99
    je pg_detach_family
.if HIA_HAVE_CERTIFICATE
    cmp rax,100
    je pg_detach_family
.endif
.if HIA_HAVE_HOST
    cmp rax,103
    je pg_detach_family
.endif
    jmp public_span_fail
pg_detach_family:
    mov [r14+32],rax
pg_detach_idle_start:
    xor ebx,ebx
pg_detach_slot:
    mov rax,rbx
    add rax,PG_FIRST
    mov r13,rax
    shl rax,6
    lea rdx,[r15+rax+512]
    mov rsi,[r15+8]
    add rsi,rax
    cmp qword ptr [rbp+PN_G_ACTIVE],0
    jne pg_detach_slot_wait
    mov rax,[rdx]
    or rax,[rdx+8]
    jnz public_span_fail
    jmp pg_detach_slot_state
pg_detach_slot_wait:
    cmp r13,98
    je pg_detach_controller_wait
    cmp r13,[r14+32]
    je pg_detach_controller_wait
    cmp r13,101
    je pg_detach_leaf_wait
    cmp r13,102
    je pg_detach_leaf_wait
.if HIA_HAVE_HOST
    cmp r13,108
    je pg_detach_leaf_wait
.endif
    mov rax,[rdx]
    or rax,[rdx+8]
    jnz public_span_fail
    jmp pg_detach_slot_state
pg_detach_controller_wait:
    cmp qword ptr [rdx],1
    jne public_span_fail
    cmp qword ptr [rdx+8],2
    jne public_span_fail
    mov rdi,r13
    mov r8,rsi
    mov rsi,[rdx+24]
    call runtime_grow_extract_chain
    mov rsi,r8
    test eax,eax
    jnz public_span_fail
    jmp pg_detach_wait_result
pg_detach_leaf_wait:
    cmp qword ptr [rsi+8],0
    je pg_detach_slot_state
    cmp qword ptr [rdx],1
    jne public_span_fail
    cmp qword ptr [rdx+8],0
    jne public_span_fail
pg_detach_wait_result:
    mov eax,0xffffffdf
    cmp [rsi+48],rax
    jne public_span_fail
    cmp qword ptr [rsi+56],0
    jne public_span_fail
pg_detach_slot_state:
    cmp r13,101
    je pg_detach_future
    cmp r13,102
    je pg_detach_future
.if HIA_HAVE_HOST
    cmp r13,108
    je pg_detach_future
.endif
    jmp pg_detach_copy
pg_detach_future:
    mov rdi,[rsi+8]
    test rdi,rdi
    jz pg_detach_copy
    cmp qword ptr [r14+48],0
    jne public_span_fail
    mov [r14+40],r13
    mov [r14+48],rdi
    push rsi
    push rdx
    mov rdx,r13
    call pg_future_admit
    pop rdx
    pop rsi
    cmp qword ptr [rbp+PN_G_ACTIVE],0
    je pg_detach_future_settled
    cmp qword ptr [rdi+8],1
    jne public_span_fail
    jmp pg_detach_copy
pg_detach_future_settled:
    cmp qword ptr [rdi+8],2
    jne public_span_fail
pg_detach_copy:
    mov rax,rbx
    shl rax,6
    lea rdi,[r14+rax+PG_DESCRIPTORS]
    mov ecx,8
    rep movsq
    lea rdi,[r14+rax+PG_CONTINUATIONS]
    mov rsi,rdx
    mov ecx,8
    rep movsq
    mov rax,r13
    shl rax,6
    mov rdi,[r15+8]
    lea rdi,[rdi+rax+8]
    xor eax,eax
    mov ecx,7
    rep stosq
    mov rdi,rdx
    mov ecx,8
    rep stosq
    inc ebx
    cmp ebx,PG_COUNT
    jb pg_detach_slot
    cmp qword ptr [rbp+PN_G_ACTIVE],0
    je pg_detach_move_bits
    cmp qword ptr [r14+48],0
    je public_span_fail
pg_detach_move_bits:
    mov rax,PG_MASK
    not rax
    and [r15+RG_WORK_HIGH],rax
    and [r15+RG_OUTPUT_HIGH],rax
    mov qword ptr [r14+56],1
pg_detach_done:
    PM_RETURN

pump_generic_clear_idle:
    PM_SAVE
    mov rax,[r15+RG_WORK_HIGH]
    or rax,[r15+RG_OUTPUT_HIGH]
    mov rcx,PG_MASK
    test rax,rcx
    jnz public_span_fail
    xor ebx,ebx
pg_clear_next:
    mov rax,rbx
    add rax,PG_FIRST
    shl rax,6
    mov r13,[r15+8]
    add r13,rax
    lea r14,[r15+rax+512]
    mov rax,[r14]
    or rax,[r14+8]
    or rax,[r13+8]
    or rax,[r13+16]
    or rax,[r13+32]
    or rax,[r13+40]
    jnz public_span_fail
    inc ebx
    cmp ebx,PG_COUNT
    jb pg_clear_next
    PM_RETURN

pump_generic_restore:
    PM_SAVE
    mov rbp,rdi
    mov r14,[rbp+PN_G_STORAGE]
    test r14,r14
    jz pg_restore_absent
    cmp qword ptr [rbp+PN_G_ACTIVE],1
    jne public_span_fail
    cmp qword ptr [r14+56],1
    jne public_span_fail
    call pump_generic_clear_idle
    mov r14,[rbp+PN_G_STORAGE]
    mov rdi,[r14+48]
    mov rdx,[r14+40]
    call pg_future_admit
    xor ebx,ebx
pg_restore_slot:
    mov rax,rbx
    shl rax,6
    lea rsi,[r14+rax+PG_DESCRIPTORS]
    add rax,PG_FIRST*64
    mov r13,[r15+8]
    add r13,rax
    mov rdx,[rsi]
    cmp [r13],rdx
    jne public_span_fail
    mov rdi,r13
    mov ecx,8
    rep movsq
    lea rdi,[r15+rax+512]
    sub rax,PG_FIRST*64
    lea rsi,[r14+rax+PG_CONTINUATIONS]
    mov ecx,8
    rep movsq
    inc ebx
    cmp ebx,PG_COUNT
    jb pg_restore_slot
    mov rax,[r14+8]
    or [r15+RG_WORK_HIGH],rax
    mov rax,[r14+16]
    or [r15+RG_OUTPUT_HIGH],rax
    mov qword ptr [r14+56],0
    PM_RETURN
pg_restore_absent:
    cmp qword ptr [rbp+PN_G_ACTIVE],0
    jne public_span_fail
    PM_RETURN

pump_generic_pending:
    PM_SAVE
    mov rbp,rdi
    cmp qword ptr [rbp+PN_G_ACTIVE],1
    jne public_span_fail
    cmp qword ptr [rbp+PN_OWNERSHIP],3
    jne public_span_fail
    cmp qword ptr [rbp+PN_GENERATION],0
    je public_span_fail
    cmp qword ptr [rbp+PN_BOOTSTRAP],0
    jne public_span_fail
    mov r14,[rbp+PN_G_STORAGE]
    test r14,r14
    jz public_span_fail
    cmp qword ptr [r14+56],1
    jne public_span_fail
    mov rdi,[r14+48]
    mov rdx,[r14+40]
    call pg_future_admit
    cmp qword ptr [rdi+8],1
    jne public_span_fail
    cmp qword ptr [rbp+PN_CONTINUATION],1
    jne public_span_fail
    cmp qword ptr [rbp+PN_CONTINUATION+8],2
    jne public_span_fail
    cmp qword ptr [rbp+PN_CONTINUATION+24],98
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
    je pg_pending_existing
    cmp qword ptr [rbp+PN_STATE],0
    jne public_span_fail
    mov [rbp+PN_SEQUENCE],rax
    mov qword ptr [rbp+PN_STATE],1
    inc qword ptr [r12+PM_PENDING]
    jz public_span_fail
    jmp pg_pending_done
pg_pending_existing:
    cmp [rbp+PN_SEQUENCE],rax
    jne public_span_fail
pg_pending_done:
    mov qword ptr [rbp+PN_KIND],9
    mov qword ptr [rbp+PN_EXTENT],0
    PM_RETURN

pump_resume_generic:
    PM_SAVE
    mov rbp,rdi
    mov r13,rsi
    cmp qword ptr [rbp+PN_G_ACTIVE],1
    jne public_span_fail
    cmp r13,2
    je pg_resume_wake
    cmp r13,3
    jne public_span_fail
    cmp qword ptr [r12+PM_PHASE],3
    jb public_span_fail
    cmp qword ptr [rbp+PN_FUTURE_DROPPED],1
    jne public_span_fail
    jmp pg_resume_install
pg_resume_wake:
    cmp qword ptr [r12+PM_PHASE],3
    jae public_span_fail
    mov rax,[rbp+PN_G_STORAGE]
    test rax,rax
    jz public_span_fail
    mov rax,[rax+48]
    test rax,rax
    jz public_span_fail
    cmp qword ptr [rax+8],2
    jne public_span_fail
pg_resume_install:
    mov rdi,rbp
    call pump_restore_frontend
    mov [r12+PM_CURRENT],rbp
    mov rdi,[rbp+PN_INPUT]
    mov rsi,[rbp+PN_INPUT_LENGTH]
    mov r8d,18
    mov r9,r13
    call runtime_grow_suspended
    cmp eax,0xffffffdf
    je pg_resume_detach
    cmp eax,64
    jne public_span_fail
    mov qword ptr [rbp+PN_G_ACTIVE],0
    cmp qword ptr [r12+PM_PENDING],0
    je public_span_fail
    dec qword ptr [r12+PM_PENDING]
pg_resume_detach:
    mov rdi,rbp
    call pump_detach_frontend
    mov rdi,rbp
    call pump_handle_frontend
    mov qword ptr [r12+PM_CURRENT],0
    PM_RETURN

pump_service_generic:
    PM_SAVE
    cmp qword ptr [r12+PM_PHASE],3
    jae pg_service_done
.if HIA_HAVE_CERTIFICATE
    mov rdi,[r12+PM_CERT_HUB]
    call runtime_certificate_hub_service
    cmp rax,1
    ja public_span_fail
.endif
    mov rbp,[r12+PM_ALL]
pg_service_next:
    test rbp,rbp
    jz pg_service_done
    mov r14,[rbp+PN_NEXT]
    cmp qword ptr [rbp+PN_STATE],1
    jne pg_service_advance
    cmp qword ptr [rbp+PN_G_ACTIVE],1
    jne pg_service_advance
    mov rax,[rbp+PN_G_STORAGE]
    test rax,rax
    jz public_span_fail
    cmp qword ptr [rax+56],1
    jne public_span_fail
    mov rdi,[rax+48]
    mov rdx,[rax+40]
    call pg_future_admit
    mov rax,[rbp+PN_G_STORAGE]
    mov rdx,[rax+40]
    call pg_future_poll
    cmp rax,1
    je pg_service_advance
    test rax,rax
    jnz public_span_fail
    mov rdi,rbp
    mov esi,2
    call pump_resume_node
pg_service_advance:
    mov rbp,r14
    jmp pg_service_next
pg_service_done:
    PM_RETURN

/* A shared service can hold another future's terminal response. During EOF
 * every retained generic future receives a real drop turn before waiting. */
pump_service_generic_drop:
    PM_SAVE
    cmp qword ptr [r12+PM_PHASE],3
    jne public_span_fail
    mov rbp,[r12+PM_ALL]
pg_drop_next:
    test rbp,rbp
    jz pg_drop_done
    mov r14,[rbp+PN_NEXT]
    cmp qword ptr [rbp+PN_G_ACTIVE],1
    jne pg_drop_advance
    mov rdi,rbp
    mov esi,3
    call pump_resume_node
pg_drop_advance:
    mov rbp,r14
    jmp pg_drop_next
pg_drop_done:
    PM_RETURN

pump_generic_retire:
    PM_SAVE
    mov rbp,rdi
    cmp qword ptr [rbp+PN_G_ACTIVE],0
    jne public_span_fail
    mov r14,[rbp+PN_G_STORAGE]
    test r14,r14
    jz pg_retire_done
    cmp qword ptr [r14+56],1
    jne public_span_fail
    mov rdi,[r14+48]
    test rdi,rdi
    jz pg_retire_rows
    mov rdx,[r14+40]
    call pg_future_admit
    cmp qword ptr [rdi+8],2
    jne public_span_fail
    mov qword ptr [rdi+432],0
    mov rdx,[r14+40]
    call pg_future_reset
    test rax,rax
    jnz public_span_fail
pg_retire_rows:
    xor ebx,ebx
pg_retire_slot:
    mov rax,rbx
    shl rax,6
    lea r13,[r14+rax+PG_DESCRIPTORS]
    lea rdx,[r14+rax+PG_CONTINUATIONS]
    mov rax,[rdx]
    or rax,[rdx+8]
    jnz public_span_fail
    lea rcx,[rbx+PG_FIRST-64]
    bt [r14+8],rcx
    jnc pg_retire_output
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
pg_retire_output:
    lea rcx,[rbx+PG_FIRST-64]
    bt [r14+16],rcx
    jnc pg_retire_advance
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
pg_retire_advance:
    inc ebx
    cmp ebx,PG_COUNT
    jb pg_retire_slot
    mov rdi,r14
    mov esi,8192
    mov eax,11
    syscall
    test rax,rax
    jnz public_span_fail
    mov qword ptr [rbp+PN_G_STORAGE],0
pg_retire_done:
    PM_RETURN

pump_close_generic:
    PM_SAVE
pg_close_hia_again:
    lea rdi,[r12+PM_HIA_HUB]
    call runtime_hia_public_close
    test rax,rax
    jz pg_close_hia_reaped
    cmp rax,1
    jne public_span_fail
    call pump_wait
    jmp pg_close_hia_again
pg_close_hia_reaped:
    lea rdi,[r12+PM_HIA_HUB]
    call runtime_hia_public_release
    test rax,rax
    jnz public_span_fail
.if HIA_HAVE_CERTIFICATE
    mov rdi,[r12+PM_CERT_HUB]
    call runtime_certificate_hub_close
    test rax,rax
    jnz public_span_fail
pg_close_certificate_again:
    mov rdi,[r12+PM_CERT_HUB]
    call runtime_certificate_hub_service
    cmp rax,1
    ja public_span_fail
    mov rdi,[r12+PM_CERT_HUB]
    call runtime_certificate_hub_destroy
    test rax,rax
    jz pg_close_certificate_done
    cmp eax,0xfffffff8
    jne public_span_fail
    call pump_wait
    jmp pg_close_certificate_again
pg_close_certificate_done:
    mov qword ptr [r12+PM_CERT_HUB],0
.endif
.if HIA_HAVE_HOST
    lea rdi,[r12+PM_HOST_HUB]
    call runtime_host_public_close
    test rax,rax
    jnz public_span_fail
.endif
    PM_RETURN
