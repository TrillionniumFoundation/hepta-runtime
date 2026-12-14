# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Original HIA master parent plus its owned root worker. All filesystem policy
# remains in the two admitted HIA images; no filesystem syscall executes here.
.intel_syntax noprefix
.equ PA_BYTES,1179648
.equ PA_MAGIC,0x3130303050524d48
.equ PA_SELF,8
.equ PA_CODE,16
.equ PA_WORKER,24
.equ PA_ROOT,32
.equ PA_LOCK,40
.equ PA_STATUS,48
.equ PA_RESULT,56
.equ PA_ERROR,64
.equ PA_SEQUENCE,72
.equ PA_EFFECT,80
.equ PA_FLAGS,88
.equ PA_INPUT_LENGTH,96
.equ PA_SPAN,104
.equ PA_TICKET,112
.equ PA_ROOT_STARTED,120
.equ PA_OBSERVER,128
.equ PA_OPAQUE,136
.equ PA_SERIAL,144
.equ PA_CLOSED,152
.equ PA_CLOCK,160
.equ PA_KIND,176
.equ PA_INPTR,184
.equ PA_EVENT_VALUE,192
.equ PA_INPUT,256
.equ PA_OUTPUT,65920
.equ PA_ACK,149120
.equ PA_WORK,232320
.equ PA_REPLY,428928
.equ PA_WVIEW,433280
.equ PA_RECORD,434176
# This trailer was reserved zero in the exact 1f7e58 worker ABI. A persistent
# single parent claim prevents another state from renewing its root custody.
.equ RW_PARENT_CLAIM,200
.section .text
.macro PA_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
.endm
pa_return:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
pa_unlock:
    mov qword ptr [rbp+PA_LOCK],0
    jmp pa_return
pa_bad:
    mov rax,-22
    jmp pa_return
pa_bad_locked:
    mov rax,-22
    jmp pa_unlock
pa_busy:
    mov rax,-16
    jmp pa_return
pa_busy_locked:
    mov rax,-16
    jmp pa_unlock
pa_fault:
    mov qword ptr [rbp+PA_STATUS],3
    mov qword ptr [rbp+PA_ERROR],71
    mov eax,3
    jmp pa_unlock
pa_identity:
    test rbp,rbp
    jz .Lpa_identity_bad
    cmp rsi,PA_BYTES
    jne .Lpa_identity_bad
    mov rax,PA_MAGIC
    cmp [rbp],rax
    jne .Lpa_identity_bad
    cmp [rbp+PA_SELF],rbp
    jne .Lpa_identity_bad
    mov rdx,[rbp+PA_WORKER]
    test rdx,rdx
    jz .Lpa_identity_bad
    cmp [rdx+RW_PARENT_CLAIM],rbp
    jne .Lpa_identity_bad
    xor eax,eax
    ret
.Lpa_identity_bad:
    mov rax,-22
    ret
pa_claim:
    xor eax,eax
    mov edx,1
    lock cmpxchg [rbp+PA_LOCK],rdx
    ret
.global ssh_master_root_start
.type ssh_master_root_start,@function
ssh_master_root_start:
    PA_SAVE
    mov rbp,rdi
    test rbp,rbp
    jz pa_bad
    cmp rsi,PA_BYTES
    jne pa_bad
    test rdx,rdx
    jz pa_bad
    test rcx,rcx
    jz pa_bad
    cmp r8,128
    jb pa_bad
    cmp r8,65664
    ja pa_bad
    test r9,r9
    jz pa_bad
    mov r12,rdx
    mov r13,rcx
    mov r14,r8
    mov r15,r9
    # The parent storage cannot overlap either independently leased object.
    mov rax,rbp
    add rax,PA_BYTES
    jc pa_bad
    mov rdx,[r15]
    test rdx,rdx
    jz pa_bad
    mov rcx,rdx
    add rcx,16384
    jc pa_bad
    cmp rax,rdx
    jbe .Lpa_worker_disjoint
    cmp rcx,rbp
    ja pa_bad
.Lpa_worker_disjoint:
    mov rdx,[r15+8]
    test rdx,rdx
    jz pa_bad
    mov rcx,rdx
    add rcx,57344
    jc pa_bad
    cmp rax,rdx
    jbe .Lpa_root_disjoint
    cmp rcx,rbp
    ja pa_bad
.Lpa_root_disjoint:
    xor ecx,ecx
.Lpa_new_zero:
    cmp qword ptr [rbp+rcx],0
    jne pa_bad
    add ecx,8
    cmp ecx,PA_BYTES
    jb .Lpa_new_zero
    mov rdi,[r15]
    test rdi,rdi
    jz pa_bad
    mov esi,16384
    lea rdx,[rbp+PA_WVIEW]
    mov ecx,128
    call ssh_root_worker_view
    test rax,rax
    jnz pa_return
    mov rax,[rbp+PA_WVIEW+16]
    cmp rax,[r15+8]
    jne pa_bad
    cmp qword ptr [rbp+PA_WVIEW+40],1
    jne pa_busy
    cmp qword ptr [rbp+PA_WVIEW+48],0
    jne pa_busy
    cmp qword ptr [rbp+PA_WVIEW+56],0
    jne pa_busy
    cmp qword ptr [rbp+PA_WVIEW+80],0
    jne pa_busy
    cmp qword ptr [rbp+PA_WVIEW+88],0
    jne pa_busy
    call pa_claim
    jne pa_busy
    mov rdx,[r15]
    xor eax,eax
    lock cmpxchg [rdx+RW_PARENT_CLAIM],rbp
    jne pa_busy_locked
    mov rax,PA_MAGIC
    mov [rbp],rax
    mov [rbp+PA_SELF],rbp
    mov [rbp+PA_CODE],r12
    mov [rbp+PA_WORKER],rdx
    mov rax,[r15+8]
    mov [rbp+PA_ROOT],rax
    mov rax,[r15+16]
    mov [rbp+PA_OBSERVER],rax
    mov rax,[r15+24]
    mov [rbp+PA_OPAQUE],rax
    lea rdi,[rbp+PA_INPUT]
    mov rsi,r13
    mov rcx,r14
    cld
    rep movsb
    mov qword ptr [rbp+PA_KIND],0
    mov [rbp+PA_INPUT_LENGTH],r14
    lea rdi,[rbp+PA_INPUT]
    call pa_invoke
    call pa_accept
    jmp pa_unlock
.global ssh_master_root_flags
.type ssh_master_root_flags,@function
ssh_master_root_flags:
    PA_SAVE
    mov rbp,rdi
    mov r12,rdx
    call pa_identity
    test rax,rax
    jnz pa_return
    cmp r12,3
    ja pa_bad
    # Sticky flag publication is independent of parent/worker execution.
    lock or [rbp+PA_FLAGS],r12
    xor eax,eax
    jmp pa_return
.global ssh_master_root_poll
.type ssh_master_root_poll,@function
ssh_master_root_poll:
    PA_SAVE
    mov rbp,rdi
    call pa_identity
    test rax,rax
    jnz pa_return
    call pa_claim
    jne pa_busy
    mov rax,[rbp+PA_STATUS]
    cmp rax,1
    jne pa_unlock
    cmp qword ptr [rbp+PA_TICKET],0
    je .Lpa_submit_original
    mov rdi,[rbp+PA_WORKER]
    mov esi,16384
    mov rdx,[rbp+PA_TICKET]
    lea rcx,[rbp+PA_REPLY]
    mov r8d,4352
    call ssh_root_worker_poll
    cmp rax,2
    je .Lpa_root_pending
    test rax,rax
    jnz pa_fault
    # Consume only this already-delivered notification; never retire its ticket
    # because a wake diagnostic occurred after acceptance.
    mov rdi,[rbp+PA_WORKER]
    mov esi,16384
    lea rdx,[rbp+PA_WVIEW]
    mov ecx,128
    call ssh_root_worker_view
    test rax,rax
    jnz pa_fault
    mov rdi,[rbp+PA_WVIEW+24]
    lea rsi,[rbp+PA_EVENT_VALUE]
    mov edx,8
    xor eax,eax
    syscall
    mov rax,[rbp+PA_REPLY+8]
    cmp rax,[rbp+PA_WORKER]
    jne pa_fault
    mov rax,[rbp+PA_REPLY+16]
    cmp rax,[rbp+PA_TICKET]
    jne pa_fault
    mov qword ptr [rbp+PA_TICKET],0
    mov rax,[rbp+PA_REPLY+32]
    cmp rax,[rbp+PA_REPLY+40]
    jne pa_fault
    cmp rax,2
    je .Lpa_submit_step
    test rax,rax
    jnz pa_fault
    mov rax,[rbp+PA_REPLY+72]
    cmp rax,[rbp+PA_ROOT]
    jne pa_fault
    mov r12,[rbp+PA_REPLY+88]
    cmp r12,128
    jb pa_fault
    cmp r12,4224
    ja pa_fault
    mov rax,0x31303052524d5348
    cmp [rbp+PA_REPLY+128],rax
    jne pa_fault
    mov r13,r12
    lea rsi,[rbp+PA_REPLY+128]
    jmp pa_build_ack
.Lpa_submit_original:
    mov rax,0x31303051524d5348
    cmp [rbp+PA_OUTPUT+64],rax
    jne pa_fault
    mov rdx,[rbp+PA_OUTPUT+72]
    cmp rdx,1
    ja pa_fault
    test rdx,rdx
    jnz .Lpa_submit_remove
    cmp qword ptr [rbp+PA_ROOT_STARTED],0
    jne pa_fault
    xor edx,edx
    jmp .Lpa_submit_payload
.Lpa_submit_remove:
    cmp qword ptr [rbp+PA_ROOT_STARTED],1
    jne pa_fault
    mov edx,2
.Lpa_submit_payload:
    lea rcx,[rbp+PA_OUTPUT+64]
    mov r8,[rbp+PA_OUTPUT+24]
    jmp .Lpa_queue
.Lpa_submit_step:
    mov edx,1
    xor ecx,ecx
    xor r8d,r8d
.Lpa_queue:
    mov rdi,[rbp+PA_WORKER]
    mov esi,16384
    call ssh_root_worker_queue
    test rax,rax
    jle pa_fault
    mov [rbp+PA_TICKET],rax
    mov qword ptr [rbp+PA_ROOT_STARTED],1
.Lpa_root_pending:
    mov eax,1
    jmp pa_unlock
.global ssh_master_root_ack
.type ssh_master_root_ack,@function
ssh_master_root_ack:
    PA_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,r8
    mov r14,rcx
    call pa_identity
    test rax,rax
    jnz pa_return
    cmp r13,83072
    ja pa_bad
    test r13,r13
    jz .Lpa_ack_lock
    test r14,r14
    jz pa_bad
.Lpa_ack_lock:
    call pa_claim
    jne pa_busy
    cmp qword ptr [rbp+PA_STATUS],2
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_EFFECT],1
    je pa_bad_locked
    mov rsi,r14
pa_build_ack:
    lea rdi,[rbp+PA_ACK+128]
    mov rcx,r13
    cld
    rep movsb
    lea rdi,[rbp+PA_ACK]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov rax,0x313030414f4d5348
    mov [rbp+PA_ACK],rax
    mov rax,[rbp+PA_OUTPUT+48]
    mov [rbp+PA_ACK+8],rax
    mov rax,[rbp+PA_SEQUENCE]
    mov [rbp+PA_ACK+16],rax
    mov rax,[rbp+PA_EFFECT]
    mov [rbp+PA_ACK+24],rax
    mov [rbp+PA_ACK+32],r12
    mov [rbp+PA_ACK+40],r13
    mov edi,1
    lea rsi,[rbp+PA_CLOCK]
    mov eax,228
    syscall
    test rax,rax
    jnz pa_fault
    mov rax,[rbp+PA_CLOCK]
    mov [rbp+PA_ACK+48],rax
    mov rax,[rbp+PA_CLOCK+8]
    mov [rbp+PA_ACK+56],rax
    mov rax,[rbp+PA_FLAGS]
    mov [rbp+PA_ACK+64],rax
    lea rax,[r13+128]
    mov [rbp+PA_INPUT_LENGTH],rax
    mov qword ptr [rbp+PA_KIND],2
    lea rdi,[rbp+PA_ACK]
    call pa_invoke
    call pa_accept
    jmp pa_unlock
.global ssh_master_root_advance
.type ssh_master_root_advance,@function
ssh_master_root_advance:
    PA_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    call pa_identity
    test rax,rax
    jnz pa_return
    test r12,r12
    jz pa_bad
    cmp r13,128
    jne pa_bad
    call pa_claim
    jne pa_busy
    cmp qword ptr [rbp+PA_STATUS],0
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_OUTPUT+8],2
    jae pa_busy_locked
    lea rdi,[rbp+PA_INPUT]
    mov rsi,r12
    mov ecx,16
    cld
    rep movsq
    mov rax,[rbp+PA_FLAGS]
    or [rbp+PA_INPUT+120],rax
    mov qword ptr [rbp+PA_INPUT_LENGTH],128
    mov qword ptr [rbp+PA_KIND],1
    lea rdi,[rbp+PA_INPUT]
    call pa_invoke
    call pa_accept
    jmp pa_unlock
.global ssh_master_root_view
.type ssh_master_root_view,@function
ssh_master_root_view:
    PA_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    call pa_identity
    test rax,rax
    jnz pa_return
    test r12,r12
    jz pa_bad
    cmp r13,83328
    jne pa_bad
    call pa_claim
    jne pa_busy
    mov rdi,r12
    xor eax,eax
    mov ecx,16
    cld
    rep stosq
    mov rax,0x31305650524d5348
    mov [r12],rax
    mov [r12+8],rbp
    mov rax,[rbp+PA_STATUS]
    mov [r12+16],rax
    mov rax,[rbp+PA_RESULT]
    mov [r12+24],rax
    mov rax,[rbp+PA_ERROR]
    mov [r12+32],rax
    mov rax,[rbp+PA_SEQUENCE]
    mov [r12+40],rax
    mov rax,[rbp+PA_EFFECT]
    mov [r12+48],rax
    mov rax,[rbp+PA_FLAGS]
    mov [r12+56],rax
    mov rax,[rbp+PA_WORKER]
    mov [r12+64],rax
    mov rax,[rbp+PA_ROOT]
    mov [r12+72],rax
    mov rax,[rbp+PA_TICKET]
    mov [r12+80],rax
    mov rax,[rbp+PA_SPAN]
    mov [r12+88],rax
    mov rax,[rbp+PA_CLOSED]
    mov [r12+96],rax
    mov rax,[rbp+PA_SERIAL]
    mov [r12+104],rax
    lea rsi,[rbp+PA_OUTPUT]
    lea rdi,[r12+128]
    mov ecx,83200/8
    rep movsq
    mov rax,[rbp+PA_STATUS]
    jmp pa_unlock
.global ssh_master_root_retire
.type ssh_master_root_retire,@function
ssh_master_root_retire:
    PA_SAVE
    mov rbp,rdi
    call pa_identity
    test rax,rax
    jnz pa_return
    call pa_claim
    jne pa_busy
    cmp qword ptr [rbp+PA_STATUS],5
    je .Lpa_retired
    cmp qword ptr [rbp+PA_STATUS],4
    je .Lpa_join
    cmp qword ptr [rbp+PA_TICKET],0
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_STATUS],3
    je .Lpa_unused_fault
    cmp qword ptr [rbp+PA_STATUS],0
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_OUTPUT+8],2
    jne pa_busy_locked
    mov rax,[rbp+PA_OUTPUT+88]
    test rax,rax
    jz .Lpa_check_original_child
    cmp rax,3
    jne pa_busy_locked
.Lpa_check_original_child:
    cmp qword ptr [rbp+PA_OUTPUT+64],0
    je .Lpa_check_descriptors
    cmp qword ptr [rbp+PA_OUTPUT+72],1
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_OUTPUT+80],1
    jne pa_busy_locked
.Lpa_check_descriptors:
    cmp qword ptr [rbp+PA_OUTPUT+224],-1
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_OUTPUT+232],-1
    jne pa_busy_locked
    jmp .Lpa_close_worker
.Lpa_unused_fault:
    xor ecx,ecx
.Lpa_unused_work:
    cmp qword ptr [rbp+PA_WORK+rcx],0
    jne pa_busy_locked
    add ecx,8
    cmp ecx,196608
    jb .Lpa_unused_work
.Lpa_close_worker:
    mov rdi,[rbp+PA_WORKER]
    mov esi,16384
    call ssh_root_worker_close
    cmp rax,2
    jne pa_unlock
    mov qword ptr [rbp+PA_CLOSED],1
    mov qword ptr [rbp+PA_STATUS],4
.Lpa_join:
    mov rdi,[rbp+PA_WORKER]
    mov esi,16384
    call ssh_root_worker_join
    cmp rax,2
    je .Lpa_join_pending
    test rax,rax
    jnz pa_unlock
    mov qword ptr [rbp+PA_STATUS],5
.Lpa_retired:
    mov eax,5
    jmp pa_unlock
.Lpa_join_pending:
    mov eax,4
    jmp pa_unlock
pa_accept:
    mov [rbp+PA_RESULT],rax
    cmp eax,0xffffffdf
    je .Lpa_accept_effect
    cmp eax,256
    jb .Lpa_accept_fault
    cmp eax,512
    ja .Lpa_accept_fault
    mov [rbp+PA_SPAN],rax
    mov rax,0x313030524f4d5348
    cmp [rbp+PA_OUTPUT],rax
    jne .Lpa_accept_fault
    mov qword ptr [rbp+PA_STATUS],0
    xor eax,eax
    ret
.Lpa_accept_effect:
    mov rax,0x313030454f4d5348
    cmp [rbp+PA_OUTPUT],rax
    jne .Lpa_accept_fault
    mov rax,[rbp+PA_OUTPUT+24]
    cmp rax,83072
    ja .Lpa_accept_fault
    add rax,64
    mov [rbp+PA_SPAN],rax
    mov rax,[rbp+PA_OUTPUT+16]
    mov [rbp+PA_SEQUENCE],rax
    mov rax,[rbp+PA_OUTPUT+8]
    mov [rbp+PA_EFFECT],rax
    mov edx,2
    cmp rax,1
    jne .Lpa_accept_status
    mov edx,1
.Lpa_accept_status:
    mov [rbp+PA_STATUS],rdx
    mov rax,rdx
    ret
.Lpa_accept_fault:
    mov qword ptr [rbp+PA_STATUS],3
    mov qword ptr [rbp+PA_ERROR],71
    cmp dword ptr [rbp+PA_RESULT],0xffffffff
    jne .Lpa_accept_fault_return
    mov qword ptr [rbp+PA_ERROR],22
.Lpa_accept_fault_return:
    mov eax,3
    ret
# Complete before/after native HIA snapshots. This observer is an internal
# optional capability and executes no code when absent in production.
pa_invoke:
    push rbx
    push r12
    push r13
    sub rsp,16
    mov [rbp+PA_INPTR],rdi
    cmp qword ptr [rbp+PA_OBSERVER],0
    je .Lpa_invoke_native
    lea rdi,[rbp+PA_RECORD]
    xor eax,eax
    mov ecx,16
    cld
    rep stosq
    mov rax,0x313030304a504d48
    mov [rbp+PA_RECORD],rax
    mov rax,[rbp+PA_INPUT_LENGTH]
    add rax,279808
    shl rax,1
    add rax,128
    mov [rbp+PA_RECORD+8],rax
    mov [rbp+PA_RECORD+16],rbp
    inc qword ptr [rbp+PA_SERIAL]
    mov rax,[rbp+PA_SERIAL]
    mov [rbp+PA_RECORD+24],rax
    mov rax,[rbp+PA_INPUT_LENGTH]
    mov [rbp+PA_RECORD+32],rax
    mov qword ptr [rbp+PA_RECORD+40],196608
    mov qword ptr [rbp+PA_RECORD+48],83200
    mov rax,[rbp+PA_KIND]
    mov [rbp+PA_RECORD+64],rax
    mov rax,[rbp+PA_FLAGS]
    mov [rbp+PA_RECORD+72],rax
    lea rdi,[rbp+PA_RECORD+128]
    call pa_snapshot
.Lpa_invoke_native:
    mov rdi,[rbp+PA_INPTR]
    mov rsi,[rbp+PA_INPUT_LENGTH]
    lea rdx,[rbp+PA_OUTPUT]
    mov ecx,83200
    lea r8,[rbp+PA_WORK]
    mov r9d,196608
    call [rbp+PA_CODE]
    mov r13,rax
    cmp qword ptr [rbp+PA_OBSERVER],0
    je .Lpa_invoke_done
    mov [rbp+PA_RECORD+56],rax
    mov rax,[rbp+PA_INPUT_LENGTH]
    lea rdi,[rbp+PA_RECORD+279936]
    add rdi,rax
    call pa_snapshot
    mov rdi,[rbp+PA_OPAQUE]
    lea rsi,[rbp+PA_RECORD]
    mov rdx,[rbp+PA_RECORD+8]
    call [rbp+PA_OBSERVER]
.Lpa_invoke_done:
    mov rax,r13
    add rsp,16
    pop r13
    pop r12
    pop rbx
    ret
pa_snapshot:
    mov rsi,[rbp+PA_INPTR]
    mov rcx,[rbp+PA_INPUT_LENGTH]
    cld
    rep movsb
    lea rsi,[rbp+PA_WORK]
    mov ecx,196608/8
    rep movsq
    lea rsi,[rbp+PA_OUTPUT]
    mov ecx,83200/8
    rep movsq
    ret
.section .note.GNU-stack,"",@progbits
