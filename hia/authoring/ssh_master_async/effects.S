# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Trusted physical boundary around the unchanged HIA master children.
# State, child, original worker, code and parent remain leased through join.
.equ ME_BYTES,1048576
.equ ME_MAGIC,0x3130303046454d48
.equ ME_SELF,8
.equ ME_WORKER,16
.equ ME_PARENT,24
.equ ME_WIRE_CODE,32
.equ ME_CONTROL_CODE,40
.equ ME_GROUP_CODE,48
.equ ME_LOCK,56
.equ ME_STATUS,64
.equ ME_EFFECT,72
.equ ME_GENERATION,80
.equ ME_SEQUENCE,88
.equ ME_VALUE,96
.equ ME_PAYLOAD_LENGTH,104
.equ ME_WAIT_FD,152
.equ ME_ERROR,160
.equ ME_OBSERVER,176
.equ ME_OPAQUE,184
.equ ME_SERIAL,192
.equ ME_KIND,200
.equ ME_INPTR,208
.equ ME_INLEN,216
.equ ME_CODEPTR,224
.equ ME_WORKPTR,232
.equ ME_WORKLEN,240
.equ ME_OUTPTR,248
.equ ME_TICKET,256
.equ ME_DELIVERED,264
.equ ME_STEPS,272
.equ ME_API_LOCK,280
.equ ME_NOTIFICATION,288
.equ ME_GROUP_LIVE,296
.equ ME_OUTLEN,304
.equ ME_STEP_TID,312
.equ ME_GROUP_OBSERVER,320
.equ ME_GROUP_OPAQUE,328
.equ ME_STEP_SP,336
.equ ME_HIA_CALLS,344
.equ ME_ACTIVE_TICKET,352
.equ ME_RECEIPTS,360
.section .text
.macro ME_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
.endm
me_return:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
me_unlock:
    mov qword ptr [rbp+ME_LOCK],0
    jmp me_return
me_api_return:
    mov qword ptr [rbp+ME_API_LOCK],0
    jmp me_return
me_bad:
    mov rax,-22
    jmp me_return
me_busy:
    mov rax,-16
    jmp me_return
me_bad_locked:
    mov rax,-22
    jmp me_unlock
me_busy_locked:
    mov rax,-16
    jmp me_unlock
me_identity:
    test rbp,rbp
    jz .Lme_identity_bad
    cmp rsi,ME_BYTES
    jne .Lme_identity_bad
    mov rax,ME_MAGIC
    cmp [rbp],rax
    jne .Lme_identity_bad
    cmp [rbp+ME_SELF],rbp
    jne .Lme_identity_bad
    mov rdx,[rbp+ME_WORKER]
    test rdx,rdx
    jz .Lme_identity_bad
    mov rax,0x31303030574b5248
    cmp [rdx],rax
    jne .Lme_identity_bad
    cmp [rdx+8],rdx
    jne .Lme_identity_bad
    cmp [rdx+216],rbp
    jne .Lme_identity_bad
    cmp qword ptr [rdx+224],ME_BYTES
    jne .Lme_identity_bad
    xor eax,eax
    ret
.Lme_identity_bad:
    mov rax,-22
    ret
me_claim:
    xor eax,eax
    mov edx,1
    lock cmpxchg [rbp+ME_LOCK],rdx
    ret
me_api_claim:
    xor eax,eax
    mov edx,1
    lock cmpxchg [rbp+ME_API_LOCK],rdx
    ret
# Pure initialization. Binding is a separate immutable claim on the worker.
.global ssh_master_effects_init
.type ssh_master_effects_init,@function
ssh_master_effects_init:
    ME_SAVE
    mov rbp,rdi
    test rbp,rbp
    jz me_bad
    cmp rsi,ME_BYTES
    jne me_bad
    test rdx,rdx
    jz me_bad
    mov r15,rdx
    mov r12,[r15]
    test r12,r12
    jz me_bad
    mov r13,[r15+8]
    test r13,r13
    jz me_bad
    mov rax,0x31303030574b5248
    cmp [r12],rax
    jne me_bad
    cmp [r12+8],r12
    jne me_bad
    cmp qword ptr [r12+176],1
    jne me_busy
    cmp qword ptr [r12+96],0
    jne me_busy
    cmp qword ptr [r12+80],0
    jne me_busy
    cmp qword ptr [r12+200],0
    jne me_busy
    cmp qword ptr [r12+216],0
    jne me_busy
    xor ecx,ecx
.Lme_check_codes:
    cmp qword ptr [r15+rcx+16],0
    je me_bad
    add ecx,8
    cmp ecx,24
    jb .Lme_check_codes
    mov r14,rbp
    add r14,ME_BYTES
    jc me_bad
    mov rax,r12
    add rax,16384
    jc me_bad
    cmp r14,r12
    jbe .Lme_disjoint_parent
    cmp rax,rbp
    ja me_bad
.Lme_disjoint_parent:
    mov rax,r13
    add rax,1179648
    jc me_bad
    cmp r14,r13
    jbe .Lme_disjoint_root
    cmp rax,rbp
    ja me_bad
.Lme_disjoint_root:
    mov rdx,[r12+16]
    mov rax,rdx
    add rax,57344
    jc me_bad
    cmp r14,rdx
    jbe .Lme_zero_start
    cmp rax,rbp
    ja me_bad
.Lme_zero_start:
    xor ecx,ecx
.Lme_zero:
    cmp qword ptr [rbp+rcx],0
    jne me_bad
    add ecx,8
    cmp ecx,ME_BYTES
    jb .Lme_zero
    call me_claim
    jne me_busy
    cmp qword ptr [rbp],0
    jne me_bad_locked
    mov rax,ME_MAGIC
    mov [rbp],rax
    mov [rbp+ME_SELF],rbp
    mov [rbp+ME_WORKER],r12
    mov [rbp+ME_PARENT],r13
    mov rax,[r15+16]
    mov [rbp+ME_WIRE_CODE],rax
    mov rax,[r15+24]
    mov [rbp+ME_CONTROL_CODE],rax
    mov rax,[r15+32]
    mov [rbp+ME_GROUP_CODE],rax
    mov rax,[r15+40]
    mov [rbp+ME_OBSERVER],rax
    mov rax,[r15+48]
    mov [rbp+ME_OPAQUE],rax
    mov rax,[r15+56]
    mov [rbp+ME_GROUP_OBSERVER],rax
    mov rax,[r15+64]
    mov [rbp+ME_GROUP_OPAQUE],rax
    mov rax,[r12+288]
    mov [rbp+ME_MO_SIGMASK],rax
    mov qword ptr [rbp+ME_MO_CHILD+48],-1
    mov qword ptr [rbp+ME_MO_CHILD+56],-1
    mov qword ptr [rbp+ME_MO_PIPES],-1
    mov qword ptr [rbp+ME_MO_PIPES+8],-1
    mov qword ptr [rbp+ME_SM_PIDFD],-1
    mov qword ptr [rbp+ME_WAIT_FD],-1
    xor eax,eax
    jmp me_unlock
# Capture the complete selected parent frame. A caller cannot supply a forged
# effect or substitute a new generation. No selected physical effect runs here.
.global ssh_master_effects_prepare
.type ssh_master_effects_prepare,@function
ssh_master_effects_prepare:
    ME_SAVE
    mov rbp,rdi
    call me_identity
    test rax,rax
    jnz me_return
    call me_claim
    jne me_busy
    cmp qword ptr [rbp+ME_STATUS],0
    jne me_busy_locked
    cmp qword ptr [rbp+ME_TICKET],0
    jne me_busy_locked
    mov rdi,[rbp+ME_PARENT]
    mov esi,1179648
    lea rdx,[rbp+ME_ME_PARENT_VIEW]
    mov ecx,83328
    call ssh_master_root_view
    cmp rax,2
    jne .Lme_prepare_return
    cmp qword ptr [rbp+ME_ME_PARENT_VIEW+80],0
    jne me_bad_locked
    mov rax,[rbp+ME_ME_PARENT_VIEW+64]
    cmp rax,[rbp+ME_WORKER]
    jne me_bad_locked
    lea r12,[rbp+ME_ME_PARENT_VIEW+128]
    mov rax,0x313030454f4d5348
    cmp [r12],rax
    jne me_bad_locked
    mov rax,[r12+24]
    cmp rax,83072
    ja me_bad_locked
    add rax,64
    cmp rax,[rbp+ME_ME_PARENT_VIEW+88]
    jne me_bad_locked
    mov r13,[r12+8]
    cmp r13,2
    jb me_bad_locked
    cmp r13,11
    ja me_bad_locked
    cmp r13,8
    je me_bad_locked
    mov rax,[r12+16]
    cmp rax,[rbp+ME_SEQUENCE]
    jbe me_bad_locked
    mov rdx,[r12+48]
    test rdx,rdx
    jz me_bad_locked
    cmp qword ptr [rbp+ME_GENERATION],0
    je .Lme_prepare_generation
    cmp rdx,[rbp+ME_GENERATION]
    jne me_bad_locked
.Lme_prepare_generation:
    mov [rbp+ME_SEQUENCE],rax
    mov [rbp+ME_GENERATION],rdx
    mov [rbp+ME_EFFECT],r13
    lea rdi,[rbp+ME_MO_OUTPUT]
    mov rsi,r12
    mov ecx,83200/8
    cld
    rep movsq
    mov qword ptr [rbp+ME_VALUE],0
    mov qword ptr [rbp+ME_PAYLOAD_LENGTH],0
    mov qword ptr [rbp+ME_WAIT_FD],-1
    mov qword ptr [rbp+ME_STATUS],1
    mov eax,1
.Lme_prepare_return:
    jmp me_unlock
# Only the original native worker executes this syscall boundary.
.global ssh_master_effects_step
.type ssh_master_effects_step,@function
ssh_master_effects_step:
    ME_SAVE
    mov rbp,rdi
    call me_identity
    test rax,rax
    jnz me_return
    mov r12,[rbp+ME_WORKER]
    cmp qword ptr [r12+96],1
    jne me_busy
    cmp qword ptr [r12+104],3
    jne me_bad
    mov eax,186
    syscall
    cmp eax,[r12+64]
    jne me_bad
    mov [rbp+ME_STEP_TID],rax
    call me_claim
    jne me_busy
    mov [rbp+ME_STEP_SP],rsp
    mov rax,[r12+80]
    mov [rbp+ME_ACTIVE_TICKET],rax
    mov rax,[rbp+ME_STATUS]
    cmp rax,1
    je .Lme_step_initial
    cmp rax,2
    je .Lme_step_group
    cmp rax,4
    je .Lme_step_group
    jmp me_busy_locked
.Lme_step_initial:
    inc qword ptr [rbp+ME_STEPS]
    lea rdi,[rbp+ME_MO_ACK]
    xor eax,eax
    mov ecx,16
    cld
    rep stosq
    mov rax,[rbp+ME_EFFECT]
    cmp rax,2
    je mo_wire
    cmp rax,3
    je .Lme_spawn_initial
    cmp rax,4
    je mo_control_call
    cmp rax,5
    je mo_diagnostic
    cmp rax,6
    je mo_control_effect
    cmp rax,7
    je mo_group
    cmp rax,9
    je mo_release
    cmp rax,10
    je mo_drain_wait
    cmp rax,11
    je mo_close_owned
    jmp mo_failed
.Lme_spawn_initial:
    mov eax,39
    syscall
    mov [rbp+ME_MO_PARENT_PID],rax
    jmp mo_spawn
.Lme_step_group:
    cmp qword ptr [rbp+ME_EFFECT],7
    jne mo_failed
    inc qword ptr [rbp+ME_STEPS]
    lea rdi,[rbp+ME_ME_GROUP]
    mov esi,2048
    lea rdx,[rbp+ME_MO_CHILD]
    call ssh_group_async_step
    jmp me_group_accept
# Success publishes one complete original effect receipt. The accepted worker
# ticket remains occupied until its completion and this receipt are delivered.
mo_acknowledge:
    mov [rbp+ME_VALUE],r14
    mov [rbp+ME_PAYLOAD_LENGTH],r15
    mov qword ptr [rbp+ME_STATUS],3
    mov eax,3
    jmp me_unlock
mo_failed:
    mov rsp,[rbp+ME_STEP_SP]
    mov qword ptr [rbp+ME_ERROR],71
    mov qword ptr [rbp+ME_STATUS],5
    mov eax,5
    jmp me_unlock
me_group_dispatch:
    lea rax,[rbp+ME_MO_CHILD]
    cmp rax,[rbp+ME_MO_OUTPUT+32]
    jne mo_failed
    mov rax,[rbp+ME_MO_OUTPUT+40]
    cmp rax,[rbp+ME_MO_CHILD]
    jne mo_failed
    cmp rax,[rbp+ME_MO_CHILD+40]
    jne mo_failed
    cmp qword ptr [rbp+ME_MO_CHILD+32],0
    jne mo_failed
    cmp qword ptr [rbp+ME_MO_OUTPUT+24],128
    jne mo_failed
    cmp qword ptr [rbp+ME_GROUP_LIVE],0
    jne mo_failed
    lea rsi,[rbp+ME_MO_OUTPUT+64]
    lea rdi,[rbp+ME_ME_GROUP_REQUEST]
    mov ecx,16
    cld
    rep movsq
    mov rax,[rbp+ME_GENERATION]
    mov [rbp+ME_MO_CHILD+88],rax
    mov qword ptr [rbp+ME_GROUP_LIVE],1
    lea rdi,[rbp+ME_ME_GROUP]
    mov esi,2048
    lea rdx,[rbp+ME_MO_CHILD]
    lea rcx,[rbp+ME_ME_GROUP_REQUEST]
    mov r8,[rbp+ME_GROUP_CODE]
    lea r9,[rbp+ME_GROUP_OBSERVER]
    call ssh_group_async_start
me_group_accept:
    test rax,rax
    js mo_failed
    cmp rax,2
    ja mo_failed
    lea rdi,[rbp+ME_ME_GROUP]
    mov esi,2048
    lea rdx,[rbp+ME_MO_CHILD]
    lea rcx,[rbp+ME_ME_GROUP_VIEW]
    call ssh_group_async_view
    test rax,rax
    js mo_failed
    test rax,rax
    jz .Lme_group_terminal
    cmp rax,1
    je .Lme_group_wait
    cmp rax,2
    jne mo_failed
    mov qword ptr [rbp+ME_STATUS],2
    mov qword ptr [rbp+ME_WAIT_FD],-1
    mov eax,2
    jmp me_unlock
.Lme_group_wait:
    mov rax,[rbp+ME_ME_GROUP_VIEW+40]
    test rax,rax
    js mo_failed
    mov [rbp+ME_WAIT_FD],rax
    mov qword ptr [rbp+ME_STATUS],4
    mov eax,4
    jmp me_unlock
.Lme_group_terminal:
    cmp qword ptr [rbp+ME_ME_GROUP_VIEW+40],-1
    jne mo_failed
    mov qword ptr [rbp+ME_WAIT_FD],-1
    mov r14d,160
    mov r15d,160
    lea rsi,[rbp+ME_ME_GROUP_VIEW+64]
    jmp mo_copy_payload
# Caller-side dispatch performs only queue/poll/immutable receipt operations.
# All potentially blocking path, spawn, socket and diagnostic effects are on
# the original native worker. One call accepts at most one worker ticket.
.global ssh_master_async_poll
.type ssh_master_async_poll,@function
ssh_master_async_poll:
    ME_SAVE
    mov rbp,rdi
    call me_identity
    test rax,rax
    jnz me_return
    call me_api_claim
    jne me_busy
    cmp qword ptr [rbp+ME_TICKET],0
    jne .Lme_poll_ticket
    mov rax,[rbp+ME_STATUS]
    cmp rax,0
    je .Lme_poll_parent
    cmp rax,1
    je .Lme_queue
    cmp rax,2
    je .Lme_queue
    cmp rax,3
    je .Lme_deliver
    cmp rax,4
    je .Lme_poll_timer
    jmp .Lme_poll_fault
.Lme_poll_parent:
    mov rdi,[rbp+ME_PARENT]
    mov esi,1179648
    lea rdx,[rbp+ME_ME_PARENT_VIEW]
    mov ecx,83328
    call ssh_master_root_view
    cmp rax,1
    je .Lme_poll_root
    cmp rax,2
    jne me_api_return
    mov rdi,rbp
    mov esi,ME_BYTES
    call ssh_master_effects_prepare
    cmp rax,1
    jne me_api_return
    jmp .Lme_queue
.Lme_poll_root:
    mov rdi,[rbp+ME_PARENT]
    mov esi,1179648
    call ssh_master_root_poll
    jmp me_api_return
.Lme_poll_ticket:
    mov rdi,[rbp+ME_WORKER]
    mov esi,16384
    mov rdx,[rbp+ME_TICKET]
    lea rcx,[rbp+ME_ME_REPLY]
    mov r8d,4352
    call ssh_root_worker_poll
    cmp rax,2
    je .Lme_pending
    cmp rax,-16
    je .Lme_pending
    test rax,rax
    jnz .Lme_poll_fault
    mov rax,0x313050524b575248
    cmp [rbp+ME_ME_REPLY],rax
    jne .Lme_poll_fault
    mov rax,[rbp+ME_ME_REPLY+8]
    cmp rax,[rbp+ME_WORKER]
    jne .Lme_poll_fault
    mov rax,[rbp+ME_ME_REPLY+16]
    cmp rax,[rbp+ME_TICKET]
    jne .Lme_poll_fault
    cmp rax,[rbp+ME_ACTIVE_TICKET]
    jne .Lme_poll_fault
    cmp qword ptr [rbp+ME_ME_REPLY+24],3
    jne .Lme_poll_fault
    mov rax,[rbp+ME_ME_REPLY+32]
    cmp rax,[rbp+ME_STATUS]
    jne .Lme_poll_fault
    mov qword ptr [rbp+ME_TICKET],0
    inc qword ptr [rbp+ME_DELIVERED]
    mov rdi,[rbp+ME_WORKER]
    mov esi,16384
    lea rdx,[rbp+ME_ME_WORKER_VIEW]
    mov ecx,128
    call ssh_root_worker_view
    test rax,rax
    jnz .Lme_poll_fault
    mov rdi,[rbp+ME_ME_WORKER_VIEW+24]
    lea rsi,[rbp+ME_NOTIFICATION]
    mov edx,8
    xor eax,eax
    syscall
    mov rax,[rbp+ME_STATUS]
    cmp rax,3
    je .Lme_deliver
    cmp rax,2
    je .Lme_queue
    cmp rax,4
    je .Lme_poll_timer
    jmp .Lme_poll_fault
.Lme_poll_timer:
    mov rax,[rbp+ME_WAIT_FD]
    test rax,rax
    js .Lme_poll_fault
    mov [rbp+ME_NOTIFICATION],eax
    mov word ptr [rbp+ME_NOTIFICATION+4],1
    mov word ptr [rbp+ME_NOTIFICATION+6],0
    lea rdi,[rbp+ME_NOTIFICATION]
    mov esi,1
    xor edx,edx
    mov eax,7
    syscall
    cmp rax,-4
    je .Lme_pending
    test rax,rax
    js .Lme_poll_fault
    jz .Lme_pending
    test word ptr [rbp+ME_NOTIFICATION+6],32
    jnz .Lme_poll_fault
    test word ptr [rbp+ME_NOTIFICATION+6],1
    jz .Lme_pending
.Lme_queue:
    mov rdi,[rbp+ME_WORKER]
    mov esi,16384
    mov edx,3
    xor ecx,ecx
    xor r8d,r8d
    call ssh_root_worker_queue
    cmp rax,-16
    je .Lme_pending
    test rax,rax
    jle .Lme_poll_fault
    mov [rbp+ME_TICKET],rax
.Lme_pending:
    mov eax,1
    jmp me_api_return
.Lme_deliver:
    call me_claim
    jne .Lme_pending
    mov rdi,[rbp+ME_PARENT]
    mov esi,1179648
    mov rdx,[rbp+ME_VALUE]
    lea rcx,[rbp+ME_MO_ACK+128]
    mov r8,[rbp+ME_PAYLOAD_LENGTH]
    lea r9,[rbp+ME_MO_OUTPUT]
    call ssh_master_root_bound_ack
    test rax,rax
    js .Lme_deliver_retained
    cmp rax,2
    ja .Lme_deliver_retained
    mov qword ptr [rbp+ME_STATUS],0
    inc qword ptr [rbp+ME_RECEIPTS]
.Lme_deliver_retained:
    mov qword ptr [rbp+ME_LOCK],0
    jmp me_api_return
.Lme_poll_fault:
    mov qword ptr [rbp+ME_ERROR],71
    mov rax,-71
    jmp me_api_return
# Read-only close guard. Failures keep the original object and all leases.
.global ssh_master_effects_retireable
.type ssh_master_effects_retireable,@function
ssh_master_effects_retireable:
    ME_SAVE
    mov rbp,rdi
    call me_identity
    test rax,rax
    jnz me_return
    cmp qword ptr [rbp+ME_API_LOCK],0
    jne me_busy
    call me_claim
    jne me_busy
    cmp qword ptr [rbp+ME_STATUS],0
    jne me_busy_locked
    cmp qword ptr [rbp+ME_TICKET],0
    jne me_busy_locked
    cmp qword ptr [rbp+ME_MO_CHILD],0
    je .Lme_retire_descriptors
    cmp qword ptr [rbp+ME_MO_CHILD+24],1
    jne me_busy_locked
    cmp qword ptr [rbp+ME_MO_CHILD+32],1
    jne me_busy_locked
.Lme_retire_descriptors:
    cmp qword ptr [rbp+ME_MO_CHILD+48],-1
    jne me_busy_locked
    cmp qword ptr [rbp+ME_MO_CHILD+56],-1
    jne me_busy_locked
    cmp qword ptr [rbp+ME_MO_PIPES],-1
    jne me_busy_locked
    cmp qword ptr [rbp+ME_MO_PIPES+8],-1
    jne me_busy_locked
    cmp qword ptr [rbp+ME_SM_WORK],0
    je .Lme_retire_group
    cmp qword ptr [rbp+ME_SM_WORK+120],-1
    jne me_busy_locked
.Lme_retire_group:
    cmp qword ptr [rbp+ME_GROUP_LIVE],0
    je .Lme_retireable
    cmp qword ptr [rbp+ME_ME_GROUP+48],0
    jne me_busy_locked
    cmp qword ptr [rbp+ME_ME_GROUP+40],-1
    jne me_busy_locked
.Lme_retireable:
    xor eax,eax
    jmp me_unlock
.global ssh_master_effects_view
.type ssh_master_effects_view,@function
ssh_master_effects_view:
    ME_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    call me_identity
    test rax,rax
    jnz me_return
    test r12,r12
    jz me_bad
    cmp r13,83328
    jne me_bad
    call me_api_claim
    jne me_busy
    mov rdx,[rbp+ME_WORKER]
    cmp qword ptr [rdx+96],1
    je .Lme_view_busy
    call me_claim
    jne .Lme_view_busy
    mov rax,0x31305645464d5348
    mov [r12],rax
    mov [r12+8],rbp
    mov rax,[rbp+ME_WORKER]
    mov [r12+16],rax
    mov rax,[rbp+ME_PARENT]
    mov [r12+24],rax
    mov rax,[rbp+ME_STATUS]
    mov [r12+32],rax
    mov rax,[rbp+ME_EFFECT]
    mov [r12+40],rax
    mov rax,[rbp+ME_GENERATION]
    mov [r12+48],rax
    mov rax,[rbp+ME_SEQUENCE]
    mov [r12+56],rax
    mov rax,[rbp+ME_VALUE]
    mov [r12+64],rax
    mov rax,[rbp+ME_PAYLOAD_LENGTH]
    mov [r12+72],rax
    mov rax,[rbp+ME_WAIT_FD]
    mov [r12+80],rax
    mov rax,[rbp+ME_ERROR]
    mov [r12+88],rax
    mov rax,[rbp+ME_HIA_CALLS]
    mov [r12+96],rax
    mov rax,[rbp+ME_TICKET]
    mov [r12+104],rax
    mov rax,[rbp+ME_DELIVERED]
    mov [r12+112],rax
    mov rax,[rbp+ME_STEPS]
    mov [r12+120],rax
    lea rsi,[rbp+ME_MO_ACK]
    lea rdi,[r12+128]
    mov ecx,83200/8
    cld
    rep movsq
    mov rax,[rbp+ME_STATUS]
    mov qword ptr [rbp+ME_LOCK],0
    jmp me_api_return
.Lme_view_busy:
    mov rax,-16
    jmp me_api_return
# Full buffers around actual child HIA calls, never a reimplementation.
me_wire_hia:
    mov rax,[rbp+ME_WIRE_CODE]
    mov qword ptr [rbp+ME_KIND],2
    jmp me_hia_invoke
me_control_hia:
    mov rax,[rbp+ME_CONTROL_CODE]
    mov qword ptr [rbp+ME_KIND],4
me_hia_invoke:
    push rbx
    push r12
    push r13
    sub rsp,16
    mov [rbp+ME_INPTR],rdi
    mov [rbp+ME_INLEN],rsi
    mov [rbp+ME_CODEPTR],rax
    mov [rbp+ME_WORKPTR],r8
    mov [rbp+ME_WORKLEN],r9
    mov [rbp+ME_OUTPTR],rdx
    mov [rbp+ME_OUTLEN],rcx
    inc qword ptr [rbp+ME_HIA_CALLS]
    cmp qword ptr [rbp+ME_OBSERVER],0
    je .Lme_hia_native
    lea rdi,[rbp+ME_ME_RECORD]
    xor eax,eax
    mov ecx,16
    cld
    rep stosq
    mov rax,0x313030304a454d48
    mov [rbp+ME_ME_RECORD],rax
    mov rax,[rbp+ME_INLEN]
    add rax,[rbp+ME_WORKLEN]
    add rax,[rbp+ME_OUTLEN]
    shl rax,1
    add rax,128
    cmp rax,334720
    ja mo_failed
    mov [rbp+ME_ME_RECORD+8],rax
    mov [rbp+ME_ME_RECORD+16],rbp
    inc qword ptr [rbp+ME_SERIAL]
    mov rax,[rbp+ME_SERIAL]
    mov [rbp+ME_ME_RECORD+24],rax
    mov rax,[rbp+ME_INLEN]
    mov [rbp+ME_ME_RECORD+32],rax
    mov rax,[rbp+ME_WORKLEN]
    mov [rbp+ME_ME_RECORD+40],rax
    mov rax,[rbp+ME_OUTLEN]
    mov [rbp+ME_ME_RECORD+48],rax
    mov rax,[rbp+ME_KIND]
    mov [rbp+ME_ME_RECORD+64],rax
    mov rax,[rbp+ME_GENERATION]
    mov [rbp+ME_ME_RECORD+72],rax
    mov rax,[rbp+ME_SEQUENCE]
    mov [rbp+ME_ME_RECORD+80],rax
    mov rax,[rbp+ME_STEP_TID]
    mov [rbp+ME_ME_RECORD+88],rax
    lea rdi,[rbp+ME_ME_RECORD+128]
    call me_snapshot
.Lme_hia_native:
    mov rdi,[rbp+ME_INPTR]
    mov rsi,[rbp+ME_INLEN]
    mov rdx,[rbp+ME_OUTPTR]
    mov rcx,[rbp+ME_OUTLEN]
    mov r8,[rbp+ME_WORKPTR]
    mov r9,[rbp+ME_WORKLEN]
    call [rbp+ME_CODEPTR]
    mov r13,rax
    cmp qword ptr [rbp+ME_OBSERVER],0
    je .Lme_hia_done
    mov [rbp+ME_ME_RECORD+56],rax
    mov rax,[rbp+ME_INLEN]
    add rax,[rbp+ME_WORKLEN]
    add rax,[rbp+ME_OUTLEN]
    lea rdi,[rbp+ME_ME_RECORD+128]
    add rdi,rax
    call me_snapshot
    mov rdi,[rbp+ME_OPAQUE]
    lea rsi,[rbp+ME_ME_RECORD]
    mov rdx,[rbp+ME_ME_RECORD+8]
    call [rbp+ME_OBSERVER]
.Lme_hia_done:
    mov rax,r13
    add rsp,16
    pop r13
    pop r12
    pop rbx
    ret
me_snapshot:
    mov rsi,[rbp+ME_INPTR]
    mov rcx,[rbp+ME_INLEN]
    cld
    rep movsb
    mov rsi,[rbp+ME_WORKPTR]
    mov rcx,[rbp+ME_WORKLEN]
    rep movsb
    mov rsi,[rbp+ME_OUTPTR]
    mov rcx,[rbp+ME_OUTLEN]
    rep movsb
    ret
.section .rodata
mo_ssh: .asciz "/usr/bin/ssh"
mo_null: .asciz "/dev/null"
.section .note.GNU-stack,"",@progbits
