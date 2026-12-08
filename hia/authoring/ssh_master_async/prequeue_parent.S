# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Admission and sticky caller cancellation share one compare/exchange word.
# The original worker ticket is published only after all guards and HIA policy.
.section .text
.global ssh_master_prequeue_enable
.type ssh_master_prequeue_enable,@function
ssh_master_prequeue_enable:
    PA_SAVE
    mov rbp,rdi
    call pa_identity
    test rax,rax
    jnz pa_return
    call pa_claim
    jne pa_busy
    cmp qword ptr [rbp+PA_PREQUEUE_ENABLED],0
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_QUEUE_GATE],0
    jne pa_bad_locked
    cmp qword ptr [rbp+PA_QUEUE_LAST],0
    jne pa_bad_locked
    cmp qword ptr [rbp+PA_STATUS],1
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_EFFECT],1
    jne pa_bad_locked
    cmp qword ptr [rbp+PA_TICKET],0
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_ROOT_STARTED],0
    jne pa_busy_locked
    mov rdx,[rbp+PA_WORKER]
    cmp qword ptr [rdx+80],0
    jne pa_busy_locked
    cmp qword ptr [rdx+88],0
    jne pa_busy_locked
    cmp qword ptr [rdx+96],0
    jne pa_busy_locked
    cmp qword ptr [rdx+192],0
    jne pa_busy_locked
    mov rax,[rbp+PA_FLAGS]
    and eax,3
    lock or [rbp+PA_QUEUE_GATE],rax
    mov qword ptr [rbp+PA_PREQUEUE_ENABLED],1
    xor eax,eax
    jmp pa_unlock
# This bounded read observes the actual gate and its full original ticket id.
.global ssh_master_prequeue_view
.type ssh_master_prequeue_view,@function
ssh_master_prequeue_view:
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
    mov rdi,r12
    xor eax,eax
    mov ecx,16
    cld
    rep stosq
    mov rax,0x3130305651505348
    mov [r12],rax
    mov [r12+8],rbp
    mov rax,[rbp+PA_WORKER]
    mov [r12+16],rax
    mov rax,[rbp+PA_PREQUEUE_ENABLED]
    mov [r12+24],rax
    mov rax,[rbp+PA_QUEUE_GATE]
    mov [r12+32],rax
    mov rax,[rbp+PA_QUEUE_LAST]
    mov [r12+40],rax
    mov rax,[rbp+PA_FLAGS]
    mov [r12+48],rax
    xor eax,eax
    jmp pa_unlock
# Parent lock freezes the entire selected 83200-byte frame through admission.
.global ssh_master_root_bound_queue
.type ssh_master_root_bound_queue,@function
ssh_master_root_bound_queue:
    PA_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    call pa_identity
    test rax,rax
    jnz pa_return
    cmp [rbp+PA_WORKER],r12
    jne pa_bad
    test r13,r13
    jz pa_bad
    call pa_claim
    jne pa_busy
    cmp qword ptr [rbp+PA_STATUS],2
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_TICKET],0
    jne pa_busy_locked
    cmp qword ptr [rbp+PA_EFFECT],1
    je pa_bad_locked
    lea rdi,[rbp+PA_OUTPUT]
    mov rsi,r13
    mov ecx,83200/8
    cld
    repe cmpsq
    jne pa_bad_locked
    mov rdi,r12
    mov esi,16384
    mov edx,3
    xor ecx,ecx
    xor r8d,r8d
    call ssh_root_worker_queue
    jmp pa_unlock
# Internal worker call, before its original requested counter is changed.
# The caller holds the original parent lock and original worker queue lock.
.global ssh_master_root_prequeue_admit
.type ssh_master_root_prequeue_admit,@function
ssh_master_root_prequeue_admit:
    PA_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    mov r14,r8
    xor r15d,r15d
    call pa_identity
    test rax,rax
    jnz pa_return
    cmp qword ptr [rbp+PA_PREQUEUE_ENABLED],1
    jne pa_bad
    cmp qword ptr [rbp+PA_LOCK],1
    jne pa_busy
    cmp [rbp+PA_WORKER],r12
    jne pa_bad
    cmp qword ptr [r12+168],1
    jne pa_busy
    cmp qword ptr [r12+96],0
    jne pa_busy
    mov rax,[r12+80]
    inc rax
    cmp rax,r14
    jne pa_bad
    cmp r13,3
    ja pa_bad
    cmp r13,3
    je .Lpq_actor
    cmp qword ptr [rbp+PA_STATUS],1
    jne pa_busy
    cmp qword ptr [rbp+PA_EFFECT],1
    jne pa_bad
    test r13,r13
    jnz .Lpq_root_started
    cmp qword ptr [rbp+PA_ROOT_STARTED],0
    jne pa_bad
    jmp .Lpq_decide
.Lpq_root_started:
    cmp qword ptr [rbp+PA_ROOT_STARTED],1
    jne pa_bad
    jmp .Lpq_decide
.Lpq_actor:
    cmp qword ptr [rbp+PA_STATUS],2
    jne pa_busy
    mov rdx,[r12+216]
    test rdx,rdx
    jz pa_bad
    cmp qword ptr [r12+224],1048576
    jne pa_bad
    mov rax,0x3130303046454d48
    cmp [rdx],rax
    jne pa_bad
    cmp [rdx+8],rdx
    jne pa_bad
    cmp [rdx+16],r12
    jne pa_bad
    cmp [rdx+24],rbp
    jne pa_bad
    cmp qword ptr [rdx+280],1
    jne pa_busy
    cmp qword ptr [rdx+256],0
    jne pa_busy
    xor eax,eax
    mov r9d,1
    lock cmpxchg [rdx+56],r9
    jne pa_busy
    mov r15,rdx
    mov rax,[r15+64]
    cmp rax,1
    je .Lpq_actor_frame
    cmp rax,2
    je .Lpq_actor_frame
    cmp rax,4
    jne .Lpq_bad
.Lpq_actor_frame:
    lea rsi,[r15+512]
    lea rdi,[rbp+PA_OUTPUT]
    mov ecx,83200/8
    cld
    repe cmpsq
    jne .Lpq_bad
.Lpq_decide:
    # An old flag publication overlapping enable is also carried into the gate.
    mov rax,[rbp+PA_FLAGS]
    and eax,3
    lock or [rbp+PA_QUEUE_GATE],rax
    mov rbx,[rbp+PA_QUEUE_GATE]
    cmp rbx,7
    ja .Lpq_bad
    mov rax,[rbp+PA_QUEUE_LAST]
    cmp rax,[r12+80]
    jne .Lpq_bad
    and eax,1
    shl eax,2
    mov rdx,rbx
    and edx,4
    cmp rax,rdx
    jne .Lpq_bad
    mov edi,1
    lea rsi,[rbp+PA_CLOCK]
    mov eax,228
    syscall
    test rax,rax
    jnz .Lpq_fault
    lea rdi,[rbp+PA_ACK]
    xor eax,eax
    mov ecx,16
    cld
    rep stosq
    mov rax,0x31303051504d5348
    mov [rbp+PA_ACK],rax
    xor eax,eax
    cmp r13,1
    je .Lpq_admitted_input
    test r15,r15
    jz .Lpq_fresh_input
    cmp qword ptr [r15+64],1
    je .Lpq_fresh_input
.Lpq_admitted_input:
    mov eax,1
.Lpq_fresh_input:
    mov [rbp+PA_ACK+8],rax
    mov rax,[rbp+PA_WORK+8]
    mov [rbp+PA_ACK+16],rax
    mov rax,[rbp+PA_WORK+40]
    mov [rbp+PA_ACK+24],rax
    mov rax,[rbp+PA_WORK+48]
    mov [rbp+PA_ACK+32],rax
    mov rax,[rbp+PA_WORK+56]
    mov [rbp+PA_ACK+40],rax
    mov rax,[rbp+PA_WORK+64]
    mov [rbp+PA_ACK+48],rax
    mov rax,[rbp+PA_SEQUENCE]
    mov [rbp+PA_ACK+56],rax
    mov rax,[rbp+PA_EFFECT]
    mov [rbp+PA_ACK+64],rax
    mov rax,[rbp+PA_CLOCK]
    mov [rbp+PA_ACK+72],rax
    mov rax,[rbp+PA_CLOCK+8]
    mov [rbp+PA_ACK+80],rax
    mov [rbp+PA_ACK+88],r14
    mov [rbp+PA_ACK+96],r12
    mov [rbp+PA_ACK+104],rbp
    mov [rbp+PA_ACK+112],rbx
    mov rax,rbx
    and eax,3
    mov [rbp+PA_ACK+120],rax
    mov qword ptr [rbp+PA_INPUT_LENGTH],128
    mov qword ptr [rbp+PA_KIND],3
    lea rdi,[rbp+PA_ACK]
    call pa_invoke
    cmp eax,0xffffffde
    je .Lpq_commit_admission
    cmp eax,0xffffffdd
    jne .Lpq_policy_change
.Lpq_commit_admission:
    # This CAS is the unique admission/cancellation linearization point.
    # No failing operation follows it before the original accepted ticket stores.
    mov rax,rbx
    mov rdx,rbx
    xor edx,4
    lock cmpxchg [rbp+PA_QUEUE_GATE],rdx
    jne .Lpq_decide
    mov [rbp+PA_QUEUE_LAST],r14
    test r15,r15
    jz .Lpq_admission_recorded
    cmp qword ptr [r15+72],3
    jne .Lpq_admission_recorded
    mov [r15+376],r14
.Lpq_admission_recorded:
    xor eax,eax
    jmp .Lpq_return
.Lpq_policy_change:
    call pa_accept
    cmp rax,2
    ja .Lpq_fault
    test r15,r15
    jz .Lpq_refused
    cmp qword ptr [r15+64],1
    jne .Lpq_fault
    mov qword ptr [r15+64],0
    inc qword ptr [r15+368]
.Lpq_refused:
    # Queue refusal only. No synthetic syscall receipt or worker completion.
    mov rax,-125
    jmp .Lpq_return
.Lpq_bad:
    mov rax,-22
    jmp .Lpq_return
.Lpq_fault:
    mov qword ptr [rbp+PA_STATUS],3
    mov qword ptr [rbp+PA_ERROR],71
    mov rax,-71
.Lpq_return:
    test r15,r15
    jz pa_return
    mov qword ptr [r15+56],0
    jmp pa_return
.section .note.GNU-stack,"",@progbits
