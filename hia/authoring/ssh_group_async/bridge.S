# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Per-original-child nonblocking syscall adapter. The unchanged HIA group
# program owns every lifecycle choice and the first three-second deadline.
# No global mutable storage, threads, fork, reconnect, waitpid(0) or sleep loop.
.intel_syntax noprefix
.equ GA_BYTES,2048
.equ GA_CHILD,8
.equ GA_GEN,16
.equ GA_CONTEXT,24
.equ GA_PID,32
.equ GA_FD,40
.equ GA_STATUS,48
.equ GA_ERROR,56
.equ GA_SEQUENCE,64
.equ GA_KIND,72
.equ GA_DUE_SEC,80
.equ GA_DUE_NS,88
.equ GA_KILLS,96
.equ GA_WAITS,104
.equ GA_TIMERS,112
.equ GA_CLOSES,120
.equ GA_CLOCK,128
.equ GA_TIMER,144
.equ GA_WAIT_STATUS,176
.equ GA_EXPIRATIONS,184
.equ GA_WORK,256
.equ GA_OUTPUT,512
.equ GA_ACK,672
.equ GA_INPUT,800
.equ GA_HIA,928
.equ GA_OBSERVER,936
.equ GA_OPAQUE,944
.equ GA_SERIAL,952
.equ GA_LOCK,960
.equ GA_ARMED,968
.equ GA_CLOCK_ERROR,976

.section .text
# start(state, bytes, original_96_byte_child, original_request_128,
#       admitted_hia_entry, optional_observer_pair)
# observer_pair = callback(opaque, complete_native_record, size), opaque.
# The owner keeps state, child and admitted code leased through terminal view.
.global ssh_group_async_start
ssh_group_async_start:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov rbp,rdi
    cmp rsi,GA_BYTES
    jne ga_invalid
    test rdx,rdx
    jz ga_invalid
    test rcx,rcx
    jz ga_invalid
    test r8,r8
    jz ga_invalid
    mov r12,rdx
    mov r13,rcx
    mov r14,r8
    mov r15,r9
    mov rax,0x3130305143475348
    cmp [r13],rax
    jne ga_invalid
    cmp qword ptr [r13+8],0
    jne ga_invalid
    cmp [r13+32],r12
    jne ga_invalid
    mov rax,[r12]
    test rax,rax
    jle ga_invalid
    cmp rax,2147483647
    ja ga_invalid
    cmp [r12+8],r12
    jne ga_invalid
    cmp rax,[r12+40]
    jne ga_invalid
    cmp rax,[r13+40]
    jne ga_invalid
    cmp qword ptr [r12+32],0
    jne ga_invalid
    mov rax,[r12+24]
    cmp rax,1
    ja ga_invalid
    cmp rax,[r13+56]
    jne ga_invalid
    mov rax,[r12+64]
    cmp rax,[r13+112]
    jne ga_invalid
    cmp qword ptr [r13+48],1
    jne ga_invalid
    cmp qword ptr [r13+64],0
    jne ga_invalid
    mov rax,[r13+16]
    test rax,rax
    jz ga_invalid
    cmp rax,[r12+88]
    jne ga_invalid
    # Only a new workspace can acquire this exact physical child.
    xor ecx,ecx
ga_check_zero:
    cmp qword ptr [rbp+rcx],0
    jne ga_invalid
    add rcx,8
    cmp rcx,GA_BYTES
    jb ga_check_zero
    xor eax,eax
    mov edx,1
    lock cmpxchg qword ptr [rbp+GA_LOCK],rdx
    jnz ga_busy
    # The physical child has one persistent group-owner capability. Keeping
    # it after failure prevents a new state from renewing the cleanup budget.
    xor eax,eax
    lock cmpxchg qword ptr [r12+80],rbp
    jnz ga_claim_busy
    mov rax,0x3130303041475348
    mov [rbp],rax
    mov [rbp+GA_CHILD],r12
    mov rax,[r13+16]
    mov [rbp+GA_GEN],rax
    mov rax,[r13+24]
    mov [rbp+GA_CONTEXT],rax
    mov rax,[r12]
    mov [rbp+GA_PID],rax
    mov qword ptr [rbp+GA_FD],-1
    mov [rbp+GA_HIA],r14
    test r15,r15
    jz ga_start_without_observer
    mov rax,[r15]
    mov [rbp+GA_OBSERVER],rax
    mov rax,[r15+8]
    mov [rbp+GA_OPAQUE],rax
ga_start_without_observer:
    mov rsi,r13
    lea rdi,[rbp+GA_INPUT]
    mov ecx,16
    rep movsq
    lea rdi,[rbp+GA_INPUT]
    call ga_invoke
    call ga_accept
    jmp ga_unlock_return

# step(state, bytes, original_child) performs at most one original HIA effect.
# 0=terminal, 1=wait original timer fd, 2=runnable; negative=retained fault.
.global ssh_group_async_step
ssh_group_async_step:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov rbp,rdi
    call ga_check
    test rax,rax
    jnz ga_return
    xor eax,eax
    mov edx,1
    lock cmpxchg qword ptr [rbp+GA_LOCK],rdx
    jnz ga_busy
    mov rax,[rbp+GA_STATUS]
    test rax,rax
    jz ga_unlock_return
    cmp rax,3
    je ga_prior_fault
    mov r12,[rbp+GA_CHILD]
    mov rax,[r12]
    cmp rax,[rbp+GA_PID]
    jne ga_protocol
    cmp rax,[r12+40]
    jne ga_protocol
    cmp qword ptr [r12+32],0
    jne ga_protocol
    mov rax,0x3130304543475348
    cmp [rbp+GA_OUTPUT],rax
    jne ga_protocol
    mov rax,[rbp+GA_OUTPUT+16]
    cmp rax,[rbp+GA_SEQUENCE]
    jne ga_protocol
    mov rax,[rbp+GA_OUTPUT+8]
    cmp rax,[rbp+GA_KIND]
    jne ga_protocol
    cmp rax,1
    je ga_kill
    cmp rax,2
    je ga_wait
    cmp rax,3
    je ga_timer
    jmp ga_protocol
ga_kill:
    cmp qword ptr [r12+24],0
    jne ga_protocol
    mov rdi,[rbp+GA_PID]
    neg rdi
    cmp rdi,[rbp+GA_OUTPUT+24]
    jne ga_protocol
    cmp qword ptr [rbp+GA_OUTPUT+32],9
    jne ga_protocol
    mov esi,9
    inc qword ptr [rbp+GA_KILLS]
    mov eax,62
    syscall
    mov r14,rax
    xor r15d,r15d
    jmp ga_acknowledge
ga_wait:
    cmp qword ptr [r12+24],0
    jne ga_protocol
    mov rdi,[rbp+GA_PID]
    cmp rdi,[rbp+GA_OUTPUT+24]
    jne ga_protocol
    cmp qword ptr [rbp+GA_OUTPUT+32],1
    jne ga_protocol
    lea rsi,[rbp+GA_WAIT_STATUS]
    mov qword ptr [rsi],0
    mov edx,1
    xor r10d,r10d
    inc qword ptr [rbp+GA_WAITS]
    mov eax,61
    syscall
    mov r14,rax
    xor r15d,r15d
    cmp rax,[rbp+GA_PID]
    jne ga_acknowledge
    mov qword ptr [r12+24],1
    mov r15d,[rbp+GA_WAIT_STATUS]
    mov [r12+64],r15
    jmp ga_acknowledge
ga_timer:
    cmp qword ptr [rbp+GA_OUTPUT+24],0
    jne ga_protocol
    mov rax,[rbp+GA_OUTPUT+32]
    test rax,rax
    jz ga_protocol
    cmp rax,10000000
    ja ga_protocol
    cmp qword ptr [rbp+GA_ARMED],0
    jne ga_timer_read
    cmp qword ptr [rbp+GA_FD],-1
    jne ga_timer_existing
    mov edi,1
    mov esi,526336
    mov eax,283
    syscall
    test rax,rax
    js ga_timer_errno
    mov [rbp+GA_FD],rax
ga_timer_existing:
    call ga_clock
    test rax,rax
    jnz ga_protocol_clock
    mov rax,[rbp+GA_CLOCK]
    mov rdx,[rbp+GA_CLOCK+8]
    add rdx,[rbp+GA_OUTPUT+32]
    cmp rdx,1000000000
    jb ga_timer_clock_ready
    sub rdx,1000000000
    add rax,1
    jc ga_protocol
ga_timer_clock_ready:
    mov [rbp+GA_DUE_SEC],rax
    mov [rbp+GA_DUE_NS],rdx
    mov qword ptr [rbp+GA_TIMER],0
    mov qword ptr [rbp+GA_TIMER+8],0
    mov [rbp+GA_TIMER+16],rax
    mov [rbp+GA_TIMER+24],rdx
    mov rdi,[rbp+GA_FD]
    mov esi,1
    lea rdx,[rbp+GA_TIMER]
    xor r10d,r10d
    mov eax,286
    syscall
    test rax,rax
    js ga_timer_errno
    mov qword ptr [rbp+GA_ARMED],1
    inc qword ptr [rbp+GA_TIMERS]
ga_timer_pending:
    mov qword ptr [rbp+GA_STATUS],1
    mov eax,1
    jmp ga_unlock_return
ga_timer_read:
    mov rdi,[rbp+GA_FD]
    cmp rdi,-1
    je ga_protocol
    lea rsi,[rbp+GA_EXPIRATIONS]
    mov edx,8
    xor eax,eax
    syscall
    cmp rax,-11
    je ga_timer_pending
    cmp rax,-4
    je ga_timer_pending
    test rax,rax
    js ga_timer_errno
    cmp rax,8
    jne ga_protocol
    cmp qword ptr [rbp+GA_EXPIRATIONS],0
    je ga_protocol
    mov qword ptr [rbp+GA_ARMED],0
    xor r14d,r14d
    xor r15d,r15d
    jmp ga_acknowledge
ga_timer_errno:
    mov r14,rax
    xor r15d,r15d
ga_acknowledge:
    lea rdi,[rbp+GA_ACK]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov rax,0x3130304143475348
    mov [rbp+GA_ACK],rax
    mov rax,[rbp+GA_GEN]
    mov [rbp+GA_ACK+8],rax
    mov rax,[rbp+GA_SEQUENCE]
    mov [rbp+GA_ACK+16],rax
    mov rax,[rbp+GA_KIND]
    mov [rbp+GA_ACK+24],rax
    mov [rbp+GA_ACK+32],r14
    mov [rbp+GA_ACK+40],r15
    call ga_clock
    test rax,rax
    jnz ga_protocol_clock
    mov rax,[rbp+GA_CLOCK]
    mov [rbp+GA_ACK+48],rax
    mov rax,[rbp+GA_CLOCK+8]
    mov [rbp+GA_ACK+56],rax
    lea rdi,[rbp+GA_ACK]
    call ga_invoke
    call ga_accept
    jmp ga_unlock_return

# restart preserves the exact HIA workspace and its original cleanup deadline.
.global ssh_group_async_restart
ssh_group_async_restart:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov rbp,rdi
    mov r13,rcx
    call ga_check
    test rax,rax
    jnz ga_return
    test r13,r13
    jz ga_invalid
    mov rax,0x3130305143475348
    cmp [r13],rax
    jne ga_invalid
    cmp qword ptr [r13+8],1
    jne ga_invalid
    xor eax,eax
    mov edx,1
    lock cmpxchg qword ptr [rbp+GA_LOCK],rdx
    jnz ga_busy
    cmp qword ptr [rbp+GA_STATUS],0
    jne ga_not_terminal
    mov rsi,r13
    lea rdi,[rbp+GA_INPUT]
    mov ecx,16
    rep movsq
    lea rdi,[rbp+GA_INPUT]
    call ga_invoke
    call ga_accept
    jmp ga_unlock_return
ga_not_terminal:
    mov rax,-16
    jmp ga_unlock_return

# view(state, bytes, original_child, output_224) copies immutable current view.
.global ssh_group_async_view
ssh_group_async_view:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov rbp,rdi
    mov r13,rcx
    call ga_check
    test rax,rax
    jnz ga_return
    test r13,r13
    jz ga_invalid
    xor eax,eax
    mov edx,1
    lock cmpxchg qword ptr [rbp+GA_LOCK],rdx
    jnz ga_busy
    mov rax,0x3130305041475348
    mov [r13],rax
    mov [r13+8],rbp
    mov rax,[rbp+GA_CHILD]
    mov [r13+16],rax
    mov rax,[rbp+GA_GEN]
    mov [r13+24],rax
    mov rax,[rbp+GA_STATUS]
    mov [r13+32],rax
    mov rax,[rbp+GA_FD]
    mov [r13+40],rax
    mov rax,[rbp+GA_SEQUENCE]
    mov [r13+48],rax
    mov rax,[rbp+GA_ERROR]
    mov [r13+56],rax
    lea rsi,[rbp+GA_OUTPUT]
    lea rdi,[r13+64]
    mov ecx,20
    rep movsq
    mov rax,[rbp+GA_STATUS]
    jmp ga_unlock_return

ga_check:
    cmp rsi,GA_BYTES
    jne ga_check_bad
    mov rax,0x3130303041475348
    cmp [rbp],rax
    jne ga_check_bad
    cmp rdx,[rbp+GA_CHILD]
    jne ga_check_bad
    cmp [rdx+8],rdx
    jne ga_check_bad
    cmp [rdx+80],rbp
    jne ga_check_bad
    mov rax,[rdx+88]
    cmp rax,[rbp+GA_GEN]
    jne ga_check_bad
    xor eax,eax
    ret
ga_check_bad:
    mov rax,-22
    ret
ga_clock:
    mov edi,1
    lea rsi,[rbp+GA_CLOCK]
    mov eax,228
    syscall
    ret
ga_accept:
    cmp eax,0xffffffdf
    je ga_accept_effect
    cmp eax,160
    jne ga_accept_bad
    mov rax,0x3130305243475348
    cmp [rbp+GA_OUTPUT],rax
    jne ga_accept_bad
    cmp qword ptr [rbp+GA_ARMED],0
    jne ga_accept_bad
    mov rdi,[rbp+GA_FD]
    cmp rdi,-1
    je ga_accept_terminal
    mov qword ptr [rbp+GA_FD],-1
    inc qword ptr [rbp+GA_CLOSES]
    mov eax,3
    syscall
    test rax,rax
    jnz ga_accept_close_error
ga_accept_terminal:
    mov qword ptr [rbp+GA_STATUS],0
    xor eax,eax
    ret
ga_accept_effect:
    mov rax,0x3130304543475348
    cmp [rbp+GA_OUTPUT],rax
    jne ga_accept_bad
    mov rax,[rbp+GA_OUTPUT+16]
    mov [rbp+GA_SEQUENCE],rax
    mov rax,[rbp+GA_OUTPUT+8]
    mov [rbp+GA_KIND],rax
    mov qword ptr [rbp+GA_STATUS],2
    mov eax,2
    ret
ga_accept_close_error:
    neg rax
    mov [rbp+GA_ERROR],rax
    mov qword ptr [rbp+GA_STATUS],3
    mov rax,-71
    ret
ga_accept_bad:
    mov qword ptr [rbp+GA_ERROR],71
    mov qword ptr [rbp+GA_STATUS],3
    mov rax,-71
    ret
ga_protocol_clock:
    neg rax
    mov [rbp+GA_CLOCK_ERROR],rax
ga_protocol:
    mov qword ptr [rbp+GA_ERROR],71
    mov qword ptr [rbp+GA_STATUS],3
ga_prior_fault:
    mov rax,-71
ga_unlock_return:
    mov qword ptr [rbp+GA_LOCK],0
    jmp ga_return
ga_invalid:
    mov rax,-22
    jmp ga_return
ga_claim_busy:
    mov qword ptr [rbp+GA_LOCK],0
ga_busy:
    mov rax,-16
ga_return:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Invoke the unchanged native HIA with complete optional before/after evidence.
# The observer is an embedding capability, never selected by a JSON request.
ga_invoke:
    push rbx
    push r12
    push r13
    sub rsp,1168
    mov r12,rdi
    cmp qword ptr [rbp+GA_OBSERVER],0
    je ga_invoke_native
    mov rax,0x313030304a414748
    mov [rsp],rax
    mov qword ptr [rsp+8],1152
    inc qword ptr [rbp+GA_SERIAL]
    mov rax,[rbp+GA_SERIAL]
    mov [rsp+16],rax
    mov qword ptr [rsp+32],128
    mov qword ptr [rsp+40],256
    mov qword ptr [rsp+48],160
    mov qword ptr [rsp+56],0
    lea rdi,[rsp+64]
    mov rsi,r12
    mov ecx,16
    rep movsq
    lea rsi,[rbp+GA_WORK]
    mov ecx,32
    rep movsq
    lea rsi,[rbp+GA_OUTPUT]
    mov ecx,20
    rep movsq
ga_invoke_native:
    mov rdi,r12
    mov esi,128
    lea rdx,[rbp+GA_OUTPUT]
    mov ecx,160
    lea r8,[rbp+GA_WORK]
    mov r9d,256
    call [rbp+GA_HIA]
    mov r13,rax
    cmp qword ptr [rbp+GA_OBSERVER],0
    je ga_invoke_done
    mov [rsp+24],rax
    lea rdi,[rsp+608]
    mov rsi,r12
    mov ecx,16
    rep movsq
    lea rsi,[rbp+GA_WORK]
    mov ecx,32
    rep movsq
    lea rsi,[rbp+GA_OUTPUT]
    mov ecx,20
    rep movsq
    mov rdi,[rbp+GA_OPAQUE]
    mov rsi,rsp
    mov edx,1152
    call [rbp+GA_OBSERVER]
ga_invoke_done:
    mov rax,r13
    add rsp,1168
    pop r13
    pop r12
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
