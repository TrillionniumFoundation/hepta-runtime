/* Fixed blocking descriptor executor for the actual read-only REA owner.
 * HIA alone chooses each descriptor operation and consumes its actual ACK.
 * The host lends one immutable action to one CLONE_VM|CLONE_FILES child.
 * Parent wait4 proves retirement before another action can reuse its storage.
 * Dropping the handler transfers a running action and the full actual owner
 * to this engine's retirement list; it never kills or unmaps a live worker.
 */
.intel_syntax noprefix
.section .text
.equ RRV_WAKE,15176
.equ RRV_WORKERS,15184
.equ RRV_WORKER_COUNT,15192
.equ RRV_WORKER_MAGIC,0x31524b5756525248 /* HRRVWKR1 */
.equ RRV_STACK,65536
/* worker: magic0,engine8,owner16,descriptor24,entry32,stack40/cap48,
 * next56,pid64,state72,result80,waitstatus88,orphan96,parent104.
 * state0 idle; state1 actual child; state2 published actual outcome. */
.macro RRVW_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,24
.endm
.macro RRVW_RETURN
    add rsp,24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm

/* The main process creates the one owned eventfd before borrowing it. */
runtime_rea_verify_worker_wake:
    cmp qword ptr [r15+RRV_WAKE],0
    jne rrvw_wake_ready
    xor edi,edi
    mov esi,0x80800 /* EFD_CLOEXEC | EFD_NONBLOCK */
    mov eax,290
    syscall
    test rax,rax
    js rrvw_wake_return
    inc rax
    mov [r15+RRV_WAKE],rax
rrvw_wake_ready:
    xor eax,eax
rrvw_wake_return:
    ret

runtime_rea_verify_worker_wake_fd:
    mov rax,[r15+RRV_WAKE]
    dec rax
    ret

/* Descriptor callback: rdi is the actual opaque descriptor owner, rsi the
 * actual immutable REA owner. -EAGAIN means no completed action is available. */
runtime_rea_verify_worker_step:
    RRVW_SAVE
    mov r13,rdi
    mov rbp,rsi
    mov rax,0x3130434556525248
    cmp [rbp],rax
    jne rrvw_invalid
    cmp [rbp+208],r13
    jne rrvw_invalid
    cmp qword ptr [rbp+312],1
    jne rrvw_invalid
    mov r15,[rbp+328]
    test r15,r15
    jz rrvw_invalid
    mov rax,0x3230474e45475248 /* HRGENG02 */
    cmp [r15+40],rax
    jne rrvw_invalid
    mov rax,[r15+8]
    cmp [rax+108*64+8],rbp
    jne rrvw_invalid
    mov r12,[rbp+320]
    test r12,r12
    jnz rrvw_existing
    call runtime_rea_verify_worker_wake
    test rax,rax
    js rrvw_return
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae rrvw_first_allocation_failed
    mov r12,rax
    mov rax,RRV_WORKER_MAGIC
    mov [r12],rax
    mov [r12+8],r15
    mov [r12+16],rbp
    mov [r12+24],r13
    mov rax,[rip+runtime_rea_verify_images+8]
    add rax,RRV_DESCRIPTOR_STEP
    mov [r12+32],rax
    mov eax,39
    syscall
    mov [r12+104],rax
    mov rax,[r15+RRV_WORKERS]
    mov [r12+56],rax
    mov [r15+RRV_WORKERS],r12
    inc qword ptr [r15+RRV_WORKER_COUNT]
    jz rrvw_invalid
    mov [rbp+320],r12
    /* Link the partial allocation before the next fallible allocation. */
    mov edi,RRV_STACK
    call view_allocate
    cmp rax,-4095
    jae rrvw_stack_failed
    mov [r12+40],rax
    mov qword ptr [r12+48],RRV_STACK
rrvw_existing:
    mov rax,RRV_WORKER_MAGIC
    cmp [r12],rax
    jne rrvw_invalid
    cmp [r12+8],r15
    jne rrvw_invalid
    cmp [r12+16],rbp
    jne rrvw_invalid
    cmp [r12+24],r13
    jne rrvw_invalid
    cmp qword ptr [r12+96],0
    jne rrvw_invalid
    cmp qword ptr [r12+72],0
    je rrvw_submit
    mov rdi,r12
    call runtime_rea_verify_worker_poll
    test rax,rax
    js rrvw_return
    jnz rrvw_pending
    cmp qword ptr [r12+72],2
    jne rrvw_invalid
    mov rax,[r12+80]
    mov qword ptr [r12+72],0
    mov qword ptr [r12+80],0
    jmp rrvw_return
rrvw_submit:
    cmp qword ptr [r12+64],0
    jne rrvw_invalid
    mov qword ptr [r12+72],1
    mov qword ptr [r12+80],0
    mov qword ptr [r12+88],0
    mov rsi,[r12+40]
    add rsi,RRV_STACK
    mov edi,0x511 /* Existing owned-worker convention: VM|FILES|SIGCHLD. */
    xor edx,edx
    xor r10d,r10d
    xor r8d,r8d
    mov eax,56
    syscall
    test rax,rax
    jz rrvw_child
    js rrvw_clone_failed
    mov [r12+64],rax
rrvw_pending:
    mov rax,-11
    jmp rrvw_return
rrvw_clone_failed:
    mov qword ptr [r12+72],0
    jmp rrvw_return
rrvw_stack_failed:
    mov [rsp],rax
    mov rdi,rbp
    call runtime_rea_verify_worker_release
    test rax,rax
    jnz rrvw_return
    mov rax,[rsp]
    jmp rrvw_return
rrvw_first_allocation_failed:
    mov [rsp],rax
    call rrvw_idle_wake_close
    test rax,rax
    jnz rrvw_return
    mov rax,[rsp]
    jmp rrvw_return
rrvw_invalid:
    mov rax,-22
rrvw_return:
    RRVW_RETURN

/* No borrowed engine table or caller stack is used by the child. */
rrvw_child:
    xor ebp,ebp
    mov edi,1
    mov esi,9
    xor edx,edx
    xor r10d,r10d
    mov eax,157 /* PR_SET_PDEATHSIG */
    syscall
    test rax,rax
    jnz rrvw_child_failed
    mov eax,110
    syscall
    cmp [r12+104],rax
    jne rrvw_child_failed
    mov rdi,[r12+24]
    call [r12+32] /* The actual fixed HIA-emitted descriptor effect. */
    mov [r12+80],rax
    mov qword ptr [r12+72],2
    mov qword ptr [rsp-8],1
rrvw_child_notify:
    mov rdi,[r15+RRV_WAKE]
    dec rdi
    lea rsi,[rsp-8]
    mov edx,8
    mov eax,1
    syscall
    cmp rax,-4
    je rrvw_child_notify
    cmp rax,-11
    je rrvw_child_exit
    cmp rax,8
    jne rrvw_child_failed
rrvw_child_exit:
    xor edi,edi
    mov eax,60
    syscall
    ud2
rrvw_child_failed:
    mov edi,112
    mov eax,60
    syscall
    ud2

/* Return0 only after actual wait4; 1 means the actual child still exists.
 * Publishing bytes is insufficient to retire the worker's stack or owner. */
runtime_rea_verify_worker_poll:
    push rbx
    mov rbx,rdi
    cmp qword ptr [rbx+72],1
    je rrvw_poll_owned
    cmp qword ptr [rbx+72],2
    jne rrvw_poll_invalid
rrvw_poll_owned:
    mov rdi,[rbx+64]
    test rdi,rdi
    jz rrvw_poll_reaped
    lea rsi,[rbx+88]
    mov edx,1
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je rrvw_poll_owned
    test rax,rax
    js rrvw_poll_return
    jz rrvw_poll_wait
    cmp [rbx+64],rax
    jne rrvw_poll_invalid
    mov qword ptr [rbx+64],0
rrvw_poll_reaped:
    cmp qword ptr [rbx+72],2
    jne rrvw_poll_failed
    cmp qword ptr [rbx+88],0
    jne rrvw_poll_failed
    xor eax,eax
    jmp rrvw_poll_return
rrvw_poll_wait:
    mov eax,1
    jmp rrvw_poll_return
rrvw_poll_failed:
    mov rax,-5
    jmp rrvw_poll_return
rrvw_poll_invalid:
    mov rax,-22
rrvw_poll_return:
    pop rbx
    ret

/* An owned list member can retire only after its exact child has been reaped.
 * r12=worker, r15=engine. Clear the owner's link before its mapping is freed. */
rrvw_unlink_free:
    cmp qword ptr [r12+64],0
    jne rrvw_free_invalid
    lea rbx,[r15+RRV_WORKERS]
rrvw_unlink_find:
    mov rax,[rbx]
    test rax,rax
    jz rrvw_free_invalid
    cmp rax,r12
    je rrvw_unlink_found
    lea rbx,[rax+56]
    jmp rrvw_unlink_find
rrvw_unlink_found:
    mov rdi,[r12+40]
    test rdi,rdi
    jz rrvw_unlink_partial
    mov rsi,[r12+48]
    add rsi,4096
    mov eax,11
    syscall
    test rax,rax
    jnz rrvw_free_return
    mov qword ptr [r12+40],0
    mov qword ptr [r12+48],0
rrvw_unlink_partial:
    cmp qword ptr [r12+48],0
    jne rrvw_free_invalid
    mov rax,[r12+56]
    mov [rsp+8],rax
    mov rdi,r12
    mov esi,8192
    mov eax,11
    syscall
    test rax,rax
    jnz rrvw_free_return
    mov rax,[rsp+8]
    mov [rbx],rax
    cmp qword ptr [r15+RRV_WORKER_COUNT],0
    je rrvw_free_invalid
    dec qword ptr [r15+RRV_WORKER_COUNT]
    xor eax,eax
    ret
rrvw_free_invalid:
    mov rax,-22
rrvw_free_return:
    ret

/* rdi=owner. 0: all worker storage retired, caller must destroy owner.
 * 1: an actual running operation and owner transferred to the retirement list.
 * A failed destruction keeps the complete ownership chain reachable. */
runtime_rea_verify_worker_release:
    RRVW_SAVE
    mov rbp,rdi
    mov r12,[rbp+320]
    test r12,r12
    jz rrvw_release_zero
    cmp [r12+16],rbp
    jne rrvw_invalid
    cmp [r12+8],r15
    jne rrvw_invalid
    cmp qword ptr [r12+96],0
    jne rrvw_invalid
    cmp qword ptr [r12+72],0
    je rrvw_release_free
    mov rdi,r12
    call runtime_rea_verify_worker_poll
    test rax,rax
    js rrvw_return
    jz rrvw_release_free
    mov qword ptr [r12+96],1
    mov eax,1
    jmp rrvw_return
rrvw_release_free:
    call rrvw_unlink_free
    test rax,rax
    jnz rrvw_return
    mov qword ptr [rbp+320],0
    call rrvw_idle_wake_close
    jmp rrvw_return
rrvw_release_zero:
    xor eax,eax
    jmp rrvw_return

/* Main-process service retires abandoned operations only after the same real
 * worker exits. Live handler operations are consumed by their own callback. */
runtime_rea_verify_workers_service:
    RRVW_SAVE
    mov r12,[r15+RRV_WORKERS]
rrvw_service_next:
    test r12,r12
    jz rrvw_service_drain
    mov r14,[r12+56]
    cmp qword ptr [r12+96],0
    je rrvw_service_advance
    cmp qword ptr [r12+96],1
    jne rrvw_invalid
    mov rdi,r12
    call runtime_rea_verify_worker_poll
    test rax,rax
    js rrvw_return
    jnz rrvw_service_advance
    mov rbp,[r12+16]
    test rbp,rbp
    jz rrvw_service_free
    cmp [rbp+320],r12
    jne rrvw_invalid
    mov rdi,rbp
    mov rax,[rip+runtime_rea_verify_images]
    add rax,RRV_OWNER_DESTROY
    call rax
    test rax,rax
    jnz rrvw_return
    mov qword ptr [r12+16],0
rrvw_service_free:
    call rrvw_unlink_free
    test rax,rax
    jnz rrvw_return
rrvw_service_advance:
    mov r12,r14
    jmp rrvw_service_next
rrvw_service_drain:
    cmp qword ptr [r15+RRV_WORKERS],0
    jne rrvw_service_has_workers
    call rrvw_idle_wake_close
    jmp rrvw_return
rrvw_service_has_workers:
    mov rdi,[r15+RRV_WAKE]
    test rdi,rdi
    jz rrvw_release_zero
    dec rdi
    mov [rsp+16],rdi
rrvw_drain_again:
    mov rdi,[rsp+16]
    mov rsi,rsp
    mov edx,8
    xor eax,eax
    syscall
    cmp rax,-4
    je rrvw_drain_again
    cmp rax,8
    je rrvw_drain_again
    cmp rax,-11
    je rrvw_release_zero
    mov rax,-5
    jmp rrvw_return

/* The runtime, after every handler Drop, waits for actual blocking operations
 * exactly as the source runtime waits for its blocking pool. No kill/timeout. */
runtime_rea_verify_workers_close:
    RRVW_SAVE
    call runtime_rea_verify_workers_service
    test rax,rax
    jnz rrvw_return
    cmp qword ptr [r15+RRV_WORKERS],0
    jne rrvw_close_wait
    cmp qword ptr [r15+RRV_WORKER_COUNT],0
    jne rrvw_invalid
    mov rdi,[r15+RRV_WAKE]
    test rdi,rdi
    jz rrvw_release_zero
    dec rdi
    mov eax,3
    syscall
    cmp rax,-4
    je rrvw_closed
    test rax,rax
    jnz rrvw_return
rrvw_closed:
    mov qword ptr [r15+RRV_WAKE],0
    jmp rrvw_release_zero
rrvw_close_wait:
    mov eax,1
    jmp rrvw_return

/* A wake descriptor is needed only while an actual worker owns a loan. */
rrvw_idle_wake_close:
    cmp qword ptr [r15+RRV_WORKERS],0
    jne rrvw_idle_wake_done
    cmp qword ptr [r15+RRV_WORKER_COUNT],0
    jne rrvw_idle_wake_invalid
    mov rdi,[r15+RRV_WAKE]
    test rdi,rdi
    jz rrvw_idle_wake_done
    dec rdi
    mov eax,3
    syscall
    cmp rax,-4
    je rrvw_idle_wake_clear
    test rax,rax
    jnz rrvw_idle_wake_return
rrvw_idle_wake_clear:
    mov qword ptr [r15+RRV_WAKE],0
rrvw_idle_wake_done:
    xor eax,eax
rrvw_idle_wake_return:
    ret
rrvw_idle_wake_invalid:
    mov rax,-22
    ret
