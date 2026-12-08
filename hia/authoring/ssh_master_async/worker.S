# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Native owned worker. HIA remains the only filesystem policy owner.
.intel_syntax noprefix
.equ RW_BYTES,16384
.equ RW_MAGIC,0x31303030574b5248
.equ RW_SELF,8
.equ RW_ROOT,16
.equ RW_CODE,32
.equ RW_STACK,48
.equ RW_STACK_SIZE,56
.equ RW_TID,64
.equ RW_STARTED,72
.equ RW_REQUESTED,80
.equ RW_COMPLETED,88
.equ RW_PENDING,96
.equ RW_COMMAND,104
.equ RW_INPUT_LEN,112
.equ RW_RESULT,120
.equ RW_VIEW_RESULT,128
.equ RW_STOPPING,136
.equ RW_FD,144
.equ RW_NOTIFY_ERR,152
.equ RW_ERROR,160
.equ RW_LOCK,168
.equ RW_ACCEPTING,176
.equ RW_JOINED,184
.equ RW_RECEIVED,192
.equ RW_SIGMASK,256
.equ RW_NOTIFY,264
.equ RW_OBSERVER,272
.equ RW_PARENT_MASK,288
.equ RW_MASK_ACTIVE,296
.equ RW_CALLER_TID,304
.equ RW_INHERITED_MASK,312
.equ RW_INPUT,512
.equ RW_SNAPSHOT,8192
.section .text
.macro RW_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
.endm
rw_return:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
rw_unlock_return:
    mov qword ptr [rbp+RW_LOCK],0
    jmp rw_return
rw_bad:
    mov rax,-22
    jmp rw_return
rw_bad_locked:
    mov rax,-22
    jmp rw_unlock_return
rw_busy:
    mov rax,-16
    jmp rw_return
rw_busy_locked:
    mov rax,-16
    jmp rw_unlock_return
rw_identity:
    test rbp,rbp
    jz .Lrw_identity_bad
    cmp rsi,RW_BYTES
    jne .Lrw_identity_bad
    mov rax,RW_MAGIC
    cmp [rbp],rax
    jne .Lrw_identity_bad
    cmp [rbp+RW_SELF],rbp
    jne .Lrw_identity_bad
    cmp qword ptr [rbp+RW_ROOT],0
    je .Lrw_identity_bad
    xor eax,eax
    ret
.Lrw_identity_bad:
    mov rax,-22
    ret
rw_claim:
    xor eax,eax
    mov edx,1
    lock cmpxchg [rbp+RW_LOCK],rdx
    ret
rw_wake:
    lea rdi,[rbp+RW_PENDING]
    mov esi,129
    mov edx,1
    xor r10d,r10d
    mov eax,202
    syscall
    test rax,rax
    jns .Lrw_wake_return
    neg rax
    mov [rbp+RW_ERROR],rax
.Lrw_wake_return:
    ret
# Restore only the creating caller's mask; a failed restoration stays owned.
rw_restore_mask:
    cmp qword ptr [rbp+RW_MASK_ACTIVE],0
    je .Lrw_restore_done
    mov eax,186
    syscall
    cmp rax,[rbp+RW_CALLER_TID]
    jne .Lrw_restore_wrong_thread
    mov edi,2
    lea rsi,[rbp+RW_PARENT_MASK]
    xor edx,edx
    mov r10d,8
    mov eax,14
    syscall
    test rax,rax
    jnz .Lrw_restore_return
    mov qword ptr [rbp+RW_MASK_ACTIVE],0
.Lrw_restore_done:
    xor eax,eax
.Lrw_restore_return:
    ret
.Lrw_restore_wrong_thread:
    mov rax,-18
    ret
.global ssh_root_worker_new
.type ssh_root_worker_new,@function
ssh_root_worker_new:
    RW_SAVE
    mov rbp,rdi
    test rbp,rbp
    jz rw_bad
    cmp rsi,RW_BYTES
    jne rw_bad
    test rdx,rdx
    jz rw_bad
    cmp rcx,57344
    jne rw_bad
    test r8,r8
    jz rw_bad
    mov r12,rdx
    mov r13,r8
    mov r14,r9
    mov rax,rbp
    add rax,RW_BYTES
    jc rw_bad
    mov rdx,r12
    add rdx,57344
    jc rw_bad
    cmp rax,r12
    jbe .Lrw_new_disjoint
    cmp rdx,rbp
    ja rw_bad
.Lrw_new_disjoint:
    xor ecx,ecx
.Lrw_new_zero:
    cmp qword ptr [rbp+rcx],0
    jne rw_bad
    add ecx,8
    cmp ecx,RW_BYTES
    jb .Lrw_new_zero
    xor ecx,ecx
.Lrw_new_root_zero:
    cmp qword ptr [r12+rcx],0
    jne rw_bad
    add ecx,8
    cmp ecx,57344
    jb .Lrw_new_root_zero
    call rw_claim
    jne rw_busy
    mov rax,RW_MAGIC
    mov [rbp],rax
    mov [rbp+RW_SELF],rbp
    mov [rbp+RW_ROOT],r12
    mov [rbp+RW_CODE],r13
    mov qword ptr [rbp+RW_FD],-1
    test r14,r14
    jz .Lrw_new_event
    mov rax,[r14]
    mov [rbp+RW_OBSERVER],rax
    mov rax,[r14+8]
    mov [rbp+RW_OBSERVER+8],rax
.Lrw_new_event:
    xor edi,edi
    mov esi,0x80800
    mov eax,290
    syscall
    test rax,rax
    js .Lrw_new_error
    mov [rbp+RW_FD],rax
    xor edi,edi
    mov esi,73728
    xor edx,edx
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lrw_new_error
    mov [rbp+RW_STACK],rax
    mov qword ptr [rbp+RW_STACK_SIZE],73728
    lea rdi,[rax+4096]
    mov esi,65536
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    js .Lrw_new_error
    mov eax,186
    syscall
    mov [rbp+RW_CALLER_TID],rax
    mov qword ptr [rbp+RW_SIGMASK],-1
    mov edi,2
    lea rsi,[rbp+RW_SIGMASK]
    lea rdx,[rbp+RW_PARENT_MASK]
    mov r10d,8
    mov eax,14
    syscall
    test rax,rax
    js .Lrw_new_error
    mov qword ptr [rbp+RW_MASK_ACTIVE],1
    mov rsi,[rbp+RW_STACK]
    add rsi,69616
    mov [rsi],rbp
    mov qword ptr [rbp+RW_ACCEPTING],1
    mov qword ptr [rbp+RW_NOTIFY],1
    mov edi,0x350f00
    lea rdx,[rbp+RW_TID]
    lea r10,[rbp+RW_TID]
    xor r8d,r8d
    mov eax,56
    syscall
    test rax,rax
    jz rw_child
    mov r15,rax
    call rw_restore_mask
    test rax,rax
    jnz .Lrw_new_cleanup_fault
    mov rax,r15
    test rax,rax
    js .Lrw_new_error
    xor eax,eax
    jmp rw_unlock_return
.Lrw_new_error:
    mov r15,rax
    call rw_restore_mask
    test rax,rax
    jnz .Lrw_new_cleanup_fault
    cmp qword ptr [rbp+RW_STACK],0
    je .Lrw_new_close
    mov rdi,[rbp+RW_STACK]
    mov rsi,[rbp+RW_STACK_SIZE]
    mov eax,11
    syscall
    test rax,rax
    jnz .Lrw_new_cleanup_fault
    mov qword ptr [rbp+RW_STACK],0
    mov qword ptr [rbp+RW_STACK_SIZE],0
.Lrw_new_close:
    mov rdi,[rbp+RW_FD]
    cmp rdi,-1
    je .Lrw_new_reset
    mov qword ptr [rbp+RW_FD],-1
    mov eax,3
    syscall
    test rax,rax
    jnz .Lrw_new_cleanup_fault
.Lrw_new_reset:
    mov rdi,rbp
    mov ecx,RW_BYTES/8
    xor eax,eax
    cld
    rep stosq
    mov rax,r15
    jmp rw_return
.Lrw_new_cleanup_fault:
    # A failed cleanup is retained, never represented as a zero fresh state.
    neg rax
    mov [rbp+RW_ERROR],rax
    mov qword ptr [rbp+RW_ACCEPTING],0
    mov qword ptr [rbp+RW_STOPPING],1
    mov qword ptr [rbp+RW_PENDING],3
    xor eax,eax
    jmp rw_unlock_return

.global ssh_root_worker_queue
.type ssh_root_worker_queue,@function
ssh_root_worker_queue:
    RW_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    mov r14,r8
    call rw_identity
    test rax,rax
    jnz rw_return
    cmp r12,2
    ja rw_bad
    cmp r12,1
    je .Lrw_queue_step
    test r13,r13
    jz rw_bad
    cmp r14,128
    jb rw_bad
    cmp r14,4224
    ja rw_bad
    jmp .Lrw_queue_lock
.Lrw_queue_step:
    test r13,r13
    jnz rw_bad
    test r14,r14
    jnz rw_bad
.Lrw_queue_lock:
    call rw_claim
    jne rw_busy
    cmp qword ptr [rbp+RW_ACCEPTING],1
    jne .Lrw_queue_closed
    cmp qword ptr [rbp+RW_PENDING],0
    jne rw_busy_locked
    mov rax,[rbp+RW_REQUESTED]
    mov rdx,0x7ffffffffffffffe
    cmp rax,rdx
    jae .Lrw_queue_exhausted
    inc rax
    mov r15,rax
    mov [rbp+RW_REQUESTED],rax
    mov [rbp+RW_COMMAND],r12
    mov [rbp+RW_INPUT_LEN],r14
    lea rdi,[rbp+RW_INPUT]
    mov rsi,r13
    mov rcx,r14
    cld
    rep movsb
    mov eax,1
    lock xchg [rbp+RW_PENDING],rax
    call rw_wake
    # Acceptance precedes wake; a wake diagnostic cannot turn it into refusal.
    mov rax,r15
    jmp rw_unlock_return
.Lrw_queue_closed:
    mov rax,-108
    jmp rw_unlock_return
.Lrw_queue_exhausted:
    mov rax,-75
    jmp rw_unlock_return

.global ssh_root_worker_poll
.type ssh_root_worker_poll,@function
ssh_root_worker_poll:
    RW_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    mov r14,r8
    call rw_identity
    test rax,rax
    jnz rw_return
    test r12,r12
    jz rw_bad
    test r13,r13
    jz rw_bad
    cmp r14,4352
    jne rw_bad
    call rw_claim
    jne rw_busy
    cmp [rbp+RW_REQUESTED],r12
    jne rw_bad_locked
    cmp qword ptr [rbp+RW_PENDING],1
    je .Lrw_poll_pending
    cmp qword ptr [rbp+RW_PENDING],2
    jne .Lrw_poll_received
    cmp [rbp+RW_COMPLETED],r12
    jne rw_bad_locked
    mov rax,0x313050524b575248
    mov [r13],rax
    mov [r13+8],rbp
    mov [r13+16],r12
    mov rax,[rbp+RW_COMMAND]
    mov [r13+24],rax
    mov rax,[rbp+RW_RESULT]
    mov [r13+32],rax
    mov rax,[rbp+RW_VIEW_RESULT]
    mov [r13+40],rax
    mov eax,[rbp+RW_TID]
    mov [r13+48],rax
    mov rax,[rbp+RW_NOTIFY_ERR]
    mov [r13+56],rax
    lea rdi,[r13+64]
    lea rsi,[rbp+RW_SNAPSHOT]
    mov ecx,4288
    cld
    rep movsb
    mov [rbp+RW_RECEIVED],r12
    xor eax,eax
    lock xchg [rbp+RW_PENDING],rax
    xor eax,eax
    jmp rw_unlock_return
.Lrw_poll_pending:
    mov eax,2
    jmp rw_unlock_return
.Lrw_poll_received:
    mov rax,-2
    jmp rw_unlock_return

.global ssh_root_worker_view
.type ssh_root_worker_view,@function
ssh_root_worker_view:
    RW_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    call rw_identity
    test rax,rax
    jnz rw_return
    test r12,r12
    jz rw_bad
    cmp r13,128
    jne rw_bad
    call rw_claim
    jne rw_busy
    mov rax,0x313056494b575248
    mov [r12],rax
    mov [r12+8],rbp
    mov rax,[rbp+RW_ROOT]
    mov [r12+16],rax
    mov rax,[rbp+RW_FD]
    mov [r12+24],rax
    mov eax,[rbp+RW_TID]
    mov [r12+32],rax
    mov rax,[rbp+RW_ACCEPTING]
    mov [r12+40],rax
    mov rax,[rbp+RW_PENDING]
    mov [r12+48],rax
    mov rax,[rbp+RW_REQUESTED]
    mov [r12+56],rax
    mov rax,[rbp+RW_COMPLETED]
    mov [r12+64],rax
    mov rax,[rbp+RW_RECEIVED]
    mov [r12+72],rax
    mov rax,[rbp+RW_STOPPING]
    mov [r12+80],rax
    mov rax,[rbp+RW_JOINED]
    mov [r12+88],rax
    mov rax,[rbp+RW_ERROR]
    mov [r12+96],rax
    mov rax,[rbp+RW_VIEW_RESULT]
    mov [r12+104],rax
    mov rax,[rbp+RW_STACK]
    mov [r12+112],rax
    mov rax,[rbp+RW_STACK_SIZE]
    mov [r12+120],rax
    xor eax,eax
    jmp rw_unlock_return

.global ssh_root_worker_close
.type ssh_root_worker_close,@function
ssh_root_worker_close:
    RW_SAVE
    mov rbp,rdi
    call rw_identity
    test rax,rax
    jnz rw_return
    call rw_claim
    jne rw_busy
    cmp qword ptr [rbp+RW_STOPPING],1
    je .Lrw_close_done
    cmp qword ptr [rbp+RW_PENDING],0
    jne rw_busy_locked
    mov r12,[rbp+RW_ROOT]
    mov rax,0x3130544552415248
    cmp [r12],rax
    jne .Lrw_close_not_retired
    cmp [r12+8],r12
    jne rw_bad_locked
    jmp .Lrw_close_request
.Lrw_close_not_retired:
    cmp qword ptr [r12],0
    jne .Lrw_close_retire
    xor ecx,ecx
.Lrw_close_zero:
    cmp qword ptr [r12+rcx],0
    jne rw_bad_locked
    add ecx,8
    cmp ecx,57344
    jb .Lrw_close_zero
    jmp .Lrw_close_request
.Lrw_close_retire:
    mov rdi,r12
    mov esi,57344
    call ssh_root_async_retire
    test rax,rax
    jnz rw_unlock_return
.Lrw_close_request:
    mov qword ptr [rbp+RW_ACCEPTING],0
    mov qword ptr [rbp+RW_STOPPING],1
    # The stop marker also changes the futex word. Wake-before-wait cannot lose it.
    mov eax,3
    lock xchg [rbp+RW_PENDING],rax
    call rw_wake
.Lrw_close_done:
    mov eax,2
    jmp rw_unlock_return

.global ssh_root_worker_join
.type ssh_root_worker_join,@function
ssh_root_worker_join:
    RW_SAVE
    mov rbp,rdi
    call rw_identity
    test rax,rax
    jnz rw_return
    call rw_claim
    jne rw_busy
    cmp qword ptr [rbp+RW_STOPPING],1
    jne rw_busy_locked
    cmp qword ptr [rbp+RW_PENDING],3
    jne rw_busy_locked
    call rw_restore_mask
    test rax,rax
    jnz .Lrw_join_unmap_fault
    cmp dword ptr [rbp+RW_TID],0
    jne .Lrw_join_pending
    cmp qword ptr [rbp+RW_JOINED],1
    je .Lrw_join_done
    cmp qword ptr [rbp+RW_JOINED],2
    je .Lrw_join_fault
    mov rdi,[rbp+RW_STACK]
    test rdi,rdi
    jz .Lrw_join_close
    mov rsi,[rbp+RW_STACK_SIZE]
    mov eax,11
    syscall
    test rax,rax
    jnz .Lrw_join_unmap_fault
    mov qword ptr [rbp+RW_STACK],0
    mov qword ptr [rbp+RW_STACK_SIZE],0
.Lrw_join_close:
    mov rdi,[rbp+RW_FD]
    cmp rdi,-1
    je .Lrw_join_retired
    mov qword ptr [rbp+RW_FD],-1
    mov eax,3
    syscall
    test rax,rax
    jnz .Lrw_join_close_fault
.Lrw_join_retired:
    mov qword ptr [rbp+RW_JOINED],1
.Lrw_join_done:
    xor eax,eax
    jmp rw_unlock_return
.Lrw_join_pending:
    mov eax,2
    jmp rw_unlock_return
.Lrw_join_unmap_fault:
    neg rax
    mov [rbp+RW_ERROR],rax
    jmp .Lrw_join_fault
.Lrw_join_close_fault:
    neg rax
    mov [rbp+RW_ERROR],rax
    mov qword ptr [rbp+RW_JOINED],2
.Lrw_join_fault:
    mov rax,-71
    jmp rw_unlock_return

# The native thread has no libc/TLS calls and cannot own an unreported ticket.
# Its stack begins at a separately mapped guarded extent.
rw_child:
    mov rbp,[rsp]
    # Observe the inherited mask before any child-side modification. Blocking
    # only after clone could allow a libc signal handler on this no-TLS thread.
    mov edi,2
    xor esi,esi
    lea rdx,[rbp+RW_INHERITED_MASK]
    mov r10d,8
    mov eax,14
    syscall
    test rax,rax
    js .Lrw_child_mask_error
    mov rax,0xfffffffffffbfeff
    cmp [rbp+RW_INHERITED_MASK],rax
    je .Lrw_child_inherited
    mov rax,-71
    jmp .Lrw_child_mask_error
.Lrw_child_inherited:
    mov qword ptr [rbp+RW_SIGMASK],-1
    mov edi,2
    lea rsi,[rbp+RW_SIGMASK]
    xor edx,edx
    mov r10d,8
    mov eax,14
    syscall
    test rax,rax
.Lrw_child_mask_checked:
    jns .Lrw_child_started
.Lrw_child_mask_error:
    neg rax
    mov r15,rax
.Lrw_child_fault_claim:
    call rw_claim
    je .Lrw_child_fault_locked
    pause
    jmp .Lrw_child_fault_claim
.Lrw_child_fault_locked:
    mov [rbp+RW_ERROR],r15
    mov qword ptr [rbp+RW_ACCEPTING],0
    mov qword ptr [rbp+RW_LOCK],0
.Lrw_child_started:
    mov qword ptr [rbp+RW_STARTED],1
.Lrw_child_loop:
    mov edx,[rbp+RW_PENDING]
    cmp edx,1
    je .Lrw_child_command
    cmp edx,3
    je .Lrw_child_exit
    lea rdi,[rbp+RW_PENDING]
    mov esi,128
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
    mov eax,202
    syscall
    jmp .Lrw_child_loop
.Lrw_child_command:
    mov r12,[rbp+RW_REQUESTED]
    cmp qword ptr [rbp+RW_ACCEPTING],0
    je .Lrw_child_refused
    mov rdi,[rbp+RW_ROOT]
    mov esi,57344
    cmp qword ptr [rbp+RW_COMMAND],0
    je .Lrw_child_start
    cmp qword ptr [rbp+RW_COMMAND],2
    je .Lrw_child_advance
    call ssh_root_async_step
    jmp .Lrw_child_result
.Lrw_child_start:
    mov rdx,[rbp+RW_CODE]
    lea rcx,[rbp+RW_INPUT]
    mov r8,[rbp+RW_INPUT_LEN]
    lea r9,[rbp+RW_OBSERVER]
    call ssh_root_async_start
    jmp .Lrw_child_result
.Lrw_child_advance:
    lea rdx,[rbp+RW_INPUT]
    mov rcx,[rbp+RW_INPUT_LEN]
    call ssh_root_async_advance
    jmp .Lrw_child_result
.Lrw_child_refused:
    mov rax,[rbp+RW_ERROR]
    test rax,rax
    jnz .Lrw_child_refused_errno
    mov eax,108
.Lrw_child_refused_errno:
    neg rax
.Lrw_child_result:
    mov [rbp+RW_RESULT],rax
    lea rdi,[rbp+RW_SNAPSHOT]
    mov ecx,4288/8
    xor eax,eax
    cld
    rep stosq
    mov rdi,[rbp+RW_ROOT]
    mov esi,57344
    lea rdx,[rbp+RW_SNAPSHOT]
    mov ecx,4288
    call ssh_root_async_view
    mov [rbp+RW_VIEW_RESULT],rax
    mov [rbp+RW_COMPLETED],r12
    mov eax,2
    lock xchg [rbp+RW_PENDING],rax
    mov rdi,[rbp+RW_FD]
    lea rsi,[rbp+RW_NOTIFY]
    mov edx,8
    mov eax,1
    syscall
    cmp rax,8
    je .Lrw_child_loop
    test rax,rax
    js .Lrw_child_notify_errno
    mov rax,-5
.Lrw_child_notify_errno:
    neg rax
    mov [rbp+RW_NOTIFY_ERR],rax
    jmp .Lrw_child_loop
.Lrw_child_exit:
    xor edi,edi
    mov eax,60
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
