/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Mechanical thread, mutex and byte ownership for the unchanged retained
 * observation-audit HIA owner. Production code has no libc, TLS or writable
 * static storage. The supplied images and append owner are admitted capabilities.
 */
.intel_syntax noprefix
.section .text
.equ OAN_SERVICE_BYTES,4096
.equ OAN_REQUEST_MIN,4096
.equ OAN_FROZEN,576
.equ OAN_STACK_USE,8388608
.equ OAN_STACK_BYTES,8396800
.equ OAN_FIRST_ERROR,0xffff0000
.equ OAN_INVALID,0xffffffff
.equ OAN_FAULT,0xfffffff9
.equ OAN_WAIT,0xffffffdf

/* Service: magic0/self8; worker16/prepare24/mkdir32/metadata40;
 * append48/anchor56; atomic next64/retained72.
 * Request: magic0/self8/service16/id24; mutex32/fault36; map-bytes40;
 * frozen-bytes48/prepared56/prepared-cap64/calls72/resumes80/token88;
 * stack-base96/stack-bytes104/clone-tid112; HIA work128:384,
 * answer384:464; initial envelope512:576; frozen576:.
 * HIA owns phase, attachment, worker activity and all append actions.
 */
.macro OAN_SAVE size
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,\size
.endm
.macro OAN_RETURN size
    add rsp,\size
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.endm

/* Raw private futex mutex. Ordinary wakes, EINTR and EAGAIN always recheck
 * the actual mutex word. An impossible admitted-kernel failure is reported
 * to the mechanical fault guard; no HIA completion is synthesized. */
.Loan_lock:
    add rdi,32
    xor eax,eax
    mov edx,1
    lock cmpxchg dword ptr [rdi],edx
    jz .Loan_lock_acquired
.Loan_lock_loop:
    mov eax,2
    xchg eax,dword ptr [rdi]
    test eax,eax
    jz .Loan_lock_acquired
    mov esi,128
    mov edx,2
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
    mov eax,202
    syscall
    test rax,rax
    jz .Loan_lock_loop
    cmp rax,-4
    je .Loan_lock_loop
    cmp rax,-11
    je .Loan_lock_loop
    ret
.Loan_lock_acquired:
    xor eax,eax
    ret

.Loan_unlock:
    add rdi,32
    xor eax,eax
    xchg eax,dword ptr [rdi]
    cmp eax,2
    jne .Loan_unlock_done
    mov esi,129
    mov edx,1
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
    mov eax,202
    syscall
.Loan_unlock_done:
    ret

/* transition(request, operation, a, b, payload, payload_bytes).
 * Matches the complete original 96-byte event framing and 80-byte reply guard.
 */
.Loan_transition:
    push rbx
    push rbp
    push r12
    push r13
    sub rsp,120
    mov r12,rdi
    mov rbx,rsi
    mov r13,rdx
    mov rbp,rcx
    mov [rsp+96],r8
    mov [rsp+104],r9
    cmp r9,32
    ja .Loan_transition_bad
    test r9,r9
    jz .Loan_transition_clear
    test r8,r8
    jz .Loan_transition_bad
.Loan_transition_clear:
    mov rdi,rsp
    xor eax,eax
    mov ecx,12
    cld
    rep stosq
    mov rax,0x31305157414f4a50 /* PJOAWQ01 */
    mov [rsp],rax
    mov [rsp+8],rbx
    mov rax,[r12+24]
    mov [rsp+16],rax
    mov eax,186
    syscall
    test rax,rax
    jle .Loan_transition_bad
    mov [rsp+24],rax
    mov [rsp+32],r13
    mov [rsp+40],rbp
    mov rcx,[rsp+104]
    mov [rsp+48],rcx
    mov rsi,[rsp+96]
    lea rdi,[rsp+64]
    cld
    rep movsb
    mov rdi,rsp
    mov rsi,[rsp+104]
    add rsi,64
    lea rdx,[r12+384]
    mov ecx,80
    lea r8,[r12+128]
    mov r9d,256
    mov rax,[r12+16]
    call qword ptr [rax+16]
    cmp rax,80
    jne .Loan_transition_bad
    lea rdx,[r12+384]
    mov rax,0x31305257414f4a50 /* PJOAWR01 */
    cmp [rdx],rax
    jne .Loan_transition_bad
    cmp qword ptr [rdx+8],8
    ja .Loan_transition_bad
    mov rax,[r12+24]
    cmp [rdx+64],rax
    jne .Loan_transition_bad
    cmp qword ptr [rdx+32],1
    ja .Loan_transition_bad
    cmp qword ptr [rdx+40],1
    ja .Loan_transition_bad
    cmp qword ptr [rdx+48],1
    ja .Loan_transition_bad
    cmp qword ptr [rdx+56],7
    ja .Loan_transition_bad
    cmp qword ptr [rdx+8],3
    jne .Loan_transition_no_resume
    cmp qword ptr [rdx+16],0
    je .Loan_transition_bad
    cmp qword ptr [rdx+24],2
    jne .Loan_transition_bad
    xor eax,eax
    jmp .Loan_transition_done
.Loan_transition_no_resume:
    mov rax,[rdx+16]
    or rax,[rdx+24]
    jnz .Loan_transition_bad
    xor eax,eax
    jmp .Loan_transition_done
.Loan_transition_bad:
    mov eax,-1
.Loan_transition_done:
    add rsp,120
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

/* Prepare on the same worker: unchanged two HIA prepare calls and unchanged
 * mkdir HIA owner. Internal return: rax=full image code, rdx=retained header.
 */
.Loan_prepare:
    OAN_SAVE 72
    mov r12,rdi
    mov r13,[r12+16]
    mov r14,[r12+48]
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+32],0
    mov qword ptr [rsp+48],0
    mov dword ptr [rsp+40],0xfffffffc
    mov dword ptr [rsp+44],0
    cmp qword ptr [r12+56],0
    jne .Loan_prepare_invalid
    mov rax,-161
    cmp r14,rax
    ja .Loan_prepare_done
    lea rax,[r14+96]
    mov [rsp+24],rax
    lea rax,[r14+160]
    mov [rsp+16],rax
    xor edi,edi
    mov rsi,[rsp+24]
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Loan_prepare_done
    mov [rsp],rax
    xor edi,edi
    mov rsi,[rsp+16]
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Loan_prepare_done
    mov [rsp+8],rax
    mov rbx,[rsp]
    mov rax,0x31305150414f4a50 /* PJOAPQ01 */
    mov [rbx],rax
    mov [rbx+16],r14
    lea rdi,[rbx+64]
    lea rsi,[r12+OAN_FROZEN]
    mov rcx,r14
    cld
    rep movsb
    mov rdi,rbx
    lea rsi,[r14+64]
    mov rdx,[rsp+8]
    mov rcx,[rsp+16]
    lea r8,[rsp+32]
    mov r9d,8
    call qword ptr [r13+24]
    mov [rsp+40],rax
    mov edx,OAN_FIRST_ERROR
    cmp rax,rdx
    jae .Loan_prepare_done
    cmp rax,96
    jb .Loan_prepare_invalid
    cmp rax,[rsp+16]
    ja .Loan_prepare_invalid
    mov rbx,[rsp+8]
    mov rdx,0x31305250414f4a50 /* PJOAPR01 */
    cmp [rbx],rdx
    jne .Loan_prepare_invalid
    cmp qword ptr [rbx+8],0
    jne .Loan_prepare_invalid
    lea rcx,[rax-32]
    cmp [rbx+16],rcx
    jne .Loan_prepare_invalid
    cmp qword ptr [rbx+24],0
    jne .Loan_prepare_invalid
    mov rdi,[r13+32]
    mov rsi,[r13+56]
    lea rdx,[rbx+32]
    mov r8,[rsp]
    lea r8,[r8+r14+64]
    mov r9d,32
    call runtime_observation_audit_mkdir_native
    mov eax,eax
    mov [rsp+40],rax
    cmp eax,32
    je .Loan_prepare_second
    cmp eax,OAN_FIRST_ERROR
    jb .Loan_prepare_invalid
    jmp .Loan_prepare_done
.Loan_prepare_second:
    mov rbx,[rsp]
    mov qword ptr [rbx+8],1
    mov qword ptr [rbx+24],32
    mov rdi,rbx
    mov rsi,[rsp+24]
    mov rdx,[rsp+8]
    mov rcx,[rsp+16]
    lea r8,[rsp+32]
    mov r9d,8
    call qword ptr [r13+24]
    mov [rsp+40],rax
    mov edx,OAN_FIRST_ERROR
    cmp rax,rdx
    jae .Loan_prepare_done
    lea rdx,[r14+32]
    cmp rax,rdx
    jne .Loan_prepare_invalid
    cmp rax,[rsp+16]
    ja .Loan_prepare_invalid
    mov rbx,[rsp+8]
    mov rdx,0x31305250414f4a50
    cmp [rbx],rdx
    jne .Loan_prepare_invalid
    cmp qword ptr [rbx+8],1
    jne .Loan_prepare_invalid
    cmp [rbx+16],r14
    jne .Loan_prepare_invalid
    cmp qword ptr [rbx+24],0
    jne .Loan_prepare_invalid
    mov [r12+56],rbx
    mov rdx,[rsp+16]
    mov [r12+64],rdx
    mov [rsp+48],rbx
    mov qword ptr [rsp+8],0
    jmp .Loan_prepare_done
.Loan_prepare_invalid:
    mov eax,OAN_INVALID
    mov [rsp+40],rax
.Loan_prepare_done:
    mov rdi,[rsp]
    test rdi,rdi
    jz .Loan_prepare_free_output
    mov rsi,[rsp+24]
    mov eax,11
    syscall
.Loan_prepare_free_output:
    mov rdi,[rsp+8]
    test rdi,rdi
    jz .Loan_prepare_return
    mov rsi,[rsp+16]
    mov eax,11
    syscall
.Loan_prepare_return:
    mov rax,[rsp+40]
    mov rdx,[rsp+48]
    OAN_RETURN 72

/* Request retirement never touches a worker stack. The raw worker exclusively
 * unmaps its own stack after its last request access, then immediately exits.
 * Thus caller drop after READY cannot free a still-executing stack.
 */
.Loan_retire:
    OAN_SAVE 8
    mov r12,rdi
    mov r13,[r12+16]
    mov rdi,[r12+56]
    test rdi,rdi
    jz .Loan_retire_request
    mov rsi,[r12+64]
    mov eax,11
    syscall
    test rax,rax
    jnz .Loan_retire_fault
.Loan_retire_request:
    mov rdi,r12
    mov rsi,[r12+40]
    mov eax,11
    syscall
    test rax,rax
    jnz .Loan_retire_fault
    lock sub qword ptr [r13+72],1
    xor eax,eax
    OAN_RETURN 8
.Loan_retire_fault:
    mov dword ptr [r12+36],1
    mov eax,OAN_FAULT
    OAN_RETURN 8

.Loan_service_valid:
    test rdi,rdi
    jz .Loan_cap_invalid
    mov rax,0x3130565355414a50 /* PJAUSV01 */
    cmp [rdi],rax
    jne .Loan_cap_invalid
    cmp [rdi+8],rdi
    jne .Loan_cap_invalid
    xor eax,eax
    ret
.Loan_request_valid:
    test rdi,rdi
    jz .Loan_cap_invalid
    mov rax,0x3130515255414a50 /* PJAURQ01 */
    cmp [rdi],rax
    jne .Loan_cap_invalid
    cmp [rdi+8],rdi
    jne .Loan_cap_invalid
    xor eax,eax
    ret
.Loan_cap_invalid:
    mov eax,-1
    ret

.global runtime_observation_audit_service_new_native
.hidden runtime_observation_audit_service_new_native
.type runtime_observation_audit_service_new_native,@function
runtime_observation_audit_service_new_native:
    OAN_SAVE 8
    mov r14,rdi
    mov r13,rsi
    mov r12,rdx
    test r14,r14
    jz .Loan_service_new_bad
    test r13,r13
    jz .Loan_service_new_bad
    cmp qword ptr [r14],0
    je .Loan_service_new_bad
    cmp qword ptr [r14+8],0
    je .Loan_service_new_bad
    cmp qword ptr [r14+16],0
    je .Loan_service_new_bad
    cmp qword ptr [r14+24],0
    je .Loan_service_new_bad
    mov rdi,r12
    call hia_runtime_statx_native_validate
    test eax,eax
    jnz .Loan_service_new_bad
    xor edi,edi
    mov esi,OAN_SERVICE_BYTES
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Loan_service_new_bad
    mov r15,rax
    mov rdi,r13
    mov rsi,[r14+24]
    mov rdx,r12
    call jobs_audit_bind_observation_metadata_native
    test rax,rax
    jnz .Loan_service_new_unmap
    mov rax,0x3130565355414a50
    mov [r15],rax
    mov [r15+8],r15
    lea rdi,[r15+16]
    mov rsi,r14
    mov ecx,4
    cld
    rep movsq
    mov [r15+48],r13
    mov [r15+56],r12
    mov rax,r15
    OAN_RETURN 8
.Loan_service_new_unmap:
    mov rdi,r15
    mov esi,OAN_SERVICE_BYTES
    mov eax,11
    syscall
.Loan_service_new_bad:
    xor eax,eax
    OAN_RETURN 8
.size runtime_observation_audit_service_new_native,.-runtime_observation_audit_service_new_native

.global runtime_observation_audit_service_free_native
.hidden runtime_observation_audit_service_free_native
.type runtime_observation_audit_service_free_native,@function
runtime_observation_audit_service_free_native:
    sub rsp,8
    call .Loan_service_valid
    add rsp,8
    test eax,eax
    jnz .Loan_service_free_invalid
    cmp qword ptr [rdi+72],0
    jne .Loan_service_free_busy
    mov esi,OAN_SERVICE_BYTES
    mov eax,11
    syscall
    test rax,rax
    jz .Loan_service_free_done
    neg eax
.Loan_service_free_done:
    ret
.Loan_service_free_invalid:
    mov eax,22
    ret
.Loan_service_free_busy:
    mov eax,16
    ret
.size runtime_observation_audit_service_free_native,.-runtime_observation_audit_service_free_native

.global runtime_observation_audit_service_retained_native
.hidden runtime_observation_audit_service_retained_native
.type runtime_observation_audit_service_retained_native,@function
runtime_observation_audit_service_retained_native:
    sub rsp,8
    call .Loan_service_valid
    add rsp,8
    test eax,eax
    jnz .Loan_service_retained_invalid
    mov rax,[rdi+72]
    ret
.Loan_service_retained_invalid:
    mov rax,-1
    ret
.size runtime_observation_audit_service_retained_native,.-runtime_observation_audit_service_retained_native

.global runtime_observation_audit_start_native
.hidden runtime_observation_audit_start_native
.type runtime_observation_audit_start_native,@function
runtime_observation_audit_start_native:
    OAN_SAVE 40
    mov r13,rdi
    mov r15,rsi
    mov r14,rdx
    call .Loan_service_valid
    test eax,eax
    jnz .Loan_start_bad
    test r15,r15
    jz .Loan_start_bad
    mov rax,-577
    cmp r14,rax
    ja .Loan_start_bad
    mov rax,[r13+64]
.Loan_start_identity:
    cmp rax,-1
    je .Loan_start_bad
    lea rdx,[rax+1]
    lock cmpxchg qword ptr [r13+64],rdx
    jne .Loan_start_identity
    mov rbx,rdx
    lea rbp,[r14+OAN_FROZEN]
    mov eax,OAN_REQUEST_MIN
    cmp rbp,rax
    cmovb rbp,rax
    xor edi,edi
    mov rsi,rbp
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Loan_start_bad
    mov r12,rax
    mov rax,0x3130515255414a50
    mov [r12],rax
    mov [r12+8],r12
    mov [r12+16],r13
    mov [r12+24],rbx
    mov [r12+40],rbp
    mov [r12+48],r14
    lea rdi,[r12+OAN_FROZEN]
    mov rsi,r15
    mov rcx,r14
    cld
    rep movsb
    mov rax,0x31305157414f4a50
    mov [r12+512],rax
    mov [r12+528],rbx
    mov [r12+560],r14
    mov eax,186
    syscall
    test rax,rax
    jle .Loan_start_unmap
    mov [r12+536],rax
    lea rdi,[r12+512]
    lea rsi,[r14+64]
    lea rdx,[r12+384]
    mov ecx,80
    lea r8,[r12+128]
    mov r9d,256
    call qword ptr [r13+16]
    cmp rax,80
    jne .Loan_start_unmap
    mov rax,0x31305257414f4a50
    cmp [r12+384],rax
    jne .Loan_start_unmap
    cmp qword ptr [r12+392],1
    jne .Loan_start_unmap
    cmp [r12+448],rbx
    jne .Loan_start_unmap
    lock add qword ptr [r13+72],1
    mov dword ptr [r12+32],1
    /* The native worker has a fixed eight-MiB usable stack and two protected
     * guard pages. Its complete call graph is admitted HIA plus this raw text;
     * it never enters a foreign TLS-dependent runtime. */
    xor edi,edi
    mov esi,OAN_STACK_BYTES
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Loan_start_spawn_error
    mov [r12+96],rax
    mov qword ptr [r12+104],OAN_STACK_BYTES
    mov rdi,rax
    mov esi,4096
    xor edx,edx
    mov eax,10
    syscall
    test rax,rax
    jnz .Loan_start_spawn_error
    mov rdi,[r12+96]
    add rdi,OAN_STACK_USE+4096
    mov esi,4096
    xor edx,edx
    mov eax,10
    syscall
    test rax,rax
    jnz .Loan_start_spawn_error
    /* Share the real process, file table and signal dispositions. Child code
     * uses no TLS and no libc. No fixed worker-count cap is introduced. */
    mov edi,0x50f00
    mov rsi,[r12+96]
    add rsi,OAN_STACK_USE+4096
    xor edx,edx
    xor r10d,r10d
    xor r8d,r8d
    mov eax,56
    syscall
    test rax,rax
    jz .Loan_child_entry
    js .Loan_start_spawn_error
    mov [r12+112],rax
    xor ebx,ebx
    jmp .Loan_start_spawn_ack
.Loan_start_spawn_error:
    neg eax
    mov ebx,eax
    mov rdi,[r12+96]
    test rdi,rdi
    jz .Loan_start_spawn_ack
    mov rsi,[r12+104]
    mov eax,11
    syscall
    mov qword ptr [r12+96],0
    mov qword ptr [r12+104],0
.Loan_start_spawn_ack:
    mov rdi,r12
    mov esi,1
    mov rdx,rbx
    xor ecx,ecx
    xor r8d,r8d
    xor r9d,r9d
    call .Loan_transition
    test eax,eax
    jz .Loan_start_unlock
    mov dword ptr [r12+36],1
.Loan_start_unlock:
    mov rdi,r12
    call .Loan_unlock
    mov rax,r12
    OAN_RETURN 40
.Loan_start_unmap:
    mov rdi,r12
    mov rsi,[r12+40]
    mov eax,11
    syscall
.Loan_start_bad:
    xor eax,eax
    OAN_RETURN 40
.Loan_child_entry:
    xor ebp,ebp
    mov rdi,r12
    call .Loan_worker
    ud2
.size runtime_observation_audit_start_native,.-runtime_observation_audit_start_native

/* The same real worker executes every append invoke/resume/release. There is
 * no caller-cancellation action here. A caller only drives HIA event 6. */
.Loan_worker:
    OAN_SAVE 72
    mov r12,rdi
    mov r13,[r12+16]
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    call .Loan_lock
    test rax,rax
    jnz .Loan_worker_fault
    mov rdi,r12
    mov esi,2
    xor edx,edx
    xor ecx,ecx
    xor r8d,r8d
    xor r9d,r9d
    call .Loan_transition
    mov ebp,eax
    test eax,eax
    jnz .Loan_worker_initial_unlock
    mov rax,[r12+392]
    mov [rsp],rax
.Loan_worker_initial_unlock:
    mov rdi,r12
    call .Loan_unlock
    test ebp,ebp
    jnz .Loan_worker_fault
.Loan_worker_dispatch:
    mov rax,[rsp]
    cmp rax,8
    je .Loan_worker_prepare
    cmp rax,2
    je .Loan_worker_append
    cmp rax,3
    je .Loan_worker_append
    cmp rax,7
    je .Loan_worker_release
    cmp rax,4
    je .Loan_worker_end
    jmp .Loan_worker_fault
.Loan_worker_prepare:
.ifdef HIA_OBSERVATION_AUDIT_NATIVE_OBSERVED
    mov rdi,[r12+24]
    mov esi,8
    xor edx,edx
    call hia_observation_audit_observed
.endif
    mov rdi,r12
    call .Loan_prepare
    mov [rsp+24],rax
    mov [rsp+40],rdx
    xor eax,eax
    test rdx,rdx
    mov edx,32
    cmovnz rax,rdx
    mov [rsp+48],rax
    mov rdi,r12
    call .Loan_lock
    test rax,rax
    jnz .Loan_worker_fault
    mov rdi,r12
    mov esi,8
    mov rdx,[rsp+24]
    xor ecx,ecx
    mov r8,[rsp+40]
    mov r9,[rsp+48]
    call .Loan_transition
    mov ebp,eax
    test eax,eax
    jnz .Loan_worker_prepare_unlock
    mov rax,[r12+392]
    mov [rsp],rax
.Loan_worker_prepare_unlock:
    mov rdi,r12
    call .Loan_unlock
    test ebp,ebp
    jnz .Loan_worker_fault
    jmp .Loan_worker_dispatch
.Loan_worker_append:
.ifdef HIA_OBSERVATION_AUDIT_NATIVE_OBSERVED
    mov rdi,[r12+24]
    mov rsi,[rsp]
    mov rdx,[rsp+8]
    call hia_observation_audit_observed
.endif
    mov rdi,r12
    call .Loan_lock
    test rax,rax
    jnz .Loan_worker_fault
    cmp qword ptr [rsp],2
    jne .Loan_worker_count_resume
    inc qword ptr [r12+72]
    jmp .Loan_worker_counted
.Loan_worker_count_resume:
    inc qword ptr [r12+80]
.Loan_worker_counted:
    mov rdi,r12
    call .Loan_unlock
    mov rdi,[r13+48]
    cmp qword ptr [rsp],2
    jne .Loan_worker_resume
    mov rsi,[r12+56]
    add rsi,32
    mov rdx,[r12+48]
    call jobs_audit_invoke
    jmp .Loan_worker_appended
.Loan_worker_resume:
    mov rsi,[rsp+8]
    mov rdx,[rsp+16]
    call jobs_audit_resume
.Loan_worker_appended:
    mov [rsp+24],rax
    mov qword ptr [rsp+32],0
    mov qword ptr [rsp+40],0
    mov qword ptr [rsp+48],0
    mov edx,OAN_WAIT
    cmp rax,rdx
    jne .Loan_worker_append_header
    mov rdi,[r13+48]
    call jobs_audit_pending_token
    mov [rsp+32],rax
    jmp .Loan_worker_append_transition
.Loan_worker_append_header:
    cmp rax,32
    jb .Loan_worker_append_transition
    mov edx,OAN_FIRST_ERROR
    cmp rax,rdx
    jae .Loan_worker_append_transition
    mov rdi,[r13+48]
    call jobs_audit_output
    mov [rsp+40],rax
    mov qword ptr [rsp+48],32
.Loan_worker_append_transition:
    mov rdi,r12
    call .Loan_lock
    test rax,rax
    jnz .Loan_worker_fault
    mov rdi,r12
    mov esi,3
    mov rdx,[rsp+24]
    mov rcx,[rsp+32]
    mov r8,[rsp+40]
    mov r9,[rsp+48]
    call .Loan_transition
    mov ebp,eax
    test eax,eax
    jnz .Loan_worker_append_unlock
    mov rax,[r12+392]
    mov [rsp],rax
    mov rax,[r12+400]
    mov [rsp+8],rax
    mov rax,[r12+408]
    mov [rsp+16],rax
    mov rax,[rsp+32]
    test rax,rax
    jz .Loan_worker_append_unlock
    mov [r12+88],rax
.Loan_worker_append_unlock:
    mov rdi,r12
    call .Loan_unlock
    test ebp,ebp
    jnz .Loan_worker_fault
    jmp .Loan_worker_dispatch
.Loan_worker_release:
.ifdef HIA_OBSERVATION_AUDIT_NATIVE_OBSERVED
    mov rdi,[r12+24]
    mov esi,7
    xor edx,edx
    call hia_observation_audit_observed
.endif
    mov rdi,[r13+48]
    call jobs_audit_release
    mov [rsp+24],rax
    mov rdi,r12
    call .Loan_lock
    test rax,rax
    jnz .Loan_worker_fault
    mov rdi,r12
    mov esi,4
    mov rdx,[rsp+24]
    xor ecx,ecx
    xor r8d,r8d
    xor r9d,r9d
    call .Loan_transition
    mov ebp,eax
    test eax,eax
    jnz .Loan_worker_release_unlock
    mov rax,[r12+392]
    mov [rsp],rax
.Loan_worker_release_unlock:
    mov rdi,r12
    call .Loan_unlock
    test ebp,ebp
    jnz .Loan_worker_fault
    jmp .Loan_worker_dispatch
.Loan_worker_end:
.ifdef HIA_OBSERVATION_AUDIT_NATIVE_OBSERVED
    mov rdi,[r12+24]
    mov esi,4
    xor edx,edx
    call hia_observation_audit_observed
.endif
    mov rdi,r12
    call .Loan_lock
    test rax,rax
    jnz .Loan_worker_fault
    mov rdi,r12
    mov esi,5
    xor edx,edx
    xor ecx,ecx
    xor r8d,r8d
    xor r9d,r9d
    call .Loan_transition
    mov ebp,eax
    mov rbx,[r12+392]
    /* All request accesses needed by a READY worker precede unlock. A caller
     * may consume READY and retire the request immediately after this point. */
    mov r14,[r12+96]
    mov r15,[r12+104]
    mov rdi,r12
    call .Loan_unlock
    test ebp,ebp
    jnz .Loan_worker_fault
    cmp rbx,6
    je .Loan_worker_retire
    cmp rbx,5
    jne .Loan_worker_fault
    jmp .Loan_worker_exit
.Loan_worker_retire:
    mov rdi,r12
    call .Loan_retire
    jmp .Loan_worker_exit
.Loan_worker_fault:
    /* Preserve all unresolved append/request capabilities. A fault is not
     * reported as successful cleanup, and service retirement remains busy. */
    mov dword ptr [r12+36],1
    mov r14,[r12+96]
    mov r15,[r12+104]
.Loan_worker_exit:
    /* No instruction following munmap references this stack or the request.
     * This is a raw Linux thread exit, not process-wide exit_group. */
    mov rdi,r14
    mov rsi,r15
    mov eax,11
    syscall
    xor edi,edi
    mov eax,60
    syscall
    ud2

.global runtime_observation_audit_poll_native
.hidden runtime_observation_audit_poll_native
.type runtime_observation_audit_poll_native,@function
runtime_observation_audit_poll_native:
    OAN_SAVE 24
    mov r12,rdi
    mov r13,rsi
    test r13,r13
    jz .Loan_poll_invalid
    call .Loan_request_valid
    test eax,eax
    jnz .Loan_poll_invalid
    mov rdi,r12
    call .Loan_lock
    test rax,rax
    jnz .Loan_poll_lock_fault
    mov ebx,OAN_WAIT
    cmp dword ptr [r12+36],0
    jne .Loan_poll_fault
    mov rdi,r12
    mov esi,7
    xor edx,edx
    xor ecx,ecx
    xor r8d,r8d
    xor r9d,r9d
    call .Loan_transition
    test eax,eax
    jnz .Loan_poll_transition_invalid
    mov rax,[r12+392]
    cmp rax,5
    je .Loan_poll_ready
    test rax,rax
    jnz .Loan_poll_fault
    jmp .Loan_poll_unlock
.Loan_poll_ready:
    mov rax,[r12+416]
    mov [r13],rax
    xor ebx,ebx
    jmp .Loan_poll_unlock
.Loan_poll_transition_invalid:
    mov ebx,OAN_INVALID
    jmp .Loan_poll_unlock
.Loan_poll_fault:
    mov ebx,OAN_FAULT
.Loan_poll_unlock:
    mov rdi,r12
    call .Loan_unlock
    mov eax,ebx
    OAN_RETURN 24
.Loan_poll_lock_fault:
    mov dword ptr [r12+36],1
    mov eax,OAN_FAULT
    OAN_RETURN 24
.Loan_poll_invalid:
    mov eax,OAN_INVALID
    OAN_RETURN 24
.size runtime_observation_audit_poll_native,.-runtime_observation_audit_poll_native

.global runtime_observation_audit_trace_native
.hidden runtime_observation_audit_trace_native
.type runtime_observation_audit_trace_native,@function
runtime_observation_audit_trace_native:
    OAN_SAVE 24
    mov r12,rdi
    mov r13,rsi
    test r13,r13
    jz .Loan_trace_invalid
    call .Loan_request_valid
    test eax,eax
    jnz .Loan_trace_invalid
    mov rdi,r12
    call .Loan_lock
    test rax,rax
    jnz .Loan_trace_lock_fault
    xor ebx,ebx
    cmp dword ptr [r12+36],0
    jne .Loan_trace_fault
    mov rdi,r12
    mov esi,7
    xor edx,edx
    xor ecx,ecx
    xor r8d,r8d
    xor r9d,r9d
    call .Loan_transition
    test eax,eax
    jnz .Loan_trace_transition_invalid
    mov rax,[r12+24]
    mov [r13],rax
    mov rax,[r12+456]
    mov [r13+8],rax
    mov rax,[r12+440]
    mov [r13+16],rax
    mov rax,[r12+424]
    mov [r13+24],rax
    mov rax,[r12+432]
    mov [r13+32],rax
    mov rax,[r12+72]
    mov [r13+40],rax
    mov rax,[r12+80]
    mov [r13+48],rax
    mov rax,[r12+88]
    mov [r13+56],rax
    mov rax,[r12+416]
    mov [r13+64],rax
    jmp .Loan_trace_unlock
.Loan_trace_transition_invalid:
    mov ebx,OAN_INVALID
    jmp .Loan_trace_unlock
.Loan_trace_fault:
    mov ebx,OAN_FAULT
.Loan_trace_unlock:
    mov rdi,r12
    call .Loan_unlock
    mov eax,ebx
    OAN_RETURN 24
.Loan_trace_lock_fault:
    mov dword ptr [r12+36],1
    mov eax,OAN_FAULT
    OAN_RETURN 24
.Loan_trace_invalid:
    mov eax,OAN_INVALID
    OAN_RETURN 24
.size runtime_observation_audit_trace_native,.-runtime_observation_audit_trace_native

.global runtime_observation_audit_drop_native
.hidden runtime_observation_audit_drop_native
.type runtime_observation_audit_drop_native,@function
runtime_observation_audit_drop_native:
    OAN_SAVE 24
    mov r12,rdi
    call .Loan_request_valid
    test eax,eax
    jnz .Loan_drop_invalid
    mov rdi,r12
    call .Loan_lock
    test rax,rax
    jnz .Loan_drop_lock_fault
    mov rdi,r12
    mov esi,6
    xor edx,edx
    xor ecx,ecx
    xor r8d,r8d
    xor r9d,r9d
    call .Loan_transition
    mov ebx,eax
    mov r14,[r12+392]
    mov rdi,r12
    call .Loan_unlock
    test ebx,ebx
    jnz .Loan_drop_invalid
    cmp r14,6
    je .Loan_drop_retire
    test r14,r14
    jnz .Loan_drop_fault
    xor eax,eax
    OAN_RETURN 24
.Loan_drop_retire:
    mov rdi,r12
    call .Loan_retire
    OAN_RETURN 24
.Loan_drop_lock_fault:
    mov dword ptr [r12+36],1
.Loan_drop_fault:
    mov eax,OAN_FAULT
    OAN_RETURN 24
.Loan_drop_invalid:
    mov eax,OAN_INVALID
    OAN_RETURN 24
.size runtime_observation_audit_drop_native,.-runtime_observation_audit_drop_native

.section .note.GNU-stack,"",@progbits
