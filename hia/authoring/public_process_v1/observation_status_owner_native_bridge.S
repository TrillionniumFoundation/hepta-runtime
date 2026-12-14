/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Mechanical carrier for the HIA installed status owner. The shared helper
 * registry/status5 capability and immutable startup cell are borrowed.
 * The operation owner is an exclusive per-request borrow. No libc, TLS,
 * writable static storage, alternative classifier or hidden cache is used. */
.intel_syntax noprefix
.section .text
.equ SO_INVALID,0xffffffff
.equ SO_SHORT,0xfffffffe
.equ SO_RESOURCE,0xfffffffc
.equ SO_CALL,0xfffffff0
.equ SO_GROW,0xffffffd0
.equ SO_DELIVERY,0xffffffcd
.equ SO_WAIT,0xffffffdf
.equ SO_CANCELLED,0xfffffff7
.equ SO_ERROR,0xffff0000
.equ SO_FAULT,0xfffffff9
.equ SO_CAP,56
.equ SO_REGISTRY,64
.equ SO_OPERATION,72
.equ SO_CELL,80
.equ SO_BUSY,88
.equ SO_STATE,92
.equ SO_CODE,96
.equ SO_EXTENT,104
.equ SO_STEPS,112
.equ SO_SEQUENCE,120
.equ SO_CHILD,128
.equ SO_CHILD_CODE,136
.equ SO_CHILD_EXTENT,144
.equ SO_INPUT_EXTENT,152
.equ SO_CHILD_INPUT_EXTENT,160
.equ SO_INPUT,168
.equ SO_WORK,200
.equ SO_OUTPUT,232
.equ SO_CHILD_INPUT,264
.equ SO_CHILD_OUTPUT,296
.equ SO_TRACE,328
.equ SO_PENDING,376
.equ SO_HELPER,384
.equ SO_OP_ACTIVE,392
.equ SO_OWNED_FD,400
.equ SO_LAST_FD,408
.equ SO_LAST_ROLE,416
.equ SO_SLEEP_ACTIVE,424
.equ SO_SLEEP_SECONDS,432
.equ SO_SLEEP_NANOS,440
.equ SO_REQUEST_BYTES,4096
.macro SO_ENTER bytes
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,\bytes
.endm
.macro SO_LEAVE bytes
    add rsp,\bytes
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro SO_EXPORT name
    .global \name
    .hidden \name
    .type \name,@function
\name:
.endm


/* Maps retain {start,bytes,mapped,capacity}. A resize copies the previous
 * admitted capacity before retiring it. Each RW range has two PROT_NONE guards;
 * the platform contract fixes the actual AMD64/Linux page size at 4096 bytes. */
.Lso_release:
    push rbx
    mov rbx,rdi
    mov rdi,[rbx]
    test rdi,rdi
    jz .Lso_release_zero
    mov rsi,[rbx+16]
    mov eax,11
    syscall
.Lso_release_zero:
    mov qword ptr [rbx],0
    mov qword ptr [rbx+8],0
    mov qword ptr [rbx+16],0
    mov qword ptr [rbx+24],0
    pop rbx
    ret

.Lso_resize:
    SO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    cmp rsi,[rdi+24]
    jbe .Lso_resize_success
    mov rax,-12289
    cmp rsi,rax
    ja .Lso_resize_failure
    lea r14,[rsi+4095]
    and r14,-4096
    lea r15,[r14+8192]
    xor edi,edi
    mov rsi,r15
    xor edx,edx
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lso_resize_failure
    mov rbx,rax
    lea rdi,[rax+4096]
    mov rsi,r14
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz .Lso_resize_unmap
    mov rsi,[r12+8]
    test rsi,rsi
    jz .Lso_resize_retire
    lea rdi,[rbx+4096]
    mov rcx,[r12+24]
    cld
    rep movsb
.Lso_resize_retire:
    mov rdi,r12
    call .Lso_release
    mov [r12],rbx
    lea rax,[rbx+4096]
    mov [r12+8],rax
    mov [r12+16],r15
    mov [r12+24],r13
.Lso_resize_success:
    xor eax,eax
    jmp .Lso_resize_return
.Lso_resize_unmap:
    mov rdi,rbx
    mov rsi,r15
    mov eax,11
    syscall
.Lso_resize_failure:
    mov eax,-1
.Lso_resize_return:
    SO_LEAVE 8

/* rdi=map,rsi=offset,rdx=count. */
.Lso_window:
    mov rax,[rdi+24]
    cmp rsi,rax
    ja .Lso_window_bad
    sub rax,rsi
    cmp rdx,rax
    ja .Lso_window_bad
    mov rax,[rdi+8]
    add rax,rsi
    ret
.Lso_window_bad:
    xor eax,eax
    ret

/* rdi=output map,rsi=work map. */
.Lso_grow:
    cmp qword ptr [rdi+24],32
    jb .Lso_grow_bad
    mov rdx,[rdi+8]
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rdx],rax
    jne .Lso_grow_bad
    cmp qword ptr [rdx+24],0
    jne .Lso_grow_bad
    mov rax,[rdx+8]
    cmp rax,1
    je .Lso_grow_work
    cmp rax,2
    jne .Lso_grow_bad
    jmp .Lso_grow_size
.Lso_grow_work:
    mov rdi,rsi
.Lso_grow_size:
    mov rsi,[rdx+16]
    cmp rsi,[rdi+24]
    jbe .Lso_grow_bad
    jmp .Lso_resize
.Lso_grow_bad:
    mov eax,-1
    ret


/* A real monotonic sample. No EINTR retry: the original Rust now() uses
 * cvt(clock_gettime(...)).unwrap(). The HIA operation owns checked_add and
 * nanosecond conversion. An observed build may replace only the syscall. */
SO_EXPORT runtime_observation_status_clock_native
    push rbx
    sub rsp,16
    mov rbx,rdx
    test rdi,rdi
    jz .Lso_clock_invalid
    cmp rsi,8
    jne .Lso_clock_invalid
    mov rax,0x313030434e4f4a50 /* PJONC001 */
    cmp [rdi],rax
    jne .Lso_clock_invalid
    test rdx,rdx
    jz .Lso_clock_invalid
    cmp rcx,40
    jb .Lso_clock_short
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov edi,1
    mov rsi,rsp
.ifdef HIA_STATUS_CLOCK_TEST
    call hia_status_clock_test
.else
    mov eax,228
    syscall
.endif
    xor edx,edx
    xor ecx,ecx
    test rax,rax
    jz .Lso_clock_sample
    cmp rax,-4095
    jb .Lso_clock_invalid
    neg rax
    mov rcx,rax
    mov edx,1
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
.Lso_clock_sample:
    mov rax,0x313054434e4f4a50 /* PJONCT01 */
    mov [rbx],rax
    mov [rbx+8],rdx
    mov [rbx+16],rcx
    mov rax,[rsp]
    mov [rbx+24],rax
    mov rax,[rsp+8]
    mov [rbx+32],rax
    mov eax,40
    jmp .Lso_clock_return
.Lso_clock_short:
    mov eax,SO_SHORT
    jmp .Lso_clock_return
.Lso_clock_invalid:
    mov eax,SO_INVALID
.Lso_clock_return:
    add rsp,16
    pop rbx
    ret


/* p, child, input, bytes, output map, extent*. All image returns use RAX.
 * A pure child's completed output survives parent delivery growth. */
.Lso_pure:
    SO_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbx,r8
    mov rbp,r9
    mov qword ptr [rbp],0
    mov rdi,rsp
    xor eax,eax
    mov ecx,7
    cld
    rep stosq
    mov eax,SO_RESOURCE
    mov [rsp+32],rax
    mov rdi,rsp
    mov esi,4096
    cmp r13,9
    jne .Lso_pure_work_ready
    mov esi,268435456 /* Original diagnostic ABI; no grow negotiation. */
.Lso_pure_work_ready:
    call .Lso_resize
    test eax,eax
    jnz .Lso_pure_done
    mov rdi,rbx
    mov esi,64
    cmp r13,9
    jne .Lso_pure_output_ready
    mov esi,1024
.Lso_pure_output_ready:
    call .Lso_resize
    test eax,eax
    jnz .Lso_pure_done
.Lso_pure_call:
    mov rdi,r14
    mov rsi,r15
    mov rdx,[rbx+8]
    mov rcx,[rbx+24]
    mov r8,[rsp+8]
    mov r9,[rsp+24]
    call r12
    mov [rsp+32],rax
    mov edx,eax
    cmp rax,rdx
    jne .Lso_pure_invalid
    mov edx,SO_GROW
    cmp rax,rdx
    je .Lso_pure_grow
    mov edx,SO_SHORT
    cmp rax,rdx
    je .Lso_pure_short
    mov edx,SO_ERROR
    cmp rax,rdx
    jae .Lso_pure_done
    mov rdx,[rbx+8]
    cmp r13,6
    je .Lso_pure_value
    jmp .Lso_pure_extent
.Lso_pure_value:
    cmp rax,32
    jne .Lso_pure_invalid
    cmp qword ptr [rbx+24],32
    jb .Lso_pure_invalid
    mov rax,0x3230305256534a48 /* HJSVR002 */
    cmp [rdx],rax
    jne .Lso_pure_invalid
    mov rax,[rdx+8]
    cmp rax,2
    je .Lso_pure_value_work
    cmp rax,3
    je .Lso_pure_value_output
    cmp rax,4
    je .Lso_pure_resource
    cmp rax,1
    ja .Lso_pure_invalid
    mov rax,[rdx+16]
    add rax,32
    jc .Lso_pure_invalid
    jmp .Lso_pure_extent
.Lso_pure_value_work:
    mov rdi,rsp
    jmp .Lso_pure_value_resize
.Lso_pure_value_output:
    mov rdi,rbx
.Lso_pure_value_resize:
    mov rsi,[rdx+24]
    cmp rsi,[rdi+24]
    jbe .Lso_pure_invalid
    call .Lso_resize
    test eax,eax
    jnz .Lso_pure_resource
    jmp .Lso_pure_call
.Lso_pure_extent:
    cmp rax,[rbx+24]
    ja .Lso_pure_invalid
    mov [rbp],rax
    jmp .Lso_pure_done
.Lso_pure_grow:
    mov rdi,rbx
    mov rsi,rsp
    call .Lso_grow
    test eax,eax
    jnz .Lso_pure_resource
    jmp .Lso_pure_call
.Lso_pure_short:
    mov rsi,[rbx+24]
    cmp rsi,67108864
    ja .Lso_pure_resource
    add rsi,rsi
    mov rdi,rbx
    call .Lso_resize
    test eax,eax
    jnz .Lso_pure_resource
    jmp .Lso_pure_call
.Lso_pure_invalid:
    mov eax,SO_INVALID
    mov [rsp+32],rax
    jmp .Lso_pure_done
.Lso_pure_resource:
    mov eax,SO_RESOURCE
    mov [rsp+32],rax
.Lso_pure_done:
    mov rdi,rsp
    call .Lso_release
    mov rax,[rsp+32]
    mov edx,SO_ERROR
    cmp rax,rdx
    jb .Lso_pure_return
    mov qword ptr [rbp],0
.Lso_pure_return:
    SO_LEAVE 56


/* A raw-receipt source clone is owned only until the original helper future
 * completes or is dropped. start_native has already cloned it synchronously
 * before returning, so the retained worker never borrows this source FD. */
.Lso_close_owned:
    mov rax,[rdi+SO_OWNED_FD]
    mov qword ptr [rdi+SO_OWNED_FD],0
    mov qword ptr [rdi+SO_LAST_FD],-1
    mov qword ptr [rdi+SO_LAST_ROLE],-1
    test rax,rax
    jz .Lso_close_owned_done
    lea rdi,[rax-1]
    mov eax,3
    syscall
.Lso_close_owned_done:
    xor eax,eax
    ret

/* rdi=p; normal caller-reference drops retain the existing child owners. */
.Lso_cleanup:
    SO_ENTER 8
    mov r12,rdi
    xor r13d,r13d
    mov rdi,[r12+SO_HELPER]
    test rdi,rdi
    jz .Lso_cleanup_operation
    call runtime_helper_drop_native
    test rax,rax
    jnz .Lso_cleanup_helper_failed
    mov qword ptr [r12+SO_HELPER],0
    jmp .Lso_cleanup_operation
.Lso_cleanup_helper_failed:
    mov r13d,SO_FAULT
.Lso_cleanup_operation:
    cmp qword ptr [r12+SO_OP_ACTIVE],0
    je .Lso_cleanup_close
    mov rdi,[r12+SO_OPERATION]
    call runtime_observation_native_operation_drop_native
    test rax,rax
    jnz .Lso_cleanup_operation_failed
    mov rdi,[r12+SO_OPERATION]
    call runtime_observation_native_operation_reset_native
    test rax,rax
    jnz .Lso_cleanup_operation_failed
    mov qword ptr [r12+SO_OP_ACTIVE],0
    jmp .Lso_cleanup_close
.Lso_cleanup_operation_failed:
    mov r13d,SO_FAULT
.Lso_cleanup_close:
    mov rdi,r12
    call .Lso_close_owned
    mov qword ptr [r12+SO_SLEEP_ACTIVE],0
    mov eax,r13d
    SO_LEAVE 8


/* p, child, exact retained input, bytes, extent*. */
.Lso_execute:
    SO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    mov qword ptr [rbp],0
    lea rdi,[r12+SO_CHILD_OUTPUT]
    mov esi,512
    call .Lso_resize
    test eax,eax
    jnz .Lso_execute_resource
    cmp r13,0
    je .Lso_execute_capability
    cmp r13,1
    je .Lso_execute_acquire
    cmp r13,3
    je .Lso_execute_clock
    cmp r13,4
    je .Lso_execute_operation
    cmp r13,8
    je .Lso_execute_filter
    cmp r13,10
    je .Lso_execute_sleep
    cmp r13,2
    je .Lso_execute_schedule
    cmp r13,5
    je .Lso_execute_terminal
    cmp r13,6
    je .Lso_execute_value
    cmp r13,7
    je .Lso_execute_lifecycle
    cmp r13,9
    je .Lso_execute_diagnostic
    cmp r13,11
    jne .Lso_execute_invalid
    mov rdi,[r12+48]
    jmp .Lso_execute_pure
.Lso_execute_schedule:
    mov rdi,[r12+8]
    jmp .Lso_execute_pure
.Lso_execute_terminal:
    mov rdi,[r12+16]
    jmp .Lso_execute_pure
.Lso_execute_lifecycle:
    mov rdi,[r12+24]
    jmp .Lso_execute_pure
.Lso_execute_value:
    mov rdi,[r12+32]
    jmp .Lso_execute_pure
.Lso_execute_diagnostic:
    mov rdi,[r12+40]
.Lso_execute_pure:
    mov rsi,r13
    mov rdx,r14
    mov rcx,r15
    lea r8,[r12+SO_CHILD_OUTPUT]
    mov r9,rbp
    call .Lso_pure
    jmp .Lso_execute_return
.Lso_execute_clock:
    mov rdi,r14
    mov rsi,r15
    mov rdx,[r12+SO_CHILD_OUTPUT+8]
    mov rcx,[r12+SO_CHILD_OUTPUT+24]
    call runtime_observation_status_clock_native
    cmp rax,40
    jne .Lso_execute_return
    mov qword ptr [rbp],40
    jmp .Lso_execute_return
.Lso_execute_capability:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Lso_capability
    jmp .Lso_execute_return
.Lso_execute_acquire:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Lso_acquire
    jmp .Lso_execute_return
.Lso_execute_operation:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Lso_operation
    jmp .Lso_execute_return
.Lso_execute_filter:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Lso_filter
    jmp .Lso_execute_return
.Lso_execute_sleep:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Lso_sleep
    jmp .Lso_execute_return
.Lso_execute_invalid:
    mov eax,SO_INVALID
    jmp .Lso_execute_return
.Lso_execute_resource:
    mov eax,SO_RESOURCE
.Lso_execute_return:
    SO_LEAVE 8

/* A single acquire-load of the original immutable publication. The separate
 * status5 selection is checked by HIA against this exact mapping epoch. */
.Lso_capability:
    SO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r14,8
    jne .Lso_capability_invalid
    mov rax,0x3130514354534a50 /* PJSTCQ01 */
    cmp [r13],rax
    jne .Lso_capability_invalid
    mov rbx,[r12+SO_CHILD_OUTPUT+8]
    mov rdi,rbx
    xor eax,eax
    mov ecx,22
    cld
    rep stosq
    mov rax,0x3130524354534a50 /* PJSTCR01 */
    mov [rbx],rax
    mov rax,[r12+SO_CELL]
    mov rax,[rax]
    mov [rbx+8],rax
    test rax,rax
    jz .Lso_capability_selection
    test al,7
    jnz .Lso_capability_invalid
    mov rdx,[rax]
    mov [rbx+16],rdx
    lea rsi,[rax+88]
    lea rdi,[rbx+24]
    mov ecx,5
    rep movsq
.Lso_capability_selection:
    mov rdi,[r12+SO_CAP]
    mov esi,4
    lea rdx,[rbx+64]
    mov ecx,112
    call runtime_observation_status_helpers_selected
    cmp rax,112
    jne .Lso_capability_error
    mov qword ptr [r15],176
    mov eax,176
    jmp .Lso_capability_return
.Lso_capability_error:
    mov edx,eax
    cmp rax,rdx
    jne .Lso_capability_invalid
    mov edx,SO_ERROR
    cmp rax,rdx
    jae .Lso_capability_return
.Lso_capability_invalid:
    mov eax,SO_INVALID
.Lso_capability_return:
    SO_LEAVE 8

/* The only source of filter FDs is the already-qualified installed status5
 * capability. A raw clone is retained across delivery growth and all awaits. */
.Lso_acquire:
    SO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r14,16
    jne .Lso_acquire_invalid
    mov rax,0x3130514154534a50 /* PJSTAQ01 */
    cmp [r13],rax
    jne .Lso_acquire_invalid
    cmp qword ptr [r13+8],4
    ja .Lso_acquire_invalid
    cmp qword ptr [r12+SO_OWNED_FD],0
    jne .Lso_acquire_invalid
    cmp qword ptr [r12+SO_HELPER],0
    jne .Lso_acquire_invalid
    mov rbx,[r12+SO_CHILD_OUTPUT+8]
    mov rdi,[r12+SO_CAP]
    mov rsi,[r13+8]
    mov rdx,rbx
    mov ecx,112
    call runtime_observation_status_helpers_acquire
    cmp rax,112
    jne .Lso_acquire_error
    mov qword ptr [r12+SO_LAST_FD],-1
    mov qword ptr [r12+SO_LAST_ROLE],-1
    mov rax,0x3130305246534a50 /* PJSFR001 */
    cmp [rbx],rax
    jne .Lso_acquire_invalid
    cmp qword ptr [rbx+8],0
    jne .Lso_acquire_invalid
    cmp qword ptr [rbx+24],0
    jne .Lso_acquire_ready
    mov rax,[rbx+32]
    cmp rax,3
    jb .Lso_acquire_invalid
    cmp rax,2147483647
    ja .Lso_acquire_invalid
    mov rdx,[r13+8]
    cmp [rbx+88],rdx
    jne .Lso_acquire_invalid
    mov [r12+SO_LAST_FD],rax
    mov [r12+SO_LAST_ROLE],rdx
    cmp rdx,4
    jne .Lso_acquire_borrow
    cmp qword ptr [rbx+40],2
    jne .Lso_acquire_invalid
    inc rax
    mov [r12+SO_OWNED_FD],rax
    jmp .Lso_acquire_ready
.Lso_acquire_borrow:
    cmp qword ptr [rbx+40],1
    jne .Lso_acquire_invalid
.Lso_acquire_ready:
    mov qword ptr [r15],112
    mov eax,112
    jmp .Lso_acquire_return
.Lso_acquire_error:
    mov edx,eax
    cmp rax,rdx
    jne .Lso_acquire_invalid
    mov edx,SO_ERROR
    cmp rax,rdx
    jae .Lso_acquire_return
.Lso_acquire_invalid:
    mov eax,SO_INVALID
.Lso_acquire_return:
    SO_LEAVE 8

/* The same actual one-snapshot owner receives the exact HIA-built payload.
 * A completed view is copied before reset; output growth never restarts SSH. */
.Lso_operation:
    SO_ENTER 40
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp qword ptr [r12+SO_OP_ACTIVE],0
    jne .Lso_operation_poll
    mov rdi,[r12+SO_OPERATION]
    mov rsi,r13
    mov rdx,r14
    call runtime_observation_native_operation_start_native
    test rax,rax
    jnz .Lso_operation_error
    mov qword ptr [r12+SO_OP_ACTIVE],1
.Lso_operation_poll:
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov rdi,[r12+SO_OPERATION]
    mov rsi,rsp
    call runtime_observation_native_operation_poll_native
    mov rbx,rax
    mov edx,eax
    cmp rax,rdx
    jne .Lso_operation_invalid
    mov edx,SO_WAIT
    cmp rax,rdx
    je .Lso_operation_return
    cmp [rsp+16],rax
    jne .Lso_operation_invalid
    mov rax,[rsp+8]
    cmp rbx,32
    jne .Lso_operation_status_error
    cmp rax,32
    jb .Lso_operation_invalid
    cmp qword ptr [rsp],0
    je .Lso_operation_invalid
    jmp .Lso_operation_copy
.Lso_operation_status_error:
    mov edx,SO_ERROR
    cmp rbx,rdx
    jb .Lso_operation_invalid
    test rax,rax
    jnz .Lso_operation_invalid
.Lso_operation_copy:
    lea rdi,[r12+SO_CHILD_OUTPUT]
    mov rsi,rax
    call .Lso_resize
    test eax,eax
    jnz .Lso_operation_resource
    mov rcx,[rsp+8]
    test rcx,rcx
    jz .Lso_operation_copied
    mov rdi,[r12+SO_CHILD_OUTPUT+8]
    mov rsi,[rsp]
    cld
    rep movsb
.Lso_operation_copied:
    mov rdi,[r12+SO_OPERATION]
    call runtime_observation_native_operation_reset_native
    test rax,rax
    jnz .Lso_operation_fault
    mov qword ptr [r12+SO_OP_ACTIVE],0
    mov rax,[rsp+8]
    mov [r15],rax
    mov rax,rbx
    jmp .Lso_operation_return
.Lso_operation_error:
    mov edx,eax
    cmp rax,rdx
    jne .Lso_operation_invalid
    mov edx,SO_ERROR
    cmp rax,rdx
    jae .Lso_operation_return
.Lso_operation_invalid:
    mov eax,SO_INVALID
    jmp .Lso_operation_return
.Lso_operation_resource:
    mov eax,SO_RESOURCE
    jmp .Lso_operation_return
.Lso_operation_fault:
    mov eax,SO_FAULT
.Lso_operation_return:
    SO_LEAVE 40

/* The original run_filter boundary: stdout 16/24/32, discarded stderr, and
 * the original five-second helper future. No Python/C callback runs in its
 * raw worker thread. Only the existing helper owner performs process work. */
.Lso_filter:
    SO_ENTER 152
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r14,64
    jb .Lso_filter_invalid
    mov rax,0x3130514646534a50 /* PJSFFQ01 */
    cmp [r13],rax
    jne .Lso_filter_invalid
    mov rax,r14
    sub rax,64
    cmp [r13+32],rax
    jne .Lso_filter_invalid
    cmp qword ptr [r13+40],0
    jne .Lso_filter_invalid
    cmp qword ptr [r13+48],5
    jne .Lso_filter_invalid
    cmp qword ptr [r13+56],0
    jne .Lso_filter_invalid
    mov rax,[r13+8]
    cmp rax,4
    ja .Lso_filter_invalid
    cmp [r12+SO_LAST_ROLE],rax
    jne .Lso_filter_invalid
    mov rcx,[r13+16]
    cmp rcx,3
    jb .Lso_filter_invalid
    cmp rcx,2147483647
    ja .Lso_filter_invalid
    cmp [r12+SO_LAST_FD],rcx
    jne .Lso_filter_invalid
    mov rdx,[r13+24]
    cmp rax,0
    je .Lso_filter_capacity24
    cmp rax,4
    je .Lso_filter_raw
    cmp rax,3
    je .Lso_filter_lifecycle
    cmp rdx,16
    jne .Lso_filter_invalid
    jmp .Lso_filter_capacity_done
.Lso_filter_raw:
    lea rcx,[rcx+1]
    cmp [r12+SO_OWNED_FD],rcx
    jne .Lso_filter_invalid
.Lso_filter_capacity24:
    cmp rdx,24
    jne .Lso_filter_invalid
    jmp .Lso_filter_capacity_done
.Lso_filter_lifecycle:
    cmp rdx,16
    je .Lso_filter_capacity_done
    cmp rdx,32
    jne .Lso_filter_invalid
.Lso_filter_capacity_done:
    cmp qword ptr [r12+SO_HELPER],0
    jne .Lso_filter_poll
    mov [rsp+16],rdx
    mov qword ptr [rsp+24],0
    mov qword ptr [rsp+32],0
    mov qword ptr [rsp+40],5
    mov qword ptr [rsp+48],0
    lea rax,[rsp+64]
    mov [rsp],rax
    mov rdi,[r12+SO_REGISTRY]
    mov rsi,[r13+16]
    lea rdx,[r13+64]
    mov rcx,[r13+32]
    lea r8,[rsp+16]
    lea r9,[r12+SO_HELPER]
    call runtime_helper_start_native
    test rax,rax
    jz .Lso_filter_poll
    cmp rax,64
    je .Lso_filter_view
    jmp .Lso_filter_error
.Lso_filter_poll:
    mov rdi,[r12+SO_HELPER]
    test rdi,rdi
    jz .Lso_filter_invalid
    lea rsi,[rsp+64]
    call runtime_helper_poll_native
    mov edx,SO_WAIT
    cmp rax,rdx
    je .Lso_filter_return
    cmp rax,64
    jne .Lso_filter_error
.Lso_filter_view:
    cmp qword ptr [r12+SO_HELPER],0
    je .Lso_filter_invalid
    cmp qword ptr [rsp+64],0
    je .Lso_filter_invalid
    mov rax,[rsp+72] /* header plus original diagnostic */
    cmp rax,64
    jb .Lso_filter_invalid
    mov rdx,[rsp+88]
    cmp rdx,[r13+24]
    ja .Lso_filter_invalid
    cmp qword ptr [rsp+104],0
    jne .Lso_filter_invalid
    add rax,rdx
    jc .Lso_filter_invalid
    mov [rsp+120],rax
    lea rdi,[r12+SO_CHILD_OUTPUT]
    mov rsi,rax
    call .Lso_resize
    test eax,eax
    jnz .Lso_filter_resource
    mov qword ptr [rsp+112],0
    mov rdi,[r12+SO_HELPER]
    mov rsi,[r12+SO_CHILD_OUTPUT+8]
    mov rdx,[r12+SO_CHILD_OUTPUT+24]
    lea rcx,[rsp+112]
    call runtime_helper_result_native
    cmp rax,64
    jne .Lso_filter_error
    mov rax,[rsp+112]
    cmp rax,[rsp+120]
    jne .Lso_filter_invalid
    mov rdi,[r12+SO_HELPER]
    call runtime_helper_drop_native
    test rax,rax
    jnz .Lso_filter_fault
    mov qword ptr [r12+SO_HELPER],0
    mov rdi,r12
    call .Lso_close_owned
    mov rax,[rsp+112]
    mov [r15],rax
    mov eax,64
    jmp .Lso_filter_return
.Lso_filter_error:
    mov edx,eax
    cmp rax,rdx
    jne .Lso_filter_invalid
    mov edx,SO_ERROR
    cmp rax,rdx
    jae .Lso_filter_return
.Lso_filter_invalid:
    mov eax,SO_INVALID
    jmp .Lso_filter_return
.Lso_filter_resource:
    mov eax,SO_RESOURCE
    jmp .Lso_filter_return
.Lso_filter_fault:
    mov eax,SO_FAULT
.Lso_filter_return:
    SO_LEAVE 152

/* A real pending 100 ms timer. Its absolute target is captured once; polling
 * or a parent output resize never starts a second delay or resets started. */
.Lso_sleep:
    SO_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r14,16
    jne .Lso_sleep_invalid
    mov rax,0x3130504c53534a50 /* PJSSLP01 */
    cmp [r13],rax
    jne .Lso_sleep_invalid
    cmp qword ptr [r13+8],100
    jne .Lso_sleep_invalid
    mov rax,0x313030434e4f4a50 /* PJONC001 */
    mov [rsp],rax
    mov rdi,rsp
    mov esi,8
    lea rdx,[rsp+8]
    mov ecx,40
    call runtime_observation_status_clock_native
    cmp rax,40
    jne .Lso_sleep_invalid
    cmp qword ptr [rsp+16],0
    jne .Lso_sleep_fault
    cmp qword ptr [rsp+24],0
    jne .Lso_sleep_invalid
    mov rax,[rsp+32]
    mov rdx,[rsp+40]
    test rax,rax
    js .Lso_sleep_invalid
    cmp rdx,1000000000
    jae .Lso_sleep_invalid
    cmp qword ptr [r12+SO_SLEEP_ACTIVE],0
    jne .Lso_sleep_compare
    add rdx,100000000
    cmp rdx,1000000000
    jb .Lso_sleep_save
    sub rdx,1000000000
    inc rax
    js .Lso_sleep_fault
.Lso_sleep_save:
    mov [r12+SO_SLEEP_SECONDS],rax
    mov [r12+SO_SLEEP_NANOS],rdx
    mov qword ptr [r12+SO_SLEEP_ACTIVE],1
    jmp .Lso_sleep_wait
.Lso_sleep_compare:
    cmp rax,[r12+SO_SLEEP_SECONDS]
    jb .Lso_sleep_wait
    ja .Lso_sleep_ready
    cmp rdx,[r12+SO_SLEEP_NANOS]
    jb .Lso_sleep_wait
.Lso_sleep_ready:
    mov qword ptr [r12+SO_SLEEP_ACTIVE],0
    mov rdx,[r12+SO_CHILD_OUTPUT+8]
    mov rax,0x3130524c53534a50 /* PJSSLR01 */
    mov [rdx],rax
    mov qword ptr [r15],8
    mov eax,8
    jmp .Lso_sleep_return
.Lso_sleep_wait:
    mov eax,SO_WAIT
    jmp .Lso_sleep_return
.Lso_sleep_invalid:
    mov eax,SO_INVALID
    jmp .Lso_sleep_return
.Lso_sleep_fault:
    mov eax,SO_FAULT
.Lso_sleep_return:
    SO_LEAVE 56


.Lso_enter:
    test rdi,rdi
    jz .Lso_enter_bad
    mov al,1
    xchg byte ptr [rdi+SO_BUSY],al
    test al,al
    setne al
    movzx eax,al
    ret
.Lso_enter_bad:
    mov eax,1
    ret


SO_EXPORT runtime_observation_status_owner_new_native
    SO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    test rdi,rdi
    jz .Lso_new_bad
    test rsi,rsi
    jz .Lso_new_bad
    test rdx,rdx
    jz .Lso_new_bad
    test rcx,rcx
    jz .Lso_new_bad
    test r8,r8
    jz .Lso_new_bad
    mov ecx,7
    mov rax,rdi
.Lso_new_images:
    cmp qword ptr [rax],0
    je .Lso_new_bad
    add rax,8
    dec ecx
    jnz .Lso_new_images
    xor edi,edi
    mov esi,SO_REQUEST_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lso_new_bad
    mov rbx,rax
    mov rdi,rax
    mov rsi,r12
    mov ecx,7
    cld
    rep movsq
    mov [rbx+SO_CAP],r13
    mov [rbx+SO_REGISTRY],r14
    mov [rbx+SO_OPERATION],r15
    mov [rbx+SO_CELL],rbp
    mov qword ptr [rbx+SO_LAST_FD],-1
    mov qword ptr [rbx+SO_LAST_ROLE],-1
    mov rax,rbx
    jmp .Lso_new_return
.Lso_new_bad:
    xor eax,eax
.Lso_new_return:
    SO_LEAVE 8


SO_EXPORT runtime_observation_status_owner_start_native
    SO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    call .Lso_enter
    test eax,eax
    jnz .Lso_start_refuse
    mov ebx,SO_INVALID
    cmp dword ptr [r12+SO_STATE],0
    jne .Lso_start_done
    test r13,r13
    jz .Lso_start_done
    test r14,r14
    jz .Lso_start_done
    mov ebx,SO_RESOURCE
    lea rdi,[r12+SO_INPUT]
    mov rsi,r14
    call .Lso_resize
    test eax,eax
    jnz .Lso_start_done
    lea rdi,[r12+SO_WORK]
    mov esi,1024
    call .Lso_resize
    test eax,eax
    jnz .Lso_start_done
    lea rdi,[r12+SO_OUTPUT]
    mov esi,64
    call .Lso_resize
    test eax,eax
    jnz .Lso_start_done
    mov rdi,[r12+SO_INPUT+8]
    mov rsi,r13
    mov rcx,r14
    cld
    rep movsb
    mov [r12+SO_INPUT_EXTENT],r14
    mov dword ptr [r12+SO_STATE],1
    mov eax,SO_WAIT
    mov [r12+SO_CODE],rax
    xor ebx,ebx
.Lso_start_done:
    mov byte ptr [r12+SO_BUSY],0
    mov eax,ebx
    jmp .Lso_start_return
.Lso_start_refuse:
    mov eax,SO_INVALID
.Lso_start_return:
    SO_LEAVE 8


/* All synchronous children run in this same poll. Only a real retained
 * helper future, original observation future or active timer returns WAIT.
 * Completed results are copied and retained before HIA acknowledges them. */
SO_EXPORT runtime_observation_status_owner_poll_native
    SO_ENTER 24
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Lso_poll_refuse
    call .Lso_enter
    test eax,eax
    jnz .Lso_poll_refuse
    mov qword ptr [r13],0
    mov qword ptr [r13+8],0
    mov qword ptr [r13+16],0
    mov ebx,SO_INVALID
    mov eax,[r12+SO_STATE]
    cmp eax,2
    je .Lso_poll_ready
    cmp eax,3
    je .Lso_poll_ready
    cmp eax,1
    jne .Lso_poll_done
    cmp qword ptr [r12+SO_PENDING],0
    jne .Lso_poll_action
.Lso_poll_call:
    mov rdi,[r12+SO_INPUT+8]
    mov rsi,[r12+SO_INPUT_EXTENT]
    mov rdx,[r12+SO_OUTPUT+8]
    mov rcx,[r12+SO_OUTPUT+24]
    mov r8,[r12+SO_WORK+8]
    mov r9,[r12+SO_WORK+24]
    call qword ptr [r12]
    mov rbx,rax
    mov edx,eax
    cmp rax,rdx
    jne .Lso_poll_invalid
    mov edx,SO_GROW
    cmp rax,rdx
    je .Lso_poll_grow
    mov edx,SO_CALL
    cmp rax,rdx
    jne .Lso_poll_finish
.Lso_poll_action:
    lea rdi,[r12+SO_WORK]
    mov esi,256
    mov edx,112
    call .Lso_window
    test rax,rax
    jz .Lso_poll_invalid
    mov r14,rax
    mov rdx,0x3130304154534a50 /* PJSTA001 */
    cmp [rax],rdx
    jne .Lso_poll_invalid
    cmp qword ptr [rax+24],1
    ja .Lso_poll_invalid
    mov rdx,[rax+64]
    or rdx,[rax+72]
    or rdx,[rax+80]
    or rdx,[rax+88]
    or rdx,[rax+96]
    or rdx,[rax+104]
    jnz .Lso_poll_invalid
    lea rdi,[r12+SO_WORK]
    mov rsi,[r14+32]
    mov rdx,[r14+40]
    call .Lso_window
    test rax,rax
    jz .Lso_poll_invalid
    mov r15,rax
    lea rdi,[r12+SO_WORK]
    mov rsi,[r14+48]
    mov rdx,[r14+56]
    call .Lso_window
    test rax,rax
    jz .Lso_poll_invalid
    mov rbp,rax
    cmp qword ptr [r12+SO_PENDING],0
    jne .Lso_poll_resume_capture
    cmp qword ptr [r14+24],0
    jne .Lso_poll_redeliver
    mov rax,[r12+SO_STEPS]
    inc rax
    cmp [r14+8],rax
    jne .Lso_poll_invalid
    cmp qword ptr [r14+16],11
    ja .Lso_poll_invalid
    lea rdi,[r12+SO_CHILD_INPUT]
    mov rsi,[r14+40]
    call .Lso_resize
    test eax,eax
    jnz .Lso_poll_resource
    mov rdi,[r12+SO_CHILD_INPUT+8]
    mov rsi,r15
    mov rcx,[r14+40]
    cld
    rep movsb
    mov rax,[r14+8]
    mov [r12+SO_SEQUENCE],rax
    mov rax,[r14+16]
    mov [r12+SO_CHILD],rax
    mov rax,[r14+40]
    mov [r12+SO_CHILD_INPUT_EXTENT],rax
    mov qword ptr [r12+SO_CHILD_EXTENT],0
    jmp .Lso_poll_execute
.Lso_poll_resume_capture:
    cmp qword ptr [r14+24],0
    jne .Lso_poll_invalid
    mov rax,[r14+16]
    cmp rax,4
    je .Lso_poll_pending_kind
    cmp rax,8
    je .Lso_poll_pending_kind
    cmp rax,10
    jne .Lso_poll_invalid
.Lso_poll_pending_kind:
    call .Lso_poll_same_child
    test eax,eax
    jnz .Lso_poll_invalid
.Lso_poll_execute:
    mov rdi,r12
    mov rsi,[r14+16]
    mov rdx,[r12+SO_CHILD_INPUT+8]
    mov rcx,[r12+SO_CHILD_INPUT_EXTENT]
    lea r8,[r12+SO_CHILD_EXTENT]
    call .Lso_execute
    mov edx,SO_WAIT
    cmp rax,rdx
    je .Lso_poll_physical_wait
    mov [r12+SO_CHILD_CODE],rax
    mov qword ptr [r12+SO_PENDING],0
    inc qword ptr [r12+SO_STEPS]
    mov rdx,[r14+8]
    mov [r12+SO_TRACE],rdx
    mov rdx,[r12+SO_WORK+8]
    mov rdx,[rdx+8]
    mov [r12+SO_TRACE+8],rdx
    mov rdx,[r14+16]
    mov [r12+SO_TRACE+16],rdx
    mov [r12+SO_TRACE+24],rax
    mov rdx,[r12+SO_CHILD_EXTENT]
    mov [r12+SO_TRACE+32],rdx
    mov qword ptr [r12+SO_TRACE+40],0
.ifdef HIA_STATUS_TRACE_TEST
    mov rdi,r12
    lea rsi,[r12+SO_TRACE]
    mov rdx,[r12+SO_CHILD_INPUT+8]
    mov rcx,[r12+SO_CHILD_INPUT_EXTENT]
    mov r8,[r12+SO_CHILD_OUTPUT+8]
    mov r9,[r12+SO_CHILD_EXTENT]
    call hia_observation_status_trace_test
.endif
    jmp .Lso_poll_ack
.Lso_poll_physical_wait:
    mov rax,[r14+16]
    cmp rax,4
    je .Lso_poll_wait_kind
    cmp rax,8
    je .Lso_poll_wait_kind
    cmp rax,10
    jne .Lso_poll_invalid
.Lso_poll_wait_kind:
    cmp qword ptr [r12+SO_CHILD_EXTENT],0
    jne .Lso_poll_invalid
    mov qword ptr [r12+SO_PENDING],1
    mov ebx,SO_WAIT
    jmp .Lso_poll_done
.Lso_poll_redeliver:
    call .Lso_poll_same_child
    test eax,eax
    jnz .Lso_poll_invalid
    inc qword ptr [r12+SO_TRACE+40]
.Lso_poll_ack:
    mov rax,[r14+8]
    mov [r14+64],rax
    mov rcx,[r12+SO_CHILD_EXTENT]
    mov [r14+96],rcx
    cmp rcx,[r14+56]
    ja .Lso_poll_delivery_short
    test rcx,rcx
    jz .Lso_poll_delivery_copied
    mov rdi,rbp
    mov rsi,[r12+SO_CHILD_OUTPUT+8]
    cld
    rep movsb
.Lso_poll_delivery_copied:
    mov rax,[r12+SO_CHILD_CODE]
    mov [r14+72],rax
    jmp .Lso_poll_call
.Lso_poll_delivery_short:
    mov eax,SO_DELIVERY
    mov [r14+72],rax
    jmp .Lso_poll_call
.Lso_poll_grow:
    lea rdi,[r12+SO_OUTPUT]
    lea rsi,[r12+SO_WORK]
    call .Lso_grow
    test eax,eax
    jnz .Lso_poll_resource
    jmp .Lso_poll_call
.Lso_poll_invalid:
    mov ebx,SO_INVALID
    jmp .Lso_poll_finish
.Lso_poll_resource:
    mov ebx,SO_RESOURCE
.Lso_poll_finish:
    mov qword ptr [r12+SO_EXTENT],0
    cmp rbx,32
    jne .Lso_poll_finish_error
    cmp qword ptr [r12+SO_OUTPUT+24],32
    jb .Lso_poll_bad_result
    mov rdx,[r12+SO_OUTPUT+8]
    mov rax,0x313030524f4f4a50 /* PJOOR001 */
    cmp [rdx],rax
    jne .Lso_poll_bad_result
    cmp qword ptr [rdx+8],3
    ja .Lso_poll_bad_result
    cmp qword ptr [rdx+16],0
    jne .Lso_poll_bad_result
    mov rax,[rdx+24]
    add rax,32
    jc .Lso_poll_bad_result
    cmp rax,[r12+SO_OUTPUT+24]
    ja .Lso_poll_bad_result
    mov [r12+SO_EXTENT],rax
    jmp .Lso_poll_finish_store
.Lso_poll_finish_error:
    mov eax,SO_ERROR
    cmp rbx,rax
    jae .Lso_poll_finish_store
.Lso_poll_bad_result:
    mov ebx,SO_INVALID
.Lso_poll_finish_store:
    mov rdi,r12
    call .Lso_cleanup
    test rax,rax
    jz .Lso_poll_finish_clean
    mov ebx,SO_FAULT
    mov qword ptr [r12+SO_EXTENT],0
.Lso_poll_finish_clean:
    mov [r12+SO_CODE],rbx
    mov dword ptr [r12+SO_STATE],2
.Lso_poll_ready:
    mov rbx,[r12+SO_CODE]
    mov rdx,[r12+SO_EXTENT]
    xor eax,eax
    test rdx,rdx
    jz .Lso_poll_view
    mov rax,[r12+SO_OUTPUT+8]
.Lso_poll_view:
    mov [r13],rax
    mov [r13+8],rdx
    mov [r13+16],rbx
.Lso_poll_done:
    mov byte ptr [r12+SO_BUSY],0
    mov eax,ebx
    jmp .Lso_poll_return
.Lso_poll_refuse:
    mov eax,SO_INVALID
.Lso_poll_return:
    SO_LEAVE 24

/* Preserves parent registers, checks retained child identity and input bytes. */
.Lso_poll_same_child:
    mov rax,[r14+8]
    cmp rax,[r12+SO_SEQUENCE]
    jne .Lso_poll_not_same
    mov rax,[r14+16]
    cmp rax,[r12+SO_CHILD]
    jne .Lso_poll_not_same
    mov rcx,[r14+40]
    cmp rcx,[r12+SO_CHILD_INPUT_EXTENT]
    jne .Lso_poll_not_same
    test rcx,rcx
    jz .Lso_poll_is_same
    mov rdi,[r12+SO_CHILD_INPUT+8]
    mov rsi,r15
    cld
    repe cmpsb
    jne .Lso_poll_not_same
.Lso_poll_is_same:
    xor eax,eax
    ret
.Lso_poll_not_same:
    mov eax,1
    ret


SO_EXPORT runtime_observation_status_owner_result_native
    SO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    test rsi,rsi
    jz .Lso_result_refuse
    test rcx,rcx
    jz .Lso_result_refuse
    call .Lso_enter
    test eax,eax
    jnz .Lso_result_refuse
    mov qword ptr [r15],0
    mov ebx,SO_INVALID
    mov eax,[r12+SO_STATE]
    cmp eax,2
    je .Lso_result_complete
    cmp eax,3
    jne .Lso_result_done
.Lso_result_complete:
    mov rcx,[r12+SO_EXTENT]
    cmp r14,rcx
    jb .Lso_result_short
    test rcx,rcx
    jz .Lso_result_copied
    mov rdi,r13
    mov rsi,[r12+SO_OUTPUT+8]
    cld
    rep movsb
.Lso_result_copied:
    mov rax,[r12+SO_EXTENT]
    mov [r15],rax
    mov rbx,[r12+SO_CODE]
    jmp .Lso_result_done
.Lso_result_short:
    mov ebx,SO_SHORT
.Lso_result_done:
    mov byte ptr [r12+SO_BUSY],0
    mov eax,ebx
    jmp .Lso_result_return
.Lso_result_refuse:
    mov eax,SO_INVALID
.Lso_result_return:
    SO_LEAVE 8

SO_EXPORT runtime_observation_status_owner_trace_native
    SO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Lso_trace_refuse
    call .Lso_enter
    test eax,eax
    jnz .Lso_trace_refuse
    lea rsi,[r12+SO_TRACE]
    mov rdi,r13
    mov ecx,6
    cld
    rep movsq
    mov byte ptr [r12+SO_BUSY],0
    xor eax,eax
    jmp .Lso_trace_return
.Lso_trace_refuse:
    mov eax,SO_INVALID
.Lso_trace_return:
    SO_LEAVE 8


SO_EXPORT runtime_observation_status_owner_drop_native
    push rbx
    mov rbx,rdi
    call .Lso_enter
    test eax,eax
    jnz .Lso_drop_refuse
    mov eax,SO_INVALID
    mov edx,[rbx+SO_STATE]
    cmp edx,1
    je .Lso_drop_active
    cmp edx,2
    jne .Lso_drop_leave
.Lso_drop_active:
    mov rdi,rbx
    call .Lso_cleanup
    test rax,rax
    jnz .Lso_drop_failed
    mov qword ptr [rbx+SO_PENDING],0
    mov dword ptr [rbx+SO_STATE],3
    mov eax,SO_CANCELLED
    mov [rbx+SO_CODE],rax
    mov qword ptr [rbx+SO_EXTENT],0
    xor eax,eax
    jmp .Lso_drop_leave
.Lso_drop_failed:
    mov eax,SO_FAULT
.Lso_drop_leave:
    mov byte ptr [rbx+SO_BUSY],0
    jmp .Lso_drop_return
.Lso_drop_refuse:
    mov eax,SO_INVALID
.Lso_drop_return:
    pop rbx
    ret

SO_EXPORT runtime_observation_status_owner_reset_native
    SO_ENTER 8
    mov r12,rdi
    call .Lso_enter
    test eax,eax
    jnz .Lso_reset_refuse
    cmp dword ptr [r12+SO_STATE],1
    je .Lso_reset_active
    mov rdi,r12
    call .Lso_cleanup
    test rax,rax
    jnz .Lso_reset_failed
    lea rbx,[r12+SO_INPUT]
    mov ebp,5
.Lso_reset_maps:
    mov rdi,rbx
    call .Lso_release
    add rbx,32
    dec ebp
    jnz .Lso_reset_maps
    mov dword ptr [r12+SO_STATE],0
    lea rdi,[r12+SO_CODE]
    xor eax,eax
    mov ecx,44
    cld
    rep stosq
    mov qword ptr [r12+SO_LAST_FD],-1
    mov qword ptr [r12+SO_LAST_ROLE],-1
    mov byte ptr [r12+SO_BUSY],0
    xor eax,eax
    jmp .Lso_reset_return
.Lso_reset_failed:
    mov byte ptr [r12+SO_BUSY],0
    mov eax,SO_FAULT
    jmp .Lso_reset_return
.Lso_reset_active:
    mov byte ptr [r12+SO_BUSY],0
.Lso_reset_refuse:
    mov eax,SO_INVALID
.Lso_reset_return:
    SO_LEAVE 8

SO_EXPORT runtime_observation_status_owner_free_native
    push rbx
    mov rbx,rdi
    call runtime_observation_status_owner_reset_native
    test eax,eax
    jnz .Lso_free_return
    mov rdi,rbx
    mov esi,SO_REQUEST_BYTES
    mov eax,11
    syscall
    xor eax,eax
.Lso_free_return:
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
