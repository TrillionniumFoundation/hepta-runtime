/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Mechanical carrier for the HIA direct legacy status owner. The shared
 * registry/initial-env helper capability and immutable cell are borrowed.
 * The operation owner is an exclusive per-request borrow. No libc, TLS,
 * writable static storage, alternative classifier or hidden cache is used. */
.intel_syntax noprefix
.section .text
.equ LSS_INVALID,0xffffffff
.equ LSS_SHORT,0xfffffffe
.equ LSS_RESOURCE,0xfffffffc
.equ LSS_CALL,0xfffffff0
.equ LSS_GROW,0xffffffd0
.equ LSS_DELIVERY,0xffffffcd
.equ LSS_WAIT,0xffffffdf
.equ LSS_CANCELLED,0xfffffff7
.equ LSS_ERROR,0xffff0000
.equ LSS_FAULT,0xfffffff9
.equ LSS_CAP,56
.equ LSS_REGISTRY,64
.equ LSS_OPERATION,72
.equ LSS_CELL,80
.equ LSS_BUSY,88
.equ LSS_STATE,92
.equ LSS_CODE,96
.equ LSS_EXTENT,104
.equ LSS_STEPS,112
.equ LSS_SEQUENCE,120
.equ LSS_CHILD,128
.equ LSS_CHILD_CODE,136
.equ LSS_CHILD_EXTENT,144
.equ LSS_INPUT_EXTENT,152
.equ LSS_CHILD_INPUT_EXTENT,160
.equ LSS_INPUT,168
.equ LSS_WORK,200
.equ LSS_OUTPUT,232
.equ LSS_CHILD_INPUT,264
.equ LSS_CHILD_OUTPUT,296
.equ LSS_TRACE,328
.equ LSS_PENDING,376
.equ LSS_HELPER,384
.equ LSS_OP_ACTIVE,392
.equ LSS_OWNED_FD,400
.equ LSS_LAST_FD,408
.equ LSS_LAST_ROLE,416
.equ LSS_SLEEP_ACTIVE,424
.equ LSS_SLEEP_SECONDS,432
.equ LSS_SLEEP_NANOS,440
.equ LSS_REQUEST_BYTES,4096
.macro LSS_ENTER bytes
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,\bytes
.endm
.macro LSS_LEAVE bytes
    add rsp,\bytes
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro LSS_EXPORT name
    .global \name
    .hidden \name
    .type \name,@function
\name:
.endm


/* Maps retain {start,bytes,mapped,capacity}. A resize copies the previous
 * admitted capacity before retiring it. Each RW range has two PROT_NONE guards;
 * the platform contract fixes the actual AMD64/Linux page size at 4096 bytes. */
.Llss_release:
    push rbx
    mov rbx,rdi
    mov rdi,[rbx]
    test rdi,rdi
    jz .Llss_release_zero
    mov rsi,[rbx+16]
    mov eax,11
    syscall
.Llss_release_zero:
    mov qword ptr [rbx],0
    mov qword ptr [rbx+8],0
    mov qword ptr [rbx+16],0
    mov qword ptr [rbx+24],0
    pop rbx
    ret

.Llss_resize:
    LSS_ENTER 8
    mov r12,rdi
    mov r13,rsi
    cmp rsi,[rdi+24]
    jbe .Llss_resize_success
    mov rax,-12289
    cmp rsi,rax
    ja .Llss_resize_failure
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
    jae .Llss_resize_failure
    mov rbx,rax
    lea rdi,[rax+4096]
    mov rsi,r14
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz .Llss_resize_unmap
    mov rsi,[r12+8]
    test rsi,rsi
    jz .Llss_resize_retire
    lea rdi,[rbx+4096]
    mov rcx,[r12+24]
    cld
    rep movsb
.Llss_resize_retire:
    mov rdi,r12
    call .Llss_release
    mov [r12],rbx
    lea rax,[rbx+4096]
    mov [r12+8],rax
    mov [r12+16],r15
    mov [r12+24],r13
.Llss_resize_success:
    xor eax,eax
    jmp .Llss_resize_return
.Llss_resize_unmap:
    mov rdi,rbx
    mov rsi,r15
    mov eax,11
    syscall
.Llss_resize_failure:
    mov eax,-1
.Llss_resize_return:
    LSS_LEAVE 8

/* rdi=map,rsi=offset,rdx=count. */
.Llss_window:
    mov rax,[rdi+24]
    cmp rsi,rax
    ja .Llss_window_bad
    sub rax,rsi
    cmp rdx,rax
    ja .Llss_window_bad
    mov rax,[rdi+8]
    add rax,rsi
    ret
.Llss_window_bad:
    xor eax,eax
    ret

/* rdi=output map,rsi=work map. */
.Llss_grow:
    cmp qword ptr [rdi+24],32
    jb .Llss_grow_bad
    mov rdx,[rdi+8]
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rdx],rax
    jne .Llss_grow_bad
    cmp qword ptr [rdx+24],0
    jne .Llss_grow_bad
    mov rax,[rdx+8]
    cmp rax,1
    je .Llss_grow_work
    cmp rax,2
    jne .Llss_grow_bad
    jmp .Llss_grow_size
.Llss_grow_work:
    mov rdi,rsi
.Llss_grow_size:
    mov rsi,[rdx+16]
    cmp rsi,[rdi+24]
    jbe .Llss_grow_bad
    jmp .Llss_resize
.Llss_grow_bad:
    mov eax,-1
    ret


/* A real monotonic sample. No EINTR retry: the original Rust now() uses
 * cvt(clock_gettime(...)).unwrap(). The HIA operation owns checked_add and
 * nanosecond conversion. An observed build may replace only the syscall. */
LSS_EXPORT runtime_observation_legacy_status_clock_native
    push rbx
    sub rsp,16
    mov rbx,rdx
    test rdi,rdi
    jz .Llss_clock_invalid
    cmp rsi,8
    jne .Llss_clock_invalid
    mov rax,0x313030434e4f4a50 /* PJONC001 */
    cmp [rdi],rax
    jne .Llss_clock_invalid
    test rdx,rdx
    jz .Llss_clock_invalid
    cmp rcx,40
    jb .Llss_clock_short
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
    jz .Llss_clock_sample
    cmp rax,-4095
    jb .Llss_clock_invalid
    neg rax
    mov rcx,rax
    mov edx,1
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
.Llss_clock_sample:
    mov rax,0x313054434e4f4a50 /* PJONCT01 */
    mov [rbx],rax
    mov [rbx+8],rdx
    mov [rbx+16],rcx
    mov rax,[rsp]
    mov [rbx+24],rax
    mov rax,[rsp+8]
    mov [rbx+32],rax
    mov eax,40
    jmp .Llss_clock_return
.Llss_clock_short:
    mov eax,LSS_SHORT
    jmp .Llss_clock_return
.Llss_clock_invalid:
    mov eax,LSS_INVALID
.Llss_clock_return:
    add rsp,16
    pop rbx
    ret


/* p, child, input, bytes, output map, extent*. All image returns use RAX.
 * A pure child's completed output survives parent delivery growth. */
.Llss_pure:
    LSS_ENTER 56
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
    mov eax,LSS_RESOURCE
    mov [rsp+32],rax
    mov rdi,rsp
    mov esi,4096
    cmp r13,9
    jne .Llss_pure_work_ready
    mov esi,268435456 /* Original diagnostic ABI; no grow negotiation. */
.Llss_pure_work_ready:
    call .Llss_resize
    test eax,eax
    jnz .Llss_pure_done
    mov rdi,rbx
    mov esi,64
    cmp r13,9
    jne .Llss_pure_output_ready
    mov esi,1024
.Llss_pure_output_ready:
    call .Llss_resize
    test eax,eax
    jnz .Llss_pure_done
.Llss_pure_call:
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
    jne .Llss_pure_invalid
    mov edx,LSS_GROW
    cmp rax,rdx
    je .Llss_pure_grow
    mov edx,LSS_SHORT
    cmp rax,rdx
    je .Llss_pure_short
    mov edx,LSS_ERROR
    cmp rax,rdx
    jae .Llss_pure_done
    mov rdx,[rbx+8]
    cmp r13,6
    je .Llss_pure_value
    jmp .Llss_pure_extent
.Llss_pure_value:
    cmp rax,32
    jne .Llss_pure_invalid
    cmp qword ptr [rbx+24],32
    jb .Llss_pure_invalid
    mov rax,0x3230305256534a48 /* HJSVR002 */
    cmp [rdx],rax
    jne .Llss_pure_invalid
    mov rax,[rdx+8]
    cmp rax,2
    je .Llss_pure_value_work
    cmp rax,3
    je .Llss_pure_value_output
    cmp rax,4
    je .Llss_pure_resource
    cmp rax,1
    ja .Llss_pure_invalid
    mov rax,[rdx+16]
    add rax,32
    jc .Llss_pure_invalid
    jmp .Llss_pure_extent
.Llss_pure_value_work:
    mov rdi,rsp
    jmp .Llss_pure_value_resize
.Llss_pure_value_output:
    mov rdi,rbx
.Llss_pure_value_resize:
    mov rsi,[rdx+24]
    cmp rsi,[rdi+24]
    jbe .Llss_pure_invalid
    call .Llss_resize
    test eax,eax
    jnz .Llss_pure_resource
    jmp .Llss_pure_call
.Llss_pure_extent:
    cmp rax,[rbx+24]
    ja .Llss_pure_invalid
    mov [rbp],rax
    jmp .Llss_pure_done
.Llss_pure_grow:
    mov rdi,rbx
    mov rsi,rsp
    call .Llss_grow
    test eax,eax
    jnz .Llss_pure_resource
    jmp .Llss_pure_call
.Llss_pure_short:
    mov rsi,[rbx+24]
    cmp rsi,67108864
    ja .Llss_pure_resource
    add rsi,rsi
    mov rdi,rbx
    call .Llss_resize
    test eax,eax
    jnz .Llss_pure_resource
    jmp .Llss_pure_call
.Llss_pure_invalid:
    mov eax,LSS_INVALID
    mov [rsp+32],rax
    jmp .Llss_pure_done
.Llss_pure_resource:
    mov eax,LSS_RESOURCE
    mov [rsp+32],rax
.Llss_pure_done:
    mov rdi,rsp
    call .Llss_release
    mov rax,[rsp+32]
    mov edx,LSS_ERROR
    cmp rax,rdx
    jb .Llss_pure_return
    mov qword ptr [rbp],0
.Llss_pure_return:
    LSS_LEAVE 56


/* A raw-receipt source clone is owned only until the original helper future
 * completes or is dropped. start_native has already cloned it synchronously
 * before returning, so the retained worker never borrows this source FD. */
.Llss_close_owned:
    mov rax,[rdi+LSS_OWNED_FD]
    mov qword ptr [rdi+LSS_OWNED_FD],0
    mov qword ptr [rdi+LSS_LAST_FD],-1
    mov qword ptr [rdi+LSS_LAST_ROLE],-1
    test rax,rax
    jz .Llss_close_owned_done
    lea rdi,[rax-1]
    mov eax,3
    syscall
.Llss_close_owned_done:
    xor eax,eax
    ret

/* rdi=p; normal caller-reference drops retain the existing child owners. */
.Llss_cleanup:
    LSS_ENTER 8
    mov r12,rdi
    xor r13d,r13d
    mov rdi,[r12+LSS_HELPER]
    test rdi,rdi
    jz .Llss_cleanup_operation
    call runtime_helper_drop_native
    test rax,rax
    jnz .Llss_cleanup_helper_failed
    mov qword ptr [r12+LSS_HELPER],0
    jmp .Llss_cleanup_operation
.Llss_cleanup_helper_failed:
    mov r13d,LSS_FAULT
.Llss_cleanup_operation:
    cmp qword ptr [r12+LSS_OP_ACTIVE],0
    je .Llss_cleanup_close
    mov rdi,[r12+LSS_OPERATION]
    call runtime_observation_legacy_status_operation_drop_native
    test rax,rax
    jnz .Llss_cleanup_operation_failed
    mov rdi,[r12+LSS_OPERATION]
    call runtime_observation_legacy_status_operation_reset_native
    test rax,rax
    jnz .Llss_cleanup_operation_failed
    mov qword ptr [r12+LSS_OP_ACTIVE],0
    jmp .Llss_cleanup_close
.Llss_cleanup_operation_failed:
    mov r13d,LSS_FAULT
.Llss_cleanup_close:
    mov rdi,r12
    call .Llss_close_owned
    mov qword ptr [r12+LSS_SLEEP_ACTIVE],0
    mov eax,r13d
    LSS_LEAVE 8


/* p, child, exact retained input, bytes, extent*. */
.Llss_execute:
    LSS_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    mov qword ptr [rbp],0
    lea rdi,[r12+LSS_CHILD_OUTPUT]
    mov esi,704
    call .Llss_resize
    test eax,eax
    jnz .Llss_execute_resource
    cmp r13,0
    je .Llss_execute_capability
    cmp r13,1
    je .Llss_execute_acquire
    cmp r13,3
    je .Llss_execute_clock
    cmp r13,4
    je .Llss_execute_operation
    cmp r13,8
    je .Llss_execute_filter
    cmp r13,10
    je .Llss_execute_sleep
    cmp r13,2
    je .Llss_execute_schedule
    cmp r13,5
    je .Llss_execute_terminal
    cmp r13,6
    je .Llss_execute_value
    cmp r13,7
    je .Llss_execute_lifecycle
    cmp r13,9
    je .Llss_execute_diagnostic
    cmp r13,11
    jne .Llss_execute_invalid
    mov rdi,[r12+48]
    jmp .Llss_execute_pure
.Llss_execute_schedule:
    mov rdi,[r12+8]
    jmp .Llss_execute_pure
.Llss_execute_terminal:
    mov rdi,[r12+16]
    jmp .Llss_execute_pure
.Llss_execute_lifecycle:
    mov rdi,[r12+24]
    jmp .Llss_execute_pure
.Llss_execute_value:
    mov rdi,[r12+32]
    jmp .Llss_execute_pure
.Llss_execute_diagnostic:
    mov rdi,[r12+40]
.Llss_execute_pure:
    mov rsi,r13
    mov rdx,r14
    mov rcx,r15
    lea r8,[r12+LSS_CHILD_OUTPUT]
    mov r9,rbp
    call .Llss_pure
    jmp .Llss_execute_return
.Llss_execute_clock:
    mov rdi,r14
    mov rsi,r15
    mov rdx,[r12+LSS_CHILD_OUTPUT+8]
    mov rcx,[r12+LSS_CHILD_OUTPUT+24]
    call runtime_observation_legacy_status_clock_native
    cmp rax,40
    jne .Llss_execute_return
    mov qword ptr [rbp],40
    jmp .Llss_execute_return
.Llss_execute_capability:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Llss_capability
    jmp .Llss_execute_return
.Llss_execute_acquire:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Llss_acquire
    jmp .Llss_execute_return
.Llss_execute_operation:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Llss_operation
    jmp .Llss_execute_return
.Llss_execute_filter:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Llss_filter
    jmp .Llss_execute_return
.Llss_execute_sleep:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Llss_sleep
    jmp .Llss_execute_return
.Llss_execute_invalid:
    mov eax,LSS_INVALID
    jmp .Llss_execute_return
.Llss_execute_resource:
    mov eax,LSS_RESOURCE
.Llss_execute_return:
    LSS_LEAVE 8

/* A single acquire-load of the original immutable publication. The separate
 * status5 selection is checked by HIA against this exact mapping epoch. */
.Llss_capability:
    LSS_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r14,8
    jne .Llss_capability_invalid
    mov rax,0x31305143534c4a50 /* PJLSCQ01 */
    cmp [r13],rax
    jne .Llss_capability_invalid
    mov rbx,[r12+LSS_CHILD_OUTPUT+8]
    mov rdi,rbx
    xor eax,eax
    mov ecx,88
    cld
    rep stosq
    mov rax,0x31305243534c4a50 /* PJLSCR01 */
    mov [rbx],rax
    mov rax,[r12+LSS_CELL]
    mov rax,[rax]
    mov [rbx+8],rax
    test rax,rax
    jz .Llss_capability_selection
    test al,7
    jnz .Llss_capability_invalid
    mov rdx,[rax]
    mov [rbx+16],rdx
    lea rsi,[rax+88]
    lea rdi,[rbx+24]
    mov ecx,5
    rep movsq
.Llss_capability_selection:
    xor ebp,ebp
.Llss_capability_role:
    mov rdi,[r12+LSS_CAP]
    mov rsi,rbp
    mov rax,rbp
    shl rax,7
    lea rdx,[rbx+rax+64]
    mov ecx,128
    call runtime_observation_legacy_helpers_selected_native
    cmp rax,128
    jne .Llss_capability_error
    inc ebp
    cmp ebp,5
    jb .Llss_capability_role
    mov qword ptr [r15],704
    mov eax,704
    jmp .Llss_capability_return
.Llss_capability_error:
    mov edx,eax
    cmp rax,rdx
    jne .Llss_capability_invalid
    mov edx,LSS_ERROR
    cmp rax,rdx
    jae .Llss_capability_return
.Llss_capability_invalid:
    mov eax,LSS_INVALID
.Llss_capability_return:
    LSS_LEAVE 8

/* The same admitted initial environment and installed cell own every source
 * descriptor. Raw clones remain retained across delivery and all awaits. */
.Llss_acquire:
    LSS_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r14,16
    jne .Llss_acquire_invalid
    mov rax,0x31305141534c4a50 /* PJLSAQ01 */
    cmp [r13],rax
    jne .Llss_acquire_invalid
    cmp qword ptr [r13+8],4
    ja .Llss_acquire_invalid
    cmp qword ptr [r12+LSS_OWNED_FD],0
    jne .Llss_acquire_invalid
    cmp qword ptr [r12+LSS_HELPER],0
    jne .Llss_acquire_invalid
    mov rbx,[r12+LSS_CHILD_OUTPUT+8]
    mov rdi,[r12+LSS_CAP]
    mov rsi,[r13+8]
    mov rdx,rbx
    mov ecx,128
    call runtime_observation_legacy_helpers_acquire_native
    cmp rax,128
    jne .Llss_acquire_error
    mov qword ptr [r12+LSS_LAST_FD],-1
    mov qword ptr [r12+LSS_LAST_ROLE],-1
    mov rax,0x3130305245534a50 /* PJSER001 */
    cmp [rbx],rax
    jne .Llss_acquire_invalid
    cmp qword ptr [rbx+8],2
    jne .Llss_acquire_invalid
    mov rdx,[r13+8]
    cmp [rbx+16],rdx
    jne .Llss_acquire_invalid
    cmp qword ptr [rbx+40],0
    jne .Llss_acquire_ready
    mov rax,[rbx+48]
    cmp rax,2147483647
    ja .Llss_acquire_invalid
    mov [r12+LSS_LAST_FD],rax
    mov [r12+LSS_LAST_ROLE],rdx
    cmp rdx,4
    jne .Llss_acquire_borrow
    cmp qword ptr [rbx+56],2
    jne .Llss_acquire_invalid
    inc rax
    mov [r12+LSS_OWNED_FD],rax
    jmp .Llss_acquire_ready
.Llss_acquire_borrow:
    cmp qword ptr [rbx+56],1
    jne .Llss_acquire_invalid
.Llss_acquire_ready:
    mov qword ptr [r15],128
    mov eax,128
    jmp .Llss_acquire_return
.Llss_acquire_error:
    mov edx,eax
    cmp rax,rdx
    jne .Llss_acquire_invalid
    mov edx,LSS_ERROR
    cmp rax,rdx
    jae .Llss_acquire_return
.Llss_acquire_invalid:
    mov eax,LSS_INVALID
.Llss_acquire_return:
    LSS_LEAVE 8

/* The same actual one-snapshot owner receives the exact HIA-built payload.
 * A completed view is copied before reset; output growth never restarts SSH. */
.Llss_operation:
    LSS_ENTER 40
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp qword ptr [r12+LSS_OP_ACTIVE],0
    jne .Llss_operation_poll
    mov rdi,[r12+LSS_OPERATION]
    mov rsi,r13
    mov rdx,r14
    call runtime_observation_legacy_status_operation_start_native
    test rax,rax
    jnz .Llss_operation_error
    mov qword ptr [r12+LSS_OP_ACTIVE],1
.Llss_operation_poll:
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov rdi,[r12+LSS_OPERATION]
    mov rsi,rsp
    call runtime_observation_legacy_status_operation_poll_native
    mov rbx,rax
    mov edx,eax
    cmp rax,rdx
    jne .Llss_operation_invalid
    mov edx,LSS_WAIT
    cmp rax,rdx
    je .Llss_operation_return
    cmp [rsp+16],rax
    jne .Llss_operation_invalid
    mov rax,[rsp+8]
    cmp rbx,32
    jne .Llss_operation_status_error
    cmp rax,32
    jb .Llss_operation_invalid
    cmp qword ptr [rsp],0
    je .Llss_operation_invalid
    jmp .Llss_operation_copy
.Llss_operation_status_error:
    mov edx,LSS_ERROR
    cmp rbx,rdx
    jb .Llss_operation_invalid
    test rax,rax
    jnz .Llss_operation_invalid
.Llss_operation_copy:
    lea rdi,[r12+LSS_CHILD_OUTPUT]
    mov rsi,rax
    call .Llss_resize
    test eax,eax
    jnz .Llss_operation_resource
    mov rcx,[rsp+8]
    test rcx,rcx
    jz .Llss_operation_copied
    mov rdi,[r12+LSS_CHILD_OUTPUT+8]
    mov rsi,[rsp]
    cld
    rep movsb
.Llss_operation_copied:
    mov rdi,[r12+LSS_OPERATION]
    call runtime_observation_legacy_status_operation_reset_native
    test rax,rax
    jnz .Llss_operation_fault
    mov qword ptr [r12+LSS_OP_ACTIVE],0
    mov rax,[rsp+8]
    mov [r15],rax
    mov rax,rbx
    jmp .Llss_operation_return
.Llss_operation_error:
    mov edx,eax
    cmp rax,rdx
    jne .Llss_operation_invalid
    mov edx,LSS_ERROR
    cmp rax,rdx
    jae .Llss_operation_return
.Llss_operation_invalid:
    mov eax,LSS_INVALID
    jmp .Llss_operation_return
.Llss_operation_resource:
    mov eax,LSS_RESOURCE
    jmp .Llss_operation_return
.Llss_operation_fault:
    mov eax,LSS_FAULT
.Llss_operation_return:
    LSS_LEAVE 40

/* The original run_filter boundary: stdout 16/24/32, discarded stderr, and
 * the original five-second helper future. No Python/C callback runs in its
 * raw worker thread. Only the existing helper owner performs process work. */
.Llss_filter:
    LSS_ENTER 152
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r14,64
    jb .Llss_filter_invalid
    mov rax,0x3130514646534a50 /* PJSFFQ01 */
    cmp [r13],rax
    jne .Llss_filter_invalid
    mov rax,r14
    sub rax,64
    cmp [r13+32],rax
    jne .Llss_filter_invalid
    cmp qword ptr [r13+40],0
    jne .Llss_filter_invalid
    cmp qword ptr [r13+48],5
    jne .Llss_filter_invalid
    cmp qword ptr [r13+56],0
    jne .Llss_filter_invalid
    mov rax,[r13+8]
    cmp rax,4
    ja .Llss_filter_invalid
    cmp [r12+LSS_LAST_ROLE],rax
    jne .Llss_filter_invalid
    mov rcx,[r13+16]
    /* Original env-backed memfd may be descriptor zero. */
    cmp rcx,2147483647
    ja .Llss_filter_invalid
    cmp [r12+LSS_LAST_FD],rcx
    jne .Llss_filter_invalid
    mov rdx,[r13+24]
    cmp rax,0
    je .Llss_filter_capacity24
    cmp rax,4
    je .Llss_filter_raw
    cmp rax,3
    je .Llss_filter_lifecycle
    cmp rdx,16
    jne .Llss_filter_invalid
    jmp .Llss_filter_capacity_done
.Llss_filter_raw:
    lea rcx,[rcx+1]
    cmp [r12+LSS_OWNED_FD],rcx
    jne .Llss_filter_invalid
.Llss_filter_capacity24:
    cmp rdx,24
    jne .Llss_filter_invalid
    jmp .Llss_filter_capacity_done
.Llss_filter_lifecycle:
    cmp rdx,16
    je .Llss_filter_capacity_done
    cmp rdx,32
    jne .Llss_filter_invalid
.Llss_filter_capacity_done:
    cmp qword ptr [r12+LSS_HELPER],0
    jne .Llss_filter_poll
    mov [rsp+16],rdx
    mov qword ptr [rsp+24],0
    mov qword ptr [rsp+32],0
    mov qword ptr [rsp+40],5
    mov qword ptr [rsp+48],0
    lea rax,[rsp+64]
    mov [rsp],rax
    mov rdi,[r12+LSS_REGISTRY]
    mov rsi,[r13+16]
    lea rdx,[r13+64]
    mov rcx,[r13+32]
    lea r8,[rsp+16]
    lea r9,[r12+LSS_HELPER]
    call runtime_helper_start_native
    test rax,rax
    jz .Llss_filter_poll
    cmp rax,64
    je .Llss_filter_view
    jmp .Llss_filter_error
.Llss_filter_poll:
    mov rdi,[r12+LSS_HELPER]
    test rdi,rdi
    jz .Llss_filter_invalid
    lea rsi,[rsp+64]
    call runtime_helper_poll_native
    mov edx,LSS_WAIT
    cmp rax,rdx
    je .Llss_filter_return
    cmp rax,64
    jne .Llss_filter_error
.Llss_filter_view:
    cmp qword ptr [r12+LSS_HELPER],0
    je .Llss_filter_invalid
    cmp qword ptr [rsp+64],0
    je .Llss_filter_invalid
    mov rax,[rsp+72] /* header plus original diagnostic */
    cmp rax,64
    jb .Llss_filter_invalid
    mov rdx,[rsp+88]
    cmp rdx,[r13+24]
    ja .Llss_filter_invalid
    cmp qword ptr [rsp+104],0
    jne .Llss_filter_invalid
    add rax,rdx
    jc .Llss_filter_invalid
    mov [rsp+120],rax
    lea rdi,[r12+LSS_CHILD_OUTPUT]
    mov rsi,rax
    call .Llss_resize
    test eax,eax
    jnz .Llss_filter_resource
    mov qword ptr [rsp+112],0
    mov rdi,[r12+LSS_HELPER]
    mov rsi,[r12+LSS_CHILD_OUTPUT+8]
    mov rdx,[r12+LSS_CHILD_OUTPUT+24]
    lea rcx,[rsp+112]
    call runtime_helper_result_native
    cmp rax,64
    jne .Llss_filter_error
    mov rax,[rsp+112]
    cmp rax,[rsp+120]
    jne .Llss_filter_invalid
    mov rdi,[r12+LSS_HELPER]
    call runtime_helper_drop_native
    test rax,rax
    jnz .Llss_filter_fault
    mov qword ptr [r12+LSS_HELPER],0
    mov rdi,r12
    call .Llss_close_owned
    mov rax,[rsp+112]
    mov [r15],rax
    mov eax,64
    jmp .Llss_filter_return
.Llss_filter_error:
    mov edx,eax
    cmp rax,rdx
    jne .Llss_filter_invalid
    mov edx,LSS_ERROR
    cmp rax,rdx
    jae .Llss_filter_return
.Llss_filter_invalid:
    mov eax,LSS_INVALID
    jmp .Llss_filter_return
.Llss_filter_resource:
    mov eax,LSS_RESOURCE
    jmp .Llss_filter_return
.Llss_filter_fault:
    mov eax,LSS_FAULT
.Llss_filter_return:
    LSS_LEAVE 152

/* A real pending 100 ms timer. Its absolute target is captured once; polling
 * or a parent output resize never starts a second delay or resets started. */
.Llss_sleep:
    LSS_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r14,16
    jne .Llss_sleep_invalid
    mov rax,0x3130504c53534a50 /* PJSSLP01 */
    cmp [r13],rax
    jne .Llss_sleep_invalid
    cmp qword ptr [r13+8],100
    jne .Llss_sleep_invalid
    mov rax,0x313030434e4f4a50 /* PJONC001 */
    mov [rsp],rax
    mov rdi,rsp
    mov esi,8
    lea rdx,[rsp+8]
    mov ecx,40
    call runtime_observation_legacy_status_clock_native
    cmp rax,40
    jne .Llss_sleep_invalid
    cmp qword ptr [rsp+16],0
    jne .Llss_sleep_fault
    cmp qword ptr [rsp+24],0
    jne .Llss_sleep_invalid
    mov rax,[rsp+32]
    mov rdx,[rsp+40]
    test rax,rax
    js .Llss_sleep_invalid
    cmp rdx,1000000000
    jae .Llss_sleep_invalid
    cmp qword ptr [r12+LSS_SLEEP_ACTIVE],0
    jne .Llss_sleep_compare
    add rdx,100000000
    cmp rdx,1000000000
    jb .Llss_sleep_save
    sub rdx,1000000000
    inc rax
    js .Llss_sleep_fault
.Llss_sleep_save:
    mov [r12+LSS_SLEEP_SECONDS],rax
    mov [r12+LSS_SLEEP_NANOS],rdx
    mov qword ptr [r12+LSS_SLEEP_ACTIVE],1
    jmp .Llss_sleep_wait
.Llss_sleep_compare:
    cmp rax,[r12+LSS_SLEEP_SECONDS]
    jb .Llss_sleep_wait
    ja .Llss_sleep_ready
    cmp rdx,[r12+LSS_SLEEP_NANOS]
    jb .Llss_sleep_wait
.Llss_sleep_ready:
    mov qword ptr [r12+LSS_SLEEP_ACTIVE],0
    mov rdx,[r12+LSS_CHILD_OUTPUT+8]
    mov rax,0x3130524c53534a50 /* PJSSLR01 */
    mov [rdx],rax
    mov qword ptr [r15],8
    mov eax,8
    jmp .Llss_sleep_return
.Llss_sleep_wait:
    mov eax,LSS_WAIT
    jmp .Llss_sleep_return
.Llss_sleep_invalid:
    mov eax,LSS_INVALID
    jmp .Llss_sleep_return
.Llss_sleep_fault:
    mov eax,LSS_FAULT
.Llss_sleep_return:
    LSS_LEAVE 56


.Llss_enter:
    test rdi,rdi
    jz .Llss_enter_bad
    mov al,1
    xchg byte ptr [rdi+LSS_BUSY],al
    test al,al
    setne al
    movzx eax,al
    ret
.Llss_enter_bad:
    mov eax,1
    ret


LSS_EXPORT runtime_observation_legacy_status_owner_new_native
    LSS_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    test rdi,rdi
    jz .Llss_new_bad
    test rsi,rsi
    jz .Llss_new_bad
    test rdx,rdx
    jz .Llss_new_bad
    test rcx,rcx
    jz .Llss_new_bad
    test r8,r8
    jz .Llss_new_bad
    mov ecx,7
    mov rax,rdi
.Llss_new_images:
    cmp qword ptr [rax],0
    je .Llss_new_bad
    add rax,8
    dec ecx
    jnz .Llss_new_images
    xor edi,edi
    mov esi,LSS_REQUEST_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Llss_new_bad
    mov rbx,rax
    mov rdi,rax
    mov rsi,r12
    mov ecx,7
    cld
    rep movsq
    mov [rbx+LSS_CAP],r13
    mov [rbx+LSS_REGISTRY],r14
    mov [rbx+LSS_OPERATION],r15
    mov [rbx+LSS_CELL],rbp
    mov qword ptr [rbx+LSS_LAST_FD],-1
    mov qword ptr [rbx+LSS_LAST_ROLE],-1
    mov rax,rbx
    jmp .Llss_new_return
.Llss_new_bad:
    xor eax,eax
.Llss_new_return:
    LSS_LEAVE 8


LSS_EXPORT runtime_observation_legacy_status_owner_start_native
    LSS_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    call .Llss_enter
    test eax,eax
    jnz .Llss_start_refuse
    mov ebx,LSS_INVALID
    cmp dword ptr [r12+LSS_STATE],0
    jne .Llss_start_done
    test r13,r13
    jz .Llss_start_done
    test r14,r14
    jz .Llss_start_done
    mov ebx,LSS_RESOURCE
    lea rdi,[r12+LSS_INPUT]
    mov rsi,r14
    call .Llss_resize
    test eax,eax
    jnz .Llss_start_done
    lea rdi,[r12+LSS_WORK]
    mov esi,1024
    call .Llss_resize
    test eax,eax
    jnz .Llss_start_done
    lea rdi,[r12+LSS_OUTPUT]
    mov esi,64
    call .Llss_resize
    test eax,eax
    jnz .Llss_start_done
    mov rdi,[r12+LSS_INPUT+8]
    mov rsi,r13
    mov rcx,r14
    cld
    rep movsb
    mov [r12+LSS_INPUT_EXTENT],r14
    mov dword ptr [r12+LSS_STATE],1
    mov eax,LSS_WAIT
    mov [r12+LSS_CODE],rax
    xor ebx,ebx
.Llss_start_done:
    mov byte ptr [r12+LSS_BUSY],0
    mov eax,ebx
    jmp .Llss_start_return
.Llss_start_refuse:
    mov eax,LSS_INVALID
.Llss_start_return:
    LSS_LEAVE 8


/* All synchronous children run in this same poll. Only a real retained
 * helper future, original observation future or active timer returns WAIT.
 * Completed results are copied and retained before HIA acknowledges them. */
LSS_EXPORT runtime_observation_legacy_status_owner_poll_native
    LSS_ENTER 24
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Llss_poll_refuse
    call .Llss_enter
    test eax,eax
    jnz .Llss_poll_refuse
    mov qword ptr [r13],0
    mov qword ptr [r13+8],0
    mov qword ptr [r13+16],0
    mov ebx,LSS_INVALID
    mov eax,[r12+LSS_STATE]
    cmp eax,2
    je .Llss_poll_ready
    cmp eax,3
    je .Llss_poll_ready
    cmp eax,1
    jne .Llss_poll_done
    cmp qword ptr [r12+LSS_PENDING],0
    jne .Llss_poll_action
.Llss_poll_call:
    mov rdi,[r12+LSS_INPUT+8]
    mov rsi,[r12+LSS_INPUT_EXTENT]
    mov rdx,[r12+LSS_OUTPUT+8]
    mov rcx,[r12+LSS_OUTPUT+24]
    mov r8,[r12+LSS_WORK+8]
    mov r9,[r12+LSS_WORK+24]
    call qword ptr [r12]
    mov rbx,rax
    mov edx,eax
    cmp rax,rdx
    jne .Llss_poll_invalid
    mov edx,LSS_GROW
    cmp rax,rdx
    je .Llss_poll_grow
    mov edx,LSS_CALL
    cmp rax,rdx
    jne .Llss_poll_finish
.Llss_poll_action:
    lea rdi,[r12+LSS_WORK]
    mov esi,256
    mov edx,112
    call .Llss_window
    test rax,rax
    jz .Llss_poll_invalid
    mov r14,rax
    mov rdx,0x31303041534c4a50 /* PJLSA001 */
    cmp [rax],rdx
    jne .Llss_poll_invalid
    cmp qword ptr [rax+24],1
    ja .Llss_poll_invalid
    mov rdx,[rax+64]
    or rdx,[rax+72]
    or rdx,[rax+80]
    or rdx,[rax+88]
    or rdx,[rax+96]
    or rdx,[rax+104]
    jnz .Llss_poll_invalid
    lea rdi,[r12+LSS_WORK]
    mov rsi,[r14+32]
    mov rdx,[r14+40]
    call .Llss_window
    test rax,rax
    jz .Llss_poll_invalid
    mov r15,rax
    lea rdi,[r12+LSS_WORK]
    mov rsi,[r14+48]
    mov rdx,[r14+56]
    call .Llss_window
    test rax,rax
    jz .Llss_poll_invalid
    mov rbp,rax
    cmp qword ptr [r12+LSS_PENDING],0
    jne .Llss_poll_resume_capture
    cmp qword ptr [r14+24],0
    jne .Llss_poll_redeliver
    mov rax,[r12+LSS_STEPS]
    inc rax
    cmp [r14+8],rax
    jne .Llss_poll_invalid
    cmp qword ptr [r14+16],11
    ja .Llss_poll_invalid
    lea rdi,[r12+LSS_CHILD_INPUT]
    mov rsi,[r14+40]
    call .Llss_resize
    test eax,eax
    jnz .Llss_poll_resource
    mov rdi,[r12+LSS_CHILD_INPUT+8]
    mov rsi,r15
    mov rcx,[r14+40]
    cld
    rep movsb
    mov rax,[r14+8]
    mov [r12+LSS_SEQUENCE],rax
    mov rax,[r14+16]
    mov [r12+LSS_CHILD],rax
    mov rax,[r14+40]
    mov [r12+LSS_CHILD_INPUT_EXTENT],rax
    mov qword ptr [r12+LSS_CHILD_EXTENT],0
    jmp .Llss_poll_execute
.Llss_poll_resume_capture:
    cmp qword ptr [r14+24],0
    jne .Llss_poll_invalid
    mov rax,[r14+16]
    cmp rax,4
    je .Llss_poll_pending_kind
    cmp rax,8
    je .Llss_poll_pending_kind
    cmp rax,10
    jne .Llss_poll_invalid
.Llss_poll_pending_kind:
    call .Llss_poll_same_child
    test eax,eax
    jnz .Llss_poll_invalid
.Llss_poll_execute:
    mov rdi,r12
    mov rsi,[r14+16]
    mov rdx,[r12+LSS_CHILD_INPUT+8]
    mov rcx,[r12+LSS_CHILD_INPUT_EXTENT]
    lea r8,[r12+LSS_CHILD_EXTENT]
    call .Llss_execute
    mov edx,LSS_WAIT
    cmp rax,rdx
    je .Llss_poll_physical_wait
    mov [r12+LSS_CHILD_CODE],rax
    mov qword ptr [r12+LSS_PENDING],0
    inc qword ptr [r12+LSS_STEPS]
    mov rdx,[r14+8]
    mov [r12+LSS_TRACE],rdx
    mov rdx,[r12+LSS_WORK+8]
    mov rdx,[rdx+8]
    mov [r12+LSS_TRACE+8],rdx
    mov rdx,[r14+16]
    mov [r12+LSS_TRACE+16],rdx
    mov [r12+LSS_TRACE+24],rax
    mov rdx,[r12+LSS_CHILD_EXTENT]
    mov [r12+LSS_TRACE+32],rdx
    mov qword ptr [r12+LSS_TRACE+40],0
.ifdef HIA_STATUS_TRACE_TEST
    mov rdi,r12
    lea rsi,[r12+LSS_TRACE]
    mov rdx,[r12+LSS_CHILD_INPUT+8]
    mov rcx,[r12+LSS_CHILD_INPUT_EXTENT]
    mov r8,[r12+LSS_CHILD_OUTPUT+8]
    mov r9,[r12+LSS_CHILD_EXTENT]
    call hia_observation_status_trace_test
.endif
    jmp .Llss_poll_ack
.Llss_poll_physical_wait:
    mov rax,[r14+16]
    cmp rax,4
    je .Llss_poll_wait_kind
    cmp rax,8
    je .Llss_poll_wait_kind
    cmp rax,10
    jne .Llss_poll_invalid
.Llss_poll_wait_kind:
    cmp qword ptr [r12+LSS_CHILD_EXTENT],0
    jne .Llss_poll_invalid
    mov qword ptr [r12+LSS_PENDING],1
    mov ebx,LSS_WAIT
    jmp .Llss_poll_done
.Llss_poll_redeliver:
    call .Llss_poll_same_child
    test eax,eax
    jnz .Llss_poll_invalid
    inc qword ptr [r12+LSS_TRACE+40]
.Llss_poll_ack:
    mov rax,[r14+8]
    mov [r14+64],rax
    mov rcx,[r12+LSS_CHILD_EXTENT]
    mov [r14+96],rcx
    cmp rcx,[r14+56]
    ja .Llss_poll_delivery_short
    test rcx,rcx
    jz .Llss_poll_delivery_copied
    mov rdi,rbp
    mov rsi,[r12+LSS_CHILD_OUTPUT+8]
    cld
    rep movsb
.Llss_poll_delivery_copied:
    mov rax,[r12+LSS_CHILD_CODE]
    mov [r14+72],rax
    jmp .Llss_poll_call
.Llss_poll_delivery_short:
    mov eax,LSS_DELIVERY
    mov [r14+72],rax
    jmp .Llss_poll_call
.Llss_poll_grow:
    lea rdi,[r12+LSS_OUTPUT]
    lea rsi,[r12+LSS_WORK]
    call .Llss_grow
    test eax,eax
    jnz .Llss_poll_resource
    jmp .Llss_poll_call
.Llss_poll_invalid:
    mov ebx,LSS_INVALID
    jmp .Llss_poll_finish
.Llss_poll_resource:
    mov ebx,LSS_RESOURCE
.Llss_poll_finish:
    mov qword ptr [r12+LSS_EXTENT],0
    cmp rbx,32
    jne .Llss_poll_finish_error
    cmp qword ptr [r12+LSS_OUTPUT+24],32
    jb .Llss_poll_bad_result
    mov rdx,[r12+LSS_OUTPUT+8]
    mov rax,0x313030524f4f4a50 /* PJOOR001 */
    cmp [rdx],rax
    jne .Llss_poll_bad_result
    cmp qword ptr [rdx+8],3
    ja .Llss_poll_bad_result
    cmp qword ptr [rdx+16],0
    jne .Llss_poll_bad_result
    mov rax,[rdx+24]
    add rax,32
    jc .Llss_poll_bad_result
    cmp rax,[r12+LSS_OUTPUT+24]
    ja .Llss_poll_bad_result
    mov [r12+LSS_EXTENT],rax
    jmp .Llss_poll_finish_store
.Llss_poll_finish_error:
    mov eax,LSS_ERROR
    cmp rbx,rax
    jae .Llss_poll_finish_store
.Llss_poll_bad_result:
    mov ebx,LSS_INVALID
.Llss_poll_finish_store:
    mov rdi,r12
    call .Llss_cleanup
    test rax,rax
    jz .Llss_poll_finish_clean
    mov ebx,LSS_FAULT
    mov qword ptr [r12+LSS_EXTENT],0
.Llss_poll_finish_clean:
    mov [r12+LSS_CODE],rbx
    mov dword ptr [r12+LSS_STATE],2
.Llss_poll_ready:
    mov rbx,[r12+LSS_CODE]
    mov rdx,[r12+LSS_EXTENT]
    xor eax,eax
    test rdx,rdx
    jz .Llss_poll_view
    mov rax,[r12+LSS_OUTPUT+8]
.Llss_poll_view:
    mov [r13],rax
    mov [r13+8],rdx
    mov [r13+16],rbx
.Llss_poll_done:
    mov byte ptr [r12+LSS_BUSY],0
    mov eax,ebx
    jmp .Llss_poll_return
.Llss_poll_refuse:
    mov eax,LSS_INVALID
.Llss_poll_return:
    LSS_LEAVE 24

/* Preserves parent registers, checks retained child identity and input bytes. */
.Llss_poll_same_child:
    mov rax,[r14+8]
    cmp rax,[r12+LSS_SEQUENCE]
    jne .Llss_poll_not_same
    mov rax,[r14+16]
    cmp rax,[r12+LSS_CHILD]
    jne .Llss_poll_not_same
    mov rcx,[r14+40]
    cmp rcx,[r12+LSS_CHILD_INPUT_EXTENT]
    jne .Llss_poll_not_same
    test rcx,rcx
    jz .Llss_poll_is_same
    mov rdi,[r12+LSS_CHILD_INPUT+8]
    mov rsi,r15
    cld
    repe cmpsb
    jne .Llss_poll_not_same
.Llss_poll_is_same:
    xor eax,eax
    ret
.Llss_poll_not_same:
    mov eax,1
    ret


LSS_EXPORT runtime_observation_legacy_status_owner_result_native
    LSS_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    test rsi,rsi
    jz .Llss_result_refuse
    test rcx,rcx
    jz .Llss_result_refuse
    call .Llss_enter
    test eax,eax
    jnz .Llss_result_refuse
    mov qword ptr [r15],0
    mov ebx,LSS_INVALID
    mov eax,[r12+LSS_STATE]
    cmp eax,2
    je .Llss_result_complete
    cmp eax,3
    jne .Llss_result_done
.Llss_result_complete:
    mov rcx,[r12+LSS_EXTENT]
    cmp r14,rcx
    jb .Llss_result_short
    test rcx,rcx
    jz .Llss_result_copied
    mov rdi,r13
    mov rsi,[r12+LSS_OUTPUT+8]
    cld
    rep movsb
.Llss_result_copied:
    mov rax,[r12+LSS_EXTENT]
    mov [r15],rax
    mov rbx,[r12+LSS_CODE]
    jmp .Llss_result_done
.Llss_result_short:
    mov ebx,LSS_SHORT
.Llss_result_done:
    mov byte ptr [r12+LSS_BUSY],0
    mov eax,ebx
    jmp .Llss_result_return
.Llss_result_refuse:
    mov eax,LSS_INVALID
.Llss_result_return:
    LSS_LEAVE 8

LSS_EXPORT runtime_observation_legacy_status_owner_trace_native
    LSS_ENTER 8
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Llss_trace_refuse
    call .Llss_enter
    test eax,eax
    jnz .Llss_trace_refuse
    lea rsi,[r12+LSS_TRACE]
    mov rdi,r13
    mov ecx,6
    cld
    rep movsq
    mov byte ptr [r12+LSS_BUSY],0
    xor eax,eax
    jmp .Llss_trace_return
.Llss_trace_refuse:
    mov eax,LSS_INVALID
.Llss_trace_return:
    LSS_LEAVE 8


LSS_EXPORT runtime_observation_legacy_status_owner_drop_native
    push rbx
    mov rbx,rdi
    call .Llss_enter
    test eax,eax
    jnz .Llss_drop_refuse
    mov eax,LSS_INVALID
    mov edx,[rbx+LSS_STATE]
    cmp edx,1
    je .Llss_drop_active
    cmp edx,2
    jne .Llss_drop_leave
.Llss_drop_active:
    mov rdi,rbx
    call .Llss_cleanup
    test rax,rax
    jnz .Llss_drop_failed
    mov qword ptr [rbx+LSS_PENDING],0
    mov dword ptr [rbx+LSS_STATE],3
    mov eax,LSS_CANCELLED
    mov [rbx+LSS_CODE],rax
    mov qword ptr [rbx+LSS_EXTENT],0
    xor eax,eax
    jmp .Llss_drop_leave
.Llss_drop_failed:
    mov eax,LSS_FAULT
.Llss_drop_leave:
    mov byte ptr [rbx+LSS_BUSY],0
    jmp .Llss_drop_return
.Llss_drop_refuse:
    mov eax,LSS_INVALID
.Llss_drop_return:
    pop rbx
    ret

LSS_EXPORT runtime_observation_legacy_status_owner_reset_native
    LSS_ENTER 8
    mov r12,rdi
    call .Llss_enter
    test eax,eax
    jnz .Llss_reset_refuse
    cmp dword ptr [r12+LSS_STATE],1
    je .Llss_reset_active
    mov rdi,r12
    call .Llss_cleanup
    test rax,rax
    jnz .Llss_reset_failed
    lea rbx,[r12+LSS_INPUT]
    mov ebp,5
.Llss_reset_maps:
    mov rdi,rbx
    call .Llss_release
    add rbx,32
    dec ebp
    jnz .Llss_reset_maps
    mov dword ptr [r12+LSS_STATE],0
    lea rdi,[r12+LSS_CODE]
    xor eax,eax
    mov ecx,44
    cld
    rep stosq
    mov qword ptr [r12+LSS_LAST_FD],-1
    mov qword ptr [r12+LSS_LAST_ROLE],-1
    mov byte ptr [r12+LSS_BUSY],0
    xor eax,eax
    jmp .Llss_reset_return
.Llss_reset_failed:
    mov byte ptr [r12+LSS_BUSY],0
    mov eax,LSS_FAULT
    jmp .Llss_reset_return
.Llss_reset_active:
    mov byte ptr [r12+LSS_BUSY],0
.Llss_reset_refuse:
    mov eax,LSS_INVALID
.Llss_reset_return:
    LSS_LEAVE 8

LSS_EXPORT runtime_observation_legacy_status_owner_free_native
    push rbx
    mov rbx,rdi
    call runtime_observation_legacy_status_owner_reset_native
    test eax,eax
    jnz .Llss_free_return
    mov rdi,rbx
    mov esi,LSS_REQUEST_BYTES
    mov eax,11
    syscall
    xor eax,eax
.Llss_free_return:
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
