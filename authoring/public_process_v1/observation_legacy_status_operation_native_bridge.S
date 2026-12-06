/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Mechanical Linux x86-64 continuation for one direct system/Python status observation.
 * HIA owns the original deadline, child sequence, wire and public result.
 * The original actor hub is borrowed from actual process startup.
 * No libc, TLS, replacement actor or writable static storage is linked. */
.intel_syntax noprefix
.section .text
.equ LSO_INVALID,0xffffffff
.equ LSO_SHORT,0xfffffffe
.equ LSO_RESOURCE,0xfffffffc
.equ LSO_CALL,0xfffffff0
.equ LSO_GROW,0xffffffd0
.equ LSO_DELIVERY,0xffffffcd
.equ LSO_WAIT,0xffffffdf
.equ LSO_CANCELLED,0xfffffff7
.equ LSO_ERROR,0xffff0000
.equ LSO_FAULT,0xfffffff9
.equ LSO_CACHE,104
.equ LSO_HUB,112
.equ LSO_BUSY,120
.equ LSO_STATE,124
.equ LSO_CODE,128
.equ LSO_EXTENT,136
.equ LSO_STEPS,144
.equ LSO_SEQUENCE,152
.equ LSO_CHILD,160
.equ LSO_CHILD_CODE,168
.equ LSO_CHILD_EXTENT,176
.equ LSO_INPUT_EXTENT,184
.equ LSO_CHILD_INPUT_EXTENT,192
.equ LSO_INPUT,200
.equ LSO_WORK,232
.equ LSO_OUTPUT,264
.equ LSO_CHILD_INPUT,296
.equ LSO_CHILD_OUTPUT,328
.equ LSO_MATERIAL_INPUT,360
.equ LSO_VIEW,392
.equ LSO_TRACE,424
.equ LSO_PENDING,472
.equ LSO_TRANSPORT,480
.equ LSO_CLOCK_CALLS,488
.equ LSO_WIRE_CALLS,496
.equ LSO_SUBMIT_CALLS,504
.equ LSO_UNUSED_PREPARE_STEPS,512
.equ LSO_DIRECT,4096
.equ LSO_REQUEST_BYTES,8192
.macro LSO_ENTER bytes
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,\bytes
.endm
.macro LSO_LEAVE bytes
    add rsp,\bytes
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro LSO_EXPORT name
    .global \name
    .hidden \name
    .type \name,@function
\name:
.endm

/* Maps retain {start,bytes,mapped,capacity}. A resize copies the previous
 * admitted capacity before retiring it. Each RW range has two PROT_NONE guards;
 * the platform contract fixes the actual AMD64/Linux page size at 4096 bytes. */
.Llso_release:
    push rbx
    mov rbx,rdi
    mov rdi,[rbx]
    test rdi,rdi
    jz .Llso_release_zero
    mov rsi,[rbx+16]
    mov eax,11
    syscall
.Llso_release_zero:
    mov qword ptr [rbx],0
    mov qword ptr [rbx+8],0
    mov qword ptr [rbx+16],0
    mov qword ptr [rbx+24],0
    pop rbx
    ret

.Llso_resize:
    LSO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    cmp rsi,[rdi+24]
    jbe .Llso_resize_success
    mov rax,-12289
    cmp rsi,rax
    ja .Llso_resize_failure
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
    jae .Llso_resize_failure
    mov rbx,rax
    lea rdi,[rax+4096]
    mov rsi,r14
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz .Llso_resize_unmap
    mov rsi,[r12+8]
    test rsi,rsi
    jz .Llso_resize_retire
    lea rdi,[rbx+4096]
    mov rcx,[r12+24]
    cld
    rep movsb
.Llso_resize_retire:
    mov rdi,r12
    call .Llso_release
    mov [r12],rbx
    lea rax,[rbx+4096]
    mov [r12+8],rax
    mov [r12+16],r15
    mov [r12+24],r13
.Llso_resize_success:
    xor eax,eax
    jmp .Llso_resize_return
.Llso_resize_unmap:
    mov rdi,rbx
    mov rsi,r15
    mov eax,11
    syscall
.Llso_resize_failure:
    mov eax,-1
.Llso_resize_return:
    LSO_LEAVE 8

/* rdi=map,rsi=offset,rdx=count. */
.Llso_window:
    mov rax,[rdi+24]
    cmp rsi,rax
    ja .Llso_window_bad
    sub rax,rsi
    cmp rdx,rax
    ja .Llso_window_bad
    mov rax,[rdi+8]
    add rax,rsi
    ret
.Llso_window_bad:
    xor eax,eax
    ret

/* rdi=output map,rsi=work map. */
.Llso_grow:
    cmp qword ptr [rdi+24],32
    jb .Llso_grow_bad
    mov rdx,[rdi+8]
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rdx],rax
    jne .Llso_grow_bad
    cmp qword ptr [rdx+24],0
    jne .Llso_grow_bad
    mov rax,[rdx+8]
    cmp rax,1
    je .Llso_grow_work
    cmp rax,2
    jne .Llso_grow_bad
    jmp .Llso_grow_size
.Llso_grow_work:
    mov rdi,rsi
.Llso_grow_size:
    mov rsi,[rdx+16]
    cmp rsi,[rdi+24]
    jbe .Llso_grow_bad
    jmp .Llso_resize
.Llso_grow_bad:
    mov eax,-1
    ret

.extern runtime_observation_monotonic_native

/* p, child, input, bytes, output map, extent*. All image returns use RAX.
 * A pure child's completed output survives parent delivery growth. */
.Llso_pure:
    LSO_ENTER 56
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
    mov eax,LSO_RESOURCE
    mov [rsp+32],rax
    mov rdi,rsp
    mov esi,4096
    cmp r13,7
    jne .Llso_pure_work_ready
    mov esi,268435456 /* Original diagnostic ABI; no grow negotiation. */
.Llso_pure_work_ready:
    call .Llso_resize
    test eax,eax
    jnz .Llso_pure_done
    mov rdi,rbx
    mov esi,64
    cmp r13,7
    jne .Llso_pure_output_ready
    mov esi,1024
.Llso_pure_output_ready:
    call .Llso_resize
    test eax,eax
    jnz .Llso_pure_done
.Llso_pure_call:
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
    jne .Llso_pure_invalid
    mov edx,LSO_SHORT
    cmp rax,rdx
    jne .Llso_pure_check_grow
    cmp r13,1
    jne .Llso_pure_done
    mov rsi,[rbx+24]
    add rsi,rsi
    jc .Llso_pure_resource
    mov rdi,rbx
    call .Llso_resize
    test eax,eax
    jnz .Llso_pure_resource
    jmp .Llso_pure_call
.Llso_pure_check_grow:
    mov edx,LSO_GROW
    cmp rax,rdx
    je .Llso_pure_grow
    mov edx,LSO_ERROR
    cmp rax,rdx
    jae .Llso_pure_done
    mov rdx,[rbx+8]
    cmp r13,6
    je .Llso_pure_value
    cmp r13,5
    jne .Llso_pure_extent
    cmp rax,64
    jne .Llso_pure_invalid
    cmp qword ptr [rbx+24],64
    jb .Llso_pure_invalid
    /* The exact header is validated again by the owning HIA continuation. */
    mov rcx,[rdx+56]
    add rcx,64
    jc .Llso_pure_invalid
    mov rax,rcx
    jmp .Llso_pure_extent
.Llso_pure_value:
    cmp rax,32
    jne .Llso_pure_invalid
    cmp qword ptr [rbx+24],32
    jb .Llso_pure_invalid
    mov rax,0x3230305256534a48 /* HJSVR002 */
    cmp [rdx],rax
    jne .Llso_pure_invalid
    mov rax,[rdx+8]
    cmp rax,2
    je .Llso_pure_value_work
    cmp rax,3
    je .Llso_pure_value_output
    cmp rax,4
    je .Llso_pure_resource
    cmp rax,1
    ja .Llso_pure_invalid
    mov rax,[rdx+16]
    add rax,32
    jc .Llso_pure_invalid
    jmp .Llso_pure_extent
.Llso_pure_value_work:
    mov rdi,rsp
    jmp .Llso_pure_value_resize
.Llso_pure_value_output:
    mov rdi,rbx
.Llso_pure_value_resize:
    mov rsi,[rdx+24]
    cmp rsi,[rdi+24]
    jbe .Llso_pure_invalid
    call .Llso_resize
    test eax,eax
    jnz .Llso_pure_resource
    jmp .Llso_pure_call
.Llso_pure_extent:
    cmp rax,[rbx+24]
    ja .Llso_pure_invalid
    mov [rbp],rax
    jmp .Llso_pure_done
.Llso_pure_grow:
    mov rdi,rbx
    mov rsi,rsp
    call .Llso_grow
    test eax,eax
    jnz .Llso_pure_resource
    jmp .Llso_pure_call
.Llso_pure_invalid:
    mov eax,LSO_INVALID
    mov [rsp+32],rax
    jmp .Llso_pure_done
.Llso_pure_resource:
    mov eax,LSO_RESOURCE
    mov [rsp+32],rax
.Llso_pure_done:
    mov rdi,rsp
    call .Llso_release
    mov rax,[rsp+32]
    mov edx,LSO_ERROR
    cmp rax,rdx
    jb .Llso_pure_return
    mov qword ptr [rbp],0
.Llso_pure_return:
    LSO_LEAVE 56

/* p,input,n,extent*. Copy the real hub environment into the HIA
 * materializer request during this same serialized call. No program or
 * environment pointer can be supplied through the public request. */
.Llso_materialize:
    LSO_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov qword ptr [r15],0
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    cmp r14,32
    jb .Llso_material_invalid
    mov rax,0x3130514d534c4a50 /* PJLSMQ01 */
    cmp [r13],rax
    jne .Llso_material_invalid
    cmp qword ptr [r13+8],4
    jb .Llso_material_invalid
    cmp qword ptr [r13+8],5
    ja .Llso_material_invalid
    mov rax,r14
    sub rax,32
    cmp [r13+16],rax
    ja .Llso_material_invalid
    sub rax,[r13+16]
    cmp [r13+24],rax
    jne .Llso_material_invalid
    cmp rax,48
    jbe .Llso_material_invalid
    mov rdi,[r12+LSO_HUB]
    mov rsi,rsp
    lea rdx,[rsp+8]
    lea rcx,[rsp+16]
    call runtime_observation_direct_environment_native
    test rax,rax
    jnz .Llso_material_invalid
    mov rax,[rsp]
    cmp qword ptr [rsp+8],0
    je .Llso_material_span_ready
    test rax,rax
    jz .Llso_material_invalid
    add rax,[rsp+8]
    jc .Llso_material_invalid
.Llso_material_span_ready:
    mov rbx,r14
    add rbx,32
    jc .Llso_material_resource
    add rbx,[rsp+8]
    jc .Llso_material_resource
    lea rdi,[r12+LSO_MATERIAL_INPUT]
    mov rsi,rbx
    call .Llso_resize
    test eax,eax
    jnz .Llso_material_resource
    mov rbp,[r12+LSO_MATERIAL_INPUT+8]
    mov rax,0x3130494d534c4a50 /* PJLSMI01 */
    mov [rbp],rax
    mov rax,[r13+8]
    mov [rbp+8],rax
    mov rax,[r13+16]
    mov [rbp+16],rax
    mov rax,[r13+24]
    mov [rbp+24],rax
    mov rax,[rsp+8]
    mov [rbp+32],rax
    mov rax,[rsp+16]
    mov [rbp+40],rax
    mov qword ptr [rbp+48],0
    mov qword ptr [rbp+56],0
    lea rdi,[rbp+64]
    lea rsi,[r13+32]
    lea rcx,[r14-32]
    cld
    rep movsb
    mov rsi,[rsp]
    mov rcx,[rsp+8]
    rep movsb
    mov rdi,[r12+16]
    mov esi,2
    mov rdx,rbp
    mov rcx,rbx
    lea r8,[r12+LSO_CHILD_OUTPUT]
    mov r9,r15
    call .Llso_pure
    mov [rsp+24],rax
    mov edx,0xffff0000
    cmp rax,rdx
    jae .Llso_material_release
    /* Both fixed HIA parts run in this same poll before command submission.
     * The second part preserves the first complete frame and fills only its
     * fixed command suffix. It must return the identical full extent. */
    mov rdi,[r12+56]
    mov esi,2
    mov rdx,rbp
    mov rcx,rbx
    lea r8,[r12+LSO_CHILD_OUTPUT]
    mov r9,r15
    call .Llso_pure
    cmp rax,[rsp+24]
    je .Llso_material_release
    mov edx,0xffff0000
    cmp rax,rdx
    jae .Llso_material_tail_error
    mov eax,LSO_INVALID
.Llso_material_tail_error:
    mov [rsp+24],rax
    mov qword ptr [r15],0
.Llso_material_release:
    lea rdi,[r12+LSO_MATERIAL_INPUT]
    call .Llso_release
    mov rax,[rsp+24]
    jmp .Llso_material_return
.Llso_material_invalid:
    mov eax,LSO_INVALID
    jmp .Llso_material_return
.Llso_material_resource:
    mov eax,LSO_RESOURCE
.Llso_material_return:
    LSO_LEAVE 56

/* p,child,input,n,extent*. Pure original wire may retry SHORT for output
 * capacity. Completed physical children remain retained across delivery. */
.Llso_execute:
    LSO_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    lea rbx,[rdi+LSO_CHILD_OUTPUT]
    mov qword ptr [rbp],0
    cmp r13,0
    je .Llso_execute_clock
    cmp r13,1
    je .Llso_execute_wire
    cmp r13,2
    je .Llso_execute_material
    cmp r13,4
    je .Llso_execute_capture
    cmp r13,3
    je .Llso_execute_command
    cmp r13,5
    jb .Llso_execute_invalid
    cmp r13,7
    ja .Llso_execute_invalid
    mov rdi,[r12+r13*8-8]
    jmp .Llso_execute_pure
.Llso_execute_command:
    mov rdi,[r12+24]
.Llso_execute_pure:
    mov rsi,r13
    mov rdx,r14
    mov rcx,r15
    mov r8,rbx
    mov r9,rbp
    call .Llso_pure
    jmp .Llso_execute_return
.Llso_execute_clock:
    mov rdi,rbx
    mov esi,40
    call .Llso_resize
    test eax,eax
    jnz .Llso_execute_resource
    inc qword ptr [r12+LSO_CLOCK_CALLS]
    mov rdi,r14
    mov rsi,r15
    mov rdx,[rbx+8]
    mov rcx,[rbx+24]
    call runtime_observation_monotonic_native
    cmp rax,40
    jne .Llso_execute_return
    mov qword ptr [rbp],40
    jmp .Llso_execute_return
.Llso_execute_wire:
    inc qword ptr [r12+LSO_WIRE_CALLS]
    mov rdi,[r12+8]
    jmp .Llso_execute_pure
.Llso_execute_material:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Llso_materialize
    jmp .Llso_execute_return
.Llso_execute_capture:
    cmp qword ptr [r12+LSO_TRANSPORT],0
    jne .Llso_capture_poll
    cmp r15,104
    jb .Llso_execute_invalid
    mov rax,0x31305153444f4a50 /* PJODSQ01 */
    cmp [r14],rax
    jne .Llso_execute_invalid
    lea rax,[r15-40]
    cmp [r14+24],rax
    jne .Llso_execute_invalid
    cmp qword ptr [r14+32],0
    jne .Llso_execute_invalid
    lea rdi,[r12+LSO_DIRECT]
    mov rsi,[r12+LSO_HUB]
    lea rdx,[r14+40]
    mov rcx,rax
    mov r8,[r14+8]
    mov r9,[r14+16]
    inc qword ptr [r12+LSO_SUBMIT_CALLS]
    call runtime_observation_direct_start_native
    mov qword ptr [r12+LSO_TRANSPORT],1
    test rax,rax
    jnz .Llso_capture_failed
.Llso_capture_poll:
    lea rdi,[r12+LSO_DIRECT]
    call runtime_observation_direct_poll_native
    cmp rax,1
    je .Llso_execute_wait
    test rax,rax
    jnz .Llso_capture_failed
    mov rdx,[r12+LSO_DIRECT+448]
    cmp rdx,128
    jb .Llso_capture_protocol
    cmp rdx,[r12+LSO_DIRECT+232]
    ja .Llso_capture_protocol
    cmp qword ptr [r12+LSO_DIRECT+224],0
    je .Llso_capture_protocol
    mov rax,[r12+LSO_DIRECT+224]
    add rax,rdx
    jc .Llso_capture_protocol
    mov rdi,rbx
    mov rsi,rdx
    call .Llso_resize
    test eax,eax
    jnz .Llso_capture_resource
    mov rdi,[rbx+8]
    mov rsi,[r12+LSO_DIRECT+224]
    mov rcx,[r12+LSO_DIRECT+448]
    mov [rsp+40],rcx
    cld
    rep movsb
    lea rdi,[r12+LSO_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Llso_capture_retained_error
    mov qword ptr [r12+LSO_TRANSPORT],0
    mov rax,[rsp+40]
    mov [rbp],rax
    mov eax,128
    jmp .Llso_execute_return
.Llso_capture_protocol:
    mov rax,-71
    jmp .Llso_capture_failed
.Llso_capture_resource:
    mov rax,-12
.Llso_capture_failed:
    mov edx,LSO_FAULT
    cmp rax,-12
    mov eax,LSO_RESOURCE
    cmovne eax,edx
    mov [rsp+40],rax
    lea rdi,[r12+LSO_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Llso_capture_retained_error
    mov qword ptr [r12+LSO_TRANSPORT],0
    mov rax,[rsp+40]
    jmp .Llso_execute_return
.Llso_capture_retained_error:
    mov eax,LSO_FAULT
    jmp .Llso_execute_return
.Llso_execute_wait:
    mov eax,LSO_WAIT
    jmp .Llso_execute_return
.Llso_execute_invalid:
    mov eax,LSO_INVALID
    jmp .Llso_execute_return
.Llso_execute_resource:
    mov eax,LSO_RESOURCE
.Llso_execute_return:
    LSO_LEAVE 56

.Llso_enter:
    test rdi,rdi
    jz .Llso_enter_bad
    mov al,1
    xchg byte ptr [rdi+LSO_BUSY],al
    test al,al
    setne al
    movzx eax,al
    ret
.Llso_enter_bad:
    mov eax,1
    ret

LSO_EXPORT runtime_observation_legacy_status_operation_new_native
    LSO_ENTER 8
    mov r12,rdi
    mov r14,rsi
    test rdi,rdi
    jz .Llso_new_bad
    test rsi,rsi
    jz .Llso_new_bad
    mov ecx,8
    mov rax,rdi
.Llso_new_images:
    cmp qword ptr [rax],0
    je .Llso_new_bad
    add rax,8
    dec ecx
    jnz .Llso_new_images
    mov rax,0x3142554848535248 /* Original actual shared read hub. */
    cmp [r14],rax
    jne .Llso_new_bad
    xor edi,edi
    mov esi,LSO_REQUEST_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Llso_new_bad
    mov rbx,rax
    mov rdi,rax
    mov rsi,r12
    mov ecx,8
    cld
    rep movsq
    mov [rbx+LSO_HUB],r14
    mov rax,rbx
    jmp .Llso_new_return
.Llso_new_bad:
    xor eax,eax
.Llso_new_return:
    LSO_LEAVE 8

LSO_EXPORT runtime_observation_legacy_status_operation_start_native
    LSO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    call .Llso_enter
    test eax,eax
    jnz .Llso_start_refuse
    mov ebx,LSO_INVALID
    cmp dword ptr [r12+LSO_STATE],0
    jne .Llso_start_done
    test r13,r13
    jz .Llso_start_done
    test r14,r14
    jz .Llso_start_done
    mov ebx,LSO_RESOURCE
    lea rdi,[r12+LSO_INPUT]
    mov rsi,r14
    call .Llso_resize
    test eax,eax
    jnz .Llso_start_done
    lea rdi,[r12+LSO_WORK]
    mov esi,1024
    call .Llso_resize
    test eax,eax
    jnz .Llso_start_done
    lea rdi,[r12+LSO_OUTPUT]
    mov esi,64
    call .Llso_resize
    test eax,eax
    jnz .Llso_start_done
    mov rdi,[r12+LSO_INPUT+8]
    mov rsi,r13
    mov rcx,r14
    cld
    rep movsb
    mov [r12+LSO_INPUT_EXTENT],r14
    mov dword ptr [r12+LSO_STATE],1
    mov eax,LSO_WAIT
    mov [r12+LSO_CODE],rax
    xor ebx,ebx
.Llso_start_done:
    mov byte ptr [r12+LSO_BUSY],0
    mov eax,ebx
    jmp .Llso_start_return
.Llso_start_refuse:
    mov eax,LSO_INVALID
.Llso_start_return:
    LSO_LEAVE 8

/* No yield occurs between clock, wire, materialization and actor submission.
 * Completed pure/physical children are retained before acknowledging HIA.
 * WAIT is exposed only while this same original actor future is pending. */
LSO_EXPORT runtime_observation_legacy_status_operation_poll_native
    LSO_ENTER 24
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Llso_poll_refuse
    call .Llso_enter
    test eax,eax
    jnz .Llso_poll_refuse
    mov qword ptr [r13],0
    mov qword ptr [r13+8],0
    mov qword ptr [r13+16],0
    mov ebx,LSO_INVALID
    mov eax,[r12+LSO_STATE]
    cmp eax,2
    je .Llso_poll_ready
    cmp eax,3
    je .Llso_poll_ready
    cmp eax,1
    jne .Llso_poll_done
    cmp qword ptr [r12+LSO_PENDING],0
    jne .Llso_poll_action
.Llso_poll_call:
    mov rdi,[r12+LSO_INPUT+8]
    mov rsi,[r12+LSO_INPUT_EXTENT]
    mov rdx,[r12+LSO_OUTPUT+8]
    mov rcx,[r12+LSO_OUTPUT+24]
    mov r8,[r12+LSO_WORK+8]
    mov r9,[r12+LSO_WORK+24]
    call qword ptr [r12]
    mov rbx,rax
    mov edx,eax
    cmp rax,rdx
    jne .Llso_poll_invalid
    mov edx,LSO_GROW
    cmp rax,rdx
    je .Llso_poll_grow
    mov edx,LSO_CALL
    cmp rax,rdx
    jne .Llso_poll_finish
.Llso_poll_action:
    lea rdi,[r12+LSO_WORK]
    mov esi,256
    mov edx,112
    call .Llso_window
    test rax,rax
    jz .Llso_poll_invalid
    mov r14,rax
    mov rdx,0x3130414f534c4a50 /* PJLSOA01 */
    cmp [rax],rdx
    jne .Llso_poll_invalid
    cmp qword ptr [rax+24],1
    ja .Llso_poll_invalid
    mov rdx,[rax+64]
    or rdx,[rax+72]
    or rdx,[rax+80]
    or rdx,[rax+88]
    or rdx,[rax+96]
    or rdx,[rax+104]
    jnz .Llso_poll_invalid
    lea rdi,[r12+LSO_WORK]
    mov rsi,[r14+32]
    mov rdx,[r14+40]
    call .Llso_window
    test rax,rax
    jz .Llso_poll_invalid
    mov r15,rax
    lea rdi,[r12+LSO_WORK]
    mov rsi,[r14+48]
    mov rdx,[r14+56]
    call .Llso_window
    test rax,rax
    jz .Llso_poll_invalid
    mov rbp,rax
    cmp qword ptr [r12+LSO_PENDING],0
    jne .Llso_poll_resume_capture
    cmp qword ptr [r14+24],0
    jne .Llso_poll_redeliver
    mov rax,[r12+LSO_STEPS]
    inc rax
    cmp [r14+8],rax
    jne .Llso_poll_invalid
    cmp qword ptr [r14+16],7
    ja .Llso_poll_invalid
    lea rdi,[r12+LSO_CHILD_INPUT]
    mov rsi,[r14+40]
    call .Llso_resize
    test eax,eax
    jnz .Llso_poll_resource
    mov rdi,[r12+LSO_CHILD_INPUT+8]
    mov rsi,r15
    mov rcx,[r14+40]
    cld
    rep movsb
    mov rax,[r14+8]
    mov [r12+LSO_SEQUENCE],rax
    mov rax,[r14+16]
    mov [r12+LSO_CHILD],rax
    mov rax,[r14+40]
    mov [r12+LSO_CHILD_INPUT_EXTENT],rax
    mov qword ptr [r12+LSO_CHILD_EXTENT],0
    jmp .Llso_poll_execute
.Llso_poll_resume_capture:
    cmp qword ptr [r14+24],0
    jne .Llso_poll_invalid
    cmp qword ptr [r14+16],4
    jne .Llso_poll_invalid
    call .Llso_poll_same_child
    test eax,eax
    jnz .Llso_poll_invalid
.Llso_poll_execute:
    mov rdi,r12
    mov rsi,[r14+16]
    mov rdx,[r12+LSO_CHILD_INPUT+8]
    mov rcx,[r12+LSO_CHILD_INPUT_EXTENT]
    lea r8,[r12+LSO_CHILD_EXTENT]
    call .Llso_execute
    mov edx,LSO_WAIT
    cmp rax,rdx
    je .Llso_poll_physical_wait
    mov [r12+LSO_CHILD_CODE],rax
    mov qword ptr [r12+LSO_PENDING],0
    inc qword ptr [r12+LSO_STEPS]
    mov rdx,[r14+8]
    mov [r12+LSO_TRACE],rdx
    mov rdx,[r12+LSO_WORK+8]
    mov rdx,[rdx+8]
    mov [r12+LSO_TRACE+8],rdx
    mov rdx,[r14+16]
    mov [r12+LSO_TRACE+16],rdx
    mov [r12+LSO_TRACE+24],rax
    mov rdx,[r12+LSO_CHILD_EXTENT]
    mov [r12+LSO_TRACE+32],rdx
    mov qword ptr [r12+LSO_TRACE+40],0
    jmp .Llso_poll_ack
.Llso_poll_physical_wait:
    cmp qword ptr [r14+16],4
    jne .Llso_poll_invalid
    cmp qword ptr [r12+LSO_CHILD_EXTENT],0
    jne .Llso_poll_invalid
    mov qword ptr [r12+LSO_PENDING],1
    mov ebx,LSO_WAIT
    jmp .Llso_poll_done
.Llso_poll_redeliver:
    call .Llso_poll_same_child
    test eax,eax
    jnz .Llso_poll_invalid
    inc qword ptr [r12+LSO_TRACE+40]
.Llso_poll_ack:
    mov rax,[r14+8]
    mov [r14+64],rax
    mov rcx,[r12+LSO_CHILD_EXTENT]
    mov [r14+96],rcx
    cmp rcx,[r14+56]
    ja .Llso_poll_delivery_short
    test rcx,rcx
    jz .Llso_poll_delivery_copied
    mov rdi,rbp
    mov rsi,[r12+LSO_CHILD_OUTPUT+8]
    cld
    rep movsb
.Llso_poll_delivery_copied:
    mov rax,[r12+LSO_CHILD_CODE]
    mov [r14+72],rax
    jmp .Llso_poll_call
.Llso_poll_delivery_short:
    mov eax,LSO_DELIVERY
    mov [r14+72],rax
    jmp .Llso_poll_call
.Llso_poll_grow:
    lea rdi,[r12+LSO_OUTPUT]
    lea rsi,[r12+LSO_WORK]
    call .Llso_grow
    test eax,eax
    jnz .Llso_poll_resource
    jmp .Llso_poll_call
.Llso_poll_invalid:
    mov ebx,LSO_INVALID
    jmp .Llso_poll_finish
.Llso_poll_resource:
    mov ebx,LSO_RESOURCE
.Llso_poll_finish:
    mov qword ptr [r12+LSO_EXTENT],0
    cmp rbx,32
    jne .Llso_poll_finish_error
    cmp qword ptr [r12+LSO_OUTPUT+24],32
    jb .Llso_poll_bad_result
    mov rdx,[r12+LSO_OUTPUT+8]
    mov rax,0x313030524f4f4a50 /* PJOOR001 */
    cmp [rdx],rax
    jne .Llso_poll_bad_result
    cmp qword ptr [rdx+8],3
    ja .Llso_poll_bad_result
    cmp qword ptr [rdx+16],0
    jne .Llso_poll_bad_result
    mov rax,[rdx+24]
    add rax,32
    jc .Llso_poll_bad_result
    cmp rax,[r12+LSO_OUTPUT+24]
    ja .Llso_poll_bad_result
    mov [r12+LSO_EXTENT],rax
    jmp .Llso_poll_finish_store
.Llso_poll_finish_error:
    mov eax,LSO_ERROR
    cmp rbx,rax
    jae .Llso_poll_finish_store
.Llso_poll_bad_result:
    mov ebx,LSO_INVALID
.Llso_poll_finish_store:
    mov [r12+LSO_CODE],rbx
    mov dword ptr [r12+LSO_STATE],2
.Llso_poll_ready:
    mov rbx,[r12+LSO_CODE]
    mov rdx,[r12+LSO_EXTENT]
    xor eax,eax
    test rdx,rdx
    jz .Llso_poll_view
    mov rax,[r12+LSO_OUTPUT+8]
.Llso_poll_view:
    mov [r13],rax
    mov [r13+8],rdx
    mov [r13+16],rbx
.Llso_poll_done:
    mov byte ptr [r12+LSO_BUSY],0
    mov eax,ebx
    jmp .Llso_poll_return
.Llso_poll_refuse:
    mov eax,LSO_INVALID
.Llso_poll_return:
    LSO_LEAVE 24

/* Preserves parent registers, checks retained child identity and input bytes. */
.Llso_poll_same_child:
    mov rax,[r14+8]
    cmp rax,[r12+LSO_SEQUENCE]
    jne .Llso_poll_not_same
    mov rax,[r14+16]
    cmp rax,[r12+LSO_CHILD]
    jne .Llso_poll_not_same
    mov rcx,[r14+40]
    cmp rcx,[r12+LSO_CHILD_INPUT_EXTENT]
    jne .Llso_poll_not_same
    test rcx,rcx
    jz .Llso_poll_is_same
    mov rdi,[r12+LSO_CHILD_INPUT+8]
    mov rsi,r15
    cld
    repe cmpsb
    jne .Llso_poll_not_same
.Llso_poll_is_same:
    xor eax,eax
    ret
.Llso_poll_not_same:
    mov eax,1
    ret

LSO_EXPORT runtime_observation_legacy_status_operation_result_native
    LSO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    test rsi,rsi
    jz .Llso_result_refuse
    test rcx,rcx
    jz .Llso_result_refuse
    call .Llso_enter
    test eax,eax
    jnz .Llso_result_refuse
    mov qword ptr [r15],0
    mov ebx,LSO_INVALID
    mov eax,[r12+LSO_STATE]
    cmp eax,2
    je .Llso_result_complete
    cmp eax,3
    jne .Llso_result_done
.Llso_result_complete:
    mov rcx,[r12+LSO_EXTENT]
    cmp r14,rcx
    jb .Llso_result_short
    test rcx,rcx
    jz .Llso_result_copied
    mov rdi,r13
    mov rsi,[r12+LSO_OUTPUT+8]
    cld
    rep movsb
.Llso_result_copied:
    mov rax,[r12+LSO_EXTENT]
    mov [r15],rax
    mov rbx,[r12+LSO_CODE]
    jmp .Llso_result_done
.Llso_result_short:
    mov ebx,LSO_SHORT
.Llso_result_done:
    mov byte ptr [r12+LSO_BUSY],0
    mov eax,ebx
    jmp .Llso_result_return
.Llso_result_refuse:
    mov eax,LSO_INVALID
.Llso_result_return:
    LSO_LEAVE 8

LSO_EXPORT runtime_observation_legacy_status_operation_trace_native
    LSO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Llso_trace_refuse
    call .Llso_enter
    test eax,eax
    jnz .Llso_trace_refuse
    lea rsi,[r12+LSO_TRACE]
    mov rdi,r13
    mov ecx,6
    cld
    rep movsq
    mov byte ptr [r12+LSO_BUSY],0
    xor eax,eax
    jmp .Llso_trace_return
.Llso_trace_refuse:
    mov eax,LSO_INVALID
.Llso_trace_return:
    LSO_LEAVE 8

LSO_EXPORT runtime_observation_legacy_status_operation_drop_native
    push rbx
    mov rbx,rdi
    call .Llso_enter
    test eax,eax
    jnz .Llso_drop_refuse
    mov eax,LSO_INVALID
    mov edx,[rbx+LSO_STATE]
    cmp edx,1
    je .Llso_drop_active
    cmp edx,2
    jne .Llso_drop_leave
.Llso_drop_active:
    cmp qword ptr [rbx+LSO_TRANSPORT],0
    je .Llso_drop_mark
    lea rdi,[rbx+LSO_DIRECT]
    call runtime_observation_direct_drop_native
    test rax,rax
    jnz .Llso_drop_failed
    lea rdi,[rbx+LSO_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Llso_drop_failed
    mov qword ptr [rbx+LSO_TRANSPORT],0
.Llso_drop_mark:
    mov qword ptr [rbx+LSO_PENDING],0
    mov dword ptr [rbx+LSO_STATE],3
    mov eax,LSO_CANCELLED
    mov [rbx+LSO_CODE],rax
    mov qword ptr [rbx+LSO_EXTENT],0
    xor eax,eax
    jmp .Llso_drop_leave
.Llso_drop_failed:
    mov eax,LSO_FAULT
.Llso_drop_leave:
    mov byte ptr [rbx+LSO_BUSY],0
    jmp .Llso_drop_return
.Llso_drop_refuse:
    mov eax,LSO_INVALID
.Llso_drop_return:
    pop rbx
    ret

LSO_EXPORT runtime_observation_legacy_status_operation_reset_native
    LSO_ENTER 8
    mov r12,rdi
    call .Llso_enter
    test eax,eax
    jnz .Llso_reset_refuse
    cmp dword ptr [r12+LSO_STATE],1
    je .Llso_reset_active
    cmp qword ptr [r12+LSO_TRANSPORT],0
    je .Llso_reset_release_maps
    lea rdi,[r12+LSO_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Llso_reset_failed
.Llso_reset_release_maps:
    lea rbx,[r12+LSO_INPUT]
    mov ebp,6
.Llso_reset_maps:
    mov rdi,rbx
    call .Llso_release
    add rbx,32
    dec ebp
    jnz .Llso_reset_maps
    mov dword ptr [r12+LSO_STATE],0
    lea rdi,[r12+LSO_CODE]
    xor eax,eax
    mov ecx,9
    cld
    rep stosq
    lea rdi,[r12+LSO_VIEW]
    mov ecx,16
    rep stosq
    mov byte ptr [r12+LSO_BUSY],0
    xor eax,eax
    jmp .Llso_reset_return
.Llso_reset_failed:
    mov byte ptr [r12+LSO_BUSY],0
    mov eax,LSO_FAULT
    jmp .Llso_reset_return
.Llso_reset_active:
    mov byte ptr [r12+LSO_BUSY],0
.Llso_reset_refuse:
    mov eax,LSO_INVALID
.Llso_reset_return:
    LSO_LEAVE 8

LSO_EXPORT runtime_observation_legacy_status_operation_free_native
    push rbx
    mov rbx,rdi
    call runtime_observation_legacy_status_operation_reset_native
    test eax,eax
    jnz .Llso_free_return
    mov rdi,rbx
    mov esi,LSO_REQUEST_BYTES
    mov eax,11
    syscall
    xor eax,eax
.Llso_free_return:
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
