/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Mechanical Linux x86-64 continuation for direct system/Python read.
 * HIA owns the original deadline, child sequence, wire and public result.
 * The original actor hub is borrowed from actual process startup.
 * No libc, TLS, replacement actor or writable static storage is linked. */
.intel_syntax noprefix
.section .text
.equ LR_INVALID,0xffffffff
.equ LR_SHORT,0xfffffffe
.equ LR_RESOURCE,0xfffffffc
.equ LR_CALL,0xfffffff0
.equ LR_GROW,0xffffffd0
.equ LR_DELIVERY,0xffffffcd
.equ LR_WAIT,0xffffffdf
.equ LR_CANCELLED,0xfffffff7
.equ LR_ERROR,0xffff0000
.equ LR_FAULT,0xfffffff9
.equ LR_CACHE,104
.equ LR_HUB,112
.equ LR_BUSY,120
.equ LR_STATE,124
.equ LR_CODE,128
.equ LR_EXTENT,136
.equ LR_STEPS,144
.equ LR_SEQUENCE,152
.equ LR_CHILD,160
.equ LR_CHILD_CODE,168
.equ LR_CHILD_EXTENT,176
.equ LR_INPUT_EXTENT,184
.equ LR_CHILD_INPUT_EXTENT,192
.equ LR_INPUT,200
.equ LR_WORK,232
.equ LR_OUTPUT,264
.equ LR_CHILD_INPUT,296
.equ LR_CHILD_OUTPUT,328
.equ LR_MATERIAL_INPUT,360
.equ LR_VIEW,392
.equ LR_TRACE,424
.equ LR_PENDING,472
.equ LR_TRANSPORT,480
.equ LR_CLOCK_CALLS,488
.equ LR_WIRE_CALLS,496
.equ LR_SUBMIT_CALLS,504
.equ LR_UNUSED_PREPARE_STEPS,512
.equ LR_DIRECT,4096
.equ LR_REQUEST_BYTES,8192
.macro LR_ENTER bytes
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,\bytes
.endm
.macro LR_LEAVE bytes
    add rsp,\bytes
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro LR_EXPORT name
    .global \name
    .hidden \name
    .type \name,@function
\name:
.endm

/* Maps retain {start,bytes,mapped,capacity}. A resize copies the previous
 * admitted capacity before retiring it. Each RW range has two PROT_NONE guards;
 * the platform contract fixes the actual AMD64/Linux page size at 4096 bytes. */
.Llr_release:
    push rbx
    mov rbx,rdi
    mov rdi,[rbx]
    test rdi,rdi
    jz .Llr_release_zero
    mov rsi,[rbx+16]
    mov eax,11
    syscall
.Llr_release_zero:
    mov qword ptr [rbx],0
    mov qword ptr [rbx+8],0
    mov qword ptr [rbx+16],0
    mov qword ptr [rbx+24],0
    pop rbx
    ret

.Llr_resize:
    LR_ENTER 8
    mov r12,rdi
    mov r13,rsi
    cmp rsi,[rdi+24]
    jbe .Llr_resize_success
    mov rax,-12289
    cmp rsi,rax
    ja .Llr_resize_failure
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
    jae .Llr_resize_failure
    mov rbx,rax
    lea rdi,[rax+4096]
    mov rsi,r14
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz .Llr_resize_unmap
    mov rsi,[r12+8]
    test rsi,rsi
    jz .Llr_resize_retire
    lea rdi,[rbx+4096]
    mov rcx,[r12+24]
    cld
    rep movsb
.Llr_resize_retire:
    mov rdi,r12
    call .Llr_release
    mov [r12],rbx
    lea rax,[rbx+4096]
    mov [r12+8],rax
    mov [r12+16],r15
    mov [r12+24],r13
.Llr_resize_success:
    xor eax,eax
    jmp .Llr_resize_return
.Llr_resize_unmap:
    mov rdi,rbx
    mov rsi,r15
    mov eax,11
    syscall
.Llr_resize_failure:
    mov eax,-1
.Llr_resize_return:
    LR_LEAVE 8

/* rdi=map,rsi=offset,rdx=count. */
.Llr_window:
    mov rax,[rdi+24]
    cmp rsi,rax
    ja .Llr_window_bad
    sub rax,rsi
    cmp rdx,rax
    ja .Llr_window_bad
    mov rax,[rdi+8]
    add rax,rsi
    ret
.Llr_window_bad:
    xor eax,eax
    ret

/* rdi=output map,rsi=work map. */
.Llr_grow:
    cmp qword ptr [rdi+24],32
    jb .Llr_grow_bad
    mov rdx,[rdi+8]
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rdx],rax
    jne .Llr_grow_bad
    cmp qword ptr [rdx+24],0
    jne .Llr_grow_bad
    mov rax,[rdx+8]
    cmp rax,1
    je .Llr_grow_work
    cmp rax,2
    jne .Llr_grow_bad
    jmp .Llr_grow_size
.Llr_grow_work:
    mov rdi,rsi
.Llr_grow_size:
    mov rsi,[rdx+16]
    cmp rsi,[rdi+24]
    jbe .Llr_grow_bad
    jmp .Llr_resize
.Llr_grow_bad:
    mov eax,-1
    ret

.extern runtime_observation_monotonic_native

/* p, child, input, bytes, output map, extent*. All image returns use RAX.
 * A pure child's completed output survives parent delivery growth. */
.Llr_pure:
    LR_ENTER 56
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
    mov eax,LR_RESOURCE
    mov [rsp+32],rax
    mov rdi,rsp
    mov esi,4096
    cmp r13,7
    jne .Llr_pure_work_ready
    mov esi,268435456 /* Original diagnostic ABI; no grow negotiation. */
.Llr_pure_work_ready:
    call .Llr_resize
    test eax,eax
    jnz .Llr_pure_done
    mov rdi,rbx
    mov esi,64
    cmp r13,7
    jne .Llr_pure_output_ready
    mov esi,1024
.Llr_pure_output_ready:
    call .Llr_resize
    test eax,eax
    jnz .Llr_pure_done
.Llr_pure_call:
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
    jne .Llr_pure_invalid
    mov edx,LR_SHORT
    cmp rax,rdx
    jne .Llr_pure_check_grow
    cmp r13,1
    jne .Llr_pure_done
    mov rsi,[rbx+24]
    add rsi,rsi
    jc .Llr_pure_resource
    mov rdi,rbx
    call .Llr_resize
    test eax,eax
    jnz .Llr_pure_resource
    jmp .Llr_pure_call
.Llr_pure_check_grow:
    mov edx,LR_GROW
    cmp rax,rdx
    je .Llr_pure_grow
    mov edx,LR_ERROR
    cmp rax,rdx
    jae .Llr_pure_done
    mov rdx,[rbx+8]
    cmp r13,6
    je .Llr_pure_value
    cmp r13,5
    jne .Llr_pure_extent
    cmp rax,64
    jne .Llr_pure_invalid
    cmp qword ptr [rbx+24],64
    jb .Llr_pure_invalid
    /* The exact header is validated again by the owning HIA continuation. */
    mov rcx,[rdx+56]
    add rcx,64
    jc .Llr_pure_invalid
    mov rax,rcx
    jmp .Llr_pure_extent
.Llr_pure_value:
    cmp rax,32
    jne .Llr_pure_invalid
    cmp qword ptr [rbx+24],32
    jb .Llr_pure_invalid
    mov rax,0x3230305256534a48 /* HJSVR002 */
    cmp [rdx],rax
    jne .Llr_pure_invalid
    mov rax,[rdx+8]
    cmp rax,2
    je .Llr_pure_value_work
    cmp rax,3
    je .Llr_pure_value_output
    cmp rax,4
    je .Llr_pure_resource
    cmp rax,1
    ja .Llr_pure_invalid
    mov rax,[rdx+16]
    add rax,32
    jc .Llr_pure_invalid
    jmp .Llr_pure_extent
.Llr_pure_value_work:
    mov rdi,rsp
    jmp .Llr_pure_value_resize
.Llr_pure_value_output:
    mov rdi,rbx
.Llr_pure_value_resize:
    mov rsi,[rdx+24]
    cmp rsi,[rdi+24]
    jbe .Llr_pure_invalid
    call .Llr_resize
    test eax,eax
    jnz .Llr_pure_resource
    jmp .Llr_pure_call
.Llr_pure_extent:
    cmp rax,[rbx+24]
    ja .Llr_pure_invalid
    mov [rbp],rax
    jmp .Llr_pure_done
.Llr_pure_grow:
    mov rdi,rbx
    mov rsi,rsp
    call .Llr_grow
    test eax,eax
    jnz .Llr_pure_resource
    jmp .Llr_pure_call
.Llr_pure_invalid:
    mov eax,LR_INVALID
    mov [rsp+32],rax
    jmp .Llr_pure_done
.Llr_pure_resource:
    mov eax,LR_RESOURCE
    mov [rsp+32],rax
.Llr_pure_done:
    mov rdi,rsp
    call .Llr_release
    mov rax,[rsp+32]
    mov edx,LR_ERROR
    cmp rax,rdx
    jb .Llr_pure_return
    mov qword ptr [rbp],0
.Llr_pure_return:
    LR_LEAVE 56

/* p,input,n,extent*. Copy the real hub environment into the HIA
 * materializer request during this same serialized call. No program or
 * environment pointer can be supplied through the public request. */
.Llr_materialize:
    LR_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov qword ptr [r15],0
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    cmp r14,32
    jb .Llr_material_invalid
    mov rax,0x3130514d4c4f4a50 /* PJOLMQ01 */
    cmp [r13],rax
    jne .Llr_material_invalid
    cmp qword ptr [r13+8],4
    jb .Llr_material_invalid
    cmp qword ptr [r13+8],5
    ja .Llr_material_invalid
    mov rax,r14
    sub rax,32
    cmp [r13+16],rax
    ja .Llr_material_invalid
    sub rax,[r13+16]
    cmp [r13+24],rax
    jne .Llr_material_invalid
    cmp rax,48
    jbe .Llr_material_invalid
    mov rdi,[r12+LR_HUB]
    mov rsi,rsp
    lea rdx,[rsp+8]
    lea rcx,[rsp+16]
    call runtime_observation_direct_environment_native
    test rax,rax
    jnz .Llr_material_invalid
    mov rax,[rsp]
    cmp qword ptr [rsp+8],0
    je .Llr_material_span_ready
    test rax,rax
    jz .Llr_material_invalid
    add rax,[rsp+8]
    jc .Llr_material_invalid
.Llr_material_span_ready:
    mov rbx,r14
    add rbx,32
    jc .Llr_material_resource
    add rbx,[rsp+8]
    jc .Llr_material_resource
    lea rdi,[r12+LR_MATERIAL_INPUT]
    mov rsi,rbx
    call .Llr_resize
    test eax,eax
    jnz .Llr_material_resource
    mov rbp,[r12+LR_MATERIAL_INPUT+8]
    mov rax,0x3130494d4c4f4a50 /* PJOLMI01 */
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
    lea r8,[r12+LR_CHILD_OUTPUT]
    mov r9,r15
    call .Llr_pure
    mov [rsp+24],rax
    lea rdi,[r12+LR_MATERIAL_INPUT]
    call .Llr_release
    mov rax,[rsp+24]
    jmp .Llr_material_return
.Llr_material_invalid:
    mov eax,LR_INVALID
    jmp .Llr_material_return
.Llr_material_resource:
    mov eax,LR_RESOURCE
.Llr_material_return:
    LR_LEAVE 56

/* p,child,input,n,extent*. Pure original wire may retry SHORT for output
 * capacity. Completed physical children remain retained across delivery. */
.Llr_execute:
    LR_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    lea rbx,[rdi+LR_CHILD_OUTPUT]
    mov qword ptr [rbp],0
    cmp r13,0
    je .Llr_execute_clock
    cmp r13,1
    je .Llr_execute_wire
    cmp r13,2
    je .Llr_execute_material
    cmp r13,4
    je .Llr_execute_capture
    cmp r13,3
    je .Llr_execute_command
    cmp r13,5
    jb .Llr_execute_invalid
    cmp r13,7
    ja .Llr_execute_invalid
    mov rdi,[r12+r13*8-8]
    jmp .Llr_execute_pure
.Llr_execute_command:
    mov rdi,[r12+24]
.Llr_execute_pure:
    mov rsi,r13
    mov rdx,r14
    mov rcx,r15
    mov r8,rbx
    mov r9,rbp
    call .Llr_pure
    jmp .Llr_execute_return
.Llr_execute_clock:
    mov rdi,rbx
    mov esi,40
    call .Llr_resize
    test eax,eax
    jnz .Llr_execute_resource
    inc qword ptr [r12+LR_CLOCK_CALLS]
    mov rdi,r14
    mov rsi,r15
    mov rdx,[rbx+8]
    mov rcx,[rbx+24]
    call runtime_observation_monotonic_native
    cmp rax,40
    jne .Llr_execute_return
    mov qword ptr [rbp],40
    jmp .Llr_execute_return
.Llr_execute_wire:
    inc qword ptr [r12+LR_WIRE_CALLS]
    mov rdi,[r12+8]
    jmp .Llr_execute_pure
.Llr_execute_material:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Llr_materialize
    jmp .Llr_execute_return
.Llr_execute_capture:
    cmp qword ptr [r12+LR_TRANSPORT],0
    jne .Llr_capture_poll
    cmp r15,104
    jb .Llr_execute_invalid
    mov rax,0x31305153444f4a50 /* PJODSQ01 */
    cmp [r14],rax
    jne .Llr_execute_invalid
    lea rax,[r15-40]
    cmp [r14+24],rax
    jne .Llr_execute_invalid
    cmp qword ptr [r14+32],0
    jne .Llr_execute_invalid
    lea rdi,[r12+LR_DIRECT]
    mov rsi,[r12+LR_HUB]
    lea rdx,[r14+40]
    mov rcx,rax
    mov r8,[r14+8]
    mov r9,[r14+16]
    inc qword ptr [r12+LR_SUBMIT_CALLS]
    call runtime_observation_direct_start_native
    mov qword ptr [r12+LR_TRANSPORT],1
    test rax,rax
    jnz .Llr_capture_failed
.Llr_capture_poll:
    lea rdi,[r12+LR_DIRECT]
    call runtime_observation_direct_poll_native
    cmp rax,1
    je .Llr_execute_wait
    test rax,rax
    jnz .Llr_capture_failed
    mov rdx,[r12+LR_DIRECT+448]
    cmp rdx,128
    jb .Llr_capture_protocol
    cmp rdx,[r12+LR_DIRECT+232]
    ja .Llr_capture_protocol
    cmp qword ptr [r12+LR_DIRECT+224],0
    je .Llr_capture_protocol
    mov rax,[r12+LR_DIRECT+224]
    add rax,rdx
    jc .Llr_capture_protocol
    mov rdi,rbx
    mov rsi,rdx
    call .Llr_resize
    test eax,eax
    jnz .Llr_capture_resource
    mov rdi,[rbx+8]
    mov rsi,[r12+LR_DIRECT+224]
    mov rcx,[r12+LR_DIRECT+448]
    mov [rsp+40],rcx
    cld
    rep movsb
    lea rdi,[r12+LR_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Llr_capture_retained_error
    mov qword ptr [r12+LR_TRANSPORT],0
    mov rax,[rsp+40]
    mov [rbp],rax
    mov eax,128
    jmp .Llr_execute_return
.Llr_capture_protocol:
    mov rax,-71
    jmp .Llr_capture_failed
.Llr_capture_resource:
    mov rax,-12
.Llr_capture_failed:
    mov edx,LR_FAULT
    cmp rax,-12
    mov eax,LR_RESOURCE
    cmovne eax,edx
    mov [rsp+40],rax
    lea rdi,[r12+LR_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Llr_capture_retained_error
    mov qword ptr [r12+LR_TRANSPORT],0
    mov rax,[rsp+40]
    jmp .Llr_execute_return
.Llr_capture_retained_error:
    mov eax,LR_FAULT
    jmp .Llr_execute_return
.Llr_execute_wait:
    mov eax,LR_WAIT
    jmp .Llr_execute_return
.Llr_execute_invalid:
    mov eax,LR_INVALID
    jmp .Llr_execute_return
.Llr_execute_resource:
    mov eax,LR_RESOURCE
.Llr_execute_return:
    LR_LEAVE 56

.Llr_enter:
    test rdi,rdi
    jz .Llr_enter_bad
    mov al,1
    xchg byte ptr [rdi+LR_BUSY],al
    test al,al
    setne al
    movzx eax,al
    ret
.Llr_enter_bad:
    mov eax,1
    ret

LR_EXPORT runtime_observation_legacy_read_new_native
    LR_ENTER 8
    mov r12,rdi
    mov r14,rsi
    test rdi,rdi
    jz .Llr_new_bad
    test rsi,rsi
    jz .Llr_new_bad
    mov ecx,7
    mov rax,rdi
.Llr_new_images:
    cmp qword ptr [rax],0
    je .Llr_new_bad
    add rax,8
    dec ecx
    jnz .Llr_new_images
    mov rax,0x3142554848535248 /* Original actual shared read hub. */
    cmp [r14],rax
    jne .Llr_new_bad
    xor edi,edi
    mov esi,LR_REQUEST_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Llr_new_bad
    mov rbx,rax
    mov rdi,rax
    mov rsi,r12
    mov ecx,7
    cld
    rep movsq
    mov [rbx+LR_HUB],r14
    mov rax,rbx
    jmp .Llr_new_return
.Llr_new_bad:
    xor eax,eax
.Llr_new_return:
    LR_LEAVE 8

LR_EXPORT runtime_observation_legacy_read_start_native
    LR_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    call .Llr_enter
    test eax,eax
    jnz .Llr_start_refuse
    mov ebx,LR_INVALID
    cmp dword ptr [r12+LR_STATE],0
    jne .Llr_start_done
    test r13,r13
    jz .Llr_start_done
    test r14,r14
    jz .Llr_start_done
    mov ebx,LR_RESOURCE
    lea rdi,[r12+LR_INPUT]
    mov rsi,r14
    call .Llr_resize
    test eax,eax
    jnz .Llr_start_done
    lea rdi,[r12+LR_WORK]
    mov esi,1024
    call .Llr_resize
    test eax,eax
    jnz .Llr_start_done
    lea rdi,[r12+LR_OUTPUT]
    mov esi,64
    call .Llr_resize
    test eax,eax
    jnz .Llr_start_done
    mov rdi,[r12+LR_INPUT+8]
    mov rsi,r13
    mov rcx,r14
    cld
    rep movsb
    mov [r12+LR_INPUT_EXTENT],r14
    mov dword ptr [r12+LR_STATE],1
    mov eax,LR_WAIT
    mov [r12+LR_CODE],rax
    xor ebx,ebx
.Llr_start_done:
    mov byte ptr [r12+LR_BUSY],0
    mov eax,ebx
    jmp .Llr_start_return
.Llr_start_refuse:
    mov eax,LR_INVALID
.Llr_start_return:
    LR_LEAVE 8

/* No yield occurs between clock, wire, materialization and actor submission.
 * Completed pure/physical children are retained before acknowledging HIA.
 * WAIT is exposed only while this same original actor future is pending. */
LR_EXPORT runtime_observation_legacy_read_poll_native
    LR_ENTER 24
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Llr_poll_refuse
    call .Llr_enter
    test eax,eax
    jnz .Llr_poll_refuse
    mov qword ptr [r13],0
    mov qword ptr [r13+8],0
    mov qword ptr [r13+16],0
    mov ebx,LR_INVALID
    mov eax,[r12+LR_STATE]
    cmp eax,2
    je .Llr_poll_ready
    cmp eax,3
    je .Llr_poll_ready
    cmp eax,1
    jne .Llr_poll_done
    cmp qword ptr [r12+LR_PENDING],0
    jne .Llr_poll_action
.Llr_poll_call:
    mov rdi,[r12+LR_INPUT+8]
    mov rsi,[r12+LR_INPUT_EXTENT]
    mov rdx,[r12+LR_OUTPUT+8]
    mov rcx,[r12+LR_OUTPUT+24]
    mov r8,[r12+LR_WORK+8]
    mov r9,[r12+LR_WORK+24]
    call qword ptr [r12]
    mov rbx,rax
    mov edx,eax
    cmp rax,rdx
    jne .Llr_poll_invalid
    mov edx,LR_GROW
    cmp rax,rdx
    je .Llr_poll_grow
    mov edx,LR_CALL
    cmp rax,rdx
    jne .Llr_poll_finish
.Llr_poll_action:
    lea rdi,[r12+LR_WORK]
    mov esi,256
    mov edx,112
    call .Llr_window
    test rax,rax
    jz .Llr_poll_invalid
    mov r14,rax
    mov rdx,0x313041524c4f4a50 /* PJOLRA01 */
    cmp [rax],rdx
    jne .Llr_poll_invalid
    cmp qword ptr [rax+24],1
    ja .Llr_poll_invalid
    mov rdx,[rax+64]
    or rdx,[rax+72]
    or rdx,[rax+80]
    or rdx,[rax+88]
    or rdx,[rax+96]
    or rdx,[rax+104]
    jnz .Llr_poll_invalid
    lea rdi,[r12+LR_WORK]
    mov rsi,[r14+32]
    mov rdx,[r14+40]
    call .Llr_window
    test rax,rax
    jz .Llr_poll_invalid
    mov r15,rax
    lea rdi,[r12+LR_WORK]
    mov rsi,[r14+48]
    mov rdx,[r14+56]
    call .Llr_window
    test rax,rax
    jz .Llr_poll_invalid
    mov rbp,rax
    cmp qword ptr [r12+LR_PENDING],0
    jne .Llr_poll_resume_capture
    cmp qword ptr [r14+24],0
    jne .Llr_poll_redeliver
    mov rax,[r12+LR_STEPS]
    inc rax
    cmp [r14+8],rax
    jne .Llr_poll_invalid
    cmp qword ptr [r14+16],7
    ja .Llr_poll_invalid
    lea rdi,[r12+LR_CHILD_INPUT]
    mov rsi,[r14+40]
    call .Llr_resize
    test eax,eax
    jnz .Llr_poll_resource
    mov rdi,[r12+LR_CHILD_INPUT+8]
    mov rsi,r15
    mov rcx,[r14+40]
    cld
    rep movsb
    mov rax,[r14+8]
    mov [r12+LR_SEQUENCE],rax
    mov rax,[r14+16]
    mov [r12+LR_CHILD],rax
    mov rax,[r14+40]
    mov [r12+LR_CHILD_INPUT_EXTENT],rax
    mov qword ptr [r12+LR_CHILD_EXTENT],0
    jmp .Llr_poll_execute
.Llr_poll_resume_capture:
    cmp qword ptr [r14+24],0
    jne .Llr_poll_invalid
    cmp qword ptr [r14+16],4
    jne .Llr_poll_invalid
    call .Llr_poll_same_child
    test eax,eax
    jnz .Llr_poll_invalid
.Llr_poll_execute:
    mov rdi,r12
    mov rsi,[r14+16]
    mov rdx,[r12+LR_CHILD_INPUT+8]
    mov rcx,[r12+LR_CHILD_INPUT_EXTENT]
    lea r8,[r12+LR_CHILD_EXTENT]
    call .Llr_execute
    mov edx,LR_WAIT
    cmp rax,rdx
    je .Llr_poll_physical_wait
    mov [r12+LR_CHILD_CODE],rax
    mov qword ptr [r12+LR_PENDING],0
    inc qword ptr [r12+LR_STEPS]
    mov rdx,[r14+8]
    mov [r12+LR_TRACE],rdx
    mov rdx,[r12+LR_WORK+8]
    mov rdx,[rdx+8]
    mov [r12+LR_TRACE+8],rdx
    mov rdx,[r14+16]
    mov [r12+LR_TRACE+16],rdx
    mov [r12+LR_TRACE+24],rax
    mov rdx,[r12+LR_CHILD_EXTENT]
    mov [r12+LR_TRACE+32],rdx
    mov qword ptr [r12+LR_TRACE+40],0
    jmp .Llr_poll_ack
.Llr_poll_physical_wait:
    cmp qword ptr [r14+16],4
    jne .Llr_poll_invalid
    cmp qword ptr [r12+LR_CHILD_EXTENT],0
    jne .Llr_poll_invalid
    mov qword ptr [r12+LR_PENDING],1
    mov ebx,LR_WAIT
    jmp .Llr_poll_done
.Llr_poll_redeliver:
    call .Llr_poll_same_child
    test eax,eax
    jnz .Llr_poll_invalid
    inc qword ptr [r12+LR_TRACE+40]
.Llr_poll_ack:
    mov rax,[r14+8]
    mov [r14+64],rax
    mov rcx,[r12+LR_CHILD_EXTENT]
    mov [r14+96],rcx
    cmp rcx,[r14+56]
    ja .Llr_poll_delivery_short
    test rcx,rcx
    jz .Llr_poll_delivery_copied
    mov rdi,rbp
    mov rsi,[r12+LR_CHILD_OUTPUT+8]
    cld
    rep movsb
.Llr_poll_delivery_copied:
    mov rax,[r12+LR_CHILD_CODE]
    mov [r14+72],rax
    jmp .Llr_poll_call
.Llr_poll_delivery_short:
    mov eax,LR_DELIVERY
    mov [r14+72],rax
    jmp .Llr_poll_call
.Llr_poll_grow:
    lea rdi,[r12+LR_OUTPUT]
    lea rsi,[r12+LR_WORK]
    call .Llr_grow
    test eax,eax
    jnz .Llr_poll_resource
    jmp .Llr_poll_call
.Llr_poll_invalid:
    mov ebx,LR_INVALID
    jmp .Llr_poll_finish
.Llr_poll_resource:
    mov ebx,LR_RESOURCE
.Llr_poll_finish:
    mov qword ptr [r12+LR_EXTENT],0
    cmp rbx,32
    jne .Llr_poll_finish_error
    cmp qword ptr [r12+LR_OUTPUT+24],32
    jb .Llr_poll_bad_result
    mov rdx,[r12+LR_OUTPUT+8]
    mov rax,0x313030524f4f4a50 /* PJOOR001 */
    cmp [rdx],rax
    jne .Llr_poll_bad_result
    cmp qword ptr [rdx+8],3
    ja .Llr_poll_bad_result
    cmp qword ptr [rdx+16],0
    jne .Llr_poll_bad_result
    mov rax,[rdx+24]
    add rax,32
    jc .Llr_poll_bad_result
    cmp rax,[r12+LR_OUTPUT+24]
    ja .Llr_poll_bad_result
    mov [r12+LR_EXTENT],rax
    jmp .Llr_poll_finish_store
.Llr_poll_finish_error:
    mov eax,LR_ERROR
    cmp rbx,rax
    jae .Llr_poll_finish_store
.Llr_poll_bad_result:
    mov ebx,LR_INVALID
.Llr_poll_finish_store:
    mov [r12+LR_CODE],rbx
    mov dword ptr [r12+LR_STATE],2
.Llr_poll_ready:
    mov rbx,[r12+LR_CODE]
    mov rdx,[r12+LR_EXTENT]
    xor eax,eax
    test rdx,rdx
    jz .Llr_poll_view
    mov rax,[r12+LR_OUTPUT+8]
.Llr_poll_view:
    mov [r13],rax
    mov [r13+8],rdx
    mov [r13+16],rbx
.Llr_poll_done:
    mov byte ptr [r12+LR_BUSY],0
    mov eax,ebx
    jmp .Llr_poll_return
.Llr_poll_refuse:
    mov eax,LR_INVALID
.Llr_poll_return:
    LR_LEAVE 24

/* Preserves parent registers, checks retained child identity and input bytes. */
.Llr_poll_same_child:
    mov rax,[r14+8]
    cmp rax,[r12+LR_SEQUENCE]
    jne .Llr_poll_not_same
    mov rax,[r14+16]
    cmp rax,[r12+LR_CHILD]
    jne .Llr_poll_not_same
    mov rcx,[r14+40]
    cmp rcx,[r12+LR_CHILD_INPUT_EXTENT]
    jne .Llr_poll_not_same
    test rcx,rcx
    jz .Llr_poll_is_same
    mov rdi,[r12+LR_CHILD_INPUT+8]
    mov rsi,r15
    cld
    repe cmpsb
    jne .Llr_poll_not_same
.Llr_poll_is_same:
    xor eax,eax
    ret
.Llr_poll_not_same:
    mov eax,1
    ret

LR_EXPORT runtime_observation_legacy_read_result_native
    LR_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    test rsi,rsi
    jz .Llr_result_refuse
    test rcx,rcx
    jz .Llr_result_refuse
    call .Llr_enter
    test eax,eax
    jnz .Llr_result_refuse
    mov qword ptr [r15],0
    mov ebx,LR_INVALID
    mov eax,[r12+LR_STATE]
    cmp eax,2
    je .Llr_result_complete
    cmp eax,3
    jne .Llr_result_done
.Llr_result_complete:
    mov rcx,[r12+LR_EXTENT]
    cmp r14,rcx
    jb .Llr_result_short
    test rcx,rcx
    jz .Llr_result_copied
    mov rdi,r13
    mov rsi,[r12+LR_OUTPUT+8]
    cld
    rep movsb
.Llr_result_copied:
    mov rax,[r12+LR_EXTENT]
    mov [r15],rax
    mov rbx,[r12+LR_CODE]
    jmp .Llr_result_done
.Llr_result_short:
    mov ebx,LR_SHORT
.Llr_result_done:
    mov byte ptr [r12+LR_BUSY],0
    mov eax,ebx
    jmp .Llr_result_return
.Llr_result_refuse:
    mov eax,LR_INVALID
.Llr_result_return:
    LR_LEAVE 8

LR_EXPORT runtime_observation_legacy_read_trace_native
    LR_ENTER 8
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Llr_trace_refuse
    call .Llr_enter
    test eax,eax
    jnz .Llr_trace_refuse
    lea rsi,[r12+LR_TRACE]
    mov rdi,r13
    mov ecx,6
    cld
    rep movsq
    mov byte ptr [r12+LR_BUSY],0
    xor eax,eax
    jmp .Llr_trace_return
.Llr_trace_refuse:
    mov eax,LR_INVALID
.Llr_trace_return:
    LR_LEAVE 8

LR_EXPORT runtime_observation_legacy_read_drop_native
    push rbx
    mov rbx,rdi
    call .Llr_enter
    test eax,eax
    jnz .Llr_drop_refuse
    mov eax,LR_INVALID
    mov edx,[rbx+LR_STATE]
    cmp edx,1
    je .Llr_drop_active
    cmp edx,2
    jne .Llr_drop_leave
.Llr_drop_active:
    cmp qword ptr [rbx+LR_TRANSPORT],0
    je .Llr_drop_mark
    lea rdi,[rbx+LR_DIRECT]
    call runtime_observation_direct_drop_native
    test rax,rax
    jnz .Llr_drop_failed
    lea rdi,[rbx+LR_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Llr_drop_failed
    mov qword ptr [rbx+LR_TRANSPORT],0
.Llr_drop_mark:
    mov qword ptr [rbx+LR_PENDING],0
    mov dword ptr [rbx+LR_STATE],3
    mov eax,LR_CANCELLED
    mov [rbx+LR_CODE],rax
    mov qword ptr [rbx+LR_EXTENT],0
    xor eax,eax
    jmp .Llr_drop_leave
.Llr_drop_failed:
    mov eax,LR_FAULT
.Llr_drop_leave:
    mov byte ptr [rbx+LR_BUSY],0
    jmp .Llr_drop_return
.Llr_drop_refuse:
    mov eax,LR_INVALID
.Llr_drop_return:
    pop rbx
    ret

LR_EXPORT runtime_observation_legacy_read_reset_native
    LR_ENTER 8
    mov r12,rdi
    call .Llr_enter
    test eax,eax
    jnz .Llr_reset_refuse
    cmp dword ptr [r12+LR_STATE],1
    je .Llr_reset_active
    cmp qword ptr [r12+LR_TRANSPORT],0
    je .Llr_reset_release_maps
    lea rdi,[r12+LR_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Llr_reset_failed
.Llr_reset_release_maps:
    lea rbx,[r12+LR_INPUT]
    mov ebp,6
.Llr_reset_maps:
    mov rdi,rbx
    call .Llr_release
    add rbx,32
    dec ebp
    jnz .Llr_reset_maps
    mov dword ptr [r12+LR_STATE],0
    lea rdi,[r12+LR_CODE]
    xor eax,eax
    mov ecx,9
    cld
    rep stosq
    lea rdi,[r12+LR_VIEW]
    mov ecx,16
    rep stosq
    mov byte ptr [r12+LR_BUSY],0
    xor eax,eax
    jmp .Llr_reset_return
.Llr_reset_failed:
    mov byte ptr [r12+LR_BUSY],0
    mov eax,LR_FAULT
    jmp .Llr_reset_return
.Llr_reset_active:
    mov byte ptr [r12+LR_BUSY],0
.Llr_reset_refuse:
    mov eax,LR_INVALID
.Llr_reset_return:
    LR_LEAVE 8

LR_EXPORT runtime_observation_legacy_read_free_native
    push rbx
    mov rbx,rdi
    call runtime_observation_legacy_read_reset_native
    test eax,eax
    jnz .Llr_free_return
    mov rdi,rbx
    mov esi,LR_REQUEST_BYTES
    mov eax,11
    syscall
    xor eax,eax
.Llr_free_return:
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
