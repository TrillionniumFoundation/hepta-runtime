/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Mechanical Linux x86-64 continuation for the HIA execution dispatch.
 * HIA alone selects one of eight original route owners. Immutable private
 * callback bindings retain the same child through waiting and delivery.
 * No libc, TLS, public capability pointers or writable static storage. */
.intel_syntax noprefix
.section .text
.equ OX_INVALID,0xffffffff
.equ OX_SHORT,0xfffffffe
.equ OX_RESOURCE,0xfffffffc
.equ OX_CALL,0xfffffff0
.equ OX_GROW,0xffffffd0
.equ OX_DELIVERY,0xffffffcd
.equ OX_WAIT,0xffffffdf
.equ OX_CANCELLED,0xfffffff7
.equ OX_ERROR,0xffff0000
.equ OX_FAULT,0xfffffff9
.equ OX_BINDINGS,1024
.equ OX_BUSY,120
.equ OX_STATE,124
.equ OX_CODE,128
.equ OX_EXTENT,136
.equ OX_STEPS,144
.equ OX_SEQUENCE,152
.equ OX_CHILD,160
.equ OX_CHILD_CODE,168
.equ OX_CHILD_EXTENT,176
.equ OX_INPUT_EXTENT,184
.equ OX_CHILD_INPUT_EXTENT,192
.equ OX_INPUT,200
.equ OX_WORK,232
.equ OX_OUTPUT,264
.equ OX_CHILD_INPUT,296
.equ OX_CHILD_OUTPUT,328
.equ OX_MATERIAL_INPUT,360
.equ OX_VIEW,392
.equ OX_TRACE,424
.equ OX_PENDING,472
.equ OX_CHILD_ACTIVE,480
.equ OX_PREFLIGHT_STARTS,488
.equ OX_EXECUTION_STARTS,496
.equ OX_FINISH_STARTS,504
.equ OX_PREPARE_STEPS,512
.equ OX_DIRECT,4096
.equ OX_REQUEST_BYTES,8192
.macro OX_ENTER bytes
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,\bytes
.endm
.macro OX_LEAVE bytes
    add rsp,\bytes
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro OX_EXPORT name
    .global \name
    .hidden \name
    .type \name,@function
\name:
.endm

/* Maps retain {start,bytes,mapped,capacity}. A resize copies the previous
 * admitted capacity before retiring it. Each RW range has two PROT_NONE guards;
 * the platform contract fixes the actual AMD64/Linux page size at 4096 bytes. */
.Lox_release:
    push rbx
    mov rbx,rdi
    mov rdi,[rbx]
    test rdi,rdi
    jz .Lox_release_zero
    mov rsi,[rbx+16]
    mov eax,11
    syscall
.Lox_release_zero:
    mov qword ptr [rbx],0
    mov qword ptr [rbx+8],0
    mov qword ptr [rbx+16],0
    mov qword ptr [rbx+24],0
    pop rbx
    ret

.Lox_resize:
    OX_ENTER 8
    mov r12,rdi
    mov r13,rsi
    cmp rsi,[rdi+24]
    jbe .Lox_resize_success
    mov rax,-12289
    cmp rsi,rax
    ja .Lox_resize_failure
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
    jae .Lox_resize_failure
    mov rbx,rax
    lea rdi,[rax+4096]
    mov rsi,r14
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz .Lox_resize_unmap
    mov rsi,[r12+8]
    test rsi,rsi
    jz .Lox_resize_retire
    lea rdi,[rbx+4096]
    mov rcx,[r12+24]
    cld
    rep movsb
.Lox_resize_retire:
    mov rdi,r12
    call .Lox_release
    mov [r12],rbx
    lea rax,[rbx+4096]
    mov [r12+8],rax
    mov [r12+16],r15
    mov [r12+24],r13
.Lox_resize_success:
    xor eax,eax
    jmp .Lox_resize_return
.Lox_resize_unmap:
    mov rdi,rbx
    mov rsi,r15
    mov eax,11
    syscall
.Lox_resize_failure:
    mov eax,-1
.Lox_resize_return:
    OX_LEAVE 8

/* rdi=map,rsi=offset,rdx=count. */
.Lox_window:
    mov rax,[rdi+24]
    cmp rsi,rax
    ja .Lox_window_bad
    sub rax,rsi
    cmp rdx,rax
    ja .Lox_window_bad
    mov rax,[rdi+8]
    add rax,rsi
    ret
.Lox_window_bad:
    xor eax,eax
    ret

/* rdi=output map,rsi=work map. */
.Lox_grow:
    cmp qword ptr [rdi+24],32
    jb .Lox_grow_bad
    mov rdx,[rdi+8]
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rdx],rax
    jne .Lox_grow_bad
    cmp qword ptr [rdx+24],0
    jne .Lox_grow_bad
    mov rax,[rdx+8]
    cmp rax,1
    je .Lox_grow_work
    cmp rax,2
    jne .Lox_grow_bad
    jmp .Lox_grow_size
.Lox_grow_work:
    mov rdi,rsi
.Lox_grow_size:
    mov rsi,[rdx+16]
    cmp rsi,[rdi+24]
    jbe .Lox_grow_bad
    jmp .Lox_resize
.Lox_grow_bad:
    mov eax,-1
    ret

/* The selected child is exclusively borrowed. Its immutable five-word
 * binding is copied at construction, never accepted from a public frame. */
.Lox_child_reset:
    push rbx
    mov rbx,rdi
    mov rax,[rbx+OX_CHILD_ACTIVE]
    test rax,rax
    jz .Lox_child_reset_done
    cmp rax,8
    ja .Lox_child_reset_invalid
    dec rax
    imul rax,rax,40
    lea rax,[rbx+rax+OX_BINDINGS]
    mov rdi,[rax]
    call qword ptr [rax+32]
    test eax,eax
    jnz .Lox_child_reset_done
    mov qword ptr [rbx+OX_CHILD_ACTIVE],0
    jmp .Lox_child_reset_done
.Lox_child_reset_invalid:
    mov eax,OX_INVALID
.Lox_child_reset_done:
    pop rbx
    ret

.Lox_child_drop:
    push rbx
    mov rbx,rdi
    mov rax,[rbx+OX_CHILD_ACTIVE]
    test rax,rax
    jz .Lox_child_drop_done
    cmp rax,8
    ja .Lox_child_drop_invalid
    dec rax
    imul rax,rax,40
    lea rax,[rbx+rax+OX_BINDINGS]
    mov rdi,[rax]
    call qword ptr [rax+24]
    test eax,eax
    jnz .Lox_child_drop_done
    mov rdi,rbx
    call .Lox_child_reset
    jmp .Lox_child_drop_done
.Lox_child_drop_invalid:
    mov eax,OX_INVALID
.Lox_child_drop_done:
    pop rbx
    ret

/* p, child, retained input, bytes, extent*. The private callbacks declare
 * uint32_t returns; view.code is a full u64 and must equal that result. */
.Lox_execute:
    OX_ENTER 40
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    mov qword ptr [rbp],0
    cmp r13,7
    ja .Lox_execute_invalid
    imul rbx,r13,40
    lea rbx,[r12+rbx+OX_BINDINGS]
    cmp qword ptr [rbx],0
    je .Lox_execute_invalid
    mov rax,[r12+OX_CHILD_ACTIVE]
    test rax,rax
    jz .Lox_execute_start
    lea rdx,[r13+1]
    cmp rax,rdx
    jne .Lox_execute_invalid
    jmp .Lox_execute_poll
.Lox_execute_start:
    lea rax,[r13+1]
    mov [r12+OX_CHILD_ACTIVE],rax
    inc qword ptr [r12+OX_EXECUTION_STARTS]
    mov rdi,[rbx]
    mov rsi,r14
    mov rdx,r15
    call qword ptr [rbx+8]
    test eax,eax
    jnz .Lox_execute_start_failed
.Lox_execute_poll:
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov rdi,[rbx]
    mov rsi,rsp
    call qword ptr [rbx+16]
    mov eax,eax
    mov [rsp+24],rax
    cmp eax,OX_WAIT
    jne .Lox_child_completed
    mov rax,[rsp]
    or rax,[rsp+8]
    or rax,[rsp+16]
    jnz .Lox_execute_invalid
    mov eax,OX_WAIT
    jmp .Lox_execute_return
.Lox_child_completed:
    cmp [rsp+16],rax
    jne .Lox_execute_invalid
    cmp eax,OX_ERROR
    jae .Lox_child_error
    cmp eax,32
    jne .Lox_execute_invalid
    mov rsi,[rsp+8]
    cmp rsi,32
    jb .Lox_execute_invalid
    mov rax,[rsp]
    test rax,rax
    jz .Lox_execute_invalid
    add rax,rsi
    jc .Lox_execute_invalid
    lea rdi,[r12+OX_CHILD_OUTPUT]
    call .Lox_resize
    test eax,eax
    jnz .Lox_child_copy_resource
    mov rdi,[r12+OX_CHILD_OUTPUT+8]
    mov rsi,[rsp]
    mov rcx,[rsp+8]
    cld
    rep movsb
    mov rax,[rsp+8]
    mov [rbp],rax
    jmp .Lox_child_retire
.Lox_child_error:
    cmp qword ptr [rsp],0
    jne .Lox_execute_invalid
    cmp qword ptr [rsp+8],0
    jne .Lox_execute_invalid
    jmp .Lox_child_retire
.Lox_child_copy_resource:
    mov eax,OX_RESOURCE
    mov [rsp+24],rax
    jmp .Lox_child_retire
.Lox_execute_start_failed:
    mov eax,eax
    mov [rsp+24],rax
    cmp eax,OX_ERROR
    jae .Lox_child_retire
    mov eax,OX_INVALID
    mov [rsp+24],rax
.Lox_child_retire:
    mov rdi,r12
    call .Lox_child_reset
    test eax,eax
    jnz .Lox_execute_fault
    mov rax,[rsp+24]
    jmp .Lox_execute_return
.Lox_execute_fault:
    mov qword ptr [rbp],0
    mov eax,OX_FAULT
    jmp .Lox_execute_return
.Lox_execute_invalid:
    mov qword ptr [rbp],0
    mov eax,OX_INVALID
.Lox_execute_return:
    OX_LEAVE 40

.Lox_enter:
    test rdi,rdi
    jz .Lox_enter_bad
    mov al,1
    xchg byte ptr [rdi+OX_BUSY],al
    test al,al
    setne al
    movzx eax,al
    ret
.Lox_enter_bad:
    mov eax,1
    ret

OX_EXPORT runtime_observation_execution_new_native
    OX_ENTER 8
    mov r12,rdi
    mov r13,rsi
    test rdi,rdi
    jz .Lox_new_bad
    test rsi,rsi
    jz .Lox_new_bad
    mov rax,rsi
    mov ecx,8
.Lox_new_bindings:
    mov rdx,[rax]
    or rdx,[rax+8]
    or rdx,[rax+16]
    or rdx,[rax+24]
    or rdx,[rax+32]
    jz .Lox_new_binding_next
    cmp qword ptr [rax],0
    je .Lox_new_bad
    cmp qword ptr [rax+8],0
    je .Lox_new_bad
    cmp qword ptr [rax+16],0
    je .Lox_new_bad
    cmp qword ptr [rax+24],0
    je .Lox_new_bad
    cmp qword ptr [rax+32],0
    je .Lox_new_bad
.Lox_new_binding_next:
    add rax,40
    dec ecx
    jnz .Lox_new_bindings
    xor edi,edi
    mov esi,OX_REQUEST_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lox_new_bad
    mov rbx,rax
    mov [rbx],r12
    lea rdi,[rbx+OX_BINDINGS]
    mov rsi,r13
    mov ecx,40
    cld
    rep movsq
    mov rax,rbx
    jmp .Lox_new_return
.Lox_new_bad:
    xor eax,eax
.Lox_new_return:
    OX_LEAVE 8

OX_EXPORT runtime_observation_execution_start_native
    OX_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    call .Lox_enter
    test eax,eax
    jnz .Lox_start_refuse
    mov ebx,OX_INVALID
    cmp dword ptr [r12+OX_STATE],0
    jne .Lox_start_done
    test r13,r13
    jz .Lox_start_done
    test r14,r14
    jz .Lox_start_done
    mov ebx,OX_RESOURCE
    lea rdi,[r12+OX_INPUT]
    mov rsi,r14
    call .Lox_resize
    test eax,eax
    jnz .Lox_start_done
    lea rdi,[r12+OX_WORK]
    mov esi,1024
    call .Lox_resize
    test eax,eax
    jnz .Lox_start_done
    lea rdi,[r12+OX_OUTPUT]
    mov esi,64
    call .Lox_resize
    test eax,eax
    jnz .Lox_start_done
    mov rdi,[r12+OX_INPUT+8]
    mov rsi,r13
    mov rcx,r14
    cld
    rep movsb
    mov [r12+OX_INPUT_EXTENT],r14
    mov dword ptr [r12+OX_STATE],1
    mov eax,OX_WAIT
    mov [r12+OX_CODE],rax
    xor ebx,ebx
.Lox_start_done:
    mov byte ptr [r12+OX_BUSY],0
    mov eax,ebx
    jmp .Lox_start_return
.Lox_start_refuse:
    mov eax,OX_INVALID
.Lox_start_return:
    OX_LEAVE 8

/* WAIT belongs to the same selected execution child. A completed child
 * is copied before reset; delivery retries never re-enter its start. */
OX_EXPORT runtime_observation_execution_poll_native
    OX_ENTER 24
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Lox_poll_refuse
    call .Lox_enter
    test eax,eax
    jnz .Lox_poll_refuse
    mov qword ptr [r13],0
    mov qword ptr [r13+8],0
    mov qword ptr [r13+16],0
    mov ebx,OX_INVALID
    mov eax,[r12+OX_STATE]
    cmp eax,2
    je .Lox_poll_ready
    cmp eax,3
    je .Lox_poll_ready
    cmp eax,1
    jne .Lox_poll_done
    cmp qword ptr [r12+OX_PENDING],0
    jne .Lox_poll_action
.Lox_poll_call:
    mov rdi,[r12+OX_INPUT+8]
    mov rsi,[r12+OX_INPUT_EXTENT]
    mov rdx,[r12+OX_OUTPUT+8]
    mov rcx,[r12+OX_OUTPUT+24]
    mov r8,[r12+OX_WORK+8]
    mov r9,[r12+OX_WORK+24]
    call qword ptr [r12]
    mov rbx,rax
    mov edx,eax
    cmp rax,rdx
    jne .Lox_poll_invalid
    mov edx,OX_GROW
    cmp rax,rdx
    je .Lox_poll_grow
    mov edx,OX_CALL
    cmp rax,rdx
    jne .Lox_poll_finish
.Lox_poll_action:
    lea rdi,[r12+OX_WORK]
    mov esi,256
    mov edx,112
    call .Lox_window
    test rax,rax
    jz .Lox_poll_invalid
    mov r14,rax
    mov rdx,0x3130414f584f4a50 /* PJOXOA01 */
    cmp [rax],rdx
    jne .Lox_poll_invalid
    cmp qword ptr [rax+24],1
    ja .Lox_poll_invalid
    mov rdx,[rax+64]
    or rdx,[rax+72]
    or rdx,[rax+80]
    or rdx,[rax+88]
    or rdx,[rax+96]
    or rdx,[rax+104]
    jnz .Lox_poll_invalid
    lea rdi,[r12+OX_WORK]
    mov rsi,[r14+32]
    mov rdx,[r14+40]
    call .Lox_window
    test rax,rax
    jz .Lox_poll_invalid
    mov r15,rax
    lea rdi,[r12+OX_WORK]
    mov rsi,[r14+48]
    mov rdx,[r14+56]
    call .Lox_window
    test rax,rax
    jz .Lox_poll_invalid
    mov rbp,rax
    cmp qword ptr [r12+OX_PENDING],0
    jne .Lox_poll_resume_child
    cmp qword ptr [r14+24],0
    jne .Lox_poll_redeliver
    mov rax,[r12+OX_STEPS]
    inc rax
    cmp [r14+8],rax
    jne .Lox_poll_invalid
    cmp qword ptr [r14+16],7
    ja .Lox_poll_invalid
    lea rdi,[r12+OX_CHILD_INPUT]
    mov rsi,[r14+40]
    call .Lox_resize
    test eax,eax
    jnz .Lox_poll_resource
    mov rdi,[r12+OX_CHILD_INPUT+8]
    mov rsi,r15
    mov rcx,[r14+40]
    cld
    rep movsb
    mov rax,[r14+8]
    mov [r12+OX_SEQUENCE],rax
    mov rax,[r14+16]
    mov [r12+OX_CHILD],rax
    mov rax,[r14+40]
    mov [r12+OX_CHILD_INPUT_EXTENT],rax
    mov qword ptr [r12+OX_CHILD_EXTENT],0
    jmp .Lox_poll_execute
.Lox_poll_resume_child:
    cmp qword ptr [r14+24],0
    jne .Lox_poll_invalid
    /* All eight selected children may own a real pending future. */
    cmp qword ptr [r14+16],7
    ja .Lox_poll_invalid
    call .Lox_poll_same_child
    test eax,eax
    jnz .Lox_poll_invalid
.Lox_poll_execute:
    mov rdi,r12
    mov rsi,[r14+16]
    mov rdx,[r12+OX_CHILD_INPUT+8]
    mov rcx,[r12+OX_CHILD_INPUT_EXTENT]
    lea r8,[r12+OX_CHILD_EXTENT]
    call .Lox_execute
    mov edx,OX_WAIT
    cmp rax,rdx
    je .Lox_poll_physical_wait
    mov [r12+OX_CHILD_CODE],rax
    mov qword ptr [r12+OX_PENDING],0
    inc qword ptr [r12+OX_STEPS]
    mov rdx,[r14+8]
    mov [r12+OX_TRACE],rdx
    mov rdx,[r12+OX_WORK+8]
    mov rdx,[rdx+8]
    mov [r12+OX_TRACE+8],rdx
    mov rdx,[r14+16]
    mov [r12+OX_TRACE+16],rdx
    mov [r12+OX_TRACE+24],rax
    mov rdx,[r12+OX_CHILD_EXTENT]
    mov [r12+OX_TRACE+32],rdx
    mov qword ptr [r12+OX_TRACE+40],0
    jmp .Lox_poll_ack
.Lox_poll_physical_wait:
    /* All eight selected children may own a real pending future. */
    cmp qword ptr [r14+16],7
    ja .Lox_poll_invalid
    cmp qword ptr [r12+OX_CHILD_EXTENT],0
    jne .Lox_poll_invalid
    mov qword ptr [r12+OX_PENDING],1
    mov ebx,OX_WAIT
    jmp .Lox_poll_done
.Lox_poll_redeliver:
    call .Lox_poll_same_child
    test eax,eax
    jnz .Lox_poll_invalid
    inc qword ptr [r12+OX_TRACE+40]
.Lox_poll_ack:
    mov rax,[r14+8]
    mov [r14+64],rax
    mov rcx,[r12+OX_CHILD_EXTENT]
    mov [r14+96],rcx
    cmp rcx,[r14+56]
    ja .Lox_poll_delivery_short
    test rcx,rcx
    jz .Lox_poll_delivery_copied
    mov rdi,rbp
    mov rsi,[r12+OX_CHILD_OUTPUT+8]
    cld
    rep movsb
.Lox_poll_delivery_copied:
    mov rax,[r12+OX_CHILD_CODE]
    mov [r14+72],rax
    jmp .Lox_poll_call
.Lox_poll_delivery_short:
    mov eax,OX_DELIVERY
    mov [r14+72],rax
    jmp .Lox_poll_call
.Lox_poll_grow:
    lea rdi,[r12+OX_OUTPUT]
    lea rsi,[r12+OX_WORK]
    call .Lox_grow
    test eax,eax
    jnz .Lox_poll_resource
    jmp .Lox_poll_call
.Lox_poll_invalid:
    mov ebx,OX_INVALID
    jmp .Lox_poll_finish
.Lox_poll_resource:
    mov ebx,OX_RESOURCE
.Lox_poll_finish:
    mov qword ptr [r12+OX_EXTENT],0
    cmp rbx,32
    jne .Lox_poll_finish_error
    cmp qword ptr [r12+OX_OUTPUT+24],32
    jb .Lox_poll_bad_result
    mov rdx,[r12+OX_OUTPUT+8]
    mov rax,0x313030524f4f4a50 /* PJOOR001 */
    cmp [rdx],rax
    jne .Lox_poll_bad_result
    cmp qword ptr [rdx+8],3
    ja .Lox_poll_bad_result
    cmp qword ptr [rdx+16],0
    jne .Lox_poll_bad_result
    mov rax,[rdx+24]
    add rax,32
    jc .Lox_poll_bad_result
    cmp rax,[r12+OX_OUTPUT+24]
    ja .Lox_poll_bad_result
    mov [r12+OX_EXTENT],rax
    jmp .Lox_poll_finish_store
.Lox_poll_finish_error:
    mov eax,OX_ERROR
    cmp rbx,rax
    jae .Lox_poll_finish_store
.Lox_poll_bad_result:
    mov ebx,OX_INVALID
.Lox_poll_finish_store:
    mov [r12+OX_CODE],rbx
    mov dword ptr [r12+OX_STATE],2
.Lox_poll_ready:
    mov rbx,[r12+OX_CODE]
    mov rdx,[r12+OX_EXTENT]
    xor eax,eax
    test rdx,rdx
    jz .Lox_poll_view
    mov rax,[r12+OX_OUTPUT+8]
.Lox_poll_view:
    mov [r13],rax
    mov [r13+8],rdx
    mov [r13+16],rbx
.Lox_poll_done:
    mov byte ptr [r12+OX_BUSY],0
    mov eax,ebx
    jmp .Lox_poll_return
.Lox_poll_refuse:
    mov eax,OX_INVALID
.Lox_poll_return:
    OX_LEAVE 24

/* Preserves parent registers, checks retained child identity and input bytes. */
.Lox_poll_same_child:
    mov rax,[r14+8]
    cmp rax,[r12+OX_SEQUENCE]
    jne .Lox_poll_not_same
    mov rax,[r14+16]
    cmp rax,[r12+OX_CHILD]
    jne .Lox_poll_not_same
    mov rcx,[r14+40]
    cmp rcx,[r12+OX_CHILD_INPUT_EXTENT]
    jne .Lox_poll_not_same
    test rcx,rcx
    jz .Lox_poll_is_same
    mov rdi,[r12+OX_CHILD_INPUT+8]
    mov rsi,r15
    cld
    repe cmpsb
    jne .Lox_poll_not_same
.Lox_poll_is_same:
    xor eax,eax
    ret
.Lox_poll_not_same:
    mov eax,1
    ret

OX_EXPORT runtime_observation_execution_result_native
    OX_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    test rsi,rsi
    jz .Lox_result_refuse
    test rcx,rcx
    jz .Lox_result_refuse
    call .Lox_enter
    test eax,eax
    jnz .Lox_result_refuse
    mov qword ptr [r15],0
    mov ebx,OX_INVALID
    mov eax,[r12+OX_STATE]
    cmp eax,2
    je .Lox_result_complete
    cmp eax,3
    jne .Lox_result_done
.Lox_result_complete:
    mov rcx,[r12+OX_EXTENT]
    cmp r14,rcx
    jb .Lox_result_short
    test rcx,rcx
    jz .Lox_result_copied
    mov rdi,r13
    mov rsi,[r12+OX_OUTPUT+8]
    cld
    rep movsb
.Lox_result_copied:
    mov rax,[r12+OX_EXTENT]
    mov [r15],rax
    mov rbx,[r12+OX_CODE]
    jmp .Lox_result_done
.Lox_result_short:
    mov ebx,OX_SHORT
.Lox_result_done:
    mov byte ptr [r12+OX_BUSY],0
    mov eax,ebx
    jmp .Lox_result_return
.Lox_result_refuse:
    mov eax,OX_INVALID
.Lox_result_return:
    OX_LEAVE 8

OX_EXPORT runtime_observation_execution_trace_native
    OX_ENTER 8
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Lox_trace_refuse
    call .Lox_enter
    test eax,eax
    jnz .Lox_trace_refuse
    lea rsi,[r12+OX_TRACE]
    mov rdi,r13
    mov ecx,6
    cld
    rep movsq
    mov byte ptr [r12+OX_BUSY],0
    xor eax,eax
    jmp .Lox_trace_return
.Lox_trace_refuse:
    mov eax,OX_INVALID
.Lox_trace_return:
    OX_LEAVE 8

OX_EXPORT runtime_observation_execution_drop_native
    push rbx
    mov rbx,rdi
    call .Lox_enter
    test eax,eax
    jnz .Lox_drop_refuse
    mov eax,OX_INVALID
    mov edx,[rbx+OX_STATE]
    cmp edx,1
    je .Lox_drop_active
    cmp edx,2
    jne .Lox_drop_leave
.Lox_drop_active:
    mov rdi,rbx
    call .Lox_child_drop
    test eax,eax
    jnz .Lox_drop_failed
.Lox_drop_mark:
    mov qword ptr [rbx+OX_PENDING],0
    mov dword ptr [rbx+OX_STATE],3
    mov eax,OX_CANCELLED
    mov [rbx+OX_CODE],rax
    mov qword ptr [rbx+OX_EXTENT],0
    xor eax,eax
    jmp .Lox_drop_leave
.Lox_drop_failed:
    mov eax,OX_FAULT
.Lox_drop_leave:
    mov byte ptr [rbx+OX_BUSY],0
    jmp .Lox_drop_return
.Lox_drop_refuse:
    mov eax,OX_INVALID
.Lox_drop_return:
    pop rbx
    ret

OX_EXPORT runtime_observation_execution_reset_native
    OX_ENTER 8
    mov r12,rdi
    call .Lox_enter
    test eax,eax
    jnz .Lox_reset_refuse
    cmp dword ptr [r12+OX_STATE],1
    je .Lox_reset_active
    mov rdi,r12
    call .Lox_child_reset
    test eax,eax
    jnz .Lox_reset_failed
.Lox_reset_release_maps:
    lea rbx,[r12+OX_INPUT]
    mov ebp,6
.Lox_reset_maps:
    mov rdi,rbx
    call .Lox_release
    add rbx,32
    dec ebp
    jnz .Lox_reset_maps
    mov dword ptr [r12+OX_STATE],0
    lea rdi,[r12+OX_CODE]
    xor eax,eax
    mov ecx,9
    cld
    rep stosq
    lea rdi,[r12+OX_VIEW]
    mov ecx,16
    rep stosq
    mov byte ptr [r12+OX_BUSY],0
    xor eax,eax
    jmp .Lox_reset_return
.Lox_reset_failed:
    mov byte ptr [r12+OX_BUSY],0
    mov eax,OX_FAULT
    jmp .Lox_reset_return
.Lox_reset_active:
    mov byte ptr [r12+OX_BUSY],0
.Lox_reset_refuse:
    mov eax,OX_INVALID
.Lox_reset_return:
    OX_LEAVE 8

OX_EXPORT runtime_observation_execution_free_native
    push rbx
    mov rbx,rdi
    call runtime_observation_execution_reset_native
    test eax,eax
    jnz .Lox_free_return
    mov rdi,rbx
    mov esi,OX_REQUEST_BYTES
    mov eax,11
    syscall
    xor eax,eax
.Lox_free_return:
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
