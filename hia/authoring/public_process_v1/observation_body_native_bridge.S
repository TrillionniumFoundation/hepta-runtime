/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Mechanical Linux x86-64 continuation for the public observation HIA body.
 * One real installed pool-intent cell and exclusively borrowed child owners
 * supply effects. HIA owns all route, error, audit and result decisions.
 * No libc, TLS, public pointers or writable static storage is linked. */
.intel_syntax noprefix
.section .text
.equ OB_INVALID,0xffffffff
.equ OB_SHORT,0xfffffffe
.equ OB_RESOURCE,0xfffffffc
.equ OB_CALL,0xfffffff0
.equ OB_GROW,0xffffffd0
.equ OB_DELIVERY,0xffffffcd
.equ OB_WAIT,0xffffffdf
.equ OB_CANCELLED,0xfffffff7
.equ OB_ERROR,0xffff0000
.equ OB_FAULT,0xfffffff9
.equ OB_POOL_INTENT,8
.equ OB_PREFLIGHT,16
.equ OB_EXECUTION,24
.equ OB_EXEC_START,32
.equ OB_EXEC_POLL,40
.equ OB_EXEC_DROP,48
.equ OB_EXEC_RESET,56
.equ OB_FINISH,64
.equ OB_BUSY,120
.equ OB_STATE,124
.equ OB_CODE,128
.equ OB_EXTENT,136
.equ OB_STEPS,144
.equ OB_SEQUENCE,152
.equ OB_CHILD,160
.equ OB_CHILD_CODE,168
.equ OB_CHILD_EXTENT,176
.equ OB_INPUT_EXTENT,184
.equ OB_CHILD_INPUT_EXTENT,192
.equ OB_INPUT,200
.equ OB_WORK,232
.equ OB_OUTPUT,264
.equ OB_CHILD_INPUT,296
.equ OB_CHILD_OUTPUT,328
.equ OB_MATERIAL_INPUT,360
.equ OB_VIEW,392
.equ OB_TRACE,424
.equ OB_PENDING,472
.equ OB_CHILD_ACTIVE,480
.equ OB_PREFLIGHT_STARTS,488
.equ OB_EXECUTION_STARTS,496
.equ OB_FINISH_STARTS,504
.equ OB_PREPARE_STEPS,512
.equ OB_DIRECT,4096
.equ OB_REQUEST_BYTES,8192
.macro OB_ENTER bytes
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,\bytes
.endm
.macro OB_LEAVE bytes
    add rsp,\bytes
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro OB_EXPORT name
    .global \name
    .hidden \name
    .type \name,@function
\name:
.endm

/* Maps retain {start,bytes,mapped,capacity}. A resize copies the previous
 * admitted capacity before retiring it. Each RW range has two PROT_NONE guards;
 * the platform contract fixes the actual AMD64/Linux page size at 4096 bytes. */
.Lob_release:
    push rbx
    mov rbx,rdi
    mov rdi,[rbx]
    test rdi,rdi
    jz .Lob_release_zero
    mov rsi,[rbx+16]
    mov eax,11
    syscall
.Lob_release_zero:
    mov qword ptr [rbx],0
    mov qword ptr [rbx+8],0
    mov qword ptr [rbx+16],0
    mov qword ptr [rbx+24],0
    pop rbx
    ret

.Lob_resize:
    OB_ENTER 8
    mov r12,rdi
    mov r13,rsi
    cmp rsi,[rdi+24]
    jbe .Lob_resize_success
    mov rax,-12289
    cmp rsi,rax
    ja .Lob_resize_failure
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
    jae .Lob_resize_failure
    mov rbx,rax
    lea rdi,[rax+4096]
    mov rsi,r14
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz .Lob_resize_unmap
    mov rsi,[r12+8]
    test rsi,rsi
    jz .Lob_resize_retire
    lea rdi,[rbx+4096]
    mov rcx,[r12+24]
    cld
    rep movsb
.Lob_resize_retire:
    mov rdi,r12
    call .Lob_release
    mov [r12],rbx
    lea rax,[rbx+4096]
    mov [r12+8],rax
    mov [r12+16],r15
    mov [r12+24],r13
.Lob_resize_success:
    xor eax,eax
    jmp .Lob_resize_return
.Lob_resize_unmap:
    mov rdi,rbx
    mov rsi,r15
    mov eax,11
    syscall
.Lob_resize_failure:
    mov eax,-1
.Lob_resize_return:
    OB_LEAVE 8

/* rdi=map,rsi=offset,rdx=count. */
.Lob_window:
    mov rax,[rdi+24]
    cmp rsi,rax
    ja .Lob_window_bad
    sub rax,rsi
    cmp rdx,rax
    ja .Lob_window_bad
    mov rax,[rdi+8]
    add rax,rsi
    ret
.Lob_window_bad:
    xor eax,eax
    ret

/* rdi=output map,rsi=work map. */
.Lob_grow:
    cmp qword ptr [rdi+24],32
    jb .Lob_grow_bad
    mov rdx,[rdi+8]
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rdx],rax
    jne .Lob_grow_bad
    cmp qword ptr [rdx+24],0
    jne .Lob_grow_bad
    mov rax,[rdx+8]
    cmp rax,1
    je .Lob_grow_work
    cmp rax,2
    jne .Lob_grow_bad
    jmp .Lob_grow_size
.Lob_grow_work:
    mov rdi,rsi
.Lob_grow_size:
    mov rsi,[rdx+16]
    cmp rsi,[rdi+24]
    jbe .Lob_grow_bad
    jmp .Lob_resize
.Lob_grow_bad:
    mov eax,-1
    ret

/* Private child requests are exclusively borrowed by this body.  A completed
 * child is copied before reset.  The same child is polled after WAIT; neither
 * parent HIA nor a child's start executes again until completion delivery. */
.Lob_child_reset:
    push rbx
    mov rbx,rdi
    mov rax,[rbx+OB_CHILD_ACTIVE]
    test rax,rax
    jz .Lob_child_reset_done
    cmp rax,2
    je .Lob_child_reset_preflight
    cmp rax,3
    je .Lob_child_reset_execution
    cmp rax,4
    jne .Lob_child_reset_invalid
    mov rdi,[rbx+OB_FINISH]
    call runtime_observation_finish_reset_native
    jmp .Lob_child_reset_checked
.Lob_child_reset_preflight:
    mov rdi,[rbx+OB_PREFLIGHT]
    call runtime_observation_preflight_reset_native
    jmp .Lob_child_reset_checked
.Lob_child_reset_execution:
    mov rdi,[rbx+OB_EXECUTION]
    call qword ptr [rbx+OB_EXEC_RESET]
.Lob_child_reset_checked:
    test eax,eax
    jnz .Lob_child_reset_done
    mov qword ptr [rbx+OB_CHILD_ACTIVE],0
    jmp .Lob_child_reset_done
.Lob_child_reset_invalid:
    mov eax,OB_INVALID
.Lob_child_reset_done:
    pop rbx
    ret

.Lob_child_drop:
    push rbx
    mov rbx,rdi
    mov rax,[rbx+OB_CHILD_ACTIVE]
    test rax,rax
    jz .Lob_child_drop_done
    cmp rax,2
    je .Lob_child_drop_preflight
    cmp rax,3
    je .Lob_child_drop_execution
    cmp rax,4
    jne .Lob_child_drop_invalid
    mov rdi,[rbx+OB_FINISH]
    call runtime_observation_finish_drop_native
    jmp .Lob_child_drop_checked
.Lob_child_drop_preflight:
    mov rdi,[rbx+OB_PREFLIGHT]
    call runtime_observation_preflight_drop_native
    jmp .Lob_child_drop_checked
.Lob_child_drop_execution:
    mov rdi,[rbx+OB_EXECUTION]
    call qword ptr [rbx+OB_EXEC_DROP]
.Lob_child_drop_checked:
    test eax,eax
    jnz .Lob_child_drop_done
    mov rdi,rbx
    call .Lob_child_reset
    jmp .Lob_child_drop_done
.Lob_child_drop_invalid:
    mov eax,OB_INVALID
.Lob_child_drop_done:
    pop rbx
    ret

/* body, child, input, bytes, extent*. Every callback has its declared u32
 * ABI. Full-width HIA returns are checked in the parent loop, never truncated.
 * Stack +0 is a 24-byte borrowed child view, +24 holds its return code. */
.Lob_execute:
    OB_ENTER 72
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    mov qword ptr [rbp],0
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov qword ptr [rsp+24],0
    test r13,r13
    jz .Lob_execute_capabilities
    cmp r13,3
    ja .Lob_execute_invalid
    mov rax,[r12+OB_CHILD_ACTIVE]
    test rax,rax
    jz .Lob_execute_start
    lea rdx,[r13+1]
    cmp rax,rdx
    jne .Lob_execute_invalid
    jmp .Lob_execute_poll
.Lob_execute_start:
    cmp r13,1
    je .Lob_start_preflight
    cmp r13,2
    je .Lob_start_execution
    /* Decode only the fixed invocation envelope required by the existing
     * finish ABI; all semantic fields remain the original HIA's decisions. */
    cmp r15,64
    jb .Lob_execute_invalid
    mov rax,0x31305153464f4a50 /* PJOFSQ01 */
    cmp [r14],rax
    jne .Lob_execute_invalid
    mov rax,[r14+8]
    cmp rax,1
    jb .Lob_execute_invalid
    cmp rax,2
    ja .Lob_execute_invalid
    mov rax,[r14+32]
    or rax,[r14+40]
    or rax,[r14+48]
    or rax,[r14+56]
    jnz .Lob_execute_invalid
    mov rax,[r14+16]
    add rax,[r14+24]
    jc .Lob_execute_invalid
    add rax,64
    jc .Lob_execute_invalid
    cmp rax,r15
    jne .Lob_execute_invalid
    mov qword ptr [r12+OB_CHILD_ACTIVE],4
    inc qword ptr [r12+OB_FINISH_STARTS]
    mov rdi,[r12+OB_FINISH]
    mov rsi,[r14+8]
    lea rdx,[r14+64]
    mov rcx,[r14+16]
    lea r8,[rdx+rcx]
    mov r9,[r14+24]
    call runtime_observation_finish_start_native
    jmp .Lob_started
.Lob_start_preflight:
    mov qword ptr [r12+OB_CHILD_ACTIVE],2
    inc qword ptr [r12+OB_PREFLIGHT_STARTS]
    mov rdi,[r12+OB_PREFLIGHT]
    mov rsi,r14
    mov rdx,r15
    call runtime_observation_preflight_start_native
    jmp .Lob_started
.Lob_start_execution:
    mov qword ptr [r12+OB_CHILD_ACTIVE],3
    inc qword ptr [r12+OB_EXECUTION_STARTS]
    mov rdi,[r12+OB_EXECUTION]
    mov rsi,r14
    mov rdx,r15
    call qword ptr [r12+OB_EXEC_START]
.Lob_started:
    test eax,eax
    jnz .Lob_execute_start_failed
.Lob_execute_poll:
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov rsi,rsp
    cmp r13,1
    je .Lob_poll_preflight
    cmp r13,2
    je .Lob_poll_execution
    mov rdi,[r12+OB_FINISH]
    call runtime_observation_finish_poll_native
    jmp .Lob_polled
.Lob_poll_preflight:
    mov rdi,[r12+OB_PREFLIGHT]
    call runtime_observation_preflight_poll_native
    jmp .Lob_polled
.Lob_poll_execution:
    mov rdi,[r12+OB_EXECUTION]
    call qword ptr [r12+OB_EXEC_POLL]
.Lob_polled:
    mov eax,eax /* Declared callback return type is uint32_t. */
    mov [rsp+24],rax
    cmp eax,OB_WAIT
    jne .Lob_child_completed
    mov rax,[rsp]
    or rax,[rsp+8]
    or rax,[rsp+16]
    jnz .Lob_execute_invalid
    cmp r13,1
    je .Lob_execute_poll /* All preflight children are synchronous. */
    mov eax,OB_WAIT
    jmp .Lob_execute_return
.Lob_child_completed:
    cmp [rsp+16],rax
    jne .Lob_execute_invalid
    cmp eax,OB_ERROR
    jae .Lob_child_error
    mov edx,32
    cmp r13,1
    jne .Lob_child_code
    mov edx,64
.Lob_child_code:
    cmp rax,rdx
    jne .Lob_execute_invalid
    mov rsi,[rsp+8]
    cmp rsi,rdx
    jb .Lob_execute_invalid
    mov rax,[rsp]
    test rax,rax
    jz .Lob_execute_invalid
    add rax,rsi
    jc .Lob_execute_invalid
    lea rdi,[r12+OB_CHILD_OUTPUT]
    call .Lob_resize
    test eax,eax
    jnz .Lob_child_copy_resource
    mov rdi,[r12+OB_CHILD_OUTPUT+8]
    mov rsi,[rsp]
    mov rcx,[rsp+8]
    cld
    rep movsb
    mov rax,[rsp+8]
    mov [rbp],rax
    jmp .Lob_child_retire
.Lob_child_error:
    cmp qword ptr [rsp],0
    jne .Lob_execute_invalid
    cmp qword ptr [rsp+8],0
    jne .Lob_execute_invalid
    jmp .Lob_child_retire
.Lob_child_copy_resource:
    mov eax,OB_RESOURCE
    mov [rsp+24],rax
    jmp .Lob_child_retire
.Lob_execute_start_failed:
    mov eax,eax
    mov [rsp+24],rax
    cmp eax,OB_ERROR
    jae .Lob_child_retire
    mov eax,OB_INVALID
    mov [rsp+24],rax
.Lob_child_retire:
    mov rdi,r12
    call .Lob_child_reset
    test eax,eax
    jnz .Lob_execute_fault
    mov rax,[rsp+24]
    jmp .Lob_execute_return
.Lob_execute_capabilities:
    cmp qword ptr [r12+OB_CHILD_ACTIVE],0
    jne .Lob_execute_invalid
    cmp r15,8
    jne .Lob_execute_invalid
    mov rax,0x31305143504f4a50 /* PJOPCQ01 */
    cmp [r14],rax
    jne .Lob_execute_invalid
    mov rax,[r12+OB_POOL_INTENT]
    mov rbx,[rax] /* One acquire load on x86-64 from the installed owner. */
    cmp rbx,1
    ja .Lob_execute_invalid
    lea rdi,[r12+OB_CHILD_OUTPUT]
    mov esi,24
    call .Lob_resize
    test eax,eax
    jnz .Lob_execute_resource
    mov rdx,[r12+OB_CHILD_OUTPUT+8]
    mov rax,0x31303043504f4a50 /* PJOPC001 */
    mov [rdx],rax
    mov [rdx+8],rbx
    mov qword ptr [rdx+16],0
    mov qword ptr [rbp],24
    mov eax,24
    jmp .Lob_execute_return
.Lob_execute_fault:
    mov qword ptr [rbp],0
    mov eax,OB_FAULT
    jmp .Lob_execute_return
.Lob_execute_invalid:
    mov qword ptr [rbp],0
    mov eax,OB_INVALID
    jmp .Lob_execute_return
.Lob_execute_resource:
    mov eax,OB_RESOURCE
.Lob_execute_return:
    OB_LEAVE 72

.Lob_enter:
    test rdi,rdi
    jz .Lob_enter_bad
    mov al,1
    xchg byte ptr [rdi+OB_BUSY],al
    test al,al
    setne al
    movzx eax,al
    ret
.Lob_enter_bad:
    mov eax,1
    ret

OB_EXPORT runtime_observation_body_new_native
    OB_ENTER 24
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    test rdi,rdi
    jz .Lob_new_bad
    test rsi,rsi
    jz .Lob_new_bad
    test rsi,7
    jnz .Lob_new_bad
    test rdx,rdx
    jz .Lob_new_bad
    test rcx,rcx
    jz .Lob_new_bad
    test r8,r8
    jz .Lob_new_bad
    mov ecx,5
    mov rax,r15
.Lob_new_binding:
    cmp qword ptr [rax],0
    je .Lob_new_bad
    add rax,8
    dec ecx
    jnz .Lob_new_binding
    xor edi,edi
    mov esi,OB_REQUEST_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lob_new_bad
    mov rbx,rax
    mov [rbx],r12
    mov [rbx+OB_POOL_INTENT],r13
    mov [rbx+OB_PREFLIGHT],r14
    lea rdi,[rbx+OB_EXECUTION]
    mov rsi,r15
    mov ecx,5
    cld
    rep movsq
    mov [rbx+OB_FINISH],rbp
    mov rax,rbx
    jmp .Lob_new_return
.Lob_new_bad:
    xor eax,eax
.Lob_new_return:
    OB_LEAVE 24

OB_EXPORT runtime_observation_body_start_native
    OB_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    call .Lob_enter
    test eax,eax
    jnz .Lob_start_refuse
    mov ebx,OB_INVALID
    cmp dword ptr [r12+OB_STATE],0
    jne .Lob_start_done
    test r13,r13
    jz .Lob_start_done
    test r14,r14
    jz .Lob_start_done
    mov ebx,OB_RESOURCE
    lea rdi,[r12+OB_INPUT]
    mov rsi,r14
    call .Lob_resize
    test eax,eax
    jnz .Lob_start_done
    lea rdi,[r12+OB_WORK]
    mov esi,1024
    call .Lob_resize
    test eax,eax
    jnz .Lob_start_done
    lea rdi,[r12+OB_OUTPUT]
    mov esi,64
    call .Lob_resize
    test eax,eax
    jnz .Lob_start_done
    mov rdi,[r12+OB_INPUT+8]
    mov rsi,r13
    mov rcx,r14
    cld
    rep movsb
    mov [r12+OB_INPUT_EXTENT],r14
    mov dword ptr [r12+OB_STATE],1
    mov eax,OB_WAIT
    mov [r12+OB_CODE],rax
    xor ebx,ebx
.Lob_start_done:
    mov byte ptr [r12+OB_BUSY],0
    mov eax,ebx
    jmp .Lob_start_return
.Lob_start_refuse:
    mov eax,OB_INVALID
.Lob_start_return:
    OB_LEAVE 8

/* The synchronous preflight runs to completion in this invocation. WAIT
 * belongs only to the same execution or retained audit child. Completed
 * bytes survive every parent delivery grow without another child start. */
OB_EXPORT runtime_observation_body_poll_native
    OB_ENTER 24
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Lob_poll_refuse
    call .Lob_enter
    test eax,eax
    jnz .Lob_poll_refuse
    mov qword ptr [r13],0
    mov qword ptr [r13+8],0
    mov qword ptr [r13+16],0
    mov ebx,OB_INVALID
    mov eax,[r12+OB_STATE]
    cmp eax,2
    je .Lob_poll_ready
    cmp eax,3
    je .Lob_poll_ready
    cmp eax,1
    jne .Lob_poll_done
    cmp qword ptr [r12+OB_PENDING],0
    jne .Lob_poll_action
.Lob_poll_call:
    mov rdi,[r12+OB_INPUT+8]
    mov rsi,[r12+OB_INPUT_EXTENT]
    mov rdx,[r12+OB_OUTPUT+8]
    mov rcx,[r12+OB_OUTPUT+24]
    mov r8,[r12+OB_WORK+8]
    mov r9,[r12+OB_WORK+24]
    call qword ptr [r12]
    mov rbx,rax
    mov edx,eax
    cmp rax,rdx
    jne .Lob_poll_invalid
    mov edx,OB_GROW
    cmp rax,rdx
    je .Lob_poll_grow
    mov edx,OB_CALL
    cmp rax,rdx
    jne .Lob_poll_finish
.Lob_poll_action:
    lea rdi,[r12+OB_WORK]
    mov esi,256
    mov edx,112
    call .Lob_window
    test rax,rax
    jz .Lob_poll_invalid
    mov r14,rax
    mov rdx,0x31304142574f4a50 /* PJOWBA01 */
    cmp [rax],rdx
    jne .Lob_poll_invalid
    cmp qword ptr [rax+24],1
    ja .Lob_poll_invalid
    mov rdx,[rax+64]
    or rdx,[rax+72]
    or rdx,[rax+80]
    or rdx,[rax+88]
    or rdx,[rax+96]
    or rdx,[rax+104]
    jnz .Lob_poll_invalid
    lea rdi,[r12+OB_WORK]
    mov rsi,[r14+32]
    mov rdx,[r14+40]
    call .Lob_window
    test rax,rax
    jz .Lob_poll_invalid
    mov r15,rax
    lea rdi,[r12+OB_WORK]
    mov rsi,[r14+48]
    mov rdx,[r14+56]
    call .Lob_window
    test rax,rax
    jz .Lob_poll_invalid
    mov rbp,rax
    cmp qword ptr [r12+OB_PENDING],0
    jne .Lob_poll_resume_child
    cmp qword ptr [r14+24],0
    jne .Lob_poll_redeliver
    mov rax,[r12+OB_STEPS]
    inc rax
    cmp [r14+8],rax
    jne .Lob_poll_invalid
    cmp qword ptr [r14+16],3
    ja .Lob_poll_invalid
    lea rdi,[r12+OB_CHILD_INPUT]
    mov rsi,[r14+40]
    call .Lob_resize
    test eax,eax
    jnz .Lob_poll_resource
    mov rdi,[r12+OB_CHILD_INPUT+8]
    mov rsi,r15
    mov rcx,[r14+40]
    cld
    rep movsb
    mov rax,[r14+8]
    mov [r12+OB_SEQUENCE],rax
    mov rax,[r14+16]
    mov [r12+OB_CHILD],rax
    mov rax,[r14+40]
    mov [r12+OB_CHILD_INPUT_EXTENT],rax
    mov qword ptr [r12+OB_CHILD_EXTENT],0
    jmp .Lob_poll_execute
.Lob_poll_resume_child:
    cmp qword ptr [r14+24],0
    jne .Lob_poll_invalid
    cmp qword ptr [r14+16],2
    jb .Lob_poll_invalid
    cmp qword ptr [r14+16],3
    ja .Lob_poll_invalid
    call .Lob_poll_same_child
    test eax,eax
    jnz .Lob_poll_invalid
.Lob_poll_execute:
    mov rdi,r12
    mov rsi,[r14+16]
    mov rdx,[r12+OB_CHILD_INPUT+8]
    mov rcx,[r12+OB_CHILD_INPUT_EXTENT]
    lea r8,[r12+OB_CHILD_EXTENT]
    call .Lob_execute
    mov edx,OB_WAIT
    cmp rax,rdx
    je .Lob_poll_physical_wait
    mov [r12+OB_CHILD_CODE],rax
    mov qword ptr [r12+OB_PENDING],0
    inc qword ptr [r12+OB_STEPS]
    mov rdx,[r14+8]
    mov [r12+OB_TRACE],rdx
    mov rdx,[r12+OB_WORK+8]
    mov rdx,[rdx+8]
    mov [r12+OB_TRACE+8],rdx
    mov rdx,[r14+16]
    mov [r12+OB_TRACE+16],rdx
    mov [r12+OB_TRACE+24],rax
    mov rdx,[r12+OB_CHILD_EXTENT]
    mov [r12+OB_TRACE+32],rdx
    mov qword ptr [r12+OB_TRACE+40],0
    jmp .Lob_poll_ack
.Lob_poll_physical_wait:
    cmp qword ptr [r14+16],2
    jb .Lob_poll_invalid
    cmp qword ptr [r14+16],3
    ja .Lob_poll_invalid
    cmp qword ptr [r12+OB_CHILD_EXTENT],0
    jne .Lob_poll_invalid
    mov qword ptr [r12+OB_PENDING],1
    mov ebx,OB_WAIT
    jmp .Lob_poll_done
.Lob_poll_redeliver:
    call .Lob_poll_same_child
    test eax,eax
    jnz .Lob_poll_invalid
    inc qword ptr [r12+OB_TRACE+40]
.Lob_poll_ack:
    mov rax,[r14+8]
    mov [r14+64],rax
    mov rcx,[r12+OB_CHILD_EXTENT]
    mov [r14+96],rcx
    cmp rcx,[r14+56]
    ja .Lob_poll_delivery_short
    test rcx,rcx
    jz .Lob_poll_delivery_copied
    mov rdi,rbp
    mov rsi,[r12+OB_CHILD_OUTPUT+8]
    cld
    rep movsb
.Lob_poll_delivery_copied:
    mov rax,[r12+OB_CHILD_CODE]
    mov [r14+72],rax
    jmp .Lob_poll_call
.Lob_poll_delivery_short:
    mov eax,OB_DELIVERY
    mov [r14+72],rax
    jmp .Lob_poll_call
.Lob_poll_grow:
    lea rdi,[r12+OB_OUTPUT]
    lea rsi,[r12+OB_WORK]
    call .Lob_grow
    test eax,eax
    jnz .Lob_poll_resource
    jmp .Lob_poll_call
.Lob_poll_invalid:
    mov ebx,OB_INVALID
    jmp .Lob_poll_finish
.Lob_poll_resource:
    mov ebx,OB_RESOURCE
.Lob_poll_finish:
    mov qword ptr [r12+OB_EXTENT],0
    cmp rbx,32
    jne .Lob_poll_finish_error
    cmp qword ptr [r12+OB_OUTPUT+24],32
    jb .Lob_poll_bad_result
    mov rdx,[r12+OB_OUTPUT+8]
    mov rax,0x31303052574f4a50 /* PJOWR001 */
    cmp [rdx],rax
    jne .Lob_poll_bad_result
    cmp qword ptr [rdx+8],3
    ja .Lob_poll_bad_result
    cmp qword ptr [rdx+16],0
    jne .Lob_poll_bad_result
    mov rax,[rdx+24]
    add rax,32
    jc .Lob_poll_bad_result
    cmp rax,[r12+OB_OUTPUT+24]
    ja .Lob_poll_bad_result
    mov [r12+OB_EXTENT],rax
    jmp .Lob_poll_finish_store
.Lob_poll_finish_error:
    mov eax,OB_ERROR
    cmp rbx,rax
    jae .Lob_poll_finish_store
.Lob_poll_bad_result:
    mov ebx,OB_INVALID
.Lob_poll_finish_store:
    mov [r12+OB_CODE],rbx
    mov dword ptr [r12+OB_STATE],2
.Lob_poll_ready:
    mov rbx,[r12+OB_CODE]
    mov rdx,[r12+OB_EXTENT]
    xor eax,eax
    test rdx,rdx
    jz .Lob_poll_view
    mov rax,[r12+OB_OUTPUT+8]
.Lob_poll_view:
    mov [r13],rax
    mov [r13+8],rdx
    mov [r13+16],rbx
.Lob_poll_done:
    mov byte ptr [r12+OB_BUSY],0
    mov eax,ebx
    jmp .Lob_poll_return
.Lob_poll_refuse:
    mov eax,OB_INVALID
.Lob_poll_return:
    OB_LEAVE 24

/* Preserves parent registers, checks retained child identity and input bytes. */
.Lob_poll_same_child:
    mov rax,[r14+8]
    cmp rax,[r12+OB_SEQUENCE]
    jne .Lob_poll_not_same
    mov rax,[r14+16]
    cmp rax,[r12+OB_CHILD]
    jne .Lob_poll_not_same
    mov rcx,[r14+40]
    cmp rcx,[r12+OB_CHILD_INPUT_EXTENT]
    jne .Lob_poll_not_same
    test rcx,rcx
    jz .Lob_poll_is_same
    mov rdi,[r12+OB_CHILD_INPUT+8]
    mov rsi,r15
    cld
    repe cmpsb
    jne .Lob_poll_not_same
.Lob_poll_is_same:
    xor eax,eax
    ret
.Lob_poll_not_same:
    mov eax,1
    ret

OB_EXPORT runtime_observation_body_result_native
    OB_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    test rsi,rsi
    jz .Lob_result_refuse
    test rcx,rcx
    jz .Lob_result_refuse
    call .Lob_enter
    test eax,eax
    jnz .Lob_result_refuse
    mov qword ptr [r15],0
    mov ebx,OB_INVALID
    mov eax,[r12+OB_STATE]
    cmp eax,2
    je .Lob_result_complete
    cmp eax,3
    jne .Lob_result_done
.Lob_result_complete:
    mov rcx,[r12+OB_EXTENT]
    cmp r14,rcx
    jb .Lob_result_short
    test rcx,rcx
    jz .Lob_result_copied
    mov rdi,r13
    mov rsi,[r12+OB_OUTPUT+8]
    cld
    rep movsb
.Lob_result_copied:
    mov rax,[r12+OB_EXTENT]
    mov [r15],rax
    mov rbx,[r12+OB_CODE]
    jmp .Lob_result_done
.Lob_result_short:
    mov ebx,OB_SHORT
.Lob_result_done:
    mov byte ptr [r12+OB_BUSY],0
    mov eax,ebx
    jmp .Lob_result_return
.Lob_result_refuse:
    mov eax,OB_INVALID
.Lob_result_return:
    OB_LEAVE 8

OB_EXPORT runtime_observation_body_trace_native
    OB_ENTER 8
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Lob_trace_refuse
    call .Lob_enter
    test eax,eax
    jnz .Lob_trace_refuse
    lea rsi,[r12+OB_TRACE]
    mov rdi,r13
    mov ecx,6
    cld
    rep movsq
    mov byte ptr [r12+OB_BUSY],0
    xor eax,eax
    jmp .Lob_trace_return
.Lob_trace_refuse:
    mov eax,OB_INVALID
.Lob_trace_return:
    OB_LEAVE 8

OB_EXPORT runtime_observation_body_drop_native
    push rbx
    mov rbx,rdi
    call .Lob_enter
    test eax,eax
    jnz .Lob_drop_refuse
    mov eax,OB_INVALID
    mov edx,[rbx+OB_STATE]
    cmp edx,1
    je .Lob_drop_active
    cmp edx,2
    jne .Lob_drop_leave
.Lob_drop_active:
    mov rdi,rbx
    call .Lob_child_drop
    test eax,eax
    jnz .Lob_drop_failed
.Lob_drop_mark:
    mov qword ptr [rbx+OB_PENDING],0
    mov dword ptr [rbx+OB_STATE],3
    mov eax,OB_CANCELLED
    mov [rbx+OB_CODE],rax
    mov qword ptr [rbx+OB_EXTENT],0
    xor eax,eax
    jmp .Lob_drop_leave
.Lob_drop_failed:
    mov eax,OB_FAULT
.Lob_drop_leave:
    mov byte ptr [rbx+OB_BUSY],0
    jmp .Lob_drop_return
.Lob_drop_refuse:
    mov eax,OB_INVALID
.Lob_drop_return:
    pop rbx
    ret

OB_EXPORT runtime_observation_body_reset_native
    OB_ENTER 8
    mov r12,rdi
    call .Lob_enter
    test eax,eax
    jnz .Lob_reset_refuse
    cmp dword ptr [r12+OB_STATE],1
    je .Lob_reset_active
    mov rdi,r12
    call .Lob_child_reset
    test eax,eax
    jnz .Lob_reset_failed
.Lob_reset_release_maps:
    lea rbx,[r12+OB_INPUT]
    mov ebp,6
.Lob_reset_maps:
    mov rdi,rbx
    call .Lob_release
    add rbx,32
    dec ebp
    jnz .Lob_reset_maps
    mov dword ptr [r12+OB_STATE],0
    lea rdi,[r12+OB_CODE]
    xor eax,eax
    mov ecx,9
    cld
    rep stosq
    lea rdi,[r12+OB_VIEW]
    mov ecx,16
    rep stosq
    mov byte ptr [r12+OB_BUSY],0
    xor eax,eax
    jmp .Lob_reset_return
.Lob_reset_failed:
    mov byte ptr [r12+OB_BUSY],0
    mov eax,OB_FAULT
    jmp .Lob_reset_return
.Lob_reset_active:
    mov byte ptr [r12+OB_BUSY],0
.Lob_reset_refuse:
    mov eax,OB_INVALID
.Lob_reset_return:
    OB_LEAVE 8

OB_EXPORT runtime_observation_body_free_native
    push rbx
    mov rbx,rdi
    call runtime_observation_body_reset_native
    test eax,eax
    jnz .Lob_free_return
    mov rdi,rbx
    mov esi,OB_REQUEST_BYTES
    mov eax,11
    syscall
    xor eax,eax
.Lob_free_return:
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
