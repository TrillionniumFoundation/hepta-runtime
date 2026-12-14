/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Mechanical Linux x86-64 continuation for the observation preflight HIA graph.
 * Configuration and the shared statx anchor are borrowed installed capabilities.
 * HIA selects every parameter, path, record, binding, plan and diagnostic.
 * No libc, TLS or writable static storage is linked into production. */
.intel_syntax noprefix
.section .text
.equ PF_INVALID,0xffffffff
.equ PF_SHORT,0xfffffffe
.equ PF_RESOURCE,0xfffffffc
.equ PF_CALL,0xfffffff0
.equ PF_GROW,0xffffffd0
.equ PF_DELIVERY,0xffffffcd
.equ PF_WAIT,0xffffffdf
.equ PF_CANCELLED,0xfffffff7
.equ PF_ERROR,0xffff0000
.equ PF_CONFIG,88
.equ PF_OWNER,96
.equ PF_ANCHOR,104
.equ PF_BUSY,112
.equ PF_STATE,116
.equ PF_CODE,120
.equ PF_EXTENT,128
.equ PF_STEPS,136
.equ PF_SEQUENCE,144
.equ PF_CHILD,152
.equ PF_CHILD_CODE,160
.equ PF_CHILD_EXTENT,168
.equ PF_INPUT_EXTENT,176
.equ PF_CHILD_INPUT_EXTENT,184
.equ PF_INPUT,192
.equ PF_WORK,224
.equ PF_OUTPUT,256
.equ PF_CHILD_INPUT,288
.equ PF_CHILD_OUTPUT,320
.equ PF_TRACE,352
.equ PF_REQUEST_BYTES,4096
.macro PF_ENTER bytes
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,\bytes
.endm
.macro PF_LEAVE bytes
    add rsp,\bytes
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro PF_EXPORT name
    .global \name
    .hidden \name
    .type \name,@function
\name:
.endm

/* Maps retain {start,bytes,mapped,capacity}. A resize copies the previous
 * admitted capacity before retiring it. Each RW range has two PROT_NONE guards;
 * the platform contract fixes the actual AMD64/Linux page size at 4096 bytes. */
.Lpf_release:
    push rbx
    mov rbx,rdi
    mov rdi,[rbx]
    test rdi,rdi
    jz .Lpf_release_zero
    mov rsi,[rbx+16]
    mov eax,11
    syscall
.Lpf_release_zero:
    mov qword ptr [rbx],0
    mov qword ptr [rbx+8],0
    mov qword ptr [rbx+16],0
    mov qword ptr [rbx+24],0
    pop rbx
    ret

.Lpf_resize:
    PF_ENTER 8
    mov r12,rdi
    mov r13,rsi
    cmp rsi,[rdi+24]
    jbe .Lpf_resize_success
    mov rax,-12289
    cmp rsi,rax
    ja .Lpf_resize_failure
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
    jae .Lpf_resize_failure
    mov rbx,rax
    lea rdi,[rax+4096]
    mov rsi,r14
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz .Lpf_resize_unmap
    mov rsi,[r12+8]
    test rsi,rsi
    jz .Lpf_resize_retire
    lea rdi,[rbx+4096]
    mov rcx,[r12+24]
    cld
    rep movsb
.Lpf_resize_retire:
    mov rdi,r12
    call .Lpf_release
    mov [r12],rbx
    lea rax,[rbx+4096]
    mov [r12+8],rax
    mov [r12+16],r15
    mov [r12+24],r13
.Lpf_resize_success:
    xor eax,eax
    jmp .Lpf_resize_return
.Lpf_resize_unmap:
    mov rdi,rbx
    mov rsi,r15
    mov eax,11
    syscall
.Lpf_resize_failure:
    mov eax,-1
.Lpf_resize_return:
    PF_LEAVE 8

/* rdi=map,rsi=offset,rdx=count. */
.Lpf_window:
    mov rax,[rdi+24]
    cmp rsi,rax
    ja .Lpf_window_bad
    sub rax,rsi
    cmp rdx,rax
    ja .Lpf_window_bad
    mov rax,[rdi+8]
    add rax,rsi
    ret
.Lpf_window_bad:
    xor eax,eax
    ret

/* rdi=output map,rsi=work map. */
.Lpf_grow:
    cmp qword ptr [rdi+24],32
    jb .Lpf_grow_bad
    mov rdx,[rdi+8]
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rdx],rax
    jne .Lpf_grow_bad
    cmp qword ptr [rdx+24],0
    jne .Lpf_grow_bad
    mov rax,[rdx+8]
    cmp rax,1
    je .Lpf_grow_work
    cmp rax,2
    jne .Lpf_grow_bad
    jmp .Lpf_grow_size
.Lpf_grow_work:
    mov rdi,rsi
.Lpf_grow_size:
    mov rsi,[rdx+16]
    cmp rsi,[rdi+24]
    jbe .Lpf_grow_bad
    jmp .Lpf_resize
.Lpf_grow_bad:
    mov eax,-1
    ret

/* Pure child framing: image,kind,input,n,output map,extent pointer. The
 * complete output remains owned. Parent delivery growth never reexecutes it. */
.Lpf_pure:
    PF_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbx,r8
    mov rbp,r9
    mov qword ptr [rbp],0
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov qword ptr [rsp+24],0
    mov eax,PF_RESOURCE
    mov [rsp+32],rax
    mov rdi,rsp
    mov esi,4096
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_pure_done
    mov rdi,rbx
    mov esi,4096
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_pure_done
.Lpf_pure_call:
    mov rdi,r14
    mov rsi,r15
    mov rdx,[rbx+8]
    mov rcx,[rbx+24]
    mov r8,[rsp+8]
    mov r9,[rsp+24]
    call r12
    mov [rsp+32],rax
    mov edx,PF_GROW
    cmp rax,rdx
    je .Lpf_pure_standard_grow
    mov edx,PF_ERROR
    cmp rax,rdx
    jae .Lpf_pure_done
    mov rdx,[rbx+8]
    mov r10,[rdx+8]
    mov qword ptr [rsp+40],0
    mov qword ptr [rsp+48],0
    test r13,r13
    jz .Lpf_pure_value
    cmp r13,1
    je .Lpf_pure_params
    cmp r13,2
    je .Lpf_pure_binding
    cmp r13,6
    je .Lpf_pure_record
    mov [rbp],rax
    jmp .Lpf_pure_extent
.Lpf_pure_value:
    cmp rax,32
    jne .Lpf_pure_invalid
    mov rax,0x3230305256534a48 /* HJSVR002 */
    cmp [rdx],rax
    jne .Lpf_pure_invalid
    cmp r10,2
    je .Lpf_pure_value_grow
    cmp r10,3
    je .Lpf_pure_value_grow
    cmp r10,4
    je .Lpf_pure_resource
    cmp r10,1
    ja .Lpf_pure_invalid
    mov rax,[rdx+16]
    add rax,32
    jnc .Lpf_pure_store_extent
    mov rax,-1
    jmp .Lpf_pure_store_extent
.Lpf_pure_value_grow:
    dec r10
    mov [rsp+48],r10
    mov rax,[rdx+24]
    mov [rsp+40],rax
    jmp .Lpf_pure_typed_grow
.Lpf_pure_params:
    cmp rax,256
    jne .Lpf_pure_invalid
    mov rax,0x31303052504f4a50 /* PJOPR001 */
    cmp [rdx],rax
    jne .Lpf_pure_invalid
    cmp r10,2
    je .Lpf_pure_params_grow
    cmp r10,3
    je .Lpf_pure_params_grow
    cmp r10,4
    je .Lpf_pure_resource
    test r10,r10
    jz .Lpf_pure_params_success
    cmp r10,1
    jne .Lpf_pure_invalid
    mov rax,[rdx+72]
    jmp .Lpf_pure_params_header
.Lpf_pure_params_success:
    mov rax,[rdx+56]
    add rax,[rdx+64]
    jc .Lpf_pure_saturated
.Lpf_pure_params_header:
    add rax,256
    jnc .Lpf_pure_store_extent
    jmp .Lpf_pure_saturated
.Lpf_pure_params_grow:
    dec r10
    mov [rsp+48],r10
    mov rax,[rdx+80]
    mov [rsp+40],rax
    jmp .Lpf_pure_typed_grow
.Lpf_pure_binding:
    cmp rax,64
    jne .Lpf_pure_invalid
    mov rax,0x313030524f424a50 /* PJBOR001 */
    cmp [rdx],rax
    jne .Lpf_pure_invalid
    mov rax,[rdx+24]
    add rax,64
    jnc .Lpf_pure_binding_size
    mov rax,-1
.Lpf_pure_binding_size:
    cmp r10,2
    je .Lpf_pure_binding_grow
    cmp r10,1
    ja .Lpf_pure_invalid
    jmp .Lpf_pure_store_extent
.Lpf_pure_binding_grow:
    mov qword ptr [rsp+48],2
    mov [rsp+40],rax
    jmp .Lpf_pure_typed_grow
.Lpf_pure_record:
    cmp rax,512
    jne .Lpf_pure_invalid
    mov rax,0x3130305243524a50 /* PJRCR001 */
    cmp [rdx],rax
    jne .Lpf_pure_invalid
    cmp r10,2
    je .Lpf_pure_record_grow
    cmp r10,3
    je .Lpf_pure_record_grow
    cmp r10,4
    je .Lpf_pure_resource
    cmp r10,1
    ja .Lpf_pure_invalid
    mov rax,[rdx+56]
    add rax,512
    jnc .Lpf_pure_store_extent
.Lpf_pure_saturated:
    mov rax,-1
.Lpf_pure_store_extent:
    mov [rbp],rax
.Lpf_pure_extent:
    mov rax,[rbp]
    cmp rax,[rbx+24]
    ja .Lpf_pure_invalid
    jmp .Lpf_pure_done
.Lpf_pure_record_grow:
    dec r10
    mov [rsp+48],r10
    mov rax,[rdx+64]
    mov [rsp+40],rax
.Lpf_pure_typed_grow:
    mov rdi,rbx
    cmp qword ptr [rsp+48],1
    jne .Lpf_pure_typed_target
    mov rdi,rsp
.Lpf_pure_typed_target:
    mov rsi,[rsp+40]
    cmp rsi,[rdi+24]
    jbe .Lpf_pure_invalid
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_pure_resource
    jmp .Lpf_pure_call
.Lpf_pure_standard_grow:
    mov rdi,rbx
    mov rsi,rsp
    call .Lpf_grow
    test eax,eax
    jnz .Lpf_pure_resource
    jmp .Lpf_pure_call
.Lpf_pure_invalid:
    mov eax,PF_INVALID
    mov [rsp+32],rax
    jmp .Lpf_pure_done
.Lpf_pure_resource:
    mov eax,PF_RESOURCE
    mov [rsp+32],rax
.Lpf_pure_done:
    mov eax,PF_ERROR
    cmp [rsp+32],rax
    jb .Lpf_pure_release
    mov qword ptr [rbp],0
.Lpf_pure_release:
    mov rdi,rsp
    call .Lpf_release
    mov rax,[rsp+32]
    PF_LEAVE 56

/* Directory HIA delegates mkdir to the one process-anchor native owner and
 * errno formatting to its original HIA image. No serial cache is accepted. */
.Lpf_directory:
    PF_ENTER 120
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbx,r8
    mov rbp,r9
    mov qword ptr [rbp],0
    mov rdi,rsp
    xor eax,eax
    mov ecx,15
    cld
    rep stosq
    mov eax,PF_RESOURCE
    mov [rsp+64],rax
    mov rdi,rsp
    mov esi,1024
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_directory_done
    mov rdi,rbx
    mov esi,32
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_directory_done
.Lpf_directory_call:
    mov rdi,r14
    mov rsi,r15
    mov rdx,[rbx+8]
    mov rcx,[rbx+24]
    mov r8,[rsp+8]
    mov r9,[rsp+24]
    call qword ptr [r12+32]
    mov [rsp+64],rax
    mov edx,PF_GROW
    cmp rax,rdx
    je .Lpf_directory_grow
    mov edx,PF_CALL
    cmp rax,rdx
    jne .Lpf_directory_result
    mov rdi,rsp
    mov esi,256
    mov edx,112
    call .Lpf_window
    test rax,rax
    jz .Lpf_directory_invalid
    mov [rsp+88],rax
    mov rdx,0x31303041444f4a50 /* PJODA001 */
    cmp [rax],rdx
    jne .Lpf_directory_invalid
    mov rdx,[rsp+72]
    inc rdx
    cmp [rax+8],rdx
    jne .Lpf_directory_invalid
    mov rdx,[rax+64]
    or rdx,[rax+72]
    or rdx,[rax+80]
    or rdx,[rax+88]
    or rdx,[rax+96]
    or rdx,[rax+104]
    jnz .Lpf_directory_invalid
    mov rdi,rsp
    mov rsi,[rax+32]
    mov rdx,[rax+40]
    call .Lpf_window
    test rax,rax
    jz .Lpf_directory_invalid
    mov [rsp+96],rax
    mov rax,[rsp+88]
    mov rdi,rsp
    mov rsi,[rax+48]
    mov rdx,[rax+56]
    call .Lpf_window
    test rax,rax
    jz .Lpf_directory_invalid
    mov [rsp+104],rax
    mov qword ptr [rsp+80],0
    mov rax,[rsp+88]
    cmp qword ptr [rax+16],0
    je .Lpf_directory_mkdir
    cmp qword ptr [rax+16],1
    jne .Lpf_directory_invalid
    mov rdi,[r12+48]
    mov esi,8
    mov rdx,[rsp+96]
    mov rcx,[rax+40]
    lea r8,[rsp+32]
    lea r9,[rsp+80]
    call .Lpf_pure
    jmp .Lpf_directory_child_ready
.Lpf_directory_mkdir:
    lea rdi,[rsp+32]
    mov esi,32
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_directory_resource
    mov rax,[rsp+88]
    mov rdi,[r12+40]
    mov rsi,r13
    mov rdx,[rsp+96]
    mov rcx,[rax+40]
    mov r8,[rsp+40]
    mov r9,[rsp+56]
    call runtime_observation_audit_mkdir_native
    mov eax,eax /* The fixed native effect API returns uint32_t. */
    cmp rax,32
    jne .Lpf_directory_child_ready
    mov qword ptr [rsp+80],32
.Lpf_directory_child_ready:
    mov r10,[rsp+88]
    mov rdx,[rsp+80]
    cmp rdx,[r10+56]
    ja .Lpf_directory_invalid
    mov [r10+72],rax
    mov [r10+96],rdx
    mov rax,[r10+8]
    mov [r10+64],rax
    test rdx,rdx
    jz .Lpf_directory_child_copied
    mov rdi,[rsp+104]
    mov rsi,[rsp+40]
    mov rcx,rdx
    cld
    rep movsb
.Lpf_directory_child_copied:
    inc qword ptr [rsp+72]
    jmp .Lpf_directory_call
.Lpf_directory_grow:
    mov rdi,rbx
    mov rsi,rsp
    call .Lpf_grow
    test eax,eax
    jnz .Lpf_directory_resource
    jmp .Lpf_directory_call
.Lpf_directory_result:
    mov edx,PF_ERROR
    cmp rax,rdx
    jae .Lpf_directory_done
    cmp rax,32
    jb .Lpf_directory_invalid
    cmp rax,[rbx+24]
    ja .Lpf_directory_invalid
    mov rdx,[rbx+8]
    mov rcx,0x31304d4746435248 /* HRCFGM01 */
    cmp [rdx],rcx
    jne .Lpf_directory_invalid
    lea rcx,[rax-32]
    cmp [rdx+24],rcx
    jne .Lpf_directory_invalid
    mov [rbp],rax
    jmp .Lpf_directory_done
.Lpf_directory_invalid:
    mov eax,PF_INVALID
    mov [rsp+64],rax
    jmp .Lpf_directory_done
.Lpf_directory_resource:
    mov eax,PF_RESOURCE
    mov [rsp+64],rax
.Lpf_directory_done:
    mov rdi,rsp
    call .Lpf_release
    lea rdi,[rsp+32]
    call .Lpf_release
    mov rax,[rsp+64]
    PF_LEAVE 120

/* p,child,input,n,extent pointer. Config query bytes are copied within the
 * same serialized invocation, before the owner can yield or borrow again. */
.Lpf_execute:
    PF_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    lea rbx,[rdi+PF_CHILD_OUTPUT]
    mov qword ptr [rbp],0
    mov rdi,rsp
    xor eax,eax
    mov ecx,7
    cld
    rep stosq
    cmp r13,3
    je .Lpf_execute_config
    cmp r13,4
    je .Lpf_execute_directory
    cmp r13,5
    je .Lpf_execute_record_io
    cmp r13,2
    jbe .Lpf_execute_low_pure
    cmp r13,6
    jb .Lpf_execute_invalid
    cmp r13,7
    ja .Lpf_execute_invalid
    mov rdi,[r12+r13*8+16]
    jmp .Lpf_execute_pure_target
.Lpf_execute_low_pure:
    mov rdi,[r12+r13*8+8]
.Lpf_execute_pure_target:
    test rdi,rdi
    jz .Lpf_execute_invalid
    mov rsi,r13
    mov rdx,r14
    mov rcx,r15
    mov r8,rbx
    mov r9,rbp
    call .Lpf_pure
    jmp .Lpf_execute_return
.Lpf_execute_directory:
    mov rdi,r12
    mov rsi,[r12+PF_ANCHOR]
    mov rdx,r14
    mov rcx,r15
    mov r8,rbx
    mov r9,rbp
    call .Lpf_directory
    jmp .Lpf_execute_return
.Lpf_execute_config:
    cmp r15,24
    jne .Lpf_execute_invalid
    mov rax,0x3130514746435248 /* HRCFGQ01 */
    cmp [r14],rax
    jne .Lpf_execute_invalid
    cmp qword ptr [r14+16],0
    jne .Lpf_execute_invalid
    mov rax,[r14+8]
    cmp rax,6
    je .Lpf_execute_config_call
    cmp rax,16
    jne .Lpf_execute_invalid
.Lpf_execute_config_call:
    mov rdi,[r12+PF_OWNER]
    mov rsi,r14
    mov rdx,r15
    lea rcx,[rsp+40]
    lea r8,[rsp+48]
    call qword ptr [r12+PF_CONFIG]
    mov eax,eax
    mov [rsp+32],rax
    mov edx,PF_ERROR
    cmp rax,rdx
    jb .Lpf_execute_config_success
    cmp qword ptr [rsp+48],0
    jne .Lpf_execute_invalid
    jmp .Lpf_execute_return
.Lpf_execute_config_success:
    cmp rax,[rsp+48]
    jne .Lpf_execute_invalid
    cmp rax,32
    jb .Lpf_execute_invalid
    cmp qword ptr [rsp+40],0
    je .Lpf_execute_invalid
    mov rdi,rbx
    mov rsi,rax
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_execute_resource
    mov rdi,[rbx+8]
    mov rsi,[rsp+40]
    mov rcx,[rsp+48]
    cld
    rep movsb
    mov rax,[rsp+48]
    mov [rbp],rax
    mov rax,[rsp+32]
    jmp .Lpf_execute_return
.Lpf_execute_record_io:
    mov eax,PF_RESOURCE
    mov [rsp+32],rax
    mov rdi,rbx
    mov esi,4194368
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_execute_record_done
    mov rdi,rsp
    mov rsi,r15
    add rsi,8388608
    jnc .Lpf_execute_record_work
    mov rsi,-1
.Lpf_execute_record_work:
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_execute_record_done
    mov rdi,[r12+56]
    mov rsi,[r12+80]
    mov rdx,[r12+PF_ANCHOR]
    mov rcx,r14
    mov r8,r15
    mov r9,[rbx+8]
    mov rax,[rbx+24]
    mov r10,[rsp+8]
    mov r11,[rsp+24]
    sub rsp,32
    mov [rsp],rax
    mov [rsp+8],r10
    mov [rsp+16],r11
    call runtime_process_record_io_native
    add rsp,32
    mov [rsp+32],rax
    cmp rax,64
    jne .Lpf_execute_record_status
    mov rdx,[rbx+8]
    mov rcx,0x313030524f494a50 /* PJIOR001 */
    cmp [rdx],rcx
    jne .Lpf_execute_record_status
    mov rdx,[rdx+32]
    cmp rdx,4194304
    ja .Lpf_execute_record_status
    add rdx,64
    mov [rbp],rdx
    jmp .Lpf_execute_record_done
.Lpf_execute_record_status:
    mov edx,PF_ERROR
    cmp rax,rdx
    jae .Lpf_execute_record_done
    mov eax,PF_INVALID
    mov [rsp+32],rax
.Lpf_execute_record_done:
    mov rdi,rsp
    call .Lpf_release
    mov rax,[rsp+32]
    jmp .Lpf_execute_return
.Lpf_execute_invalid:
    mov eax,PF_INVALID
    jmp .Lpf_execute_return
.Lpf_execute_resource:
    mov eax,PF_RESOURCE
.Lpf_execute_return:
    PF_LEAVE 56

.Lpf_enter:
    test rdi,rdi
    jz .Lpf_enter_bad
    mov al,1
    xchg byte ptr [rdi+PF_BUSY],al
    test al,al
    setne al
    movzx eax,al
    ret
.Lpf_enter_bad:
    mov eax,1
    ret

PF_EXPORT runtime_observation_preflight_new_native
    PF_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    test rdi,rdi
    jz .Lpf_new_bad
    test rsi,rsi
    jz .Lpf_new_bad
    test rdx,rdx
    jz .Lpf_new_bad
    mov ecx,11
    mov rax,rdi
.Lpf_new_images:
    cmp qword ptr [rax],0
    je .Lpf_new_bad
    add rax,8
    dec ecx
    jnz .Lpf_new_images
    mov rdi,r15
    call hia_runtime_statx_native_validate
    test eax,eax
    jnz .Lpf_new_bad
    xor edi,edi
    mov esi,PF_REQUEST_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lpf_new_bad
    mov rbx,rax
    mov rdi,rax
    mov rsi,r12
    mov ecx,11
    cld
    rep movsq
    mov [rbx+PF_CONFIG],r13
    mov [rbx+PF_OWNER],r14
    mov [rbx+PF_ANCHOR],r15
    mov rax,rbx
    jmp .Lpf_new_return
.Lpf_new_bad:
    xor eax,eax
.Lpf_new_return:
    PF_LEAVE 8

PF_EXPORT runtime_observation_preflight_start_native
    PF_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    call .Lpf_enter
    test eax,eax
    jnz .Lpf_start_refuse
    mov ebx,PF_INVALID
    cmp dword ptr [r12+PF_STATE],0
    jne .Lpf_start_done
    test r13,r13
    jz .Lpf_start_done
    test r14,r14
    jz .Lpf_start_done
    mov ebx,PF_RESOURCE
    lea rdi,[r12+PF_INPUT]
    mov rsi,r14
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_start_done
    lea rdi,[r12+PF_WORK]
    mov esi,1024
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_start_done
    lea rdi,[r12+PF_OUTPUT]
    mov esi,64
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_start_done
    mov rdi,[r12+PF_INPUT+8]
    mov rsi,r13
    mov rcx,r14
    cld
    rep movsb
    mov [r12+PF_INPUT_EXTENT],r14
    mov dword ptr [r12+PF_STATE],1
    mov eax,PF_WAIT
    mov [r12+PF_CODE],rax
    xor ebx,ebx
.Lpf_start_done:
    mov byte ptr [r12+PF_BUSY],0
    mov eax,ebx
    jmp .Lpf_start_return
.Lpf_start_refuse:
    mov eax,PF_INVALID
.Lpf_start_return:
    PF_LEAVE 8

/* One poll invokes at most one child. Every completed child is captured once
 * before returning WAIT, and retry delivers those exact retained bytes. */
PF_EXPORT runtime_observation_preflight_poll_native
    PF_ENTER 24
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Lpf_poll_refuse
    call .Lpf_enter
    test eax,eax
    jnz .Lpf_poll_refuse
    mov qword ptr [r13],0
    mov qword ptr [r13+8],0
    mov qword ptr [r13+16],0
    mov ebx,PF_INVALID
    mov eax,[r12+PF_STATE]
    cmp eax,2
    je .Lpf_poll_ready
    cmp eax,3
    je .Lpf_poll_ready
    cmp eax,1
    jne .Lpf_poll_done
.Lpf_poll_call:
    mov rdi,[r12+PF_INPUT+8]
    mov rsi,[r12+PF_INPUT_EXTENT]
    mov rdx,[r12+PF_OUTPUT+8]
    mov rcx,[r12+PF_OUTPUT+24]
    mov r8,[r12+PF_WORK+8]
    mov r9,[r12+PF_WORK+24]
    call qword ptr [r12]
    mov rbx,rax
    mov edx,PF_GROW
    cmp rax,rdx
    je .Lpf_poll_grow
    mov edx,PF_CALL
    cmp rax,rdx
    jne .Lpf_poll_finish
    lea rdi,[r12+PF_WORK]
    mov esi,256
    mov edx,112
    call .Lpf_window
    test rax,rax
    jz .Lpf_poll_invalid
    mov r14,rax
    mov rdx,0x31303041474f4a50 /* PJOGA001 */
    cmp [rax],rdx
    jne .Lpf_poll_invalid
    cmp qword ptr [rax+24],1
    ja .Lpf_poll_invalid
    mov rdx,[rax+64]
    or rdx,[rax+72]
    or rdx,[rax+80]
    or rdx,[rax+88]
    or rdx,[rax+96]
    or rdx,[rax+104]
    jnz .Lpf_poll_invalid
    lea rdi,[r12+PF_WORK]
    mov rsi,[r14+32]
    mov rdx,[r14+40]
    call .Lpf_window
    test rax,rax
    jz .Lpf_poll_invalid
    mov r15,rax
    lea rdi,[r12+PF_WORK]
    mov rsi,[r14+48]
    mov rdx,[r14+56]
    call .Lpf_window
    test rax,rax
    jz .Lpf_poll_invalid
    mov rbp,rax
    cmp qword ptr [r14+24],0
    jne .Lpf_poll_redeliver
    mov rax,[r12+PF_STEPS]
    inc rax
    cmp [r14+8],rax
    jne .Lpf_poll_invalid
    cmp qword ptr [r14+16],7
    ja .Lpf_poll_invalid
    lea rdi,[r12+PF_CHILD_INPUT]
    mov rsi,[r14+40]
    call .Lpf_resize
    test eax,eax
    jnz .Lpf_poll_resource
    mov rdi,[r12+PF_CHILD_INPUT+8]
    mov rsi,r15
    mov rcx,[r14+40]
    cld
    rep movsb
    mov rax,[r14+8]
    mov [r12+PF_SEQUENCE],rax
    mov rax,[r14+16]
    mov [r12+PF_CHILD],rax
    mov rax,[r14+40]
    mov [r12+PF_CHILD_INPUT_EXTENT],rax
    mov qword ptr [r12+PF_CHILD_EXTENT],0
    mov rdi,r12
    mov rsi,[r14+16]
    mov rdx,r15
    mov rcx,[r14+40]
    lea r8,[r12+PF_CHILD_EXTENT]
    call .Lpf_execute
    mov [r12+PF_CHILD_CODE],rax
    inc qword ptr [r12+PF_STEPS]
    mov rdx,[r14+8]
    mov [r12+PF_TRACE],rdx
    mov rdx,[r12+PF_WORK+8]
    mov rdx,[rdx+8]
    mov [r12+PF_TRACE+8],rdx
    mov rdx,[r14+16]
    mov [r12+PF_TRACE+16],rdx
    mov [r12+PF_TRACE+24],rax
    mov rdx,[r12+PF_CHILD_EXTENT]
    mov [r12+PF_TRACE+32],rdx
    mov qword ptr [r12+PF_TRACE+40],0
    jmp .Lpf_poll_ack
.Lpf_poll_redeliver:
    mov rax,[r14+8]
    cmp rax,[r12+PF_SEQUENCE]
    jne .Lpf_poll_invalid
    mov rax,[r14+16]
    cmp rax,[r12+PF_CHILD]
    jne .Lpf_poll_invalid
    mov rcx,[r14+40]
    cmp rcx,[r12+PF_CHILD_INPUT_EXTENT]
    jne .Lpf_poll_invalid
    test rcx,rcx
    jz .Lpf_poll_redelivery_equal
    mov rdi,[r12+PF_CHILD_INPUT+8]
    mov rsi,r15
    cld
    repe cmpsb
    jne .Lpf_poll_invalid
.Lpf_poll_redelivery_equal:
    inc qword ptr [r12+PF_TRACE+40]
.Lpf_poll_ack:
    mov rax,[r14+8]
    mov [r14+64],rax
    mov rcx,[r12+PF_CHILD_EXTENT]
    mov [r14+96],rcx
    cmp rcx,[r14+56]
    ja .Lpf_poll_delivery_short
    test rcx,rcx
    jz .Lpf_poll_delivery_copied
    mov rdi,rbp
    mov rsi,[r12+PF_CHILD_OUTPUT+8]
    cld
    rep movsb
.Lpf_poll_delivery_copied:
    mov rax,[r12+PF_CHILD_CODE]
    mov [r14+72],rax
    jmp .Lpf_poll_wait
.Lpf_poll_delivery_short:
    mov eax,PF_DELIVERY
    mov [r14+72],rax
.Lpf_poll_wait:
    mov ebx,PF_WAIT
    jmp .Lpf_poll_done
.Lpf_poll_grow:
    lea rdi,[r12+PF_OUTPUT]
    lea rsi,[r12+PF_WORK]
    call .Lpf_grow
    test eax,eax
    jnz .Lpf_poll_resource
    jmp .Lpf_poll_call
.Lpf_poll_invalid:
    mov ebx,PF_INVALID
    jmp .Lpf_poll_finish
.Lpf_poll_resource:
    mov ebx,PF_RESOURCE
.Lpf_poll_finish:
    mov qword ptr [r12+PF_EXTENT],0
    cmp rbx,64
    jne .Lpf_poll_finish_error
    cmp qword ptr [r12+PF_OUTPUT+24],64
    jb .Lpf_poll_bad_result
    mov rdx,[r12+PF_OUTPUT+8]
    mov rax,0x31303052474f4a50 /* PJOGR001 */
    cmp [rdx],rax
    jne .Lpf_poll_bad_result
    mov eax,64
    mov ecx,24
.Lpf_poll_result_sum:
    add rax,[rdx+rcx]
    jc .Lpf_poll_result_saturated
    add rcx,8
    cmp rcx,56
    jbe .Lpf_poll_result_sum
    jmp .Lpf_poll_result_extent
.Lpf_poll_result_saturated:
    mov rax,-1
.Lpf_poll_result_extent:
    cmp rax,[r12+PF_OUTPUT+24]
    ja .Lpf_poll_bad_result
    mov [r12+PF_EXTENT],rax
    jmp .Lpf_poll_finish_store
.Lpf_poll_finish_error:
    mov eax,PF_ERROR
    cmp rbx,rax
    jae .Lpf_poll_finish_store
.Lpf_poll_bad_result:
    mov ebx,PF_INVALID
.Lpf_poll_finish_store:
    mov [r12+PF_CODE],rbx
    mov dword ptr [r12+PF_STATE],2
.Lpf_poll_ready:
    mov rbx,[r12+PF_CODE]
    mov rdx,[r12+PF_EXTENT]
    xor eax,eax
    test rdx,rdx
    jz .Lpf_poll_view
    mov rax,[r12+PF_OUTPUT+8]
.Lpf_poll_view:
    mov [r13],rax
    mov [r13+8],rdx
    mov [r13+16],rbx
.Lpf_poll_done:
    mov byte ptr [r12+PF_BUSY],0
    mov eax,ebx
    jmp .Lpf_poll_return
.Lpf_poll_refuse:
    mov eax,PF_INVALID
.Lpf_poll_return:
    PF_LEAVE 24

PF_EXPORT runtime_observation_preflight_result_native
    PF_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    test rsi,rsi
    jz .Lpf_result_refuse
    test rcx,rcx
    jz .Lpf_result_refuse
    call .Lpf_enter
    test eax,eax
    jnz .Lpf_result_refuse
    mov qword ptr [r15],0
    mov ebx,PF_INVALID
    mov eax,[r12+PF_STATE]
    cmp eax,2
    je .Lpf_result_complete
    cmp eax,3
    jne .Lpf_result_done
.Lpf_result_complete:
    mov rcx,[r12+PF_EXTENT]
    cmp r14,rcx
    jb .Lpf_result_short
    test rcx,rcx
    jz .Lpf_result_copied
    mov rdi,r13
    mov rsi,[r12+PF_OUTPUT+8]
    cld
    rep movsb
.Lpf_result_copied:
    mov rax,[r12+PF_EXTENT]
    mov [r15],rax
    mov rbx,[r12+PF_CODE]
    jmp .Lpf_result_done
.Lpf_result_short:
    mov ebx,PF_SHORT
.Lpf_result_done:
    mov byte ptr [r12+PF_BUSY],0
    mov eax,ebx
    jmp .Lpf_result_return
.Lpf_result_refuse:
    mov eax,PF_INVALID
.Lpf_result_return:
    PF_LEAVE 8

PF_EXPORT runtime_observation_preflight_trace_native
    PF_ENTER 8
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Lpf_trace_refuse
    call .Lpf_enter
    test eax,eax
    jnz .Lpf_trace_refuse
    lea rsi,[r12+PF_TRACE]
    mov rdi,r13
    mov ecx,6
    cld
    rep movsq
    mov byte ptr [r12+PF_BUSY],0
    xor eax,eax
    jmp .Lpf_trace_return
.Lpf_trace_refuse:
    mov eax,PF_INVALID
.Lpf_trace_return:
    PF_LEAVE 8

PF_EXPORT runtime_observation_preflight_drop_native
    push rbx
    mov rbx,rdi
    call .Lpf_enter
    test eax,eax
    jnz .Lpf_drop_refuse
    mov eax,PF_INVALID
    mov edx,[rbx+PF_STATE]
    cmp edx,1
    je .Lpf_drop_active
    cmp edx,2
    jne .Lpf_drop_leave
.Lpf_drop_active:
    mov dword ptr [rbx+PF_STATE],3
    mov eax,PF_CANCELLED
    mov [rbx+PF_CODE],rax
    mov qword ptr [rbx+PF_EXTENT],0
    xor eax,eax
.Lpf_drop_leave:
    mov byte ptr [rbx+PF_BUSY],0
    jmp .Lpf_drop_return
.Lpf_drop_refuse:
    mov eax,PF_INVALID
.Lpf_drop_return:
    pop rbx
    ret

PF_EXPORT runtime_observation_preflight_reset_native
    PF_ENTER 8
    mov r12,rdi
    call .Lpf_enter
    test eax,eax
    jnz .Lpf_reset_refuse
    cmp dword ptr [r12+PF_STATE],1
    je .Lpf_reset_active
    lea rbx,[r12+PF_INPUT]
    mov ebp,5
.Lpf_reset_maps:
    mov rdi,rbx
    call .Lpf_release
    add rbx,32
    dec ebp
    jnz .Lpf_reset_maps
    mov dword ptr [r12+PF_STATE],0
    lea rdi,[r12+PF_CODE]
    xor eax,eax
    mov ecx,9
    cld
    rep stosq
    lea rdi,[r12+PF_TRACE]
    mov ecx,6
    rep stosq
    mov byte ptr [r12+PF_BUSY],0
    xor eax,eax
    jmp .Lpf_reset_return
.Lpf_reset_active:
    mov byte ptr [r12+PF_BUSY],0
.Lpf_reset_refuse:
    mov eax,PF_INVALID
.Lpf_reset_return:
    PF_LEAVE 8

PF_EXPORT runtime_observation_preflight_free_native
    push rbx
    mov rbx,rdi
    call runtime_observation_preflight_reset_native
    test eax,eax
    jnz .Lpf_free_return
    mov rdi,rbx
    mov esi,PF_REQUEST_BYTES
    mov eax,11
    syscall
    xor eax,eax
.Lpf_free_return:
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
