/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Mechanical ownership carrier for the unchanged observation_finish HIA.
 * Linux AMD64 SysV; complete image returns are compared in 64-bit registers.
 * The only state is caller-owned anonymous mappings. No libc, TLS or data
 * section participates in the production graph.
 */
.intel_syntax noprefix
.section .text

.equ OFN_INVALID,   0xffffffff
.equ OFN_SHORT,     0xfffffffe
.equ OFN_RESOURCE,  0xfffffffc
.equ OFN_CALL,      0xfffffff0
.equ OFN_GROW,      0xffffffd0
.equ OFN_DELIVERY,  0xffffffcd
.equ OFN_WAIT,      0xffffffdf
.equ OFN_CANCELLED, 0xfffffff7
.equ OFN_FAULT,     0xfffffff9
.equ OFN_ERROR,     0xffff0000

/* The private request keeps the original carrier's field layout. */
.equ OFN_BUSY, 56
.equ OFN_STATE, 60
.equ OFN_PENDING, 64
.equ OFN_CODE, 72
.equ OFN_EXTENT, 80
.equ OFN_INPUT_EXTENT, 88
.equ OFN_STEPS, 96
.equ OFN_LAST_SEQUENCE, 104
.equ OFN_LAST_CHILD, 112
.equ OFN_LAST_CODE, 120
.equ OFN_LAST_EXTENT, 128
.equ OFN_LAST_INPUT_EXTENT, 136
.equ OFN_INPUT, 144
.equ OFN_WORK, 176
.equ OFN_OUT, 208
.equ OFN_LAST_INPUT, 240
.equ OFN_LAST_OUTPUT, 272
.equ OFN_TRACE, 304

/* Six saved registers leave rsp at 8 modulo 16. Frames are 8 modulo 16. */
.macro OFN_SAVE frame
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,\frame
.endm
.macro OFN_RETURN frame
    add rsp,\frame
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.endm
.macro OFN_PUBLIC name
    .global \name
    .hidden \name
    .type \name,@function
\name:
.endm

/* acquire test-and-set; a failed entry never clears another caller's flag */
.Lofn_enter:
    mov eax,1
    test rdi,rdi
    jz .Lofn_enter_done
    xchg al,byte ptr [rdi+OFN_BUSY]
.Lofn_enter_done:
    ret
.Lofn_leave:
    mov byte ptr [rdi+OFN_BUSY],0
    ret

/* Exact equality, including zero-length spans without dereferencing them. */
.Lofn_compare:
    test rdx,rdx
    jz .Lofn_equal
    mov rcx,rdx
    cld
    repe cmpsb
    jne .Lofn_different
.Lofn_equal:
    xor eax,eax
    ret
.Lofn_different:
    mov eax,1
    ret

/* finish_map is {start, bytes, mapped, capacity}, four u64 words. */
.Lofn_unmap:
    push rbx
    mov rbx,rdi
    mov rdi,[rbx]
    test rdi,rdi
    jz .Lofn_unmap_zero
    mov rsi,[rbx+16]
    mov eax,11
    syscall
.Lofn_unmap_zero:
    xor eax,eax
    mov [rbx],rax
    mov [rbx+8],rax
    mov [rbx+16],rax
    mov [rbx+24],rax
    pop rbx
    ret

/* rdi=map, rsi=requested logical capacity. Preserve all old capacity bytes. */
.Lofn_resize:
    cmp rsi,[rdi+24]
    jbe .Lofn_resize_unchanged
    OFN_SAVE 24
    mov r12,rdi
    mov r13,rsi
    mov rax,-12289
    cmp r13,rax
    ja .Lofn_resize_failed
    lea r14,[r13+4095]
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
    jae .Lofn_resize_failed
    mov [rsp],rax
    lea rdi,[rax+4096]
    mov rsi,r14
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz .Lofn_resize_protect_failed
    mov rsi,[r12+8]
    test rsi,rsi
    jz .Lofn_resize_copied
    mov rdi,[rsp]
    add rdi,4096
    mov rcx,[r12+24]
    cld
    rep movsb
.Lofn_resize_copied:
    mov rdi,r12
    call .Lofn_unmap
    mov rax,[rsp]
    mov [r12],rax
    add rax,4096
    mov [r12+8],rax
    mov [r12+16],r15
    mov [r12+24],r13
    xor eax,eax
    OFN_RETURN 24
.Lofn_resize_protect_failed:
    mov rdi,[rsp]
    mov rsi,r15
    mov eax,11
    syscall
.Lofn_resize_failed:
    mov eax,-1
    OFN_RETURN 24
.Lofn_resize_unchanged:
    xor eax,eax
    ret

/* Validate extents by subtraction before forming the borrowed pointer. */
.Lofn_window:
    mov rax,[rdi+24]
    cmp rsi,rax
    ja .Lofn_window_bad
    sub rax,rsi
    cmp rdx,rax
    ja .Lofn_window_bad
    mov rax,[rdi+8]
    add rax,rsi
    ret
.Lofn_window_bad:
    xor eax,eax
    ret

.Lofn_growth:
    cmp qword ptr [rdi+24],32
    jb .Lofn_growth_bad
    mov rax,[rdi+8]
    mov r10,0x3230305357524748 /* HGRWS002 */
    cmp [rax],r10
    jne .Lofn_growth_bad
    cmp qword ptr [rax+24],0
    jne .Lofn_growth_bad
    mov rdx,[rax+8]
    cmp rdx,1
    je .Lofn_growth_work
    cmp rdx,2
    jne .Lofn_growth_bad
    jmp .Lofn_growth_target
.Lofn_growth_work:
    mov rdi,rsi
.Lofn_growth_target:
    mov rsi,[rax+16]
    cmp rsi,[rdi+24]
    jbe .Lofn_growth_bad
    jmp .Lofn_resize
.Lofn_growth_bad:
    mov eax,-1
    ret

/* pure(p,which,in,bytes,capacity,extent): one fresh guarded work map. */
.Lofn_pure:
    OFN_SAVE 40
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbx,r8
    mov rbp,r9
    xor eax,eax
    mov [rsp],rax
    mov [rsp+8],rax
    mov [rsp+16],rax
    mov [rsp+24],rax
    mov [rbp],rax
    mov eax,OFN_RESOURCE
    mov [rsp+32],rax
    mov rdi,rsp
    mov esi,4096
    call .Lofn_resize
    test eax,eax
    jnz .Lofn_pure_done
    mov esi,32
    cmp rbx,rsi
    cmova rsi,rbx
    lea rdi,[r12+OFN_LAST_OUTPUT]
    call .Lofn_resize
    test eax,eax
    jnz .Lofn_pure_done
    mov rbx,[r12+16]
    cmp r13,2
    jne .Lofn_pure_loop
    mov rbx,[r12+8]
.Lofn_pure_loop:
    mov rdi,r14
    mov rsi,r15
    mov rdx,[r12+OFN_LAST_OUTPUT+8]
    mov rcx,[r12+OFN_LAST_OUTPUT+24]
    mov r8,[rsp+8]
    mov r9,[rsp+24]
    call rbx
    mov [rsp+32],rax
    mov r10d,OFN_GROW
    cmp rax,r10
    jne .Lofn_pure_status
    lea rdi,[r12+OFN_LAST_OUTPUT]
    mov rsi,rsp
    call .Lofn_growth
    test eax,eax
    jz .Lofn_pure_loop
    mov eax,OFN_RESOURCE
    mov [rsp+32],rax
    jmp .Lofn_pure_done
.Lofn_pure_status:
    mov r10d,OFN_ERROR
    cmp rax,r10
    jae .Lofn_pure_done
    cmp qword ptr [r12+OFN_LAST_OUTPUT+24],32
    jb .Lofn_pure_bad
    mov rdx,[r12+OFN_LAST_OUTPUT+8]
    mov r10,0x31304d4746435248 /* HRCFGM01 */
    cmp [rdx],r10
    jne .Lofn_pure_bad
    mov rdx,[rdx+24]
    add rdx,32
    jc .Lofn_pure_bad
    cmp rdx,[r12+OFN_LAST_OUTPUT+24]
    ja .Lofn_pure_bad
    cmp r13,2
    je .Lofn_pure_completion
    cmp rax,32
    jne .Lofn_pure_bad
    jmp .Lofn_pure_extent
.Lofn_pure_completion:
    cmp rax,rdx
    jne .Lofn_pure_bad
.Lofn_pure_extent:
    mov [rbp],rdx
    jmp .Lofn_pure_done
.Lofn_pure_bad:
    mov eax,OFN_INVALID
    mov [rsp+32],rax
.Lofn_pure_done:
    mov rdi,rsp
    call .Lofn_unmap
    mov rax,[rsp+32]
    OFN_RETURN 40

/* child uses the original six mechanical actions, with no owner decisions. */
.Lofn_child:
    OFN_SAVE 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbx,r8
    mov rbp,r9
    mov qword ptr [rbp],0
    test r13,r13
    jz .Lofn_child_config
    cmp r13,1
    je .Lofn_child_clock
    cmp r13,2
    je .Lofn_child_pure
    cmp r13,5
    je .Lofn_child_pure
    cmp r13,3
    je .Lofn_child_start
    cmp r13,4
    je .Lofn_child_poll
    jmp .Lofn_child_bad
.Lofn_child_config:
    cmp r15,24
    jne .Lofn_child_bad
    mov r10,0x3130514746435248 /* HRCFGQ01 */
    cmp [r14],r10
    jne .Lofn_child_bad
    cmp qword ptr [r14+8],6
    jne .Lofn_child_bad
    cmp qword ptr [r14+16],0
    jne .Lofn_child_bad
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov rdi,[r12+32]
    mov rsi,r14
    mov rdx,r15
    mov rcx,rsp
    lea r8,[rsp+8]
    call qword ptr [r12+24]
    mov eax,eax /* The installed query ABI returns uint32_t. */
    mov rbx,rax
    mov r10d,OFN_ERROR
    cmp rax,r10
    jb .Lofn_child_config_ok
    cmp qword ptr [rsp+8],0
    jne .Lofn_child_bad
    jmp .Lofn_child_return
.Lofn_child_config_ok:
    cmp qword ptr [rsp],0
    je .Lofn_child_bad
    cmp [rsp+8],rax
    jne .Lofn_child_bad
    cmp rax,32
    jb .Lofn_child_bad
    lea rdi,[r12+OFN_LAST_OUTPUT]
    mov rsi,rax
    call .Lofn_resize
    test eax,eax
    jnz .Lofn_child_resource
    mov rdi,[r12+OFN_LAST_OUTPUT+8]
    mov rsi,[rsp]
    mov rcx,[rsp+8]
    cld
    rep movsb
    mov rax,[rsp+8]
    mov [rbp],rax
    mov rax,rbx
    jmp .Lofn_child_return
.Lofn_child_clock:
    cmp r15,8
    jne .Lofn_child_bad
    mov r10,0x31304353464f4a50 /* PJOFSC01 */
    cmp [r14],r10
    jne .Lofn_child_bad
    lea rdi,[r12+OFN_LAST_OUTPUT]
    mov esi,40
    call .Lofn_resize
    test eax,eax
    jnz .Lofn_child_resource
    mov qword ptr [rsp+16],0
    mov qword ptr [rsp+24],0
    xor edi,edi
    lea rsi,[rsp+16]
.ifdef HIA_OBSERVATION_FINISH_NATIVE_TEST_CLOCK
    call hia_observation_finish_native_clock_observed
.else
    mov eax,228
    syscall
.endif
    xor edx,edx
    xor ecx,ecx
    test rax,rax
    jz .Lofn_child_clock_frame
    mov edx,1
    neg rax
    mov rcx,rax
.Lofn_child_clock_frame:
    mov rdi,[r12+OFN_LAST_OUTPUT+8]
    mov r10,0x31305453464f4a50 /* PJOFST01 */
    mov [rdi],r10
    mov [rdi+8],rdx
    mov [rdi+16],rcx
    mov rax,[rsp+16]
    mov [rdi+24],rax
    mov rax,[rsp+24]
    mov [rdi+32],rax
    mov qword ptr [rbp],40
    mov eax,40
    jmp .Lofn_child_return
.Lofn_child_pure:
    mov rdi,r12
    mov rsi,r13
    mov rdx,r14
    mov rcx,r15
    mov r8,rbx
    mov r9,rbp
    call .Lofn_pure
    jmp .Lofn_child_return
.Lofn_child_start:
    cmp qword ptr [r12+48],0
    jne .Lofn_child_bad
    lea rdi,[r12+OFN_LAST_OUTPUT]
    mov esi,16
    call .Lofn_resize
    test eax,eax
    jnz .Lofn_child_resource
    mov rdi,[r12+40]
    mov rsi,r14
    mov rdx,r15
    call runtime_observation_audit_start_native
    mov [r12+48],rax
    inc qword ptr [r12+OFN_TRACE+40]
    xor edx,edx
    test rax,rax
    setz dl
    mov rdi,[r12+OFN_LAST_OUTPUT+8]
    mov r10,0x31304253464f4a50 /* PJOFSB01 */
    mov [rdi],r10
    mov [rdi+8],rdx
    mov qword ptr [rbp],16
    mov eax,16
    jmp .Lofn_child_return
.Lofn_child_poll:
    cmp r15,8
    jne .Lofn_child_bad
    mov r10,0x31305053464f4a50 /* PJOFSP01 */
    cmp [r14],r10
    jne .Lofn_child_bad
    cmp qword ptr [r12+48],0
    je .Lofn_child_bad
    lea rdi,[r12+OFN_LAST_OUTPUT]
    mov esi,16
    call .Lofn_resize
    test eax,eax
    jnz .Lofn_child_resource
    mov qword ptr [rsp+32],0
    mov rdi,[r12+48]
    lea rsi,[rsp+32]
    call runtime_observation_audit_poll_native
    mov eax,eax
    inc qword ptr [r12+OFN_TRACE+48]
    mov r10d,OFN_WAIT
    cmp rax,r10
    je .Lofn_child_return
    test rax,rax
    jnz .Lofn_child_poll_error
    cmp qword ptr [rsp+32],1
    ja .Lofn_child_bad
    mov rdi,[r12+48]
    call runtime_observation_audit_drop_native
    mov eax,eax
    test rax,rax
    jnz .Lofn_child_drop_error
    mov qword ptr [r12+48],0
    mov rdi,[r12+OFN_LAST_OUTPUT+8]
    mov r10,0x31305253464f4a50 /* PJOFSR01 */
    mov [rdi],r10
    mov rax,[rsp+32]
    mov [rdi+8],rax
    mov qword ptr [rbp],16
    mov eax,16
    jmp .Lofn_child_return
.Lofn_child_poll_error:
    mov r10d,OFN_ERROR
    cmp rax,r10
    jb .Lofn_child_bad
    jmp .Lofn_child_return
.Lofn_child_drop_error:
    mov r10d,OFN_ERROR
    cmp rax,r10
    jae .Lofn_child_return
    mov eax,OFN_FAULT
    jmp .Lofn_child_return
.Lofn_child_resource:
    mov eax,OFN_RESOURCE
    jmp .Lofn_child_return
.Lofn_child_bad:
    mov eax,OFN_INVALID
.Lofn_child_return:
    OFN_RETURN 56

OFN_PUBLIC runtime_observation_finish_new_native
    test rdi,rdi
    jz .Lofn_new_bad
    cmp qword ptr [rdi],0
    je .Lofn_new_bad
    cmp qword ptr [rdi+8],0
    je .Lofn_new_bad
    cmp qword ptr [rdi+16],0
    je .Lofn_new_bad
    test rsi,rsi
    jz .Lofn_new_bad
    test rdx,rdx
    jz .Lofn_new_bad
    test rcx,rcx
    jz .Lofn_new_bad
    OFN_SAVE 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    xor edi,edi
    mov esi,4096
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lofn_new_failed
    mov rdx,[r12]
    mov [rax],rdx
    mov rdx,[r12+8]
    mov [rax+8],rdx
    mov rdx,[r12+16]
    mov [rax+16],rdx
    mov [rax+24],r13
    mov [rax+32],r14
    mov [rax+40],r15
    OFN_RETURN 8
.Lofn_new_failed:
    xor eax,eax
    OFN_RETURN 8
.Lofn_new_bad:
    xor eax,eax
    ret

OFN_PUBLIC runtime_observation_finish_start_native
    OFN_SAVE 24
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbx,r8
    mov rbp,r9
    call .Lofn_enter
    test eax,eax
    jnz .Lofn_start_not_entered
    mov eax,OFN_INVALID
    mov [rsp+8],rax
    cmp dword ptr [r12+OFN_STATE],0
    jne .Lofn_start_done
    test r14,r14
    jz .Lofn_start_done
    test rbx,rbx
    jz .Lofn_start_done
    mov rax,r15
    add rax,rbp
    jc .Lofn_start_done
    add rax,64
    jc .Lofn_start_done
    cmp rax,-1
    je .Lofn_start_done
    mov [rsp],rax
    lea rdi,[r12+OFN_INPUT]
    mov rsi,rax
    call .Lofn_resize
    test eax,eax
    jnz .Lofn_start_resource
    lea rdi,[r12+OFN_WORK]
    mov esi,4096
    call .Lofn_resize
    test eax,eax
    jnz .Lofn_start_resource
    lea rdi,[r12+OFN_OUT]
    mov esi,4096
    call .Lofn_resize
    test eax,eax
    jnz .Lofn_start_resource
    mov rdi,[r12+OFN_INPUT+8]
    xor eax,eax
    mov ecx,8
    cld
    rep stosq
    mov rdx,[r12+OFN_INPUT+8]
    mov rax,0x31305153464f4a50 /* PJOFSQ01 */
    mov [rdx],rax
    mov [rdx+8],r13
    mov [rdx+16],r15
    mov [rdx+24],rbp
    lea rdi,[rdx+64]
    mov rsi,r14
    mov rcx,r15
    rep movsb
    mov rsi,rbx
    mov rcx,rbp
    rep movsb
    mov rax,[rsp]
    mov [r12+OFN_INPUT_EXTENT],rax
    mov dword ptr [r12+OFN_STATE],1
    mov eax,OFN_WAIT
    mov [r12+OFN_CODE],rax
    mov qword ptr [rsp+8],0
    jmp .Lofn_start_done
.Lofn_start_resource:
    mov eax,OFN_RESOURCE
    mov [rsp+8],rax
.Lofn_start_done:
    mov rdi,r12
    call .Lofn_leave
    mov eax,[rsp+8]
    OFN_RETURN 24
.Lofn_start_not_entered:
    mov eax,OFN_INVALID
    OFN_RETURN 24

OFN_PUBLIC runtime_observation_finish_poll_native
    test rsi,rsi
    jz .Lofn_poll_not_entered_leaf
    OFN_SAVE 8
    mov r12,rdi
    mov r13,rsi
    call .Lofn_enter
    test eax,eax
    jnz .Lofn_poll_not_entered
    xor eax,eax
    mov [r13],rax
    mov [r13+8],rax
    mov [r13+16],rax
    mov ebp,OFN_INVALID
    cmp dword ptr [r12+OFN_STATE],2
    je .Lofn_poll_ready
    cmp dword ptr [r12+OFN_STATE],3
    je .Lofn_poll_ready
    cmp dword ptr [r12+OFN_STATE],1
    jne .Lofn_poll_done
.Lofn_poll_loop:
    cmp dword ptr [r12+OFN_PENDING],0
    jne .Lofn_poll_action
    mov rdi,[r12+OFN_INPUT+8]
    mov rsi,[r12+OFN_INPUT_EXTENT]
    mov rdx,[r12+OFN_OUT+8]
    mov rcx,[r12+OFN_OUT+24]
    mov r8,[r12+OFN_WORK+8]
    mov r9,[r12+OFN_WORK+24]
    call qword ptr [r12]
    mov rbp,rax
    mov r10d,OFN_GROW
    cmp rax,r10
    je .Lofn_poll_grow
    mov r10d,OFN_CALL
    cmp rax,r10
    jne .Lofn_poll_complete
.Lofn_poll_action:
    lea rdi,[r12+OFN_WORK]
    mov esi,256
    mov edx,112
    call .Lofn_window
    test rax,rax
    jz .Lofn_poll_invalid
    mov rbx,rax
    mov r10,0x31304153464f4a50 /* PJOFSA01 */
    cmp [rbx],r10
    jne .Lofn_poll_invalid
    cmp qword ptr [rbx+24],1
    ja .Lofn_poll_invalid
    mov rax,[rbx+64]
    or rax,[rbx+72]
    or rax,[rbx+80]
    or rax,[rbx+88]
    or rax,[rbx+96]
    or rax,[rbx+104]
    jnz .Lofn_poll_invalid
    lea rdi,[r12+OFN_WORK]
    mov rsi,[rbx+32]
    mov rdx,[rbx+40]
    call .Lofn_window
    test rax,rax
    jz .Lofn_poll_invalid
    mov r14,rax
    lea rdi,[r12+OFN_WORK]
    mov rsi,[rbx+48]
    mov rdx,[rbx+56]
    call .Lofn_window
    test rax,rax
    jz .Lofn_poll_invalid
    mov r15,rax
    cmp qword ptr [rbx+24],0
    jne .Lofn_poll_delivery
    mov rax,[r12+OFN_STEPS]
    inc rax
    cmp [rbx+8],rax
    jne .Lofn_poll_invalid
    cmp qword ptr [rbx+16],5
    ja .Lofn_poll_invalid
    cmp dword ptr [r12+OFN_PENDING],0
    je .Lofn_poll_capture
    mov rax,[r12+OFN_LAST_SEQUENCE]
    cmp [rbx+8],rax
    jne .Lofn_poll_invalid
    cmp qword ptr [rbx+16],4
    jne .Lofn_poll_invalid
    mov rdx,[r12+OFN_LAST_INPUT_EXTENT]
    cmp [rbx+40],rdx
    jne .Lofn_poll_invalid
    mov rdi,r14
    mov rsi,[r12+OFN_LAST_INPUT+8]
    call .Lofn_compare
    test eax,eax
    jnz .Lofn_poll_invalid
    jmp .Lofn_poll_invoke
.Lofn_poll_capture:
    lea rdi,[r12+OFN_LAST_INPUT]
    mov rsi,[rbx+40]
    call .Lofn_resize
    test eax,eax
    jnz .Lofn_poll_resource
    mov rdi,[r12+OFN_LAST_INPUT+8]
    mov rsi,r14
    mov rcx,[rbx+40]
    cld
    rep movsb
    mov rax,[rbx+8]
    mov [r12+OFN_LAST_SEQUENCE],rax
    mov rax,[rbx+16]
    mov [r12+OFN_LAST_CHILD],rax
    mov rax,[rbx+40]
    mov [r12+OFN_LAST_INPUT_EXTENT],rax
.Lofn_poll_invoke:
    mov qword ptr [r12+OFN_LAST_EXTENT],0
    mov rdi,r12
    mov rsi,[rbx+16]
    mov rdx,r14
    mov rcx,[rbx+40]
    mov r8,[rbx+56]
    lea r9,[r12+OFN_LAST_EXTENT]
    call .Lofn_child
    mov [r12+OFN_LAST_CODE],rax
    mov [r12+OFN_TRACE+24],rax
    mov rdx,[rbx+8]
    mov [r12+OFN_TRACE],rdx
    mov rdx,[r12+OFN_WORK+8]
    mov rdx,[rdx+8]
    mov [r12+OFN_TRACE+8],rdx
    mov rdx,[rbx+16]
    mov [r12+OFN_TRACE+16],rdx
    mov rdx,[r12+OFN_LAST_EXTENT]
    mov [r12+OFN_TRACE+32],rdx
    mov r10d,OFN_WAIT
    cmp rax,r10
    jne .Lofn_poll_child_done
    cmp qword ptr [rbx+16],4
    jne .Lofn_poll_invalid
    test rdx,rdx
    jnz .Lofn_poll_invalid
    mov dword ptr [r12+OFN_PENDING],1
    mov ebp,OFN_WAIT
    jmp .Lofn_poll_done
.Lofn_poll_child_done:
    mov dword ptr [r12+OFN_PENDING],0
    inc qword ptr [r12+OFN_STEPS]
    jmp .Lofn_poll_reply
.Lofn_poll_delivery:
    cmp dword ptr [r12+OFN_PENDING],0
    jne .Lofn_poll_invalid
    mov rax,[r12+OFN_LAST_SEQUENCE]
    cmp [rbx+8],rax
    jne .Lofn_poll_invalid
    mov rax,[r12+OFN_LAST_CHILD]
    cmp [rbx+16],rax
    jne .Lofn_poll_invalid
    mov rdx,[r12+OFN_LAST_INPUT_EXTENT]
    cmp [rbx+40],rdx
    jne .Lofn_poll_invalid
    mov rdi,r14
    mov rsi,[r12+OFN_LAST_INPUT+8]
    call .Lofn_compare
    test eax,eax
    jnz .Lofn_poll_invalid
    inc qword ptr [r12+OFN_TRACE+56]
.Lofn_poll_reply:
    mov rax,[rbx+8]
    mov [rbx+64],rax
    mov rax,[r12+OFN_LAST_EXTENT]
    cmp rax,[rbx+56]
    ja .Lofn_poll_reply_short
    test rax,rax
    jz .Lofn_poll_reply_copied
    mov rdi,r15
    mov rsi,[r12+OFN_LAST_OUTPUT+8]
    mov rcx,rax
    cld
    rep movsb
.Lofn_poll_reply_copied:
    mov rax,[r12+OFN_LAST_CODE]
    mov [rbx+72],rax
    mov rax,[r12+OFN_LAST_EXTENT]
    mov [rbx+96],rax
    jmp .Lofn_poll_loop
.Lofn_poll_reply_short:
    mov [rbx+96],rax
    mov eax,OFN_DELIVERY
    mov [rbx+72],rax
    jmp .Lofn_poll_loop
.Lofn_poll_grow:
    lea rdi,[r12+OFN_OUT]
    lea rsi,[r12+OFN_WORK]
    call .Lofn_growth
    test eax,eax
    jz .Lofn_poll_loop
.Lofn_poll_resource:
    mov ebp,OFN_RESOURCE
    jmp .Lofn_poll_complete
.Lofn_poll_invalid:
    mov ebp,OFN_INVALID
.Lofn_poll_complete:
    mov qword ptr [r12+OFN_EXTENT],0
    cmp rbp,32
    jne .Lofn_poll_nonmessage
    mov rax,[r12+OFN_OUT+8]
    mov r10,0x31304d4746435248
    cmp [rax],r10
    jne .Lofn_poll_invalid_complete
    mov rax,[rax+24]
    add rax,32
    jc .Lofn_poll_invalid_complete
    cmp rax,[r12+OFN_OUT+24]
    ja .Lofn_poll_invalid_complete
    mov [r12+OFN_EXTENT],rax
    jmp .Lofn_poll_store
.Lofn_poll_nonmessage:
    mov r10d,OFN_ERROR
    cmp rbp,r10
    jae .Lofn_poll_store
.Lofn_poll_invalid_complete:
    mov ebp,OFN_INVALID
.Lofn_poll_store:
    mov [r12+OFN_CODE],rbp
    mov dword ptr [r12+OFN_STATE],2
.Lofn_poll_ready:
    mov rbp,[r12+OFN_CODE]
    mov rdx,[r12+OFN_EXTENT]
    xor eax,eax
    test rdx,rdx
    jz .Lofn_poll_view
    mov rax,[r12+OFN_OUT+8]
.Lofn_poll_view:
    mov [r13],rax
    mov [r13+8],rdx
    mov [r13+16],rbp
.Lofn_poll_done:
    mov rdi,r12
    call .Lofn_leave
    mov eax,ebp
    OFN_RETURN 8
.Lofn_poll_not_entered:
    mov eax,OFN_INVALID
    OFN_RETURN 8
.Lofn_poll_not_entered_leaf:
    mov eax,OFN_INVALID
    ret

OFN_PUBLIC runtime_observation_finish_result_native
    test rsi,rsi
    jz .Lofn_result_bad_leaf
    test rcx,rcx
    jz .Lofn_result_bad_leaf
    OFN_SAVE 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    call .Lofn_enter
    test eax,eax
    jnz .Lofn_result_bad
    mov qword ptr [r15],0
    mov ebp,OFN_INVALID
    cmp dword ptr [r12+OFN_STATE],2
    je .Lofn_result_ready
    cmp dword ptr [r12+OFN_STATE],3
    jne .Lofn_result_done
.Lofn_result_ready:
    cmp r14,[r12+OFN_EXTENT]
    jb .Lofn_result_short
    mov rcx,[r12+OFN_EXTENT]
    test rcx,rcx
    jz .Lofn_result_copied
    mov rdi,r13
    mov rsi,[r12+OFN_OUT+8]
    cld
    rep movsb
.Lofn_result_copied:
    mov rax,[r12+OFN_EXTENT]
    mov [r15],rax
    mov rbp,[r12+OFN_CODE]
    jmp .Lofn_result_done
.Lofn_result_short:
    mov ebp,OFN_SHORT
.Lofn_result_done:
    mov rdi,r12
    call .Lofn_leave
    mov eax,ebp
    OFN_RETURN 8
.Lofn_result_bad:
    mov eax,OFN_INVALID
    OFN_RETURN 8
.Lofn_result_bad_leaf:
    mov eax,OFN_INVALID
    ret

OFN_PUBLIC runtime_observation_finish_trace_native
    test rsi,rsi
    jz .Lofn_trace_bad_leaf
    OFN_SAVE 8
    mov r12,rdi
    mov r13,rsi
    call .Lofn_enter
    test eax,eax
    jnz .Lofn_trace_bad
    mov rdi,r13
    lea rsi,[r12+OFN_TRACE]
    mov ecx,8
    cld
    rep movsq
    mov rdi,r12
    call .Lofn_leave
    xor eax,eax
    OFN_RETURN 8
.Lofn_trace_bad:
    mov eax,OFN_INVALID
    OFN_RETURN 8
.Lofn_trace_bad_leaf:
    mov eax,OFN_INVALID
    ret

OFN_PUBLIC runtime_observation_finish_drop_native
    OFN_SAVE 8
    mov r12,rdi
    call .Lofn_enter
    test eax,eax
    jnz .Lofn_drop_bad
    mov ebp,OFN_INVALID
    cmp dword ptr [r12+OFN_STATE],1
    je .Lofn_drop_active
    cmp dword ptr [r12+OFN_STATE],2
    jne .Lofn_drop_done
.Lofn_drop_active:
    xor ebp,ebp
    mov rdi,[r12+48]
    test rdi,rdi
    jz .Lofn_drop_retire
    call runtime_observation_audit_drop_native
    mov ebp,eax
    test ebp,ebp
    jnz .Lofn_drop_done
.Lofn_drop_retire:
    mov qword ptr [r12+48],0
    mov dword ptr [r12+OFN_STATE],3
    mov eax,OFN_CANCELLED
    mov [r12+OFN_CODE],rax
    mov qword ptr [r12+OFN_EXTENT],0
.Lofn_drop_done:
    mov rdi,r12
    call .Lofn_leave
    mov eax,ebp
    OFN_RETURN 8
.Lofn_drop_bad:
    mov eax,OFN_INVALID
    OFN_RETURN 8

OFN_PUBLIC runtime_observation_finish_reset_native
    OFN_SAVE 8
    mov r12,rdi
    call .Lofn_enter
    test eax,eax
    jnz .Lofn_reset_bad
    cmp dword ptr [r12+OFN_STATE],1
    je .Lofn_reset_refuse
    cmp qword ptr [r12+48],0
    jne .Lofn_reset_refuse
    lea rbx,[r12+OFN_INPUT]
    lea rbp,[r12+OFN_TRACE]
.Lofn_reset_maps:
    mov rdi,rbx
    call .Lofn_unmap
    add rbx,32
    cmp rbx,rbp
    jb .Lofn_reset_maps
    mov dword ptr [r12+OFN_STATE],0
    mov dword ptr [r12+OFN_PENDING],0
    lea rdi,[r12+OFN_CODE]
    mov ecx,9
    xor eax,eax
    cld
    rep stosq
    lea rdi,[r12+OFN_TRACE]
    mov ecx,8
    rep stosq
    mov rdi,r12
    call .Lofn_leave
    xor eax,eax
    OFN_RETURN 8
.Lofn_reset_refuse:
    mov rdi,r12
    call .Lofn_leave
.Lofn_reset_bad:
    mov eax,OFN_INVALID
    OFN_RETURN 8

OFN_PUBLIC runtime_observation_finish_free_native
    push rbx
    mov rbx,rdi
    call runtime_observation_finish_reset_native
    test eax,eax
    jnz .Lofn_free_done
    mov rdi,rbx
    mov esi,4096
    mov eax,11
    syscall
    xor eax,eax
.Lofn_free_done:
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
