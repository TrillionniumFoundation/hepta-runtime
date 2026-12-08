/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Mechanical native carrier for the unchanged audit mkdir HIA owner.
 * This file allocates no availability cell and implements no path/fallback policy.
 */
.intel_syntax noprefix
.section .text
.global runtime_observation_audit_mkdir_native
.hidden runtime_observation_audit_mkdir_native
.type runtime_observation_audit_mkdir_native,@function

/* SysV: image, process anchor, input, input bytes, output, output capacity.
 * r12 image, r13 anchor, r14 input copy, r15 HIA work, rbp input bytes,
 * rbx work bytes. Locals: output0, code24, sequence32, source40,
 * answer48..79, metadata80..335, action336, argument344,
 * value352, errno360, mode368. No C runtime or TLS is referenced.
 */
runtime_observation_audit_mkdir_native:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,376
    mov r12,rdi
    mov r13,rsi
    mov [rsp+40],rdx
    mov rbp,rcx
    mov [rsp],r8
    xor r14d,r14d
    xor r15d,r15d
    mov qword ptr [rsp+32],0
    test r12,r12
    jz .Loam_invalid
    test r13,r13
    jz .Loam_invalid
    test rdx,rdx
    jz .Loam_invalid
    test r8,r8
    jz .Loam_invalid
    cmp rbp,64
    jb .Loam_invalid
    mov rax,0x3130514d55414a50 /* PJAUMQ01 */
    cmp [rdx],rax
    jne .Loam_invalid
    lea rax,[rbp-64]
    cmp [rdx+24],rax
    jne .Loam_invalid
    mov rcx,1844674407370955109 /* (SIZE_MAX - 522) / 10 */
    cmp rax,rcx
    ja .Loam_resource
    cmp r9,32
    jb .Loam_short
    imul rbx,rax,10
    add rbx,522
    mov rdi,r13
    call hia_runtime_statx_native_validate
    test eax,eax
    jnz .Loam_invalid
    /* Anonymous mappings supply zeroed private input/work storage. */
    xor edi,edi
    mov rsi,rbp
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Loam_resource
    mov r14,rax
    xor edi,edi
    mov rsi,rbx
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Loam_resource
    mov r15,rax
    mov rdi,r14
    mov rsi,[rsp+40]
    mov rcx,rbp
    cld
    rep movsb
    lea rdi,[rsp+48]
    mov rax,0xa5a5a5a5a5a5a5a5
    mov ecx,4
    rep stosq
.Loam_step:
    mov rdi,r14
    mov rsi,rbp
    lea rdx,[rsp+48]
    mov ecx,32
    mov r8,r15
    mov r9,rbx
    call r12
    mov edx,0xfffffffd
    cmp rax,rdx
    jne .Loam_result
    lea rdx,[r15+96]
    mov rax,0x3158464d55414a50 /* PJAUMFX1 */
    cmp [rdx],rax
    jne .Loam_invalid
    mov rax,[rsp+32]
    inc rax
    cmp [rdx+8],rax
    jne .Loam_invalid
    mov rax,[rdx+16]
    cmp rax,1
    jb .Loam_invalid
    cmp rax,6
    ja .Loam_invalid
    mov [rsp+336],rax
    mov rax,[rdx+40]
    mov [rsp+344],rax
    mov rax,[rdx+48]
    or rax,[rdx+56]
    or rax,[rdx+64]
    or rax,[rdx+72]
    or rax,[rdx+80]
    or rax,[rdx+88]
    jnz .Loam_invalid
.ifdef HIA_OBSERVATION_AUDIT_NATIVE_OBSERVED
    mov eax,186
    syscall
    mov rdi,rax
    mov rsi,[rsp+32]
    inc rsi
    mov rdx,[rsp+336]
    call hia_observation_audit_mkdir_native_observed
.endif
    mov qword ptr [rsp+352],0
    mov qword ptr [rsp+360],0
    mov qword ptr [rsp+368],0
    lea rdx,[r15+96]
    mov rax,[rsp+336]
    cmp rax,5
    jae .Loam_atomic
    lea rdi,[rsp+80]
    xor eax,eax
    mov ecx,32
    cld
    rep stosq
    cmp qword ptr [rsp+336],3
    je .Loam_probe
    mov rax,[rdx+24]
    mov rcx,[rdx+32]
    cmp rax,rbx
    jae .Loam_invalid
    mov rdi,rbx
    sub rdi,rax
    cmp rcx,rdi
    jae .Loam_invalid
    lea rsi,[r15+rax]
    cmp byte ptr [rsi+rcx],0
    jne .Loam_invalid
    mov rdi,rsi
    xor eax,eax
    /* memchr over the complete admitted prefix, excluding its terminator. */
    test rcx,rcx
    jz .Loam_path_valid
    repne scasb
    je .Loam_invalid
.Loam_path_valid:
    mov rax,[rsp+336]
    cmp rax,1
    je .Loam_mkdir
    cmp rax,2
    je .Loam_statx
    cmp qword ptr [rsp+344],0
    jne .Loam_invalid
    mov edi,-100
    lea rdx,[rsp+80]
    xor r10d,r10d
    mov eax,262
    syscall
    jmp .Loam_effect_result
.Loam_mkdir:
    cmp qword ptr [rsp+344],511
    jne .Loam_invalid
    mov rdi,rsi
    mov esi,511
    mov eax,83
    syscall
    jmp .Loam_effect_result
.Loam_statx:
    cmp qword ptr [rsp+344],4095
    jne .Loam_invalid
    mov edi,-100
    xor edx,edx
    mov r10d,4095
    lea r8,[rsp+80]
    mov eax,332
    syscall
    jmp .Loam_effect_result
.Loam_probe:
    mov rax,[rdx+24]
    or rax,[rdx+32]
    jnz .Loam_invalid
    cmp qword ptr [rsp+344],4095
    jne .Loam_invalid
    xor edi,edi
    xor esi,esi
    xor edx,edx
    mov r10d,4095
    xor r8d,r8d
    mov eax,332
    syscall
.Loam_effect_result:
    test rax,rax
    jz .Loam_effect_success
    cmp rax,-4095
    jb .Loam_invalid
    mov [rsp+352],rax
    neg rax
    mov [rsp+360],rax
    jmp .Loam_ack
.Loam_effect_success:
    cmp qword ptr [rsp+336],2
    je .Loam_statx_mode
    cmp qword ptr [rsp+336],4
    jne .Loam_ack
    mov eax,[rsp+104]
    mov [rsp+368],rax
    jmp .Loam_ack
.Loam_statx_mode:
    movzx eax,word ptr [rsp+108]
    mov [rsp+368],rax
    jmp .Loam_ack
.Loam_atomic:
    mov rax,[rdx+24]
    or rax,[rdx+32]
    jnz .Loam_invalid
    mov rdi,r13
    cmp qword ptr [rsp+336],5
    jne .Loam_atomic_store
    cmp qword ptr [rsp+344],0
    jne .Loam_invalid
    lea rsi,[rsp+352]
    call hia_runtime_statx_native_load
    test eax,eax
    jnz .Loam_invalid
    jmp .Loam_ack
.Loam_atomic_store:
    mov rsi,[rsp+344]
    cmp rsi,1
    jb .Loam_invalid
    cmp rsi,2
    ja .Loam_invalid
    call hia_runtime_statx_native_store
    test eax,eax
    jnz .Loam_invalid
.Loam_ack:
    lea rdx,[r15+96]
    mov qword ptr [rdx+48],1
    mov rax,[rsp+352]
    mov [rdx+56],rax
    mov rax,[rsp+360]
    mov [rdx+64],rax
    mov rax,[rsp+368]
    mov [rdx+72],rax
    mov qword ptr [r14+8],2
    mov qword ptr [r14+16],0
    inc qword ptr [rsp+32]
    jmp .Loam_step
.Loam_result:
    cmp rax,32
    jne .Loam_result_error
    mov rax,0x3130524d55414a50 /* PJAUMR01 */
    cmp [rsp+48],rax
    jne .Loam_invalid
    cmp qword ptr [rsp+56],2
    ja .Loam_invalid
    cmp qword ptr [rsp+72],0
    jne .Loam_invalid
    mov rdi,[rsp]
    lea rsi,[rsp+48]
    mov ecx,4
    cld
    rep movsq
    mov eax,32
    jmp .Loam_done
.Loam_result_error:
    mov edx,eax
    cmp rax,rdx
    jne .Loam_invalid
    cmp eax,0xffff0000
    jb .Loam_invalid
    jmp .Loam_done
.Loam_invalid:
    mov eax,0xffffffff
    jmp .Loam_done
.Loam_resource:
    mov eax,0xfffffffc
    jmp .Loam_done
.Loam_short:
    mov eax,0xfffffffe
.Loam_done:
    mov [rsp+24],rax
    test r14,r14
    jz .Loam_unmap_work
    mov rdi,r14
    mov rsi,rbp
    mov eax,11
    syscall
.Loam_unmap_work:
    test r15,r15
    jz .Loam_return
    mov rdi,r15
    mov rsi,rbx
    mov eax,11
    syscall
.Loam_return:
    mov eax,[rsp+24]
    add rsp,376
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.size runtime_observation_audit_mkdir_native,.-runtime_observation_audit_mkdir_native
.section .note.GNU-stack,"",@progbits
