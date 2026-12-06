/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Mechanical connection to the existing process-owned SSH actor.
 * The command and input are the complete result of the admitted HIA command
 * owner. The deadline was established by the original public operation.
 * No clock, process, replacement actor, environment or deadline is created.
 * RS_SUBMIT is generated from the same admitted ELF as public_read_ssh.S.
 */
.intel_syntax noprefix
.section .text
.macro ODS_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
.endm
.macro ODS_RETURN
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm

/* hub, borrowed environment pointer*, extent*, count*.
 * The borrow belongs to the original shared hub and ends before hub teardown.
 * This does not accept an environment supplied in public tool arguments. */
.global runtime_observation_direct_environment_native
.hidden runtime_observation_direct_environment_native
.type runtime_observation_direct_environment_native,@function
runtime_observation_direct_environment_native:
    test rsi,rsi
    jz .Lods_environment_invalid
    test rdx,rdx
    jz .Lods_environment_invalid
    test rcx,rcx
    jz .Lods_environment_invalid
    mov qword ptr [rsi],0
    mov qword ptr [rdx],0
    mov qword ptr [rcx],0
    test rdi,rdi
    jz .Lods_environment_invalid
    mov rax,0x3142554848535248 /* original HRSHHUB1 */
    cmp [rdi],rax
    jne .Lods_environment_invalid
    mov r8,[rdi+112]
    cmp r8,[rdi+104]
    ja .Lods_environment_invalid
    mov r9,[rdi+120]
    mov r10,r9
    shl r10,3
    mov rax,r10
    shr rax,3
    cmp rax,r9
    jne .Lods_environment_invalid
    add r10,r9
    jc .Lods_environment_invalid
    cmp r10,r8
    ja .Lods_environment_invalid
    mov r11,[rdi+96]
    test r8,r8
    jz .Lods_environment_empty
    test r11,r11
    jz .Lods_environment_invalid
    mov rax,r11
    add rax,r8
    jc .Lods_environment_invalid
    mov [rsi],r11
.Lods_environment_empty:
    mov [rdx],r8
    mov [rcx],r9
    xor eax,eax
    ret
.Lods_environment_invalid:
    mov rax,-22
    ret
.size runtime_observation_direct_environment_native,.-runtime_observation_direct_environment_native

/* zeroed 4096-byte original request context, original shared hub,
 * complete PJODCR01 span, extent, original deadline low/high.
 * 0: original future (or original-format early error) is now pollable.
 * negative errno: no caller future was installed; reset this same context.
 * The original actor copies both command and input during submit. */
.global runtime_observation_direct_start_native
.hidden runtime_observation_direct_start_native
.type runtime_observation_direct_start_native,@function
runtime_observation_direct_start_native:
    ODS_SAVE
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    test r12,r12
    jz .Lods_start_invalid
    test r13,r13
    jz .Lods_start_invalid
    test r14,r14
    jz .Lods_start_invalid
    cmp r15,64
    jb .Lods_start_invalid
    mov rax,r14
    add rax,r15
    jc .Lods_start_invalid
    mov rax,0x3142554848535248
    cmp [r13],rax
    jne .Lods_start_invalid
    cmp qword ptr [r13+8],0
    je .Lods_start_invalid
    cmp qword ptr [r13+24],0
    je .Lods_start_invalid
    mov rax,0x31305243444f4a50 /* PJODCR01 */
    cmp [r14],rax
    jne .Lods_start_invalid
    cmp qword ptr [r14+48],0
    jne .Lods_start_invalid
    cmp qword ptr [r14+56],0
    jne .Lods_start_invalid
    mov rbx,[r14+16]
    mov rbp,[r14+24]
    mov rax,[r14+8]
    cmp rax,1
    ja .Lods_start_invalid
    je .Lods_start_error_frame
    cmp rbx,64
    jb .Lods_start_invalid
    cmp qword ptr [r14+32],0
    jne .Lods_start_invalid
    cmp qword ptr [r14+40],0
    jne .Lods_start_invalid
    mov rax,r15
    sub rax,64
    cmp rbx,rax
    ja .Lods_start_invalid
    sub rax,rbx
    cmp rbp,rax
    jne .Lods_start_invalid
    mov rax,0x3130444d43445348 /* original HSDCMD01 */
    cmp [r14+64],rax
    jne .Lods_start_invalid
    cmp [r14+104],rbx
    jne .Lods_start_invalid
    jmp .Lods_start_context
.Lods_start_error_frame:
    cmp r15,64
    jne .Lods_start_invalid
    test rbx,rbx
    jnz .Lods_start_invalid
    test rbp,rbp
    jnz .Lods_start_invalid
    cmp qword ptr [r14+32],205
    jne .Lods_start_invalid
    cmp qword ptr [r14+40],0
    jne .Lods_start_invalid
.Lods_start_context:
    /* Require the entire fresh context, including callback/options words. */
    mov rdi,r12
    mov ecx,512
    xor eax,eax
    cld
    repe scasq
    jne .Lods_start_invalid
    mov rax,0x3154534853535248 /* original HRSSHST1 */
    mov [r12],rax
    mov [r12+16],r13
    mov [r12+32],r8
    mov [r12+40],r9
    mov [r12+336],r8
    mov [r12+344],r9
    cmp qword ptr [r14+8],1
    je .Lods_start_early_error
    mov rdi,[r13+24]
    lea rsi,[r14+64]
    mov rdx,rbx
    lea rcx,[rsi+rbx]
    mov r8,rbp
    lea r9,[r12+336]
    mov rax,[r13+8]
    add rax,RS_SUBMIT
    jc .Lods_start_invalid
    call rax
    test rax,rax
    js .Lods_start_return
    jz .Lods_start_protocol
    mov [r12+24],rax
    mov qword ptr [r12+8],1
    xor eax,eax
    jmp .Lods_start_return
.Lods_start_early_error:
    mov rax,0x3130534552535348 /* original HSSRES01 */
    mov [r12+240],rax
    mov qword ptr [r12+248],96
    mov qword ptr [r12+256],1
    mov qword ptr [r12+264],205
    mov qword ptr [r12+272],0
    mov qword ptr [r12+8],1
    mov qword ptr [r12+440],1
    xor eax,eax
    jmp .Lods_start_return
.Lods_start_protocol:
    mov rax,-71
    jmp .Lods_start_return
.Lods_start_invalid:
    mov rax,-22
.Lods_start_return:
    ODS_RETURN
.size runtime_observation_direct_start_native,.-runtime_observation_direct_start_native

/* These are tail calls to the unchanged original lifecycle functions. */
.global runtime_observation_direct_poll_native
.hidden runtime_observation_direct_poll_native
.type runtime_observation_direct_poll_native,@function
runtime_observation_direct_poll_native:
    jmp runtime_read_request_poll
.size runtime_observation_direct_poll_native,.-runtime_observation_direct_poll_native
.global runtime_observation_direct_drop_native
.hidden runtime_observation_direct_drop_native
.type runtime_observation_direct_drop_native,@function
runtime_observation_direct_drop_native:
    jmp runtime_read_request_drop
.size runtime_observation_direct_drop_native,.-runtime_observation_direct_drop_native
.global runtime_observation_direct_reset_native
.hidden runtime_observation_direct_reset_native
.type runtime_observation_direct_reset_native,@function
runtime_observation_direct_reset_native:
    jmp runtime_read_request_reset
.size runtime_observation_direct_reset_native,.-runtime_observation_direct_reset_native
.section .note.GNU-stack,"",@progbits
