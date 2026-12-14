/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Fixed Linux storage boundary for the HIA-configured public read transport.
 * Command, bootstrap, packet, deadline/cancellation and result decisions are
 * HIA-owned. This boundary copies owned spans and calls the fixed SSH actor.
 * HS_* library constants are generated from the admitted complete ELF.
 */
.intel_syntax noprefix
.section .text
.macro HSH_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
.endm
.macro HSH_RETURN
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm

/* rdi=pointer/capacity pair, rsi=required bytes. Both mappings have a guard. */
hsh_grow:
    HSH_SAVE
    mov r12,rdi
    cmp rsi,[r12+8]
    jbe .Lhsh_grow_ok
    mov r13,rsi
    add r13,4095
    jc .Lhsh_grow_overflow
    and r13,-4096
    test r13,r13
    jle .Lhsh_grow_overflow
    mov rdi,[r12]
    test rdi,rdi
    jz .Lhsh_grow_first
    mov rsi,[r12+8]
    mov rdx,r13
    call view_resize
    jmp .Lhsh_grow_observe
.Lhsh_grow_first:
    mov rdi,r13
    call view_allocate
.Lhsh_grow_observe:
    cmp rax,-4095
    jae .Lhsh_grow_done
    mov [r12],rax
    mov [r12+8],r13
.Lhsh_grow_ok:
    xor eax,eax
    jmp .Lhsh_grow_done
.Lhsh_grow_overflow:
    mov rax,-75
.Lhsh_grow_done:
    HSH_RETURN

/* rdi=owned pair. Failed release preserves the descriptor. */
hsh_unmap:
    HSH_SAVE
    mov r12,rdi
    mov rdi,[r12]
    test rdi,rdi
    jz .Lhsh_unmap_ok
    mov rsi,[r12+8]
    add rsi,4096
    jc .Lhsh_unmap_bad
    mov eax,11
    syscall
    test rax,rax
    jnz .Lhsh_unmap_done
    mov qword ptr [r12],0
    mov qword ptr [r12+8],0
.Lhsh_unmap_ok:
    xor eax,eax
    jmp .Lhsh_unmap_done
.Lhsh_unmap_bad:
    mov rax,-75
.Lhsh_unmap_done:
    HSH_RETURN

/* envp, fixed complete ELF, bootstrap HIA, wire HIA, fixed helper bundle.
 * Library BSS and the actor's join-worker context remain process-owned. */
.global runtime_health_hub_create
runtime_health_hub_create:
    HSH_SAVE
    mov rbp,rdi
    mov r12,rsi
    mov r13,rdx
    mov r14,rcx
    mov r15,r8
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae .Lhsh_hub_return
    mov rbx,rax
    mov rax,0x3142554848535248 /* HRSHHUB1 */
    mov [rbx],rax
    mov [rbx+32],rbp
    mov [rbx+40],r15
    mov [rbx+48],r13
    mov [rbx+56],r14
    mov eax,39
    syscall
    mov [rbx+72],rax
    /* Preserve every original environment byte, including non-UTF-8. */
    xor r13d,r13d
    xor r14d,r14d
.Lhsh_env_size:
    mov rdi,[rbp+r14*8]
    test rdi,rdi
    jz .Lhsh_env_allocate
    xor ecx,ecx
.Lhsh_env_length:
    cmp byte ptr [rdi+rcx],0
    je .Lhsh_env_add
    inc rcx
    jnz .Lhsh_env_length
    jmp .Lhsh_hub_overflow
.Lhsh_env_add:
    add r13,rcx
    jc .Lhsh_hub_overflow
    add r13,9
    jc .Lhsh_hub_overflow
    inc r14
    jmp .Lhsh_env_size
.Lhsh_env_allocate:
    mov [rbx+112],r13
    mov [rbx+120],r14
    lea rdi,[rbx+96]
    mov rsi,r13
    inc rsi
    jc .Lhsh_hub_overflow
    call hsh_grow
    test rax,rax
    jnz .Lhsh_hub_return
    mov rdi,[rbx+96]
    xor r14d,r14d
.Lhsh_env_copy:
    mov rsi,[rbp+r14*8]
    test rsi,rsi
    jz .Lhsh_hub_map
    xor ecx,ecx
.Lhsh_env_copy_length:
    cmp byte ptr [rsi+rcx],0
    je .Lhsh_env_record
    inc rcx
    jmp .Lhsh_env_copy_length
.Lhsh_env_record:
    mov [rdi],rcx
    add rdi,8
    inc rcx
    cld
    rep movsb
    inc r14
    jmp .Lhsh_env_copy

.Lhsh_hub_map:
    mov edi,HS_LIBRARY_MEMORY
    call view_allocate
    cmp rax,-4095
    jae .Lhsh_hub_return
    mov r13,rax
    mov [rbx+8],rax
    mov qword ptr [rbx+16],HS_LIBRARY_MEMORY
    /* Trusted ELF LOADs are source/identity-bound by the builder. */
    xor r14d,r14d
    mov r15,[r12+32]
    add r15,r12
.Lhsh_map_segments:
    cmp r14w,[r12+56]
    jae .Lhsh_map_protect
    cmp dword ptr [r15],1
    jne .Lhsh_map_next
    mov rdi,[r15+16]
    sub rdi,HS_LIBRARY_ORIGIN
    add rdi,r13
    mov rsi,[r15+8]
    add rsi,r12
    mov rcx,[r15+32]
    cld
    rep movsb
.Lhsh_map_next:
    add r15,56
    inc r14
    jmp .Lhsh_map_segments
.Lhsh_map_protect:
    mov rdi,r13
    mov esi,HS_LIBRARY_MEMORY
    xor edx,edx
    mov eax,10
    syscall
    test rax,rax
    jnz .Lhsh_hub_return
    xor r14d,r14d
    mov r15,[r12+32]
    add r15,r12
.Lhsh_protect_segment:
    cmp r14w,[r12+56]
    jae .Lhsh_hub_start
    cmp dword ptr [r15],1
    jne .Lhsh_protect_next
    mov rdi,[r15+16]
    sub rdi,HS_LIBRARY_ORIGIN
    mov rsi,rdi
    add rsi,[r15+40]
    add rsi,4095
    and rsi,-4096
    and rdi,-4096
    sub rsi,rdi
    add rdi,r13
    mov edx,[r15+4]
    mov ecx,edx
    and edx,4
    shr edx,2
    and ecx,3
    test ecx,1
    jz .Lhsh_protect_no_exec
    or edx,4
.Lhsh_protect_no_exec:
    and ecx,2
    or edx,ecx
    mov eax,10
    syscall
    test rax,rax
    jnz .Lhsh_hub_return
.Lhsh_protect_next:
    add r15,56
    inc r14
    jmp .Lhsh_protect_segment
.Lhsh_hub_start:
    xor edi,edi
    xor esi,esi
    lea rax,[r13+HS_START]
    call rax
    test rax,rax
    js .Lhsh_hub_return
    mov [rbx+24],rax
    mov rax,rbx
    jmp .Lhsh_hub_return
.Lhsh_hub_overflow:
    mov rax,-75
.Lhsh_hub_return:
    HSH_RETURN

/* Reset one request-owned context after the parent's output loan has ended.
 * No reset can cancel or wait on a different request or a selected OS PID. */
.global runtime_health_request_reset
runtime_health_request_reset:
    HSH_SAVE
    mov r12,rdi
    mov rdi,[r12+24]
    test rdi,rdi
    jz .Lhsh_reset_mappings
    mov rax,[r12+16]
    mov rax,[rax+8]
    add rax,HS_RELEASE
    call rax
    mov qword ptr [r12+24],0
.Lhsh_reset_mappings:
    xor ebx,ebx
    lea r13,[rip+.Lhsh_pairs]
.Lhsh_reset_pair:
    movzx eax,byte ptr [r13+rbx]
    lea rdi,[r12+rax]
    call hsh_unmap
    test rax,rax
    jnz .Lhsh_reset_return
    inc ebx
    cmp ebx,7
    jb .Lhsh_reset_pair
    mov rdi,r12
    mov ecx,512
    xor eax,eax
    rep stosq
.Lhsh_reset_return:
    HSH_RETURN
.Lhsh_pairs:
    .byte 64,88,104,120,160,184,224

/* Fixed health request: HHPBQ001, target length, six zeros, target bytes.
 * r8/r9 are the actual monotonic start captured immediately after config.
 * The command and result policies execute their fixed HIA images. */
.global runtime_health_request_start
runtime_health_request_start:
    HSH_SAVE
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r15,64
    jb .Lhsh_start_invalid
    mov rax,0x3130305142504848 /* HHPBQ001 */
    cmp [r14],rax
    jne .Lhsh_start_invalid
    lea rax,[r15-64]
    cmp [r14+8],rax
    jne .Lhsh_start_invalid
    mov rax,[r14+16]
    or rax,[r14+24]
    or rax,[r14+32]
    or rax,[r14+40]
    or rax,[r14+48]
    or rax,[r14+56]
    jnz .Lhsh_start_invalid
    cmp qword ptr [r12],0
    jne .Lhsh_start_invalid
    cmp r9,1000000000
    jae .Lhsh_start_invalid
    mov [r12+576],r8
    mov [r12+584],r9
    mov rax,0x3130545348485248 /* HRHHST01 */
    mov [r12],rax
    mov [r12+16],r13
    mov [r12+48],r14
    mov [r12+56],r15
    mov qword ptr [r12+336],-1
    mov qword ptr [r12+344],-1
    mov rax,10000000000
    mov [r12+384],rax
    mov rax,r15
    add rax,[r13+112]
    jc .Lhsh_start_overflow
    mov [r12+80],rax
    lea rdi,[r12+64]
    mov rsi,rax
    call hsh_grow
    test rax,rax
    jnz .Lhsh_start_return
    mov rbx,[r12+64]
    mov rdi,rbx
    xor eax,eax
    mov ecx,8
    cld
    rep stosq
    mov rax,0x3130305143574848 /* HHWCQ001 */
    mov [rbx],rax
    mov rax,[r14+8]
    mov [rbx+8],rax
    mov rax,[r13+112]
    mov [rbx+16],rax
    mov rax,[r13+120]
    mov [rbx+24],rax
    lea rdi,[rbx+64]
    lea rsi,[r14+64]
    mov rcx,[r14+8]
    rep movsb
    mov rsi,[r13+96]
    mov rcx,[r13+112]
    rep movsb
    lea rdi,[r12+88]
    mov esi,4096
    call hsh_grow
    test rax,rax
    jnz .Lhsh_start_return
    lea rdi,[r12+104]
    mov esi,4096
    call hsh_grow
    test rax,rax
    jnz .Lhsh_start_return
.Lhsh_command_call:
    mov rdi,[r12+64]
    mov rsi,[r12+80]
    mov rdx,[r12+88]
    mov rcx,[r12+96]
    mov r8,[r12+104]
    mov r9,[r12+112]
    call qword ptr [r13+56]
    cmp eax,0xffffffd0
    je .Lhsh_command_grow
    cmp rax,64
    jne .Lhsh_start_invalid
    mov rbx,[r12+88]
    mov rax,0x3130305252575248 /* HRWRR001 */
    cmp [rbx],rax
    jne .Lhsh_start_invalid
    cmp qword ptr [rbx+8],1
    je .Lhsh_command_early_error
    cmp qword ptr [rbx+8],0
    jne .Lhsh_start_invalid
    mov rax,[rbx+24]
    or rax,[rbx+32]
    or rax,[rbx+40]
    or rax,[rbx+48]
    or rax,[rbx+56]
    jnz .Lhsh_start_invalid
    mov rdx,[rbx+16]
    mov rax,rdx
    add rax,64
    jc .Lhsh_start_invalid
    cmp rax,[r12+96]
    ja .Lhsh_start_invalid
    mov rdi,[r13+24]
    lea rsi,[rbx+64]
    xor ecx,ecx
    xor r8d,r8d
    lea r9,[r12+336]
    mov rax,[r13+8]
    add rax,HS_SUBMIT
    call rax
    test rax,rax
    js .Lhsh_start_return
    mov [r12+24],rax
    mov qword ptr [r12+8],1
    xor eax,eax
    jmp .Lhsh_start_return
.Lhsh_command_grow:
    mov rbx,[r12+88]
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rbx],rax
    jne .Lhsh_start_invalid
    mov rax,[rbx+8]
    lea rdi,[r12+104]
    cmp rax,1
    je .Lhsh_command_resize
    lea rdi,[r12+88]
    cmp rax,2
    jne .Lhsh_start_invalid
.Lhsh_command_resize:
    mov rsi,[rbx+16]
    cmp rsi,[rdi+8]
    jbe .Lhsh_start_invalid
    call hsh_grow
    test rax,rax
    jnz .Lhsh_start_return
    jmp .Lhsh_command_call
.Lhsh_command_early_error:
    mov rax,0x3130534552535348 /* HSSRES01 */
    mov [r12+240],rax
    mov qword ptr [r12+248],96
    mov qword ptr [r12+256],1
    mov rax,[rbx+16]
    mov [r12+264],rax
    mov rax,[rbx+24]
    mov [r12+272],rax
    mov qword ptr [r12+8],1
    mov qword ptr [r12+440],1
    xor eax,eax
    jmp .Lhsh_start_return
.Lhsh_start_overflow:
    mov rax,-75
    jmp .Lhsh_start_return
.Lhsh_start_invalid:
    mov rax,-22
.Lhsh_start_return:
    HSH_RETURN

/* A ready direct result includes the original health kill/wait cleanup.
 * The owned output copies bounded stdout and actual monotonic timestamps.
 * HIA alone classifies status and computes/render elapsed milliseconds. */
.global runtime_health_request_poll
runtime_health_request_poll:
    HSH_SAVE
    mov r12,rdi
    cmp qword ptr [r12+8],2
    je .Lhsh_poll_complete
    cmp qword ptr [r12+8],1
    jne .Lhsh_poll_invalid
    cmp qword ptr [r12+440],1
    je .Lhsh_poll_capture
    mov rdi,[r12+24]
    test rdi,rdi
    jz .Lhsh_poll_invalid
    lea rsi,[r12+240]
    mov rax,[r12+16]
    mov rax,[rax+8]
    add rax,HS_RESULT
    call rax
    test rax,rax
    jnz .Lhsh_poll_return
    mov qword ptr [r12+440],1
.Lhsh_poll_capture:
    mov edi,1
    lea rsi,[r12+592]
    mov eax,228
    syscall
    test rax,rax
    jnz .Lhsh_poll_return
    lea r13,[r12+240]
    mov rax,0x3130534552535348
    cmp [r13],rax
    jne .Lhsh_poll_invalid
    cmp qword ptr [r13+8],96
    jne .Lhsh_poll_invalid
    cmp qword ptr [r13+16],1
    ja .Lhsh_poll_invalid
    cmp qword ptr [r13+56],257
    ja .Lhsh_poll_invalid
    cmp qword ptr [r13+72],0
    jne .Lhsh_poll_invalid
    mov r14,[r13+56]
    add r14,128
    lea rdi,[r12+224]
    mov rsi,r14
    call hsh_grow
    test rax,rax
    jnz .Lhsh_poll_return
    mov rbx,[r12+224]
    mov rdi,rbx
    xor eax,eax
    mov ecx,16
    cld
    rep stosq
    mov rax,0x3130305043504848 /* HHPCP001 */
    mov [rbx],rax
    mov rax,[r13+16]
    mov [rbx+8],rax
    mov rax,[r13+24]
    mov [rbx+16],rax
    mov rax,[r13+32]
    mov [rbx+24],rax
    mov rax,[r13+40]
    mov [rbx+32],rax
    mov rax,[r13+56]
    mov [rbx+40],rax
    mov rax,[r13+80]
    mov [rbx+48],rax
    mov rax,[r12+576]
    mov [rbx+56],rax
    mov rax,[r12+584]
    mov [rbx+64],rax
    mov rax,[r12+592]
    mov [rbx+72],rax
    mov rax,[r12+600]
    mov [rbx+80],rax
    lea rdi,[rbx+128]
    mov rsi,[r13+48]
    mov rcx,[r13+56]
    rep movsb
    mov [r12+448],r14
    mov qword ptr [r12+8],2
    mov rdi,[r12+24]
    test rdi,rdi
    jz .Lhsh_poll_complete
    mov rax,[r12+16]
    mov rax,[rax+8]
    add rax,HS_RELEASE
    call rax
    mov qword ptr [r12+24],0
.Lhsh_poll_complete:
    xor eax,eax
    jmp .Lhsh_poll_return
.Lhsh_poll_invalid:
    mov rax,-22
.Lhsh_poll_return:
    HSH_RETURN

/* Original global freeze/join. A pending receipt belongs to this same actor. */
.global runtime_health_hub_shutdown
runtime_health_hub_shutdown:
    HSH_SAVE
    mov r12,rdi
    cmp qword ptr [r12+64],0
    jne .Lhsh_hub_join
    mov qword ptr [r12+64],1
    mov rdi,[r12+24]
    mov rax,[r12+8]
    add rax,HS_SHUTDOWN
    call rax
    jmp .Lhsh_shutdown_return
.Lhsh_hub_join:
    mov rdi,[r12+24]
    mov rax,[r12+8]
    add rax,HS_JOIN
    call rax
.Lhsh_shutdown_return:
    HSH_RETURN

/* Destruction releases exactly this caller reference. The original actor owns
 * any in-flight reap; no alternate PID or wait operation is introduced. */
.global runtime_health_request_drop
runtime_health_request_drop:
    HSH_SAVE
    mov r12,rdi
    cmp qword ptr [r12+8],1
    je .Lhsh_drop_admitted
    cmp qword ptr [r12+8],2
    jne .Lhsh_drop_invalid
.Lhsh_drop_admitted:
    mov rdi,[r12+24]
    test rdi,rdi
    jz .Lhsh_drop_complete
    mov rax,[r12+16]
    mov rax,[rax+8]
    add rax,HS_RELEASE
    call rax
    test rax,rax
    jnz .Lhsh_drop_done
    mov qword ptr [r12+24],0
.Lhsh_drop_complete:
    mov qword ptr [r12+8],3
    xor eax,eax
    jmp .Lhsh_drop_done
.Lhsh_drop_invalid:
    mov rax,-22
.Lhsh_drop_done:
    HSH_RETURN
