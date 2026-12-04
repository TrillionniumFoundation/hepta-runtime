/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Fixed Linux storage boundary for the HIA-configured public read transport.
 * Command, bootstrap, packet, deadline/cancellation and result decisions are
 * HIA-owned. This boundary copies owned spans and calls the fixed SSH actor.
 * HPS_ACTOR_* library constants are generated from the admitted complete ELF.
 */
.intel_syntax noprefix
.section .text
.macro HPS_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
.endm
.macro HPS_RETURN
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
hps_grow:
    HPS_SAVE
    mov r12,rdi
    cmp rsi,[r12+8]
    jbe .Lhps_grow_ok
    mov r13,rsi
    add r13,4095
    jc .Lhps_grow_overflow
    and r13,-4096
    test r13,r13
    jle .Lhps_grow_overflow
    mov rdi,[r12]
    test rdi,rdi
    jz .Lhps_grow_first
    mov rsi,[r12+8]
    mov rdx,r13
    call view_resize
    jmp .Lhps_grow_observe
.Lhps_grow_first:
    mov rdi,r13
    call view_allocate
.Lhps_grow_observe:
    cmp rax,-4095
    jae .Lhps_grow_done
    mov [r12],rax
    mov [r12+8],r13
.Lhps_grow_ok:
    xor eax,eax
    jmp .Lhps_grow_done
.Lhps_grow_overflow:
    mov rax,-75
.Lhps_grow_done:
    HPS_RETURN

/* rdi=owned pair. Failed release preserves the descriptor. */
hps_unmap:
    HPS_SAVE
    mov r12,rdi
    mov rdi,[r12]
    test rdi,rdi
    jz .Lhps_unmap_ok
    mov rsi,[r12+8]
    add rsi,4096
    jc .Lhps_unmap_bad
    mov eax,11
    syscall
    test rax,rax
    jnz .Lhps_unmap_done
    mov qword ptr [r12],0
    mov qword ptr [r12+8],0
.Lhps_unmap_ok:
    xor eax,eax
    jmp .Lhps_unmap_done
.Lhps_unmap_bad:
    mov rax,-75
.Lhps_unmap_done:
    HPS_RETURN

/* envp, fixed complete ELF, bootstrap HIA, wire HIA, fixed helper bundle.
 * Library BSS and the actor's join-worker context remain process-owned. */
.global host_processes_hub_create
host_processes_hub_create:
    HPS_SAVE
    mov rbp,rdi
    mov r12,rsi
    mov r13,rdx
    mov r14,rcx
    mov r15,r8
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae .Lhps_hub_return
    mov rbx,rax
    mov rax,0x3130425548435048 /* HPCHUB01 */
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
.Lhps_env_size:
    mov rdi,[rbp+r14*8]
    test rdi,rdi
    jz .Lhps_env_allocate
    xor ecx,ecx
.Lhps_env_length:
    cmp byte ptr [rdi+rcx],0
    je .Lhps_env_add
    inc rcx
    jnz .Lhps_env_length
    jmp .Lhps_hub_overflow
.Lhps_env_add:
    add r13,rcx
    jc .Lhps_hub_overflow
    add r13,9
    jc .Lhps_hub_overflow
    inc r14
    jmp .Lhps_env_size
.Lhps_env_allocate:
    mov [rbx+112],r13
    mov [rbx+120],r14
    lea rdi,[rbx+96]
    mov rsi,r13
    inc rsi
    jc .Lhps_hub_overflow
    call hps_grow
    test rax,rax
    jnz .Lhps_hub_return
    mov rdi,[rbx+96]
    xor r14d,r14d
.Lhps_env_copy:
    mov rsi,[rbp+r14*8]
    test rsi,rsi
    jz .Lhps_hub_map
    xor ecx,ecx
.Lhps_env_copy_length:
    cmp byte ptr [rsi+rcx],0
    je .Lhps_env_record
    inc rcx
    jmp .Lhps_env_copy_length
.Lhps_env_record:
    mov [rdi],rcx
    add rdi,8
    inc rcx
    cld
    rep movsb
    inc r14
    jmp .Lhps_env_copy

.Lhps_hub_map:
    mov edi,HPS_ACTOR_LIBRARY_MEMORY
    call view_allocate
    cmp rax,-4095
    jae .Lhps_hub_return
    mov r13,rax
    mov [rbx+8],rax
    mov qword ptr [rbx+16],HPS_ACTOR_LIBRARY_MEMORY
    /* Trusted ELF LOADs are source/identity-bound by the builder. */
    xor r14d,r14d
    mov r15,[r12+32]
    add r15,r12
.Lhps_map_segments:
    cmp r14w,[r12+56]
    jae .Lhps_map_protect
    cmp dword ptr [r15],1
    jne .Lhps_map_next
    mov rdi,[r15+16]
    sub rdi,HPS_ACTOR_LIBRARY_ORIGIN
    add rdi,r13
    mov rsi,[r15+8]
    add rsi,r12
    mov rcx,[r15+32]
    cld
    rep movsb
.Lhps_map_next:
    add r15,56
    inc r14
    jmp .Lhps_map_segments
.Lhps_map_protect:
    mov rdi,r13
    mov esi,HPS_ACTOR_LIBRARY_MEMORY
    xor edx,edx
    mov eax,10
    syscall
    test rax,rax
    jnz .Lhps_hub_return
    xor r14d,r14d
    mov r15,[r12+32]
    add r15,r12
.Lhps_protect_segment:
    cmp r14w,[r12+56]
    jae .Lhps_hub_start
    cmp dword ptr [r15],1
    jne .Lhps_protect_next
    mov rdi,[r15+16]
    sub rdi,HPS_ACTOR_LIBRARY_ORIGIN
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
    jz .Lhps_protect_no_exec
    or edx,4
.Lhps_protect_no_exec:
    and ecx,2
    or edx,ecx
    mov eax,10
    syscall
    test rax,rax
    jnz .Lhps_hub_return
.Lhps_protect_next:
    add r15,56
    inc r14
    jmp .Lhps_protect_segment
.Lhps_hub_start:
    xor edi,edi
    xor esi,esi
    lea rax,[r13+HPS_ACTOR_START]
    call rax
    test rax,rax
    js .Lhps_hub_return
    mov [rbx+24],rax
    mov rax,rbx
    jmp .Lhps_hub_return
.Lhps_hub_overflow:
    mov rax,-75
.Lhps_hub_return:
    HPS_RETURN

/* Reset one request-owned context after the parent's output loan has ended.
 * No reset can cancel or wait on a different request or a selected OS PID. */
.global host_processes_request_reset
host_processes_request_reset:
    HPS_SAVE
    mov r12,rdi
    mov rdi,[r12+24]
    test rdi,rdi
    jz .Lhps_reset_mappings
    mov rax,[r12+16]
    mov rax,[rax+8]
    add rax,HPS_ACTOR_RELEASE
    call rax
    mov qword ptr [r12+24],0
.Lhps_reset_mappings:
    xor ebx,ebx
    lea r13,[rip+.Lhps_pairs]
.Lhps_reset_pair:
    movzx eax,byte ptr [r13+rbx]
    lea rdi,[r12+rax]
    call hps_unmap
    test rax,rax
    jnz .Lhps_reset_return
    inc ebx
    cmp ebx,7
    jb .Lhps_reset_pair
    mov rdi,r12
    mov ecx,512
    xor eax,eax
    rep stosq
.Lhps_reset_return:
    HPS_RETURN
.Lhps_pairs:
    .byte 64,88,104,120,160,184,224

/* rdi=request-owned 4096-byte zeroed context, rsi=shared hub,
 * rdx=complete borrowed HRSSQ001 request, rcx=extent.
 * Result 0 means an original future now exists; poll observes that same one. */
.global host_processes_request_start
host_processes_request_start:
    HPS_SAVE
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r15,64
    jb .Lhps_start_invalid
    mov rax,0x3130305150435048 /* HPCPQ001 */
    cmp [r14],rax
    jne .Lhps_start_invalid
    cmp qword ptr [r12],0
    jne .Lhps_start_invalid
    mov rax,0x3130305350435048 /* HPCPS001 */
    mov [r12],rax
    mov [r12+16],r13
    mov [r12+48],r14
    mov [r12+56],r15
    mov edi,1
    lea rsi,[r12+576]
    mov eax,228
    syscall
    test rax,rax
    jnz .Lhps_start_return
    mov rax,[r12+576]
    mov ecx,1000000000
    mul rcx
    add rax,[r12+584]
    adc rdx,0
    jc .Lhps_start_overflow
    mov rcx,20000000000
    add rax,rcx
    adc rdx,0
    jc .Lhps_start_overflow
    mov [r12+32],rax
    mov [r12+40],rdx
    mov [r12+336],rax
    mov [r12+344],rdx
    /* One build-bound helper; HIA admits Linux and the complete request. */
    mov rbx,[r13+40]
    lea rdi,[rbx+64]
    mov rcx,[rbx+8]
    test rcx,rcx
    jz .Lhps_start_missing
    mov [r12+200],rdi
    mov [r12+208],rcx
    mov rax,0x3130305142535348 /* HSSBQ001 */
    mov [r12+512],rax
    mov [r12+520],rcx
    lea rdi,[r12+160]
    mov esi,4096
    call hps_grow
    test rax,rax
    jnz .Lhps_start_return
    lea rdi,[r12+184]
    mov esi,4096
    call hps_grow
    test rax,rax
    jnz .Lhps_start_return
    lea rdi,[r12+512]
    mov esi,64
    mov rdx,[r12+160]
    mov rcx,[r12+168]
    mov r8,[r12+184]
    mov r9,[r12+192]
    call qword ptr [r13+48]
    cmp rax,64
    jb .Lhps_start_invalid
    cmp rax,[r12+168]
    ja .Lhps_start_invalid
    mov [r12+176],rax
    add rax,r15
    jc .Lhps_start_overflow
    add rax,[r13+112]
    jc .Lhps_start_overflow
    add rax,64
    jc .Lhps_start_overflow
    mov [r12+80],rax
    lea rdi,[r12+64]
    mov rsi,rax
    call hps_grow
    test rax,rax
    jnz .Lhps_start_return
    mov rbx,[r12+64]
    mov rax,0x3130305143575048 /* HPWCQ001 */
    mov [rbx],rax
    mov rax,[r14+8]
    mov [rbx+8],rax
    mov [rbx+16],r15
    mov rax,[r12+176]
    mov [rbx+24],rax
    mov rax,[r13+112]
    mov [rbx+32],rax
    mov rax,[r13+120]
    mov [rbx+40],rax
    mov rax,[r12+208]
    mov [rbx+48],rax
    lea rdi,[rbx+64]
    mov rsi,r14
    mov rcx,r15
    cld
    rep movsb
    mov rsi,[r12+160]
    mov rcx,[r12+176]
    rep movsb
    mov rsi,[r13+96]
    mov rcx,[r13+112]
    rep movsb
    lea rdi,[r12+88]
    mov esi,4096
    call hps_grow
    test rax,rax
    jnz .Lhps_start_return
    lea rdi,[r12+104]
    mov esi,4096
    call hps_grow
    test rax,rax
    jnz .Lhps_start_return
.Lhps_wire_call:
    mov rdi,[r12+64]
    mov rsi,[r12+80]
    mov rdx,[r12+88]
    mov rcx,[r12+96]
    mov r8,[r12+104]
    mov r9,[r12+112]
    call qword ptr [r13+56]
    cmp eax,0xffffffd0
    je .Lhps_wire_grow
    cmp rax,64
    jne .Lhps_start_invalid
    mov rbx,[r12+88]
    mov rax,0x3130305243575048 /* HPWCR001 */
    cmp [rbx],rax
    jne .Lhps_start_invalid
    cmp qword ptr [rbx+8],1
    je .Lhps_wire_early_error
    cmp qword ptr [rbx+8],0
    jne .Lhps_start_invalid
    mov rax,[rbx+16]
    mov [r12+144],rax
    add rax,[rbx+24]
    jc .Lhps_start_invalid
    add rax,64
    jc .Lhps_start_invalid
    cmp rax,[r12+96]
    ja .Lhps_start_invalid
    mov rax,[rbx+24]
    mov [r12+152],rax
    add rax,[r12+208]
    jc .Lhps_start_overflow
    mov [r12+136],rax
    lea rdi,[r12+120]
    mov rsi,rax
    call hps_grow
    test rax,rax
    jnz .Lhps_start_return
    mov rdi,[r12+120]
    mov rsi,[r12+200]
    mov rcx,[r12+208]
    cld
    rep movsb
    mov rsi,[r12+88]
    add rsi,64
    add rsi,[r12+144]
    mov rcx,[r12+152]
    rep movsb
    mov rdi,[r13+24]
    mov rsi,[r12+88]
    add rsi,64
    mov rdx,[r12+144]
    mov rcx,[r12+120]
    mov r8,[r12+136]
    lea r9,[r12+336]
    mov rax,[r13+8]
    add rax,HPS_ACTOR_SUBMIT
    call rax
    test rax,rax
    js .Lhps_start_return
    mov [r12+24],rax
    mov qword ptr [r12+8],1
    xor eax,eax
    jmp .Lhps_start_return
.Lhps_wire_grow:
    mov rbx,[r12+88]
    mov rax,0x3230305357524748
    cmp [rbx],rax
    jne .Lhps_start_invalid
    mov rax,[rbx+8]
    lea rdi,[r12+104]
    cmp rax,1
    je .Lhps_wire_resize
    lea rdi,[r12+88]
    cmp rax,2
    jne .Lhps_start_overflow
.Lhps_wire_resize:
    mov rsi,[rbx+16]
    cmp rsi,[rdi+8]
    jbe .Lhps_start_invalid
    call hps_grow
    test rax,rax
    jnz .Lhps_start_return
    jmp .Lhps_wire_call
.Lhps_wire_early_error:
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
    jmp .Lhps_start_return
.Lhps_start_overflow:
    mov rax,-75
    jmp .Lhps_start_return
.Lhps_start_missing:
    mov rax,-38
    jmp .Lhps_start_return
.Lhps_start_invalid:
    mov rax,-22
.Lhps_start_return:
    HPS_RETURN

/* 1 pending; 0 complete with owned HRSCAP01 at context+224/+232.
 * The library's original caller future determines all cancellation/timeout. */
.global host_processes_request_poll
host_processes_request_poll:
    HPS_SAVE
    mov r12,rdi
    cmp qword ptr [r12+8],2
    je .Lhps_poll_complete
    cmp qword ptr [r12+8],1
    jne .Lhps_poll_invalid
    cmp qword ptr [r12+440],1
    je .Lhps_poll_capture
    mov rdi,[r12+24]
    test rdi,rdi
    jz .Lhps_poll_invalid
    lea rsi,[r12+240]
    mov rax,[r12+16]
    mov rax,[rax+8]
    add rax,HPS_ACTOR_CAPTURE
    call rax
    test rax,rax
    jnz .Lhps_poll_return
    mov qword ptr [r12+440],1
.Lhps_poll_capture:
    lea r13,[r12+240]
    mov rax,0x3130534552535348
    cmp [r13],rax
    jne .Lhps_poll_invalid
    cmp qword ptr [r13+8],96
    jne .Lhps_poll_invalid
    cmp qword ptr [r13+16],1
    ja .Lhps_poll_invalid
    cmp qword ptr [r13+56],8388608
    ja .Lhps_poll_invalid
    cmp qword ptr [r13+72],8388608
    ja .Lhps_poll_invalid
    mov r14,[r13+56]
    add r14,[r13+72]
    add r14,64
    lea rdi,[r12+224]
    mov rsi,r14
    call hps_grow
    test rax,rax
    jnz .Lhps_poll_return
    mov rbx,[r12+224]
    mov rdi,rbx
    xor eax,eax
    mov ecx,8
    cld
    rep stosq
    mov rax,0x3130305250435048 /* HPCPR001 */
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
    mov rax,[r13+72]
    mov [rbx+48],rax
    /* Reserved result word56 stays zero; generation remains owner-private. */
    lea rdi,[rbx+64]
    mov rsi,[r13+48]
    mov rcx,[r13+56]
    rep movsb
    mov rsi,[r13+64]
    mov rcx,[r13+72]
    rep movsb
    mov [r12+448],r14
    mov qword ptr [r12+8],2
    mov rdi,[r12+24]
    test rdi,rdi
    jz .Lhps_poll_complete
    mov rax,[r12+16]
    mov rax,[rax+8]
    add rax,HPS_ACTOR_RELEASE
    call rax
    mov qword ptr [r12+24],0
.Lhps_poll_complete:
    xor eax,eax
    jmp .Lhps_poll_return
.Lhps_poll_invalid:
    mov rax,-22
.Lhps_poll_return:
    HPS_RETURN

/* Original global freeze/join. A pending receipt belongs to this same actor. */
.global host_processes_hub_shutdown
host_processes_hub_shutdown:
    HPS_SAVE
    mov r12,rdi
    cmp qword ptr [r12+64],0
    jne .Lhps_hub_join
    mov qword ptr [r12+64],1
    mov rdi,[r12+24]
    mov rax,[r12+8]
    add rax,HPS_ACTOR_SHUTDOWN
    call rax
    jmp .Lhps_shutdown_return
.Lhps_hub_join:
    mov rdi,[r12+24]
    mov rax,[r12+8]
    add rax,HPS_ACTOR_JOIN
    call rax
.Lhps_shutdown_return:
    HPS_RETURN

/* Destruction releases exactly this caller reference. The original actor owns
 * any in-flight reap; no alternate PID or wait operation is introduced. */
.global host_processes_request_drop
host_processes_request_drop:
    HPS_SAVE
    mov r12,rdi
    cmp qword ptr [r12+8],1
    je .Lhps_drop_admitted
    cmp qword ptr [r12+8],2
    jne .Lhps_drop_invalid
.Lhps_drop_admitted:
    mov rdi,[r12+24]
    test rdi,rdi
    jz .Lhps_drop_complete
    mov rax,[r12+16]
    mov rax,[rax+8]
    add rax,HPS_ACTOR_RELEASE
    call rax
    /* request_release consumes the caller reference even if final munmap fails. */
    mov qword ptr [r12+24],0
    mov qword ptr [r12+8],3
    mov [r12+464],rax
    test rax,rax
    jnz .Lhps_drop_done
.Lhps_drop_complete:
    mov qword ptr [r12+8],3
    xor eax,eax
    jmp .Lhps_drop_done
.Lhps_drop_invalid:
    mov rax,-22
.Lhps_drop_done:
    HPS_RETURN

/* Private callable driver. No public selector or process-global slot is used.
 * (context4096, hub, borrowed_request, extent, mode, descriptor32).
 * mode0 starts, mode2 resumes, mode3 drops exactly this caller future.
 * Descriptor: return_code, owned_output, output_extent, output_capacity.
 * The request bytes and address remain borrowed until final return or drop.
 */
.global host_processes_capture_step
host_processes_capture_step:
    HPS_SAVE
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    mov rbx,r9
    mov qword ptr [rbx],0
    mov qword ptr [rbx+8],0
    mov qword ptr [rbx+16],0
    mov qword ptr [rbx+24],0
    test rbp,rbp
    jz .Lhps_step_start
    cmp rbp,2
    je .Lhps_step_resume
    cmp rbp,3
    jne .Lhps_step_invalid
.Lhps_step_resume:
    cmp qword ptr [r12+8],1
    jne .Lhps_step_invalid
    cmp [r12+16],r13
    jne .Lhps_step_invalid
    cmp [r12+48],r14
    jne .Lhps_step_invalid
    cmp [r12+56],r15
    jne .Lhps_step_invalid
    cmp rbp,3
    je .Lhps_step_drop
    jmp .Lhps_step_poll
.Lhps_step_start:
    cmp qword ptr [r12],0
    jne .Lhps_step_invalid
    mov rdi,r12
    mov rsi,r13
    mov rdx,r14
    mov rcx,r15
    call host_processes_request_start
    test rax,rax
    jnz .Lhps_step_resource
.Lhps_step_poll:
    mov rdi,r12
    call host_processes_request_poll
    cmp rax,1
    je .Lhps_step_wait
    test rax,rax
    jnz .Lhps_step_resource
    cmp qword ptr [r12+8],2
    jne .Lhps_step_invalid
    mov rax,[r12+224]
    mov [rbx+8],rax
    mov rax,[r12+448]
    mov [rbx+16],rax
    mov rax,[r12+232]
    mov [rbx+24],rax
    mov eax,64
    jmp .Lhps_step_done
.Lhps_step_drop:
    mov rdi,r12
    call host_processes_request_drop
    test rax,rax
    jnz .Lhps_step_resource
    mov eax,0xfffffff7
    jmp .Lhps_step_done
.Lhps_step_wait:
    mov eax,0xffffffdf
    jmp .Lhps_step_done
.Lhps_step_resource:
    mov eax,0xfffffffc
    jmp .Lhps_step_done
.Lhps_step_invalid:
    mov eax,0xffffffff
.Lhps_step_done:
    mov [rbx],rax
    HPS_RETURN

.section .note.GNU-stack,"",@progbits
