/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Mechanical memory and Linux ABI boundary for one HIA-owned service hub.
 * Every protocol, request, descriptor, fork/exec/cancel/wait and service
 * lifetime decision is emitted by the fixed HIA policy. No public packet
 * selects executable code, a controller path or an administrator descriptor.
 */
.intel_syntax noprefix
.section .text
.equ HH_STATE_BYTES,201326592
.equ HH_CONTEXT_BYTES,8192
.equ HH_SERVICE_OFFSET,150994944
.equ HH_ENV_OFFSET,262144
.equ HH_ENV_CAPACITY,524288
.equ HH_PLAN_BYTES,128
.equ HH_MAX_OUTPUT,9437248
.equ HH_MAX_OUTPUT_MAP,9441280
.equ HH_CONTEXT_MAGIC,0x3158544342554848
.equ HH_FUTURE_MAGIC,0x3154554642554848
.equ HH_DESCRIPTOR_MAGIC,0x3130464342554848

.macro HH_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
.endm
.macro HH_RETURN
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm

/* rdi=minimum capacity. Return rax=zeroed RW map, rdx=page capacity.
 * The following page is PROT_NONE. No mapping is executable. */
.Lhh_map:
    HH_SAVE
    mov r12,rdi
    test r12,r12
    jz .Lhh_map_invalid
    add r12,4095
    jc .Lhh_map_overflow
    and r12,-4096
    mov r13,r12
    add r13,4096
    jc .Lhh_map_overflow
    test r13,r13
    js .Lhh_map_overflow
    xor edi,edi
    mov rsi,r13
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lhh_map_done
    mov rbx,rax
    lea rdi,[rbx+r12]
    mov esi,4096
    xor edx,edx
    mov eax,10
    syscall
    test rax,rax
    jnz .Lhh_map_unwind
    mov rax,rbx
    mov rdx,r12
    jmp .Lhh_map_done
.Lhh_map_unwind:
    mov r15,rax
    mov rdi,rbx
    mov rsi,r13
    mov eax,11
    syscall
    mov rax,r15
    jmp .Lhh_map_done
.Lhh_map_invalid:
    mov rax,-22
    jmp .Lhh_map_done
.Lhh_map_overflow:
    mov rax,-75
.Lhh_map_done:
    HH_RETURN

/* rdi=owned pointer/capacity pair, rsi=minimum capacity. Preserve all old
 * bytes and ownership if allocation or old-map release fails. */
.Lhh_grow:
    HH_SAVE
    mov r12,rdi
    mov rax,[r12]
    test rax,rax
    jnz .Lhh_grow_present
    cmp qword ptr [r12+8],0
    jne .Lhh_grow_invalid
    jmp .Lhh_grow_allocate
.Lhh_grow_present:
    test rax,4095
    jnz .Lhh_grow_invalid
    mov rax,[r12+8]
    test rax,rax
    jz .Lhh_grow_invalid
    test rax,4095
    jnz .Lhh_grow_invalid
    cmp rsi,rax
    jbe .Lhh_grow_ok
.Lhh_grow_allocate:
    mov rdi,rsi
    call .Lhh_map
    cmp rax,-4095
    jae .Lhh_grow_done
    mov r13,rax
    mov r14,rdx
    mov r15,[r12]
    test r15,r15
    jz .Lhh_grow_publish
    mov rdi,r13
    mov rsi,r15
    mov rcx,[r12+8]
    cld
    rep movsb
    mov rdi,r15
    mov rsi,[r12+8]
    add rsi,4096
    mov eax,11
    syscall
    test rax,rax
    jz .Lhh_grow_publish
    mov rbx,rax
    mov rdi,r13
    lea rsi,[r14+4096]
    mov eax,11
    syscall
    mov rax,rbx
    jmp .Lhh_grow_done
.Lhh_grow_publish:
    mov [r12],r13
    mov [r12+8],r14
.Lhh_grow_ok:
    xor eax,eax
    jmp .Lhh_grow_done
.Lhh_grow_invalid:
    mov rax,-22
.Lhh_grow_done:
    HH_RETURN

/* Only an owned mapping is released; a failed release retains the pair. */
.Lhh_release:
    HH_SAVE
    mov r12,rdi
    mov rdi,[r12]
    test rdi,rdi
    jz .Lhh_release_empty
    test rdi,4095
    jnz .Lhh_release_invalid
    mov rsi,[r12+8]
    test rsi,rsi
    jz .Lhh_release_invalid
    test rsi,4095
    jnz .Lhh_release_invalid
    add rsi,4096
    jc .Lhh_release_invalid
    mov eax,11
    syscall
    test rax,rax
    jnz .Lhh_release_done
    mov qword ptr [r12],0
    mov qword ptr [r12+8],0
    jmp .Lhh_release_ok
.Lhh_release_empty:
    cmp qword ptr [r12+8],0
    jne .Lhh_release_invalid
.Lhh_release_ok:
    xor eax,eax
    jmp .Lhh_release_done
.Lhh_release_invalid:
    mov rax,-22
.Lhh_release_done:
    HH_RETURN

/* rdi=fixed 12-Q administrator descriptor, rsi=96. The outer product
 * binding owns and authenticates the complete service and three flat images.
 * Return ctx or -errno. The process wrapper owns exactly one such context. */
.global runtime_hia_hub_create
runtime_hia_hub_create:
    HH_SAVE
    xor ebx,ebx
    mov rbp,rdi
    test rbp,rbp
    jz .Lhh_create_invalid
    cmp rsi,96
    jne .Lhh_create_invalid
    mov rax,HH_DESCRIPTOR_MAGIC
    cmp [rbp],rax
    jne .Lhh_create_invalid
    cmp qword ptr [rbp+88],0
    jne .Lhh_create_invalid
    mov rcx,[rbp+16]
    cmp rcx,64
    jb .Lhh_create_invalid
    cmp rcx,16777216
    ja .Lhh_create_invalid
    mov rax,[rbp+8]
    test rax,rax
    jz .Lhh_create_invalid
    add rax,rcx
    jc .Lhh_create_invalid
    cmp qword ptr [rbp+24],0
    je .Lhh_create_invalid
    cmp qword ptr [rbp+32],0
    je .Lhh_create_invalid
    cmp qword ptr [rbp+40],0
    je .Lhh_create_invalid
    mov rcx,[rbp+64]
    cmp rcx,1
    jb .Lhh_create_invalid
    cmp rcx,4095
    ja .Lhh_create_invalid
    mov rax,[rbp+56]
    test rax,rax
    jz .Lhh_create_invalid
    add rax,rcx
    jc .Lhh_create_invalid
    cmp qword ptr [rbp+80],64
    jne .Lhh_create_invalid
    mov rax,[rbp+72]
    test rax,rax
    jz .Lhh_create_invalid
    add rax,64
    jc .Lhh_create_invalid
    mov edi,HH_CONTEXT_BYTES
    call .Lhh_map
    cmp rax,-4095
    jae .Lhh_create_done
    mov rbx,rax
    mov rax,HH_CONTEXT_MAGIC
    mov [rbx],rax
    mov rax,[rbp+24]
    mov [rbx+16],rax
    mov rax,[rbp+32]
    mov [rbx+24],rax
    mov rax,[rbp+40]
    mov [rbx+32],rax
    mov edi,HH_STATE_BYTES
    call .Lhh_map
    cmp rax,-4095
    jae .Lhh_create_unwind
    mov r15,rax
    mov [rbx+8],rax
    mov rsi,[rbp+8]
    mov rcx,[rbp+16]
    mov [r15+120],rcx
    lea rdi,[r15+HH_SERVICE_OFFSET]
    cld
    rep movsb
    /* Capture the fixed manifest path without crossing the SHA regions. */
    mov rsi,[rbp+56]
    mov rcx,[rbp+64]
    mov qword ptr [r15+2080],65536
    mov [r15+2088],rcx
    lea rdi,[r15+65536]
.Lhh_create_path:
    mov al,[rsi]
    test al,al
    jz .Lhh_create_invalid_allocated
    mov [rdi],al
    inc rsi
    inc rdi
    dec rcx
    jnz .Lhh_create_path
    mov byte ptr [rdi],0
    inc rdi
    mov rax,rdi
    sub rax,r15
    mov [r15+2096],rax
    mov qword ptr [r15+2104],64
    mov rsi,[rbp+72]
    mov ecx,64
.Lhh_create_pin:
    mov al,[rsi]
    test al,al
    jz .Lhh_create_invalid_allocated
    mov [rdi],al
    inc rsi
    inc rdi
    dec rcx
    jnz .Lhh_create_pin
    mov byte ptr [rdi],0
    mov qword ptr [r15+112],4
    /* Original relay environment: 128 strings, 8192 each including NUL,
     * base 262144 and capacity 524288; original bytes need not be UTF-8. */
    mov r12,[rbp+48]
    xor r13d,r13d
    xor r14d,r14d
    test r12,r12
    jz .Lhh_create_environment_done
.Lhh_create_environment:
    mov rsi,[r12+r14*8]
    test rsi,rsi
    jz .Lhh_create_environment_done
    cmp r14,128
    jae .Lhh_create_invalid_allocated
    lea rax,[r13+HH_ENV_OFFSET]
    mov [r15+53248+r14*8],rax
    xor ecx,ecx
.Lhh_create_environment_byte:
    cmp ecx,8192
    jae .Lhh_create_invalid_allocated
    cmp r13,HH_ENV_CAPACITY
    jae .Lhh_create_invalid_allocated
    mov al,[rsi+rcx]
    mov [r15+HH_ENV_OFFSET+r13],al
    inc rcx
    inc r13
    test al,al
    jnz .Lhh_create_environment_byte
    inc r14
    jmp .Lhh_create_environment
.Lhh_create_environment_done:
    mov [r15+96],r13
    mov [r15+104],r14
    mov qword ptr [r15+53248+r14*8],-1
    /* A separate private future supplies the shutdown action's buffers. */
    mov rax,HH_FUTURE_MAGIC
    mov [rbx+4096],rax
    mov [rbx+4112],rbx
    lea rdi,[rbx+4096+224]
    mov esi,4096
    call .Lhh_grow
    test rax,rax
    jnz .Lhh_create_unwind
    mov rax,rbx
    jmp .Lhh_create_done
.Lhh_create_invalid_allocated:
    mov rax,-22
.Lhh_create_unwind:
    mov r14,rax
    lea rdi,[rbx+4096+224]
    call .Lhh_release
    mov rdi,[rbx+8]
    test rdi,rdi
    jz .Lhh_create_unmap_context
    mov esi,HH_STATE_BYTES+4096
    mov eax,11
    syscall
.Lhh_create_unmap_context:
    mov rdi,rbx
    mov esi,HH_CONTEXT_BYTES+4096
    mov eax,11
    syscall
    mov rax,r14
    jmp .Lhh_create_done
.Lhh_create_invalid:
    mov rax,-22
.Lhh_create_done:
    HH_RETURN

/* Shared immutable future binding. Terminal futures do not dereference the
 * hub and can be reset after a completed hub destruction. */
.Lhh_future_valid:
    test rdi,rdi
    jz .Lhh_future_bad
    mov rax,HH_FUTURE_MAGIC
    cmp [rdi],rax
    jne .Lhh_future_bad
    mov rax,[rdi+48]
    cmp rax,[rdi+480]
    jne .Lhh_future_bad
    mov rax,[rdi+56]
    cmp rax,[rdi+488]
    jne .Lhh_future_bad
    mov rax,[rdi+456]
    cmp rax,[rdi+472]
    jne .Lhh_future_bad
    mov rax,[rdi+240]
    cmp rax,[rdi+496]
    jne .Lhh_future_bad
    xor eax,eax
    ret
.Lhh_future_bad:
    mov rax,-22
    ret

/* rdi=zeroed 4096-byte future except its wrapper-bound engine at +456,
 * rsi=hub, rdx=borrowed immutable complete request, rcx=request extent.
 * Return 0 after a real HIA pending/terminal observation; -errno is mechanical.
 * Once policy execution begins a mechanical failure retains the active
 * future, allowing the caller to drive HIA drop/reap rather than forget it. */
.global runtime_hia_request_start
runtime_hia_request_start:
    HH_SAVE
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    test r12,r12
    jz .Lhh_start_invalid
    test r13,r13
    jz .Lhh_start_invalid
    mov rax,HH_CONTEXT_MAGIC
    cmp [r13],rax
    jne .Lhh_start_invalid
    cmp qword ptr [r13+56],0
    jne .Lhh_start_invalid
    cmp qword ptr [r13+48],0
    jne .Lhh_start_busy
    cmp qword ptr [r12],0
    jne .Lhh_start_invalid
    cmp qword ptr [r12+8],0
    jne .Lhh_start_invalid
    test r15,r15
    jz .Lhh_start_pointer_ready
    test r14,r14
    jz .Lhh_start_invalid
.Lhh_start_pointer_ready:
    mov rax,r14
    add rax,r15
    jc .Lhh_start_overflow
    cmp qword ptr [r13+40],-1
    je .Lhh_start_overflow
    mov rbp,[r12+456]
    mov rdi,r12
    mov ecx,512
    xor eax,eax
    cld
    rep stosq
    mov [r12+456],rbp
    mov [r12+472],rbp
    mov rax,HH_FUTURE_MAGIC
    mov [r12],rax
    mov [r12+16],r13
    mov [r12+48],r14
    mov [r12+480],r14
    mov [r12+56],r15
    mov [r12+488],r15
    lea rdi,[r12+224]
    mov esi,4096
    call .Lhh_grow
    test rax,rax
    jnz .Lhh_start_done
    mov qword ptr [r12+8],1
    inc qword ptr [r13+40]
    mov rdi,r12
    mov esi,1
    call .Lhh_drive
    test rax,rax
    js .Lhh_start_done
    xor eax,eax
    jmp .Lhh_start_done
.Lhh_start_invalid:
    mov rax,-22
    jmp .Lhh_start_done
.Lhh_start_busy:
    mov rax,-16
    jmp .Lhh_start_done
.Lhh_start_overflow:
    mov rax,-75
.Lhh_start_done:
    HH_RETURN

.global runtime_hia_request_poll
runtime_hia_request_poll:
    mov esi,2
    jmp .Lhh_request_advance
.global runtime_hia_request_drop
runtime_hia_request_drop:
    mov esi,3
.Lhh_request_advance:
    HH_SAVE
    mov r12,rdi
    mov r13,rsi
    call .Lhh_future_valid
    test rax,rax
    jnz .Lhh_request_done
    cmp qword ptr [r12+8],2
    je .Lhh_request_complete
    cmp qword ptr [r12+8],1
    jne .Lhh_request_invalid
    mov rdi,r12
    mov rsi,r13
    call .Lhh_drive
    jmp .Lhh_request_done
.Lhh_request_complete:
    xor eax,eax
    jmp .Lhh_request_done
.Lhh_request_invalid:
    mov rax,-22
.Lhh_request_done:
    HH_RETURN

/* Reset cannot turn an active request into a successful cancellation. */
.global runtime_hia_request_reset
runtime_hia_request_reset:
    HH_SAVE
    mov r12,rdi
    test r12,r12
    jz .Lhh_reset_invalid
    cmp qword ptr [r12+8],1
    je .Lhh_reset_busy
    cmp qword ptr [r12],0
    je .Lhh_reset_release
    mov rax,HH_FUTURE_MAGIC
    cmp [r12],rax
    jne .Lhh_reset_invalid
.Lhh_reset_release:
    lea rdi,[r12+224]
    call .Lhh_release
    test rax,rax
    jnz .Lhh_reset_done
    mov rdi,r12
    mov ecx,512
    xor eax,eax
    cld
    rep stosq
    jmp .Lhh_reset_done
.Lhh_reset_busy:
    mov rax,-16
    jmp .Lhh_reset_done
.Lhh_reset_invalid:
    mov rax,-22
.Lhh_reset_done:
    HH_RETURN

/* rdi=hub. Only after all request futures are terminal/drop may HIA drive
 * EOF/drain/wait for its actual service child. 1 means it remains pending. */
.global runtime_hia_hub_shutdown
runtime_hia_hub_shutdown:
    HH_SAVE
    mov r12,rdi
    test r12,r12
    jz .Lhh_shutdown_invalid
    mov rax,HH_CONTEXT_MAGIC
    cmp [r12],rax
    jne .Lhh_shutdown_invalid
    cmp qword ptr [r12+40],0
    jne .Lhh_shutdown_busy
    cmp qword ptr [r12+48],0
    jne .Lhh_shutdown_busy
    cmp qword ptr [r12+56],1
    je .Lhh_shutdown_complete
    lea rdi,[r12+4096]
    mov esi,4
    call .Lhh_drive
    test rax,rax
    jnz .Lhh_shutdown_done
    cmp qword ptr [r12+4096+464],0
    jne .Lhh_shutdown_invalid
    mov qword ptr [r12+56],1
.Lhh_shutdown_complete:
    xor eax,eax
    jmp .Lhh_shutdown_done
.Lhh_shutdown_busy:
    mov rax,-16
    jmp .Lhh_shutdown_done
.Lhh_shutdown_invalid:
    mov rax,-22
.Lhh_shutdown_done:
    HH_RETURN

/* A completed HIA shutdown is mandatory; this function never kills/waits. */
.global runtime_hia_hub_destroy
runtime_hia_hub_destroy:
    HH_SAVE
    mov r12,rdi
    test r12,r12
    jz .Lhh_destroy_invalid
    mov rax,HH_CONTEXT_MAGIC
    cmp [r12],rax
    jne .Lhh_destroy_invalid
    cmp qword ptr [r12+40],0
    jne .Lhh_destroy_busy
    cmp qword ptr [r12+48],0
    jne .Lhh_destroy_busy
    cmp qword ptr [r12+56],1
    jne .Lhh_destroy_busy
    lea rdi,[r12+4096+224]
    call .Lhh_release
    test rax,rax
    jnz .Lhh_destroy_done
    mov rdi,[r12+8]
    test rdi,rdi
    jz .Lhh_destroy_context
    mov esi,HH_STATE_BYTES+4096
    mov eax,11
    syscall
    test rax,rax
    jnz .Lhh_destroy_done
    mov qword ptr [r12+8],0
.Lhh_destroy_context:
    mov rdi,r12
    mov esi,HH_CONTEXT_BYTES+4096
    mov eax,11
    syscall
    jmp .Lhh_destroy_done
.Lhh_destroy_busy:
    mov rax,-16
    jmp .Lhh_destroy_done
.Lhh_destroy_invalid:
    mov rax,-22
.Lhh_destroy_done:
    HH_RETURN

/* One complete mechanical action loop; no action code escapes to an engine.
 * Stack 0..47 holds translated native syscall/buffer arguments, +96 hub,
 * +104 future, +112 operation. The lexical guard is not a business mutex. */
.Lhh_drive:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,136
    mov [rsp+104],rdi
    mov [rsp+112],rsi
    mov rbx,[rdi+16]
    mov [rsp+96],rbx
    test rbx,rbx
    jz .Lhh_drive_invalid_unlocked
    mov rax,HH_CONTEXT_MAGIC
    cmp [rbx],rax
    jne .Lhh_drive_invalid_unlocked
    cmp qword ptr [rbx+56],0
    jne .Lhh_drive_invalid_unlocked
    cmp qword ptr [rbx+48],0
    jne .Lhh_drive_busy
    mov qword ptr [rbx+48],1
    mov r15,[rbx+8]
    mov [r15+32768],rsi
    mov rax,[rdi+240]
    mov [r15+32776],rax
    cmp rsi,1
    jne .Lhh_drive_input
    mov qword ptr [r15+32776],0
    mov qword ptr [r15+32784],0
.Lhh_drive_input:
    mov r12,[rdi+48]
    mov r13,[rdi+56]
.Lhh_advance:
    mov rbx,[rsp+104]
    mov r14,[rbx+224]
    mov rcx,[rbx+232]
    test r14,r14
    jz .Lhh_drive_invalid
    cmp rcx,4096
    jb .Lhh_drive_invalid
    cmp rcx,HH_MAX_OUTPUT_MAP
    ja .Lhh_drive_invalid
    mov rdi,r12
    mov rsi,r13
    mov rdx,r14
    mov r8,r15
    mov r9d,HH_STATE_BYTES
    mov rax,[rsp+96]
    call qword ptr [rax+16]
    mov eax,eax
    cmp eax,6
    je .Lhh_advance
    cmp eax,1
    je .Lhh_syscall
    cmp eax,2
    je .Lhh_relocate
    cmp eax,3
    je .Lhh_sha
    cmp eax,4
    je .Lhh_json
    cmp eax,8
    je .Lhh_reserve
    cmp eax,9
    je .Lhh_borrowed_chunk
    /* Preserve the original HIA result before classifying its boundary. */
    mov rbx,[rsp+104]
    mov [rbx+464],rax
    mov rdx,[r15+32792]
    cmp rdx,[rbx+232]
    ja .Lhh_drive_invalid
    mov [rbx+448],rdx
    cmp qword ptr [rsp+112],1
    jne .Lhh_terminal_code
    mov rdx,[r15+32784]
    mov [rbx+240],rdx
    mov [rbx+496],rdx
.Lhh_terminal_code:
    cmp eax,0xffffffdf
    je .Lhh_pending
    cmp eax,64
    je .Lhh_complete
    cmp eax,0xfffffff7
    je .Lhh_complete
    cmp eax,0xffffffff
    je .Lhh_complete
    cmp eax,0xfffffffc
    je .Lhh_complete
    test eax,eax
    jnz .Lhh_drive_invalid
    cmp qword ptr [rsp+112],4
    jne .Lhh_drive_invalid
.Lhh_complete:
    cmp qword ptr [rsp+112],4
    je .Lhh_complete_state
    mov rax,[rsp+96]
    cmp qword ptr [rax+40],0
    je .Lhh_drive_invalid
    dec qword ptr [rax+40]
.Lhh_complete_state:
    mov qword ptr [rbx+8],2
    xor eax,eax
    jmp .Lhh_drive_unlock
.Lhh_pending:
    mov qword ptr [rbx+8],1
    mov eax,1
    jmp .Lhh_drive_unlock

/* Original six-argument, two-bit pointer-mask translation. Input, plan
 * (128 bytes) and state pointers keep the original strict end bounds. */
.Lhh_syscall:
    xor ebx,ebx
    mov rbp,[r14+56]
.Lhh_argument:
    mov rax,[r14+8+rbx*8]
    mov rcx,rbp
    and ecx,3
    shr rbp,2
    test ecx,ecx
    jz .Lhh_argument_ready
    cmp ecx,1
    jne .Lhh_plan_pointer
    cmp rax,r13
    jae .Lhh_drive_invalid
    add rax,r12
    jmp .Lhh_argument_ready
.Lhh_plan_pointer:
    cmp ecx,2
    jne .Lhh_state_pointer
    cmp rax,HH_PLAN_BYTES
    jae .Lhh_drive_invalid
    add rax,r14
    jmp .Lhh_argument_ready
.Lhh_state_pointer:
    cmp rax,HH_STATE_BYTES
    jae .Lhh_drive_invalid
    add rax,r15
.Lhh_argument_ready:
    mov [rsp+rbx*8],rax
    inc ebx
    cmp ebx,6
    jb .Lhh_argument
    test rbp,rbp
    jne .Lhh_drive_invalid
    mov rax,[r14]
    mov rdi,[rsp]
    mov rsi,[rsp+8]
    mov rdx,[rsp+16]
    mov r10,[rsp+24]
    mov r8,[rsp+32]
    mov r9,[rsp+40]
    syscall
    mov [r15+8],rax
    jmp .Lhh_advance

/* Original bounded source/destination array and NONE-to-NULL relocation. */
.Lhh_relocate:
    mov rbx,[r14]
    mov rbp,[r14+8]
    mov rdx,[r14+16]
    test rbp,rbp
    jz .Lhh_drive_invalid
    cmp rbp,4099
    ja .Lhh_drive_invalid
    cmp rbx,HH_STATE_BYTES
    jae .Lhh_drive_invalid
    cmp rdx,HH_STATE_BYTES
    jae .Lhh_drive_invalid
    lea rax,[rbx+rbp*8]
    cmp rax,HH_STATE_BYTES
    ja .Lhh_drive_invalid
    lea rax,[rdx+rbp*8]
    cmp rax,HH_STATE_BYTES
    ja .Lhh_drive_invalid
.Lhh_relocate_word:
    mov rax,[r15+rbx]
    cmp rax,-1
    je .Lhh_null_word
    cmp rax,HH_STATE_BYTES
    jae .Lhh_drive_invalid
    add rax,r15
    jmp .Lhh_store_word
.Lhh_null_word:
    xor eax,eax
.Lhh_store_word:
    mov [r15+rdx],rax
    add rbx,8
    add rdx,8
    dec rbp
    jnz .Lhh_relocate_word
    mov qword ptr [r15+8],0
    jmp .Lhh_advance

.Lhh_json:
    xor ebx,ebx
    xor ebp,ebp
.Lhh_buffer_pair:
    mov rax,[r14+rbx]
    mov rcx,[r14+rbx+8]
    cmp rax,HH_STATE_BYTES
    ja .Lhh_drive_invalid
    mov rdx,HH_STATE_BYTES
    sub rdx,rax
    cmp rcx,rdx
    ja .Lhh_drive_invalid
    add rax,r15
    mov [rsp+rbp],rax
    mov [rsp+rbp+8],rcx
    add ebx,16
    add ebp,16
    cmp ebp,48
    jb .Lhh_buffer_pair
    mov rdi,[rsp]
    mov rsi,[rsp+8]
    mov rdx,[rsp+16]
    mov rcx,[rsp+24]
    mov r8,[rsp+32]
    mov r9,[rsp+40]
    mov rax,[rsp+96]
    call qword ptr [rax+24]
    mov eax,eax
    mov [r15+8],rax
    jmp .Lhh_advance

/* Original 64-KiB+operation byte chunk window; SHA itself owns its 1184
 * bytes of state and all incremental hashing policy. */
.Lhh_sha:
    mov rsi,[r14]
    cmp rsi,1
    jb .Lhh_drive_invalid
    cmp rsi,65537
    ja .Lhh_drive_invalid
    lea rdi,[r15+131072]
    lea rdx,[r15+196608]
    mov ecx,32
    lea r8,[r15+200704]
    mov r9d,1184
    mov rax,[rsp+96]
    call qword ptr [rax+32]
    mov eax,eax
    mov [r15+8],rax
    jmp .Lhh_advance

/* Copy one bounded chunk from the same original installed capture.
 * Only the fixed public bridge supplies the private control and token pair.
 * Every action repeats original registry, lifetime and full geometry checks. */
.Lhh_borrowed_chunk:
    mov rbp,[r14]
    mov rax,[r14+8]
    test rax,rax
    jz .Lhh_drive_invalid
    cmp rax,65536
    ja .Lhh_drive_invalid
    mov ecx,16
.Lhh_borrowed_reserved:
    cmp qword ptr [r14+rcx],0
    jne .Lhh_drive_invalid
    add ecx,8
    cmp ecx,128
    jb .Lhh_borrowed_reserved
    mov rbx,[rsp+96]
    mov rdi,[rbx+64]
    mov rsi,[rbx+72]
    mov rdx,[rbx+80]
    call runtime_configuration_borrow_snapshot
    test rax,rax
    jnz .Lhh_drive_invalid
    cmp rdx,[rbx+112]
    jne .Lhh_drive_invalid
    cmp rcx,[rbx+120]
    jne .Lhh_drive_invalid
    cmp r8,[rbx+88]
    jne .Lhh_drive_invalid
    cmp r9,[rbx+96]
    jne .Lhh_drive_invalid
    cmp r10,[rbx+104]
    jne .Lhh_drive_invalid
    cmp rbp,r9
    ja .Lhh_drive_invalid
    sub r9,rbp
    mov rcx,[r14+8]
    cmp rcx,r9
    ja .Lhh_drive_invalid
    lea rsi,[r8+rbp]
    lea rdi,[r15+167772160] /* Original fixed CONFIG_RAW chunk window. */
    cld
    rep movsb
    mov qword ptr [r15+8],0
    jmp .Lhh_advance

.Lhh_reserve:
    mov rsi,[r14]
    test rsi,rsi
    jz .Lhh_drive_invalid
    cmp rsi,HH_MAX_OUTPUT
    ja .Lhh_drive_invalid
    mov rdi,[rsp+104]
    add rdi,224
    call .Lhh_grow
    test rax,rax
    jnz .Lhh_drive_error
    mov qword ptr [r15+8],0
    jmp .Lhh_advance

.Lhh_drive_invalid:
    mov rax,-22
.Lhh_drive_error:
    /* Do not lose a HIA token if a mechanical failure interrupts start. */
    cmp qword ptr [rsp+112],1
    jne .Lhh_drive_unlock
    mov rbx,[rsp+104]
    mov rdx,[r15+32784]
    mov [rbx+240],rdx
    mov [rbx+496],rdx
.Lhh_drive_unlock:
    mov rbx,[rsp+96]
    mov qword ptr [rbx+48],0
    jmp .Lhh_drive_return
.Lhh_drive_invalid_unlocked:
    mov rax,-22
    jmp .Lhh_drive_return
.Lhh_drive_busy:
    mov rax,-16
.Lhh_drive_return:
    add rsp,136
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .note.GNU-stack,"",@progbits
