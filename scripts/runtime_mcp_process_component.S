/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0.
 * Mechanical capture of one fixed, completely HIA-linked Process component.
 * The whole qualified executor and its four original process-global words are
 * retained in a separate RX/RW mapping. All internal relocations were checked
 * as PC32/PLT32 by the ordinary source-bound builder. */
.intel_syntax noprefix
.section .text
.global runtime_process_image_capture
runtime_process_image_capture:
    push rbx
    push r12
    push r13
    mov r12,rdi
    cmp rsi,PHX_IMAGE_BYTES
    jne .Lpic_invalid
    test r12,r12
    jz .Lpic_invalid
    xor edi,edi
    mov esi,PHX_MAPPING_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lpic_return
    mov rbx,rax
    mov rdi,rbx
    mov rsi,r12
    mov ecx,PHX_IMAGE_BYTES
    rep movsb
    /* Compare the captured complete fixed producer header, never a borrowed
     * prefix checked before copy. The remaining image is an immutable internal
     * source-bound public graph member, not an arbitrary user ELF. */
    mov rsi,rbx
    lea rdi,[rip+process_component_expected_header]
    mov ecx,256
    repe cmpsb
    jne .Lpic_bad_capture
    lea rdi,[rbx+PHX_RW_OFFSET]
    mov ecx,PHX_RW_BYTES
    xor eax,eax
    repe scasb
    jne .Lpic_bad_capture
    mov rdi,rbx
    mov esi,PHX_RW_OFFSET
    mov edx,5
    mov eax,10
    syscall
    test rax,rax
    js .Lpic_failed_capture
    mov rax,rbx
    jmp .Lpic_return
.Lpic_bad_capture:
    mov rax,-22
.Lpic_failed_capture:
    mov r13,rax
    mov rdi,rbx
    mov esi,PHX_MAPPING_BYTES
    mov eax,11
    syscall
    mov rax,r13
    jmp .Lpic_return
.Lpic_invalid:
    mov rax,-22
.Lpic_return:
    pop r13
    pop r12
    pop rbx
    ret

process_public_cell:
    test rdi,rdi
    jz .Lppc_invalid
    mov rax,0x31304c4543525048 /* HPRCEL01 */
    cmp [rdi],rax
    jne .Lppc_invalid
    mov eax,39
    syscall
    cmp [rdi+8],rax
    jne .Lppc_invalid
    cmp qword ptr [rdi+16],0
    je .Lppc_invalid
    cmp qword ptr [rdi+24],0
    je .Lppc_invalid
    xor eax,eax
    ret
.Lppc_invalid:
    mov rax,-22
    ret

process_public_cell_lock:
    xor eax,eax
    mov edx,1
    lock cmpxchg [rdi+48],rdx
    je .Lppc_locked
    pause
    jmp process_public_cell_lock
.Lppc_locked:
    ret

/* (administrator path, pathlen, SHA, SHA length, raw envp, fixed ELF pointer).
 * The address table supplies only this declared native image. */
.global runtime_process_public_hub_create
runtime_process_public_hub_create:
    push rbx
    push r12
    push r13
    sub rsp,48
    mov [rsp],rdi
    mov [rsp+8],rsi
    mov [rsp+16],rdx
    mov [rsp+24],rcx
    mov [rsp+32],r8
    mov [rsp+40],r9
    xor edi,edi
    mov esi,4096
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lpp_create_done
    mov rbx,rax
    mov rdi,[rsp+40]
    mov esi,PHX_IMAGE_BYTES
    call runtime_process_image_capture
    cmp rax,-4095
    jae .Lpp_create_cell_failed
    mov r12,rax
    mov [rbx+16],rax
    mov rdi,[rsp]
    mov rsi,[rsp+8]
    mov rdx,[rsp+16]
    mov rcx,[rsp+24]
    mov r8,[rsp+32]
    add rax,PHX_runtime_process_component_create
    call rax
    cmp rax,-4095
    jae .Lpp_create_image_failed
    test rax,rax
    jz .Lpp_create_zero
    mov [rbx+24],rax
    mov eax,39
    syscall
    mov [rbx+8],rax
    mov qword ptr [rbx+56],PHX_MAPPING_BYTES
    mov rax,0x31304c4543525048
    mov [rbx],rax
    mov rax,rbx
    jmp .Lpp_create_done
.Lpp_create_zero:
    mov rax,-71
.Lpp_create_image_failed:
    mov r13,rax
    mov rdi,r12
    mov esi,PHX_MAPPING_BYTES
    mov eax,11
    syscall
    mov rax,r13
.Lpp_create_cell_failed:
    mov r13,rax
    mov rdi,rbx
    mov esi,4096
    mov eax,11
    syscall
    mov rax,r13
.Lpp_create_done:
    add rsp,48
    pop r13
    pop r12
    pop rbx
    ret

.global runtime_process_public_hub_ready
runtime_process_public_hub_ready:
    push rbx
    mov rbx,rdi
    call process_public_cell
    test rax,rax
    jnz .Lpp_ready_done
    mov rdi,[rbx+24]
    mov rax,[rbx+16]
    add rax,PHX_runtime_process_hub_ready
    call rax
.Lpp_ready_done:
    pop rbx
    ret

.global runtime_process_public_hub_retain
runtime_process_public_hub_retain:
    push rbx
    mov rbx,rdi
    call process_public_cell
    test rax,rax
    jnz .Lpp_retain_done
    mov rdi,rbx
    call process_public_cell_lock
    cmp qword ptr [rbx+40],0
    jne .Lpp_retain_closed
    cmp qword ptr [rbx+32],-1
    je .Lpp_retain_closed
    inc qword ptr [rbx+32]
    xor eax,eax
    jmp .Lpp_retain_unlock
.Lpp_retain_closed:
    mov rax,-108
.Lpp_retain_unlock:
    mov qword ptr [rbx+48],0
.Lpp_retain_done:
    pop rbx
    ret

.global runtime_process_public_hub_release
runtime_process_public_hub_release:
    push rbx
    mov rbx,rdi
    call process_public_cell
    test rax,rax
    jnz .Lpp_release_done
    mov rdi,rbx
    call process_public_cell_lock
    cmp qword ptr [rbx+32],0
    je .Lpp_release_bad
    dec qword ptr [rbx+32]
    xor eax,eax
    jmp .Lpp_release_unlock
.Lpp_release_bad:
    mov rax,-22
.Lpp_release_unlock:
    mov qword ptr [rbx+48],0
.Lpp_release_done:
    pop rbx
    ret

.global runtime_process_public_hub_close
runtime_process_public_hub_close:
    push rbx
    mov rbx,rdi
    call process_public_cell
    test rax,rax
    jnz .Lpp_close_done
    mov rdi,rbx
    call process_public_cell_lock
    cmp qword ptr [rbx+40],2
    je .Lpp_close_already
    mov qword ptr [rbx+40],1
    mov rdi,[rbx+24]
    mov rax,[rbx+16]
    add rax,PHX_runtime_process_hub_shutdown
    call rax
    test rax,rax
    jnz .Lpp_close_unlock
    mov qword ptr [rbx+40],2
.Lpp_close_already:
    xor eax,eax
.Lpp_close_unlock:
    mov qword ptr [rbx+48],0
.Lpp_close_done:
    pop rbx
    ret

.global runtime_process_public_hub_destroy
runtime_process_public_hub_destroy:
    push rbx
    push r12
    sub rsp,8
    mov rbx,rdi
    call process_public_cell
    test rax,rax
    jnz .Lpp_destroy_done
    mov rdi,rbx
    call process_public_cell_lock
    cmp qword ptr [rbx+40],2
    jne .Lpp_destroy_busy
    cmp qword ptr [rbx+32],0
    jne .Lpp_destroy_busy
    mov rdi,[rbx+24]
    mov rax,[rbx+16]
    add rax,PHX_runtime_process_hub_destroy
    call rax
    test rax,rax
    jnz .Lpp_destroy_unlock
    mov qword ptr [rbx+24],0
    mov rdi,[rbx+16]
    mov rsi,[rbx+56]
    mov eax,11
    syscall
    test rax,rax
    jnz .Lpp_destroy_unlock
    mov qword ptr [rbx],0
    mov rdi,rbx
    mov esi,4096
    mov eax,11
    syscall
    jmp .Lpp_destroy_done
.Lpp_destroy_busy:
    mov rax,-16
.Lpp_destroy_unlock:
    mov qword ptr [rbx+48],0
.Lpp_destroy_done:
    add rsp,8
    pop r12
    pop rbx
    ret

.global runtime_process_public_request_start
runtime_process_public_request_start:
    push rbx
    push r12
    sub rsp,40
    mov rbx,rsi
    mov r12,rdi
    mov [rsp],rdx
    mov [rsp+8],rcx
    mov [rsp+16],r8
    mov [rsp+24],r9
    mov rdi,rbx
    call process_public_cell
    test rax,rax
    jnz .Lpp_start_done
    cmp qword ptr [rbx+40],0
    jne .Lpp_start_closed
    mov rdi,r12
    mov rsi,[rbx+24]
    mov rdx,[rsp]
    mov rcx,[rsp+8]
    mov r8,[rsp+16]
    mov r9,[rsp+24]
    mov rax,[rbx+16]
    add rax,PHX_runtime_process_request_start
    call rax
    test rax,rax
    jnz .Lpp_start_done
    mov [r12+496],rbx
    jmp .Lpp_start_done
.Lpp_start_closed:
    mov rax,-108
.Lpp_start_done:
    add rsp,40
    pop r12
    pop rbx
    ret

.macro PROCESS_PUBLIC_FUTURE name,offset
.global runtime_process_public_request_\name
runtime_process_public_request_\name:
    push rbx
    push r12
    sub rsp,8
    mov r12,rdi
    mov rbx,[rdi+496]
    mov rdi,rbx
    call process_public_cell
    test rax,rax
    jnz .Lpp_\name\()_done
    mov rax,[rbx+24]
    cmp [r12+16],rax
    jne .Lpp_\name\()_invalid
    mov rdi,r12
    mov rax,[rbx+16]
    add rax,\offset
    call rax
    jmp .Lpp_\name\()_done
.Lpp_\name\()_invalid:
    mov rax,-22
.Lpp_\name\()_done:
    add rsp,8
    pop r12
    pop rbx
    ret
.endm
PROCESS_PUBLIC_FUTURE poll,PHX_runtime_process_request_poll
PROCESS_PUBLIC_FUTURE drop,PHX_runtime_process_request_drop
PROCESS_PUBLIC_FUTURE reset,PHX_runtime_process_request_reset
/* Explicit names keep the ordinary source alias scanner complete. */
.global runtime_process_public_request_poll
.global runtime_process_public_request_drop
.global runtime_process_public_request_reset
.section .note.GNU-stack,"",@progbits
