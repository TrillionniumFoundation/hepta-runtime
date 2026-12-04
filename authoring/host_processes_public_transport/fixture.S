/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * New v2 qualification fixture identity. It models only the enclosing frontend
 * handoff. The complete generated scheduler, capture and original actor execute.
 * Never include this fixture in the production public service. */
.intel_syntax noprefix
.section .text
.equ FX_WAKE,1280
.equ FX_WAKE_NODE,1288
.equ FX_WAKE_MODE,1296
.equ FX_HANDLED,1304
.equ FX_AUTO_RETIRE,1312
.equ FX_FRONT_RESULT,1320
.equ FX_EOF_OBSERVED,1328

.global fixture_allocate
fixture_allocate:
    jmp view_allocate
.global fixture_unmap
fixture_unmap:
    add rsi,4096
    jc fx_unmap_bad
    mov eax,11
    syscall
    ret
fx_unmap_bad:
    mov rax,-75
    ret
.macro FX_SAVE
    push r12
    push r15
    sub rsp,24
    mov r15,rdi
    mov r12,rsi
    mov [rsp],rdx
.endm
.macro FX_RETURN
    add rsp,24
    pop r15
    pop r12
    ret
.endm
/* engine, process_state, pending_node, operation, argument0, argument1. */
.global fixture_call
fixture_call:
    FX_SAVE
    cmp rcx,0
    je fx_start
    cmp rcx,1
    je fx_resume
    cmp rcx,2
    je fx_drop
    mov rdi,[rsp]
    cmp rcx,3
    je fx_detach
    cmp rcx,4
    je fx_restore
    cmp rcx,5
    je fx_pending
    cmp rcx,6
    je fx_retire
    cmp rcx,7
    je fx_clear
    cmp rcx,8
    je fx_destroy
    cmp rcx,9
    je fx_poll
    cmp rcx,10
    je fx_scheduler_resume
    cmp rcx,11
    je fx_scheduler_drop
    cmp rcx,12
    je fx_close
    cmp rcx,13
    je fx_eof
    mov rax,-22
    FX_RETURN
fx_start:
    mov rdi,r8
    mov rsi,r9
    call runtime_processes_public_owned
    FX_RETURN
fx_resume:
    mov edx,2
    jmp fx_body_resume
fx_drop:
    mov edx,3
fx_body_resume:
    mov rdi,r8
    mov rsi,r9
    call runtime_processes_public_resume
    FX_RETURN
fx_detach:
    call pump_processes_detach
    xor eax,eax
    FX_RETURN
fx_restore:
    call pump_processes_restore
    xor eax,eax
    FX_RETURN
fx_pending:
    call pump_processes_pending
    xor eax,eax
    FX_RETURN
fx_retire:
    call pump_processes_retire
    xor eax,eax
    FX_RETURN
fx_clear:
    call pump_processes_clear_idle
    xor eax,eax
    FX_RETURN
fx_destroy:
    call runtime_processes_public_destroy
    FX_RETURN
fx_poll:
    call pump_processes_poll
    xor eax,eax
    FX_RETURN
fx_scheduler_resume:
    mov esi,2
    call pump_resume_processes
    xor eax,eax
    FX_RETURN
fx_scheduler_drop:
    mov esi,3
    call pump_resume_processes
    xor eax,eax
    FX_RETURN
fx_close:
    call pump_close_processes
    xor eax,eax
    FX_RETURN
fx_eof:
    /* Observe actual pipe EOF before the fixture closes the handler scope. */
    mov rdi,r8
    lea rsi,[rsp+16]
    mov edx,1
    xor eax,eax
    syscall
    test rax,rax
    jnz fx_eof_not_observed
    mov qword ptr [r12+FX_EOF_OBSERVED],1
    mov qword ptr [r12+PM_PHASE],3
    mov qword ptr [r12+FX_AUTO_RETIRE],1
fx_eof_next:
    mov rdi,[r12+PM_ALL]
    test rdi,rdi
    jz fx_eof_done
    cmp qword ptr [rdi+PN_STATE],1
    jne public_span_fail
    cmp [rdi+PN_ENGINE],r15
    jne public_span_fail
    mov qword ptr [rdi+PN_TOKEN_CANCELLED],1
    mov qword ptr [rdi+PN_FUTURE_DROPPED],1
    mov esi,3
    call pump_resume_processes
    jmp fx_eof_next
fx_eof_done:
    cmp qword ptr [r12+PM_PENDING],0
    jne public_span_fail
    xor eax,eax
    FX_RETURN
fx_eof_not_observed:
    mov rax,-11
    FX_RETURN
pump_resume_node:
    inc qword ptr [r12+FX_WAKE]
    mov [r12+FX_WAKE_NODE],rdi
    mov [r12+FX_WAKE_MODE],rsi
    ret
pump_restore_frontend:
    jmp pump_processes_restore
pump_detach_frontend:
    jmp pump_processes_detach
/* This fixture is an enclosing-frontend handoff, not a HIA business leaf. */
runtime_grow_suspended_flat:
    push rbx
    push rbp
    sub rsp,8
    cmp r8,18
    jne public_span_fail
    mov rbx,[r15+8]
    add rbx,HP_CAPTURE_SLOT*64
    mov rbp,[rbx+8]
    cmp [rbp+456],r15
    jne public_span_fail
    mov rdi,[rbp+48]
    mov rsi,[rbp+56]
    mov rdx,r9
    call runtime_processes_public_resume
    cmp eax,64
    je fx_front_complete
    cmp eax,0xfffffff7
    je fx_front_complete
    jmp fx_front_done
fx_front_complete:
    mov [r12+FX_FRONT_RESULT],rax
    lea rdi,[r15+512+HP_GATEWAY_SLOT*64]
    xor eax,eax
    mov ecx,8
    rep stosq
    mov eax,64
fx_front_done:
    add rsp,8
    pop rbp
    pop rbx
    ret
pump_handle_frontend:
    push rbx
    mov rbx,rdi
    inc qword ptr [r12+FX_HANDLED]
    mov qword ptr [rbx+PN_STATE],2
    cmp qword ptr [r12+FX_AUTO_RETIRE],0
    je fx_handle_done
    cmp [r12+PM_ALL],rbx
    jne public_span_fail
    call pump_processes_retire
    mov rax,[rbx+PN_NEXT]
    mov [r12+PM_ALL],rax
fx_handle_done:
    pop rbx
    ret
view_allocate_flat:
    jmp view_allocate
pump_wait:
    mov eax,24
    syscall
    ret
public_span_fail:
    mov edi,126
    mov eax,231
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
