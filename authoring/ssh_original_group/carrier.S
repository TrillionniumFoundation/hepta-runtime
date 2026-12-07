# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Static fixture capsule: creates only its own fixed child tree, then executes
# the HIA-selected retirement effects. The command line selects a fixture,
# never a PID, command, process group or cleanup policy. Fixture recovery is
# after the HIA result write and is recorded separately.
.intel_syntax noprefix
.section .text
.global _start
_start:
    cmp qword ptr [rsp],2
    jne sg_invalid
    mov rax,[rsp+16]
    cmp byte ptr [rax+1],0
    jne sg_invalid
    movzx eax,byte ptr [rax]
    sub eax,48
    cmp eax,5
    ja sg_invalid
    mov [rip+sg_meta+8],rax
    and rsp,-16
    mov rax,0x3130304643475348
    mov [rip+sg_meta],rax
    mov eax,39
    syscall
    mov [rip+sg_meta+16],rax
    mov eax,111
    syscall
    mov [rip+sg_parent_group],rax
    mov edi,36
    mov esi,1
    xor edx,edx
    xor r10d,r10d
    xor r8d,r8d
    mov eax,157
    syscall
    test rax,rax
    jnz sg_failed
    lea rdi,[rip+sg_pipe]
    mov esi,524288
    mov eax,293
    syscall
    test rax,rax
    jnz sg_failed
    mov eax,57
    syscall
    test rax,rax
    js sg_failed
    jz sg_child
    mov [rip+sg_meta+24],rax
    mov edi,[rip+sg_pipe+4]
    mov eax,3
    syscall
    xor r12d,r12d
sg_read_ready:
    mov edi,[rip+sg_pipe]
    lea rsi,[rip+sg_ready]
    add rsi,r12
    mov edx,32
    sub rdx,r12
    xor eax,eax
    syscall
    cmp rax,-4
    je sg_read_ready
    test rax,rax
    jle sg_failed
    add r12,rax
    cmp r12,32
    jb sg_read_ready
    mov edi,[rip+sg_pipe]
    mov eax,3
    syscall
    mov rax,[rip+sg_ready]
    cmp rax,[rip+sg_meta+24]
    jne sg_failed
    cmp rax,[rip+sg_ready+8]
    jne sg_failed
    mov [rip+sg_meta+32],rax
    mov rax,[rip+sg_ready+16]
    mov [rip+sg_meta+40],rax
    mov rax,[rip+sg_meta+8]
    cmp rax,1
    je sg_observe_original_exit
    cmp rax,4
    je sg_observe_original_exit
    cmp rax,2
    je sg_prior_original_wait
    cmp rax,3
    je sg_prior_original_wait
    jmp sg_make_request
sg_observe_original_exit:
    mov edi,1
    mov rsi,[rip+sg_meta+24]
    lea rdx,[rip+sg_siginfo]
    mov r10d,0x1000004
    xor r8d,r8d
    mov eax,247
    syscall
    cmp rax,-4
    je sg_observe_original_exit
    test rax,rax
    jnz sg_failed
    mov eax,[rip+sg_siginfo+16]
    cmp rax,[rip+sg_meta+24]
    jne sg_failed
    mov [rip+sg_meta+48],rax
    jmp sg_make_request
sg_prior_original_wait:
    mov rdi,[rip+sg_meta+24]
    lea rsi,[rip+sg_wait_status]
    xor edx,edx
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je sg_prior_original_wait
    cmp rax,[rip+sg_meta+24]
    jne sg_failed
    mov qword ptr [rip+sg_original_reaped],1
    mov [rip+sg_meta+56],rax
    mov eax,[rip+sg_wait_status]
    mov [rip+sg_meta+64],rax
    cmp qword ptr [rip+sg_meta+8],3
    jne sg_make_request
sg_prior_failed_wait:
    mov rdi,[rip+sg_meta+24]
    lea rsi,[rip+sg_wait_status]
    mov edx,1
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je sg_prior_failed_wait
    cmp rax,-10
    jne sg_failed
sg_make_request:
    mov rax,0x3130305143475348
    mov [rip+sg_request],rax
    mov rax,[rip+sg_meta+8]
    inc rax
    mov [rip+sg_request+16],rax
    lea rax,[rip+sg_meta]
    mov [rip+sg_request+24],rax
    lea rax,[rip+sg_original_reaped]
    mov [rip+sg_request+32],rax
    mov rax,[rip+sg_meta+24]
    mov [rip+sg_request+40],rax
    mov qword ptr [rip+sg_request+48],1
    cmp qword ptr [rip+sg_meta+8],2
    jne sg_maybe_prior_failure
    mov qword ptr [rip+sg_request+56],1
    mov rax,[rip+sg_meta+64]
    mov [rip+sg_request+112],rax
sg_maybe_prior_failure:
    cmp qword ptr [rip+sg_meta+8],3
    jne sg_request_clock
    mov qword ptr [rip+sg_request+64],1
sg_request_clock:
    call sg_clock_now
    mov rax,[rip+sg_clock]
    mov [rip+sg_request+96],rax
    mov rdx,[rip+sg_clock+8]
    mov [rip+sg_request+104],rdx
    cmp qword ptr [rip+sg_meta+8],5
    jne sg_begin
    dec rax
    mov qword ptr [rip+sg_request+72],1
    mov [rip+sg_request+80],rax
    mov [rip+sg_request+88],rdx
sg_begin:
    lea rdi,[rip+sg_request]
sg_invoke:
    mov esi,128
    lea rdx,[rip+sg_output]
    mov ecx,160
    lea r8,[rip+sg_workspace]
    mov r9d,256
    call sg_hia
    cmp eax,160
    je sg_completed
    cmp eax,0xffffffdf
    jne sg_failed
    mov rax,0x3130304543475348
    cmp [rip+sg_output],rax
    jne sg_failed
    mov r12,[rip+sg_output+16]
    mov r13,[rip+sg_output+8]
    mov rdi,[rip+sg_output+24]
    mov rsi,[rip+sg_output+32]
    cmp r13,1
    je sg_signal
    cmp r13,2
    je sg_wait
    cmp r13,3
    je sg_poll
    jmp sg_failed
sg_signal:
    mov rax,[rip+sg_meta+24]
    neg rax
    cmp rdi,rax
    jne sg_failed
    cmp rsi,9
    jne sg_failed
    cmp qword ptr [rip+sg_original_reaped],0
    jne sg_failed
    inc qword ptr [rip+sg_meta+72]
    mov eax,62
    syscall
    jmp sg_acknowledge
sg_wait:
    cmp rdi,[rip+sg_meta+24]
    jne sg_failed
    cmp rsi,1
    jne sg_failed
    mov edx,1
    lea rsi,[rip+sg_wait_status]
    mov dword ptr [rsi],0
    xor r10d,r10d
    inc qword ptr [rip+sg_meta+80]
    mov eax,61
    syscall
    cmp rax,[rip+sg_meta+24]
    jne sg_acknowledge
    mov qword ptr [rip+sg_original_reaped],1
    mov edx,[rip+sg_wait_status]
    mov [rip+sg_meta+136],rdx
    jmp sg_acknowledge
sg_poll:
    test rdi,rdi
    jnz sg_failed
    test rsi,rsi
    jz sg_failed
    cmp rsi,10000000
    ja sg_failed
    mov qword ptr [rip+sg_delay],0
    mov [rip+sg_delay+8],rsi
    lea rdi,[rip+sg_delay]
    xor esi,esi
    inc qword ptr [rip+sg_meta+88]
    mov eax,35
    syscall
sg_acknowledge:
    mov r14,rax
    lea rdi,[rip+sg_ack]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov rax,0x3130304143475348
    mov [rip+sg_ack],rax
    mov rax,[rip+sg_request+16]
    mov [rip+sg_ack+8],rax
    mov [rip+sg_ack+16],r12
    mov [rip+sg_ack+24],r13
    mov [rip+sg_ack+32],r14
    cmp r13,2
    jne sg_ack_clock
    cmp r14,[rip+sg_meta+24]
    jne sg_ack_clock
    mov eax,[rip+sg_wait_status]
    mov [rip+sg_ack+40],rax
sg_ack_clock:
    call sg_clock_now
    mov rax,[rip+sg_clock]
    mov [rip+sg_ack+48],rax
    mov rax,[rip+sg_clock+8]
    mov [rip+sg_ack+56],rax
    lea rdi,[rip+sg_ack]
    jmp sg_invoke
sg_completed:
    inc qword ptr [rip+sg_meta+120]
    lea rsi,[rip+sg_output]
    mov edx,160
    call sg_write_result
    cmp qword ptr [rip+sg_meta+8],5
    jne sg_fixture_retirement
    cmp qword ptr [rip+sg_meta+120],1
    jne sg_fixture_retirement
    mov qword ptr [rip+sg_request+8],1
    lea rdi,[rip+sg_request+56]
    xor eax,eax
    mov ecx,5
    rep stosq
    call sg_clock_now
    mov rax,[rip+sg_clock]
    mov [rip+sg_request+96],rax
    mov rax,[rip+sg_clock+8]
    mov [rip+sg_request+104],rax
    lea rdi,[rip+sg_request]
    jmp sg_invoke
sg_fixture_retirement:
    cmp qword ptr [rip+sg_original_reaped],1
    je sg_reap_descendant
    mov qword ptr [rip+sg_meta+104],1
    mov rdi,[rip+sg_meta+24]
    neg rdi
    mov esi,9
    mov eax,62
    syscall
    test rax,rax
    jns sg_recovery_wait
    neg rax
    mov [rip+sg_meta+144],rax
sg_recovery_wait:
    mov rdi,[rip+sg_meta+24]
    lea rsi,[rip+sg_wait_status]
    xor edx,edx
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je sg_recovery_wait
    cmp rax,[rip+sg_meta+24]
    jne sg_failed
    mov qword ptr [rip+sg_original_reaped],1
    mov eax,[rip+sg_wait_status]
    mov [rip+sg_meta+128],rax
sg_reap_descendant:
    mov rdi,[rip+sg_meta+40]
    test rdi,rdi
    jz sg_fixture_complete
    lea rsi,[rip+sg_wait_status]
    xor edx,edx
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je sg_reap_descendant
    cmp rax,[rip+sg_meta+40]
    jne sg_failed
    mov [rip+sg_meta+152],rax
    mov eax,[rip+sg_wait_status]
    mov [rip+sg_meta+112],rax
sg_fixture_complete:
    mov rax,[rip+sg_original_reaped]
    mov [rip+sg_meta+96],rax
    lea rsi,[rip+sg_meta]
    mov edx,160
    call sg_write_result
    xor edi,edi
    jmp sg_exit
sg_clock_now:
    mov edi,1
    lea rsi,[rip+sg_clock]
    mov eax,228
    syscall
    test rax,rax
    jnz sg_failed
    ret
sg_write_result:
    mov r8,rsi
    mov r9,rdx
sg_write_more:
    mov edi,1
    mov rsi,r8
    mov rdx,r9
    mov eax,1
    syscall
    cmp rax,-4
    je sg_write_more
    test rax,rax
    jle sg_failed
    add r8,rax
    sub r9,rax
    jnz sg_write_more
    ret
sg_child:
    mov edi,[rip+sg_pipe]
    mov eax,3
    syscall
    mov eax,39
    syscall
    mov [rip+sg_ready],rax
    xor edi,edi
    xor esi,esi
    mov eax,109
    syscall
    test rax,rax
    jnz sg_child_failed
    mov eax,111
    syscall
    cmp rax,[rip+sg_ready]
    jne sg_child_failed
    mov [rip+sg_ready+8],rax
    mov edi,1
    mov esi,9
    xor edx,edx
    xor r10d,r10d
    xor r8d,r8d
    mov eax,157
    syscall
    test rax,rax
    jnz sg_child_failed
    mov eax,110
    syscall
    cmp rax,[rip+sg_meta+16]
    jne sg_child_failed
    cmp qword ptr [rip+sg_meta+8],1
    ja sg_maybe_move_group
    mov eax,57
    syscall
    test rax,rax
    js sg_child_failed
    jz sg_descendant
    mov [rip+sg_ready+16],rax
sg_maybe_move_group:
    cmp qword ptr [rip+sg_meta+8],4
    jne sg_publish_ready
    xor edi,edi
    mov rsi,[rip+sg_parent_group]
    mov eax,109
    syscall
    test rax,rax
    jnz sg_child_failed
sg_publish_ready:
    mov edi,[rip+sg_pipe+4]
    lea rsi,[rip+sg_ready]
    mov edx,32
    mov eax,1
    syscall
    cmp rax,-4
    je sg_publish_ready
    cmp rax,32
    jne sg_child_failed
    mov edi,[rip+sg_pipe+4]
    mov eax,3
    syscall
    cmp qword ptr [rip+sg_meta+8],0
    je sg_child_pause
    cmp qword ptr [rip+sg_meta+8],5
    jne sg_child_exit
sg_child_pause:
    mov eax,34
    syscall
    jmp sg_child_pause
sg_descendant:
    mov edi,[rip+sg_pipe+4]
    mov eax,3
    syscall
    mov qword ptr [rip+sg_delay],0
    mov qword ptr [rip+sg_delay+8],10000000
sg_descendant_alive:
    mov eax,110
    syscall
    cmp rax,[rip+sg_ready]
    je sg_descendant_wait
    cmp rax,[rip+sg_meta+16]
    jne sg_child_exit
sg_descendant_wait:
    lea rdi,[rip+sg_delay]
    xor esi,esi
    mov eax,35
    syscall
    jmp sg_descendant_alive
sg_child_failed:
    mov edi,99
    jmp sg_exit
sg_child_exit:
    xor edi,edi
    jmp sg_exit
sg_failed:
    mov rdi,[rip+sg_meta+24]
    test rdi,rdi
    jz sg_failure_exit
    cmp qword ptr [rip+sg_original_reaped],1
    je sg_failure_exit
    neg rdi
    mov esi,9
    mov eax,62
    syscall
    mov rdi,[rip+sg_meta+24]
    mov esi,9
    mov eax,62
    syscall
sg_failure_wait:
    mov rdi,[rip+sg_meta+24]
    lea rsi,[rip+sg_wait_status]
    xor edx,edx
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je sg_failure_wait
sg_failure_exit:
    mov edi,75
    jmp sg_exit
sg_invalid:
    mov edi,64
sg_exit:
    mov eax,231
    syscall
    ud2
.section .bss
.balign 16
sg_meta: .zero 160
sg_request: .zero 128
sg_ack: .zero 128
sg_output: .zero 160
sg_workspace: .zero 256
sg_pipe: .zero 8
sg_ready: .zero 32
sg_clock: .zero 16
sg_delay: .zero 16
sg_siginfo: .zero 128
sg_wait_status: .zero 8
sg_original_reaped: .zero 8
sg_parent_group: .zero 8
.section .note.GNU-stack,"",@progbits
