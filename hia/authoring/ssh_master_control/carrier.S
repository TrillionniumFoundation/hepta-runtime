# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Private native boundary for the HIA readiness effect owner. An inherited
# pidfd is the original fixture master's liveness capability. No process,
# command, credential or MUX message is created here. Optional fixture modes
# select a competing parent outcome before a pending effect is performed;
# the HIA abandonment owner still decides and closes its original descriptor.
.intel_syntax noprefix
.section .text
.global _start
_start:
    cmp qword ptr [rsp],1
    je sm_arguments_ready
    cmp qword ptr [rsp],2
    jne sm_invalid
    mov rax,[rsp+16]
    cmp byte ptr [rax+1],0
    jne sm_invalid
    movzx eax,byte ptr [rax]
    sub eax,48
    cmp eax,1
    jb sm_invalid
    cmp eax,3
    ja sm_invalid
    mov edx,1
    cmp eax,1
    je sm_fixture_selected
    mov edx,4
    cmp eax,2
    je sm_fixture_selected
    mov edx,9
sm_fixture_selected:
    mov [rip+sm_abandon_phase],rdx
sm_arguments_ready:
    and rsp,-16
    xor r12d,r12d
sm_read_input:
    xor edi,edi
    lea rsi,[rip+sm_input]
    add rsi,r12
    mov edx,512
    sub rdx,r12
    jz sm_invalid
    xor eax,eax
    syscall
    cmp rax,-4
    je sm_read_input
    test rax,rax
    js sm_failed
    jz sm_input_ready
    add r12,rax
    jmp sm_read_input
sm_input_ready:
    cmp r12,136
    jb sm_invalid
    mov rax,[rip+sm_input]
    cmp rax,3
    jb sm_invalid
    cmp rax,2147483647
    ja sm_invalid
    mov [rip+sm_pidfd],rax
    lea rdi,[rip+sm_input+8]
    lea rsi,[r12-8]
sm_invoke:
    lea rdx,[rip+sm_output]
    mov ecx,256
    lea r8,[rip+sm_work]
    mov r9d,1024
    call sm_hia
    cmp eax,128
    je sm_completed
    cmp eax,0xffffffdf
    jne sm_failed
    mov rax,0x31303045434d5348
    cmp [rip+sm_output],rax
    jne sm_failed
    mov rax,[rip+sm_abandon_phase]
    test rax,rax
    jz sm_dispatch_effect
    cmp rax,[rip+sm_work+16]
    jne sm_dispatch_effect
    mov qword ptr [rip+sm_abandon_phase],0
    lea rdi,[rip+sm_ack]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov rax,0x31303044434d5348
    mov [rip+sm_ack],rax
    mov rax,[rip+sm_work+8]
    mov [rip+sm_ack+8],rax
    mov rax,[rip+sm_work+24]
    mov [rip+sm_ack+16],rax
    mov rax,[rip+sm_work+40]
    mov [rip+sm_ack+24],rax
    mov rax,[rip+sm_work+48]
    mov [rip+sm_ack+32],rax
    mov rax,[rip+sm_work+56]
    mov [rip+sm_ack+40],rax
    lea rdi,[rip+sm_ack]
    mov esi,128
    jmp sm_invoke
sm_dispatch_effect:
    mov r12,[rip+sm_output+16]
    mov r13,[rip+sm_output+8]
    xor r15d,r15d
    mov rdi,[rip+sm_output+24]
    mov rsi,[rip+sm_output+32]
    cmp r13,1
    je sm_stat
    cmp r13,2
    je sm_socket
    cmp r13,3
    je sm_connect
    cmp r13,4
    je sm_socket_error
    cmp r13,5
    je sm_peer
    cmp r13,6
    je sm_read
    cmp r13,7
    je sm_send
    cmp r13,8
    je sm_close
    cmp r13,10
    je sm_poll
    jmp sm_failed
sm_stat:
    mov r10,rsi
    lea rsi,[rip+sm_output+64]
    lea rdx,[rip+sm_ack+128]
    mov eax,262
    syscall
    mov r15d,144
    jmp sm_effect_complete
sm_socket:
    xor edx,edx
    mov eax,41
    syscall
    jmp sm_effect_complete
sm_connect:
    lea rdi,[rip+sm_address]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov word ptr [rip+sm_address],1
    lea rdi,[rip+sm_address+2]
    lea rsi,[rip+sm_output+64]
    mov rcx,[rip+sm_output+40]
    cmp rcx,108
    ja sm_failed
    rep movsb
    mov rdi,[rip+sm_output+24]
    lea rsi,[rip+sm_address]
    mov rdx,[rip+sm_output+32]
    mov eax,42
    syscall
    jmp sm_effect_complete
sm_socket_error:
    mov dword ptr [rip+sm_option_length],4
    jmp sm_get_option
sm_peer:
    mov dword ptr [rip+sm_option_length],12
sm_get_option:
    mov rdx,[rip+sm_output+48]
    lea r10,[rip+sm_ack+128]
    lea r8,[rip+sm_option_length]
    mov eax,55
    syscall
    mov r15d,[rip+sm_option_length]
    jmp sm_effect_complete
sm_read:
    mov rdx,rsi
    lea rsi,[rip+sm_ack+128]
    mov eax,0
    syscall
    mov r15,rax
    jmp sm_effect_complete
sm_send:
    mov rdx,rsi
    lea rsi,[rip+sm_output+64]
    mov r10d,16384
    xor r8d,r8d
    xor r9d,r9d
    mov eax,44
    syscall
    jmp sm_effect_complete
sm_close:
    mov eax,3
    syscall
    jmp sm_effect_complete
sm_poll:
    mov dword ptr [rip+sm_pollfd],edi
    mov word ptr [rip+sm_pollfd+4],si
    mov word ptr [rip+sm_pollfd+6],0
    lea rdi,[rip+sm_pollfd]
    mov esi,1
    mov rdx,[rip+sm_output+48]
    mov eax,7
    syscall
    mov rdx,[rip+sm_pollfd]
    mov [rip+sm_ack+128],rdx
    mov r15d,8
sm_effect_complete:
    mov r14,rax
    test rax,rax
    jns sm_acknowledge
    xor r15d,r15d
sm_acknowledge:
    lea rdi,[rip+sm_ack]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov rax,0x31303041434d5348
    mov [rip+sm_ack],rax
    mov rax,[rip+sm_work+8]
    mov [rip+sm_ack+8],rax
    mov [rip+sm_ack+16],r12
    mov [rip+sm_ack+24],r13
    mov [rip+sm_ack+32],r14
    mov [rip+sm_ack+40],r15
    mov edi,1
    lea rsi,[rip+sm_clock]
    mov eax,228
    syscall
    test rax,rax
    jnz sm_failed
    mov rax,[rip+sm_clock]
    mov [rip+sm_ack+48],rax
    mov rax,[rip+sm_clock+8]
    mov [rip+sm_ack+56],rax
    mov rax,[rip+sm_pidfd]
    mov dword ptr [rip+sm_liveness],eax
    mov word ptr [rip+sm_liveness+4],1
    mov word ptr [rip+sm_liveness+6],0
sm_original_liveness:
    lea rdi,[rip+sm_liveness]
    mov esi,1
    xor edx,edx
    mov eax,7
    syscall
    cmp rax,-4
    je sm_original_liveness
    test rax,rax
    js sm_failed
    movzx eax,word ptr [rip+sm_liveness+6]
    test eax,32
    jnz sm_failed
    and eax,17
    setnz al
    movzx eax,al
    mov [rip+sm_ack+80],rax
    lea rdi,[rip+sm_ack]
    lea rsi,[r15+128]
    jmp sm_invoke
sm_completed:
    lea r12,[rip+sm_output]
    mov r13d,128
sm_write_output:
    mov edi,1
    mov rsi,r12
    mov rdx,r13
    mov eax,1
    syscall
    cmp rax,-4
    je sm_write_output
    test rax,rax
    jle sm_failed
    add r12,rax
    sub r13,rax
    jnz sm_write_output
    xor edi,edi
    jmp sm_exit
sm_invalid:
    mov edi,64
    jmp sm_exit
sm_failed:
    mov edi,75
sm_exit:
    mov eax,231
    syscall
    ud2
.section .bss
.balign 16
sm_input: .zero 512
sm_ack: .zero 8320
sm_output: .zero 256
sm_work: .zero 1024
sm_address: .zero 128
sm_option_length: .zero 8
sm_pollfd: .zero 8
sm_liveness: .zero 8
sm_pidfd: .zero 8
sm_clock: .zero 16
sm_abandon_phase: .zero 8
.section .note.GNU-stack,"",@progbits
