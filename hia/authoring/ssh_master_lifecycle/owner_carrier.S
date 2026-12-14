# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Private static composition boundary. HIA owns all lifecycle choices. This
# bridge owns only actual syscall resources, exact child capabilities and
# the original exec/group acknowledgement. It never starts a passenger.
# SIGUSR1/SIGUSR2 are private fixture cancellation/stop notifications, not
# the production runtime's token or endpoint-registry implementation.
.intel_syntax noprefix
.section .text
.global _start
_start:
    cmp qword ptr [rsp],1
    jne mo_invalid
    and rsp,-16
    xor r12d,r12d
mo_check_stdio:
    mov rdi,r12
    mov esi,1
    mov eax,72
    syscall
    test rax,rax
    js mo_invalid
    inc r12
    cmp r12,3
    jb mo_check_stdio
    mov eax,39
    syscall
    mov [rip+mo_parent_pid],rax
    mov edi,2
    xor esi,esi
    lea rdx,[rip+mo_sigmask]
    mov r10d,8
    mov eax,14
    syscall
    test rax,rax
    jnz mo_failed
    lea rax,[rip+mo_cancel]
    mov [rip+mo_action],rax
    mov qword ptr [rip+mo_action+8],0x04000000
    lea rax,[rip+mo_sigreturn]
    mov [rip+mo_action+16],rax
    mov edi,10
    call mo_install_action
    lea rax,[rip+mo_stop]
    mov [rip+mo_action],rax
    mov edi,12
    call mo_install_action
    mov qword ptr [rip+mo_child+48],-1
    mov qword ptr [rip+mo_child+56],-1
mo_next_frame:
    lea rsi,[rip+mo_length]
    mov edx,8
    call mo_read_exact
    test rax,rax
    jz mo_eof
    cmp rax,8
    jne mo_invalid
    mov r12,[rip+mo_length]
    cmp r12,128
    jb mo_invalid
    cmp r12,65664
    ja mo_invalid
    lea rsi,[rip+mo_input]
    mov rdx,r12
    call mo_read_exact
    cmp rax,r12
    jne mo_invalid
    mov rax,0x313030514f4d5348
    cmp [rip+mo_input],rax
    jne mo_invalid
    cmp qword ptr [rip+mo_input+8],2
    ja mo_invalid
    mov eax,102
    syscall
    cmp rax,[rip+mo_input+48]
    jne mo_invalid
    mov eax,107
    syscall
    cmp rax,[rip+mo_input+48]
    jne mo_invalid
    lea rdi,[rip+mo_input]
    mov rsi,r12
mo_invoke:
    lea rdx,[rip+mo_output]
    mov ecx,83200
    lea r8,[rip+mo_workspace]
    mov r9d,196608
    call mo_owner_hia
    cmp eax,0xffffffdf
    jne mo_completed
    mov rax,0x313030454f4d5348
    cmp [rip+mo_output],rax
    jne mo_failed
    mov rax,[rip+mo_output+8]
    mov [rip+mo_effect],rax
    mov rdx,[rip+mo_output+16]
    mov [rip+mo_sequence],rdx
    mov rdx,[rip+mo_output+48]
    mov [rip+mo_generation],rdx
    cmp qword ptr [rip+mo_output+24],83072
    ja mo_failed
    lea rdi,[rip+mo_ack]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov rax,[rip+mo_effect]
    cmp rax,1
    je mo_root
    cmp rax,2
    je mo_wire
    cmp rax,3
    je mo_spawn
    cmp rax,4
    je mo_control_call
    cmp rax,5
    je mo_diagnostic
    cmp rax,6
    je mo_control_effect
    cmp rax,7
    je mo_group
    cmp rax,9
    je mo_release
    cmp rax,10
    je mo_drain_wait
    cmp rax,11
    je mo_close_owned
    jmp mo_failed
mo_root:
    lea rdi,[rip+mo_output+64]
    mov rsi,[rip+mo_output+24]
    call mo_root_driver
    mov r14,rax
    mov r15,rax
    lea rsi,[rip+mr_output]
    jmp mo_copy_payload
mo_wire:
    lea rdi,[rip+mo_output+64]
    mov rsi,[rip+mo_output+24]
    lea rdx,[rip+mo_wire_output]
    mov ecx,83200
    lea r8,[rip+mo_wire_work]
    mov r9d,8
    call mo_wire_hia
    mov r14,rax
    xor r15d,r15d
    cmp eax,0xffff0000
    jae mo_acknowledge
    mov r15,rax
    lea rsi,[rip+mo_wire_output]
    jmp mo_copy_payload
mo_control_call:
    lea rdi,[rip+mo_output+64]
    mov rsi,[rip+mo_output+24]
    lea rdx,[rip+sm_output]
    mov ecx,256
    lea r8,[rip+sm_work]
    mov r9d,1024
    call mo_control_hia
    mov r14,rax
    mov r15d,128
    cmp eax,128
    je mo_copy_control
    cmp eax,0xffffffdf
    jne mo_failed
    mov r15d,256
mo_copy_control:
    lea rsi,[rip+sm_output]
    jmp mo_copy_payload
mo_control_effect:
    cmp qword ptr [rip+mo_output+24],256
    jne mo_failed
    mov rax,[rip+mo_output+32]
    cmp rax,[rip+mo_child+56]
    jne mo_failed
    mov [rip+sm_pidfd],rax
    mov rax,[rip+mo_output+40]
    cmp rax,[rip+mo_child]
    jne mo_failed
    lea rsi,[rip+mo_output+64]
    lea rdi,[rip+sm_output]
    mov ecx,32
    rep movsq
    mov rax,[rip+sm_output+16]
    cmp rax,[rip+sm_work+24]
    jne mo_failed
    mov rax,[rip+sm_output+8]
    cmp rax,[rip+sm_work+32]
    jne mo_failed
    call mo_control_physical
    mov r15,rax
    xor r14d,r14d
    lea rsi,[rip+sm_ack]
    jmp mo_copy_payload
mo_diagnostic:
    mov rdi,[rip+mo_output+32]
    cmp rdi,[rip+mo_child+48]
    jne mo_failed
    cmp rdi,-1
    je mo_failed
    cmp qword ptr [rip+mo_output+40],8192
    jne mo_failed
    lea rsi,[rip+mo_ack+128]
    mov edx,8192
    xor eax,eax
    syscall
    mov r14,rax
    xor r15d,r15d
    test rax,rax
    js mo_acknowledge
    mov r15,rax
    jmp mo_acknowledge
mo_group:
    lea rax,[rip+mo_child]
    cmp rax,[rip+mo_output+32]
    jne mo_failed
    mov rax,[rip+mo_output+40]
    cmp rax,[rip+mo_child]
    jne mo_failed
    cmp rax,[rip+mo_child+40]
    jne mo_failed
    cmp qword ptr [rip+mo_child+32],0
    jne mo_failed
    lea rdi,[rip+mo_output+64]
    call mo_group_driver
    mov r14d,160
    mov r15d,160
    lea rsi,[rip+sg_output]
    jmp mo_copy_payload
mo_release:
    lea rax,[rip+mo_child]
    cmp rax,[rip+mo_output+32]
    jne mo_failed
    mov rax,[rip+mo_output+40]
    cmp rax,[rip+mo_child]
    jne mo_failed
    cmp qword ptr [rip+mo_child+24],1
    jne mo_failed
    cmp qword ptr [rip+mo_child+32],0
    jne mo_failed
    mov qword ptr [rip+mo_child+32],1
    xor r14d,r14d
    xor r15d,r15d
    jmp mo_acknowledge
mo_drain_wait:
    cmp qword ptr [rip+mo_output+32],0
    jne mo_failed
    mov rax,[rip+mo_output+40]
    test rax,rax
    jz mo_failed
    cmp rax,10000000
    ja mo_failed
    mov qword ptr [rip+mo_delay],0
    mov [rip+mo_delay+8],rax
    lea rdi,[rip+mo_delay]
    xor esi,esi
    mov eax,35
    syscall
    mov r14,rax
    xor r15d,r15d
    jmp mo_acknowledge
mo_close_owned:
    mov rdi,[rip+mo_output+32]
    cmp rdi,-1
    je mo_failed
    cmp rdi,[rip+mo_child+48]
    je mo_close_stderr
    cmp rdi,[rip+mo_child+56]
    jne mo_failed
    mov qword ptr [rip+mo_child+56],-1
    jmp mo_do_close
mo_close_stderr:
    mov qword ptr [rip+mo_child+48],-1
mo_do_close:
    mov eax,3
    syscall
    mov r14,rax
    xor r15d,r15d
    jmp mo_acknowledge
mo_copy_payload:
    cmp r15,83072
    ja mo_failed
    lea rdi,[rip+mo_ack+128]
    mov rcx,r15
    rep movsb
mo_acknowledge:
    mov rax,0x313030414f4d5348
    mov [rip+mo_ack],rax
    mov rax,[rip+mo_generation]
    mov [rip+mo_ack+8],rax
    mov rax,[rip+mo_sequence]
    mov [rip+mo_ack+16],rax
    mov rax,[rip+mo_effect]
    mov [rip+mo_ack+24],rax
    mov [rip+mo_ack+32],r14
    mov [rip+mo_ack+40],r15
    call mo_clock_now
    mov rax,[rip+mo_clock]
    mov [rip+mo_ack+48],rax
    mov rax,[rip+mo_clock+8]
    mov [rip+mo_ack+56],rax
    mov rax,[rip+mo_flags]
    mov [rip+mo_ack+64],rax
    lea rdi,[rip+mo_ack]
    lea rsi,[r15+128]
    jmp mo_invoke
mo_completed:
    cmp eax,256
    jb mo_failed
    cmp eax,512
    ja mo_failed
    mov [rip+mo_length],rax
    lea rsi,[rip+mo_length]
    mov edx,8
    call mo_write_exact
    lea rsi,[rip+mo_output]
    mov rdx,[rip+mo_length]
    call mo_write_exact
    cmp qword ptr [rip+mo_output+8],2
    jne mo_next_frame
    mov qword ptr [rip+mo_terminal],1
    jmp mo_next_frame
mo_eof:
    cmp qword ptr [rip+mo_workspace],0
    je mo_eof_clean
    cmp qword ptr [rip+mo_terminal],1
    je mo_eof_terminal
    # EOF is an explicit enclosing owner retirement request. It cannot drop
    # a live master just because the fixture stopped writing framed input.
    lea rdi,[rip+mo_input]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov rax,0x313030514f4d5348
    mov [rip+mo_input],rax
    mov qword ptr [rip+mo_input+8],1
    mov rax,[rip+mo_workspace+8]
    mov [rip+mo_input+16],rax
    mov rax,[rip+mo_workspace+40]
    mov [rip+mo_input+24],rax
    mov rax,[rip+mo_workspace+48]
    mov [rip+mo_input+32],rax
    mov rax,[rip+mo_workspace+56]
    mov [rip+mo_input+40],rax
    mov rax,[rip+mo_workspace+64]
    mov [rip+mo_input+48],rax
    call mo_clock_now
    mov rax,[rip+mo_clock]
    mov [rip+mo_input+72],rax
    mov rax,[rip+mo_clock+8]
    mov [rip+mo_input+80],rax
    mov rax,[rip+mo_flags]
    mov [rip+mo_input+120],rax
    lea rdi,[rip+mo_input]
    mov esi,128
    jmp mo_invoke
mo_eof_terminal:
    cmp qword ptr [rip+mo_child],0
    je mo_eof_clean
    cmp qword ptr [rip+mo_child+24],1
    je mo_eof_clean
    # A failed reap keeps the original object alive in this capsule. The
    # enclosing owner must reconcile it; EOF is not permission to lose it.
mo_retained_custody:
    mov eax,34
    syscall
    jmp mo_retained_custody
mo_eof_clean:
    xor edi,edi
    jmp mo_exit
mo_install_action:
    lea rsi,[rip+mo_action]
    xor edx,edx
    mov r10d,8
    mov eax,13
    syscall
    test rax,rax
    jnz mo_failed
    ret
mo_cancel:
    lock or qword ptr [rip+mo_flags],1
    ret
mo_stop:
    lock or qword ptr [rip+mo_flags],2
    ret
mo_sigreturn:
    mov eax,15
    syscall
    ud2
mo_clock_now:
    mov edi,1
    lea rsi,[rip+mo_clock]
    mov eax,228
    syscall
    test rax,rax
    jnz mo_failed
    ret
mo_read_exact:
    mov r8,rsi
    mov r9,rdx
    xor r10d,r10d
mo_read_more:
    xor edi,edi
    lea rsi,[r8+r10]
    mov rdx,r9
    sub rdx,r10
    xor eax,eax
    syscall
    cmp rax,-4
    je mo_read_more
    test rax,rax
    js mo_failed
    jz mo_read_return
    add r10,rax
    cmp r10,r9
    jb mo_read_more
mo_read_return:
    mov rax,r10
    ret
mo_write_exact:
    mov r8,rsi
    mov r9,rdx
mo_write_more:
    mov edi,1
    mov rsi,r8
    mov rdx,r9
    mov eax,1
    syscall
    cmp rax,-4
    je mo_write_more
    test rax,rax
    jle mo_failed
    add r8,rax
    sub r9,rax
    jnz mo_write_more
    ret
mo_invalid:
    mov edi,64
    jmp mo_exit
mo_failed:
    mov edi,75
mo_exit:
    mov eax,231
    syscall
    ud2
.section .rodata
mo_ssh: .asciz "/usr/bin/ssh"
mo_null: .asciz "/dev/null"
.section .bss
.balign 16
mo_input: .zero 65664
mo_output: .zero 83200
mo_ack: .zero 83200
mo_workspace: .zero 196608
mo_wire_output: .zero 83200
mo_wire_work: .zero 8
mo_length: .zero 8
mo_effect: .zero 8
mo_sequence: .zero 8
mo_generation: .zero 8
mo_flags: .zero 8
mo_terminal: .zero 8
mo_clock: .zero 16
mo_delay: .zero 16
mo_parent_pid: .zero 8
mo_sigmask: .zero 8
mo_action: .zero 32
# Actual native child registry object: PID, self capability, enclosing owner,
# original wait confirmed, release confirmed, confirmed PGID, stderr, pidfd,
# original raw wait status and physical spawn errno.
mo_child: .zero 80
mo_counters: .zero 24
mo_spawn_command: .zero 73728
mo_argv: .zero 224
mo_envp: .zero 65536
mo_pipes: .zero 16
mo_exec_word: .zero 8
mo_spawn_return: .zero 64
.section .note.GNU-stack,"",@progbits
