# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Private physical boundary: one inherited anonymous growable registry file.
# HIA owns target equality, FIFO, tickets, cancellation, timeout and release.
# POSIX file locking covers one synchronous graph call, never SSH setup.
# Every call obtains its monotonic clock and sticky signal flags inside that
# lock. mmap/ftruncate are allocation effects, not a fixed-count semaphore.
.intel_syntax noprefix
.section .text
se_initialize:
    xor eax,eax
    xor ecx,ecx
se_parse_fd:
    movzx edx,byte ptr [rdi+rcx]
    test edx,edx
    jz se_parsed_fd
    sub edx,48
    cmp edx,9
    ja se_fatal
    imul rax,rax,10
    add rax,rdx
    cmp rax,2147483647
    ja se_fatal
    inc rcx
    cmp rcx,10
    ja se_fatal
    jmp se_parse_fd
se_parsed_fd:
    cmp rcx,0
    je se_fatal
    cmp rax,3
    jb se_fatal
    mov [rip+se_fd],rax
    mov rdi,rax
    mov esi,1034
    mov eax,72
    syscall
    cmp rax,3
    jne se_fatal
    mov rdi,[rip+se_fd]
    mov esi,3
    mov eax,72
    syscall
    test rax,rax
    js se_fatal
    and eax,3
    cmp eax,2
    jne se_fatal
    mov rdi,[rip+se_fd]
    mov esi,2
    mov edx,1
    mov eax,72
    syscall
    test rax,rax
    jnz se_fatal
    call se_stat_file
    mov rax,[rip+se_stat]
    mov [rip+se_device],rax
    mov rax,[rip+se_stat+8]
    mov [rip+se_inode],rax
    mov eax,102
    syscall
    cmp eax,dword ptr [rip+se_stat+28]
    jne se_fatal
    mov qword ptr [rip+se_initialized],1
    ret
se_stat_file:
    mov rdi,[rip+se_fd]
    lea rsi,[rip+se_stat]
    mov eax,5
    syscall
    test rax,rax
    jnz se_fatal
    mov eax,dword ptr [rip+se_stat+24]
    and eax,61440
    cmp eax,32768
    jne se_fatal
    cmp qword ptr [rip+se_stat+16],0
    jne se_fatal
    mov rax,[rip+se_stat+48]
    cmp rax,64
    jb se_fatal
    mov edx,4294963200
    cmp rax,rdx
    ja se_fatal
    ret
se_before_master:
    cmp qword ptr [rip+mo_input+8],0
    jne se_before_return
    cmp qword ptr [rip+mo_workspace],0
    jne se_fatal
    cmp qword ptr [rip+se_ticket],0
    jne se_fatal
    mov rax,[rip+se_initial_size]
    sub rax,128
    mov rdx,[rip+mo_input+88]
    cmp rdx,rax
    ja se_fatal
    sub rax,rdx
    mov rcx,[rip+mo_input+96]
    cmp rcx,rax
    ja se_fatal
    cmp rcx,65536
    ja se_fatal
    mov [rip+se_target_length],rcx
    lea rsi,[rip+mo_input+128]
    add rsi,rdx
    lea rdi,[rip+se_request+128]
    rep movsb
    lea rdi,[rip+se_request]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov rax,0x3130303051455348
    mov [rip+se_request],rax
    mov qword ptr [rip+se_request+16],7
    mov rax,[rip+mo_input+16]
    mov [rip+se_request+24],rax
    mov rax,[rip+mo_input+56]
    mov [rip+se_request+64],rax
    mov rax,[rip+mo_input+64]
    mov [rip+se_request+72],rax
    mov rax,[rip+se_target_length]
    mov [rip+se_request+88],rax
    add rax,128
    mov [rip+se_request_length],rax
se_acquire_step:
    call se_shared_call
    mov rax,[rip+se_output+8]
    cmp rax,1
    je se_acquire_wait
    cmp rax,2
    je se_acquire_confirm
    cmp rax,3
    je se_acquired
    cmp rax,5
    jne se_fatal
    mov rax,[rip+se_return_length]
    mov [rip+mo_length],rax
    lea rsi,[rip+mo_length]
    mov edx,8
    call mo_write_exact
    lea rsi,[rip+se_output]
    mov rdx,[rip+se_return_length]
    call mo_write_exact
    mov qword ptr [rip+mo_terminal],1
    xor eax,eax
    ret
se_acquire_wait:
    mov edi,1
    call se_next_operation
    # Waiting here is private capsule scheduling. It does not hold the file
    # lock or create a root/child. The original absolute deadline is in HIA.
    mov qword ptr [rip+se_delay],0
    mov qword ptr [rip+se_delay+8],1000000
    lea rdi,[rip+se_delay]
    xor esi,esi
    mov eax,35
    syscall
    cmp rax,-4
    je se_acquire_step
    test rax,rax
    jnz se_fatal
    jmp se_acquire_step
se_acquire_confirm:
    mov edi,2
    call se_next_operation
    jmp se_acquire_step
se_acquired:
    call mo_clock_now
    mov rax,[rip+mo_clock]
    mov [rip+mo_input+72],rax
    mov rax,[rip+mo_clock+8]
    mov [rip+mo_input+80],rax
se_before_return:
    mov eax,1
    ret
se_after_master:
    cmp qword ptr [rip+se_ticket],0
    je se_after_return
    mov rax,[rip+mo_output+8]
    cmp rax,0
    je se_release_ready
    cmp rax,2
    jne se_after_return
    # Failure cleanup is already terminal; preserve the RAII setup guard
    # until that original cleanup completes, just like the original source.
    mov edi,4
    jmp se_finish_ticket
se_release_ready:
    mov edi,3
se_finish_ticket:
    call se_next_operation
    call se_shared_call
    cmp qword ptr [rip+se_output+8],4
    jne se_fatal
se_after_return:
    ret
se_drop_ticket:
    cmp qword ptr [rip+se_initialized],0
    je se_after_return
    cmp qword ptr [rip+se_ticket],0
    je se_after_return
    mov edi,4
    jmp se_finish_ticket
se_next_operation:
    mov [rip+se_request+8],rdi
    mov rax,[rip+se_ticket]
    mov [rip+se_request+32],rax
    mov rax,[rip+se_sequence]
    mov [rip+se_request+40],rax
    mov qword ptr [rip+se_request+64],0
    mov qword ptr [rip+se_request+72],0
    mov qword ptr [rip+se_request+88],0
    mov qword ptr [rip+se_request_length],128
    ret
se_shared_call:
    mov word ptr [rip+se_lock],1
se_lock_more:
    mov rdi,[rip+se_fd]
    mov esi,7
    lea rdx,[rip+se_lock]
    mov eax,72
    syscall
    cmp rax,-4
    je se_lock_more
    test rax,rax
    jnz se_fatal
    mov qword ptr [rip+se_locked],1
    call se_stat_file
    mov rax,[rip+se_stat]
    cmp rax,[rip+se_device]
    jne se_fatal
    mov rax,[rip+se_stat+8]
    cmp rax,[rip+se_inode]
    jne se_fatal
se_map:
    mov rsi,[rip+se_stat+48]
    mov [rip+se_capacity],rsi
    xor edi,edi
    mov edx,3
    mov r10d,1
    mov r8,[rip+se_fd]
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae se_fatal
    mov [rip+se_mapping],rax
    mov rax,0x001000000000
    mov [rip+se_poll],rax
    lea rdi,[rip+se_poll]
    mov esi,1
    xor edx,edx
    mov eax,7
    syscall
    test rax,rax
    js se_poll_interrupted
    test word ptr [rip+se_poll+6],16
    jz se_clock
    lock or qword ptr [rip+mo_flags],2
    jmp se_clock
se_poll_interrupted:
    cmp rax,-4
    jne se_fatal
se_clock:
    call mo_clock_now
    mov rax,[rip+mo_clock]
    mov [rip+se_request+48],rax
    mov rax,[rip+mo_clock+8]
    mov [rip+se_request+56],rax
    mov rax,[rip+mo_flags]
    mov [rip+se_request+80],rax
    lea rdi,[rip+se_request]
    mov rsi,[rip+se_request_length]
    lea rdx,[rip+se_output]
    mov ecx,256
    mov r8,[rip+se_mapping]
    mov r9,[rip+se_capacity]
    call se_hia
    cmp eax,0xffffffdd
    je se_grow
    cmp eax,128
    jb se_fatal
    cmp eax,256
    ja se_fatal
    mov [rip+se_return_length],rax
    mov rax,0x3130303052455348
    cmp [rip+se_output],rax
    jne se_fatal
    mov rax,[rip+se_output+8]
    cmp rax,4
    jae se_ticket_terminal
    mov rax,[rip+se_output+40]
    mov [rip+se_ticket],rax
    mov rax,[rip+se_output+48]
    mov [rip+se_sequence],rax
    jmp se_unmap_unlock
se_ticket_terminal:
    mov qword ptr [rip+se_ticket],0
    mov qword ptr [rip+se_sequence],0
se_unmap_unlock:
    call se_unmap
    call se_unlock
    call se_observe_transition
    ret
se_observe_transition:
    # This private qualification capsule publishes exact HIA transition frames
    # on stderr. Polls that leave a queued ticket unchanged add no transcript.
    # The event clock was sampled inside the registry lock, before HIA ran.
    mov rax,[rip+se_output+8]
    cmp rax,1
    jne se_observe_write
    cmp rax,[rip+se_last_observed]
    je se_observe_return
se_observe_write:
    mov [rip+se_last_observed],rax
    lea r8,[rip+se_output]
    mov r9d,256
se_observe_more:
    mov edi,2
    mov rsi,r8
    mov rdx,r9
    mov eax,1
    syscall
    cmp rax,-4
    je se_observe_more
    test rax,rax
    jle se_fatal
    add r8,rax
    sub r9,rax
    jnz se_observe_more
se_observe_return:
    ret
se_grow:
    cmp qword ptr [rip+se_output+8],6
    jne se_fatal
    mov rax,[rip+se_output+104]
    cmp rax,[rip+se_capacity]
    jbe se_fatal
    add rax,4095
    and rax,-4096
    mov edx,4294963200
    cmp rax,rdx
    ja se_fatal
    mov [rip+se_stat+48],rax
    mov rsi,rax
    mov rdi,[rip+se_fd]
    mov eax,77
    syscall
    test rax,rax
    jnz se_fatal
    call se_unmap
    jmp se_map
se_unmap:
    mov rdi,[rip+se_mapping]
    mov rsi,[rip+se_capacity]
    mov eax,11
    syscall
    test rax,rax
    jnz se_fatal
    mov qword ptr [rip+se_mapping],0
    ret
se_unlock:
    mov word ptr [rip+se_lock],2
    mov rdi,[rip+se_fd]
    mov esi,6
    lea rdx,[rip+se_lock]
    mov eax,72
    syscall
    test rax,rax
    jnz se_fatal
    mov qword ptr [rip+se_locked],0
    ret
se_fatal:
    # Process exit releases its POSIX lock. Unknown shared state is not reset,
    # reconnected or relabeled as a successful registry release.
    mov edi,75
    mov eax,231
    syscall
    ud2
.section .bss
.balign 16
se_fd: .zero 8
se_initialized: .zero 8
se_device: .zero 8
se_inode: .zero 8
se_locked: .zero 8
se_mapping: .zero 8
se_capacity: .zero 8
se_ticket: .zero 8
se_sequence: .zero 8
se_initial_size: .zero 8
se_master_result_length: .zero 8
se_exit_status: .zero 8
se_target_length: .zero 8
se_request_length: .zero 8
se_return_length: .zero 8
se_last_observed: .zero 8
se_delay: .zero 16
se_stat: .zero 144
se_lock: .zero 32
se_poll: .zero 8
se_request: .zero 65664
se_output: .zero 256
.section .note.GNU-stack,"",@progbits
