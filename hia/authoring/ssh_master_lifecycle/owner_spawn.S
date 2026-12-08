# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Actual private master spawn boundary. The first exec-pipe word confirms
# the child's own setpgid/getpgrp; EOF after it confirms CLOEXEC execution.
# A second negative word is an actual pre-exec errno. An uncertain receipt
# retains the actual original child capability for HIA cleanup.
.intel_syntax noprefix
.section .text
mo_spawn:
    cmp qword ptr [rip+mo_child],0
    jne mo_failed
    cmp qword ptr [rip+mo_output+40],28
    jne mo_failed
    mov r12,[rip+mo_output+24]
    cmp r12,68
    jb mo_failed
    cmp r12,73728
    ja mo_failed
    mov rax,0x3130444d43445348
    cmp [rip+mo_output+64],rax
    jne mo_failed
    cmp qword ptr [rip+mo_output+72],3
    jne mo_failed
    cmp qword ptr [rip+mo_output+80],27
    jne mo_failed
    cmp qword ptr [rip+mo_output+88],8191
    ja mo_failed
    cmp qword ptr [rip+mo_output+96],28
    jne mo_failed
    cmp r12,[rip+mo_output+104]
    jne mo_failed
    cmp dword ptr [rip+mo_output+128],0x00687373
    jne mo_failed
    lea rsi,[rip+mo_output+64]
    lea rdi,[rip+mo_spawn_command]
    mov rcx,r12
    rep movsb
    lea r13,[rip+mo_spawn_command]
    add r13,r12
    lea r12,[rip+mo_spawn_command+68]
    lea r14,[rip+mo_argv]
    mov r15d,27
    call mo_decode_arguments
    mov qword ptr [r14],0
    lea r14,[rip+mo_envp]
    mov r15,[rip+mo_spawn_command+24]
    call mo_decode_arguments
    mov qword ptr [r14],0
    cmp r12,r13
    jne mo_failed
    mov qword ptr [rip+mo_pipes],-1
    mov qword ptr [rip+mo_pipes+8],-1
    lea rdi,[rip+mo_pipes]
    mov esi,524288
    mov eax,293
    syscall
    test rax,rax
    js mo_spawn_nochild_error
    lea rdi,[rip+mo_pipes+8]
    mov esi,524288
    mov eax,293
    syscall
    test rax,rax
    js mo_spawn_nochild_error
    mov eax,57
    syscall
    test rax,rax
    jz mo_spawn_child
    js mo_spawn_nochild_error
    mov [rip+mo_child],rax
    lea rax,[rip+mo_child]
    mov [rip+mo_child+8],rax
    mov rax,[rip+mo_output+32]
    mov [rip+mo_child+16],rax
    movsxd rax,dword ptr [rip+mo_pipes]
    mov [rip+mo_child+48],rax
    lea rdi,[rip+mo_pipes+4]
    call mo_close_pipe
    lea rdi,[rip+mo_pipes+12]
    call mo_close_pipe
    mov rdi,[rip+mo_child]
    xor esi,esi
    mov eax,434
    syscall
    test rax,rax
    js mo_spawn_pidfd_error
    mov [rip+mo_child+56],rax
    jmp mo_spawn_nonblock
mo_spawn_pidfd_error:
    neg rax
    mov [rip+mo_child+72],rax
mo_spawn_nonblock:
    mov rdi,[rip+mo_child+48]
    mov esi,4
    mov edx,2048
    mov eax,72
    syscall
    test rax,rax
    jns mo_spawn_group_receipt
    neg rax
    mov [rip+mo_child+72],rax
mo_spawn_group_receipt:
    call mo_read_exec_word
    cmp rax,8
    jne mo_spawn_uncertain
    mov rax,[rip+mo_exec_word]
    cmp rax,[rip+mo_child]
    je mo_spawn_group_confirmed
    cmp rax,-4095
    jae mo_spawn_exec_error
    jmp mo_spawn_uncertain
mo_spawn_group_confirmed:
    mov [rip+mo_child+40],rax
    call mo_read_exec_word
    test rax,rax
    jz mo_spawn_exec_confirmed
    cmp rax,8
    jne mo_spawn_uncertain
    mov rax,[rip+mo_exec_word]
    cmp rax,-4095
    jae mo_spawn_exec_error
    jmp mo_spawn_uncertain
mo_spawn_exec_confirmed:
    lea rdi,[rip+mo_pipes+8]
    call mo_close_pipe
    mov dword ptr [rip+mo_pipes],-1
    xor ebx,ebx
    cmp qword ptr [rip+mo_child+72],0
    je mo_spawn_receipt
    mov ebx,2
    jmp mo_spawn_receipt
mo_spawn_exec_error:
    neg rax
    mov [rip+mo_child+72],rax
mo_spawn_exec_reap:
    mov rdi,[rip+mo_child]
    lea rsi,[rip+mo_child+64]
    xor edx,edx
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je mo_spawn_exec_reap
    cmp rax,[rip+mo_child]
    jne mo_spawn_uncertain
    mov qword ptr [rip+mo_child+24],1
    call mo_close_spawn_pairs
    mov qword ptr [rip+mo_child+48],-1
    mov rdi,[rip+mo_child+56]
    cmp rdi,-1
    je mo_spawn_reaped_closed
    mov qword ptr [rip+mo_child+56],-1
    mov eax,3
    syscall
mo_spawn_reaped_closed:
    mov qword ptr [rip+mo_child],0
    mov qword ptr [rip+mo_child+8],0
    mov qword ptr [rip+mo_child+40],0
    mov ebx,1
    jmp mo_spawn_receipt
mo_spawn_uncertain:
    cmp qword ptr [rip+mo_child+72],0
    jne mo_spawn_check_group
    mov qword ptr [rip+mo_child+72],5
mo_spawn_check_group:
    cmp qword ptr [rip+mo_child+40],0
    jne mo_spawn_retain
    mov rdi,[rip+mo_child]
    mov eax,121
    syscall
    cmp rax,[rip+mo_child]
    jne mo_spawn_retain
    mov [rip+mo_child+40],rax
mo_spawn_retain:
    lea rdi,[rip+mo_pipes+8]
    call mo_close_pipe
    mov dword ptr [rip+mo_pipes],-1
    mov ebx,2
    jmp mo_spawn_receipt
mo_spawn_nochild_error:
    neg rax
    mov [rip+mo_child+72],rax
    call mo_close_spawn_pairs
    mov ebx,1
mo_spawn_receipt:
    lea rdi,[rip+mo_spawn_return]
    xor eax,eax
    mov ecx,8
    rep stosq
    mov rax,0x31303053504d5348
    mov [rip+mo_spawn_return],rax
    mov [rip+mo_spawn_return+8],rbx
    mov rax,[rip+mo_child]
    mov [rip+mo_spawn_return+16],rax
    mov rax,[rip+mo_child+8]
    mov [rip+mo_spawn_return+24],rax
    mov rax,[rip+mo_child+48]
    mov [rip+mo_spawn_return+32],rax
    mov rax,[rip+mo_child+56]
    mov [rip+mo_spawn_return+40],rax
    mov rax,[rip+mo_child+72]
    mov [rip+mo_spawn_return+48],rax
    mov rax,[rip+mo_child+40]
    mov [rip+mo_spawn_return+56],rax
    xor r14d,r14d
    mov r15d,64
    lea rsi,[rip+mo_spawn_return]
    jmp mo_copy_payload
mo_decode_arguments:
    test r15,r15
    jz mo_arguments_done
mo_argument:
    mov rax,r13
    sub rax,r12
    cmp rax,9
    jb mo_failed
    sub rax,9
    mov rdx,[r12]
    cmp rdx,rax
    ja mo_failed
    add r12,8
    cmp byte ptr [r12+rdx],0
    jne mo_failed
    mov [r14],r12
    add r14,8
    lea r12,[r12+rdx+1]
    dec r15
    jnz mo_argument
mo_arguments_done:
    ret
mo_close_pipe:
    movsxd rax,dword ptr [rdi]
    test rax,rax
    js mo_pipe_closed
    mov dword ptr [rdi],-1
    mov rdi,rax
    mov eax,3
    syscall
mo_pipe_closed:
    ret
mo_close_spawn_pairs:
    lea rdi,[rip+mo_pipes]
    call mo_close_pipe
    lea rdi,[rip+mo_pipes+4]
    call mo_close_pipe
    lea rdi,[rip+mo_pipes+8]
    call mo_close_pipe
    lea rdi,[rip+mo_pipes+12]
    jmp mo_close_pipe
mo_read_exec_word:
    xor r12d,r12d
mo_exec_read_more:
    mov edi,[rip+mo_pipes+8]
    lea rsi,[rip+mo_exec_word]
    add rsi,r12
    mov edx,8
    sub rdx,r12
    xor eax,eax
    syscall
    cmp rax,-4
    je mo_exec_read_more
    test rax,rax
    js mo_exec_read_return
    jz mo_exec_read_count
    add r12,rax
    cmp r12,8
    jb mo_exec_read_more
mo_exec_read_count:
    mov rax,r12
mo_exec_read_return:
    ret
mo_spawn_child:
    mov edi,1
    mov esi,9
    xor edx,edx
    xor r10d,r10d
    xor r8d,r8d
    mov eax,157
    syscall
    test rax,rax
    js mo_child_error
    mov eax,110
    syscall
    cmp rax,[rip+mo_parent_pid]
    jne mo_child_no_parent
    xor edi,edi
    xor esi,esi
    mov eax,109
    syscall
    test rax,rax
    js mo_child_error
    mov eax,111
    syscall
    mov [rip+mo_exec_word],rax
    mov eax,39
    syscall
    cmp rax,[rip+mo_exec_word]
    jne mo_child_no_parent
    call mo_child_write_word
    xor r14d,r14d
mo_child_null:
    lea rdi,[rip+mo_null]
    mov rsi,r14
    or rsi,524288
    xor edx,edx
    mov eax,2
    syscall
    test rax,rax
    js mo_child_error
    mov r15,rax
    mov rdi,rax
    mov rsi,r14
    xor edx,edx
    mov eax,292
    syscall
    test rax,rax
    js mo_child_error
    mov rdi,r15
    mov eax,3
    syscall
    inc r14
    cmp r14,2
    jb mo_child_null
    mov edi,[rip+mo_pipes+4]
    mov esi,2
    xor edx,edx
    mov eax,292
    syscall
    test rax,rax
    js mo_child_error
    lea rdi,[rip+mo_pipes]
    call mo_close_pipe
    lea rdi,[rip+mo_pipes+4]
    call mo_close_pipe
    lea rdi,[rip+mo_pipes+8]
    call mo_close_pipe
    mov edi,2
    lea rsi,[rip+mo_sigmask]
    xor edx,edx
    mov r10d,8
    mov eax,14
    syscall
    test rax,rax
    js mo_child_error
    lea rdi,[rip+mo_ssh]
    lea rsi,[rip+mo_argv]
    lea rdx,[rip+mo_envp]
    mov eax,59
    syscall
mo_child_error:
    mov [rip+mo_exec_word],rax
    call mo_child_write_word
    jmp mo_child_exit
mo_child_no_parent:
    mov qword ptr [rip+mo_exec_word],-3
    call mo_child_write_word
mo_child_exit:
    mov edi,127
    mov eax,60
    syscall
    ud2
mo_child_write_word:
    xor r13d,r13d
mo_child_write_more:
    mov edi,[rip+mo_pipes+12]
    lea rsi,[rip+mo_exec_word]
    add rsi,r13
    mov edx,8
    sub rdx,r13
    mov eax,1
    syscall
    cmp rax,-4
    je mo_child_write_more
    test rax,rax
    jle mo_child_exit
    add r13,rax
    cmp r13,8
    jb mo_child_write_more
    ret
.section .note.GNU-stack,"",@progbits
