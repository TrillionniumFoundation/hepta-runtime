
/* Raw subprocess resources. No PATH, timeout, retry, decoding or tool policy. */
.equ CA_CHILD_PID,272
.equ CA_CHILD_TOKEN,280
.equ CA_NEXT_CHILD,288
.equ CA_ARGV,296
.equ CA_ENV,312
.equ CA_PIPE,328
.equ CA_POLLFDS,360
.equ CA_CHILD_MODE,400
.equ CA_TEMP,408
.equ CA_TEMP2,416
.equ CA_TEMP3,424
.equ CA_CHILD_ERROR,448
.equ CA_EXEC_PATH,456
.equ CA_RESULT,464

ca_pipe:
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    cmp qword ptr [r14 + 32],16
    jne ja_invoke_bad
    cmp qword ptr [r14 + 40],524288
    jne ja_invoke_bad
    JA_ZEROS 48,2
    mov rdi,[r14 + 24]
    mov esi,16
    call ja_span
    mov [r15 + CA_TEMP],rax
    cmp qword ptr [r15 + JA_LIVE],JA_HANDLES-2
    ja ja_invoke_registry_full
    mov rax,[r15 + JA_NEXT_HANDLE]
    add rax,2
    jc ja_invoke_registry_full
    mov qword ptr [r15 + CA_PIPE],-1
    lea rdi,[r15 + CA_PIPE]
    mov esi,524288
    mov eax,293
    syscall
    test rax,rax
    jnz ja_kernel_return
    mov edi,[r15 + CA_PIPE]
    call ca_pipe_normalize
    test rax,rax
    js ca_pipe_failed
    mov [r15 + CA_PIPE],eax
    mov edi,[r15 + CA_PIPE + 4]
    call ca_pipe_normalize
    test rax,rax
    js ca_pipe_failed
    mov [r15 + CA_PIPE + 4],eax
    mov eax,[r15 + CA_PIPE]
    call ca_register
    mov [r15 + CA_TEMP2],rax
    mov eax,[r15 + CA_PIPE + 4]
    call ca_register
    mov rdx,[r15 + CA_TEMP]
    mov rcx,[r15 + CA_TEMP2]
    mov [rdx],rcx
    mov [rdx + 8],rax
    mov qword ptr [r15 + CA_PIPE],-1
    xor eax,eax
    jmp ja_acknowledge_success
ca_pipe_normalize:
    cmp edi,3
    jae ca_pipe_normalized
    mov rbp,rdi
    mov esi,1030
    mov edx,3
    mov eax,72
    syscall
    test rax,rax
    js ca_pipe_normalized_return
    mov rbx,rax
    mov rdi,rbp
    mov eax,3
    syscall
    mov rax,rbx
    ret
ca_pipe_normalized:
    mov eax,edi
ca_pipe_normalized_return:
    ret
ca_pipe_failed:
    mov rbp,rax
    mov edi,[r15 + CA_PIPE]
    mov eax,3
    syscall
    mov edi,[r15 + CA_PIPE + 4]
    mov eax,3
    syscall
    mov qword ptr [r15 + CA_PIPE],-1
    mov rax,rbp
    jmp ja_kernel_return
ca_register:
    mov rbp,rax
    call ja_prepare_fd
    mov [r12],r13
    mov [r12 + 8],rbp
    mov [r15 + JA_NEXT_HANDLE],r13
    inc qword ptr [r15 + JA_LIVE]
    mov rax,r13
    ret

ca_fork:
    JA_ZEROS 32,4
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_NEXT_CHILD],-1
    je ja_invoke_registry_full
    mov rdi,[r14 + 24]
    call ja_handle
    mov [r15 + CA_CHILD_ERROR],rax
    mov eax,57
    syscall
    test rax,rax
    js ja_kernel_return
    jz ca_fork_child
    cmp rax,0x7fffffff
    ja ja_invoke_bad
    mov [r15 + CA_CHILD_PID],rax
    mov rax,[r15 + CA_NEXT_CHILD]
    inc rax
    mov [r15 + CA_NEXT_CHILD],rax
    mov [r15 + CA_CHILD_TOKEN],rax
    jmp ja_acknowledge_success
ca_fork_child:
    mov qword ptr [r15 + CA_CHILD_MODE],1
    mov qword ptr [r15 + CA_CHILD_PID],0
    mov qword ptr [r15 + CA_CHILD_TOKEN],0
    mov eax,39
    syscall
    mov [r15 + JA_PID],rax
    xor eax,eax
    jmp ja_acknowledge_success

ca_fcntl:
    JA_ZEROS 48,2
    mov rax,[r14 + 32]
    cmp rax,3
    je ca_fcntl_get
    cmp rax,4
    jne ja_invoke_bad
    JA_U32 40
    jmp ca_fcntl_admitted
ca_fcntl_get:
    cmp qword ptr [r14 + 40],0
    jne ja_invoke_bad
ca_fcntl_admitted:
    mov rdi,[r14 + 24]
    call ja_handle
    mov rdi,rax
    mov rsi,[r14 + 32]
    mov rdx,[r14 + 40]
    mov eax,72
    syscall
    jmp ja_kernel_return
ca_dup_stdio:
    JA_ZEROS 40,3
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    cmp qword ptr [r14 + 32],2
    ja ja_invoke_bad
    mov rdi,[r14 + 24]
    call ja_handle
    cmp rax,3
    jb ja_invoke_bad
    mov rdi,rax
    mov rsi,[r14 + 32]
    mov eax,33
    syscall
    jmp ja_kernel_return
ca_close_range:
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    cmp qword ptr [r14 + 24],3
    jne ja_invoke_bad
    mov rax,4294967295
    cmp [r14 + 32],rax
    jne ja_invoke_bad
    cmp qword ptr [r14 + 40],4
    jne ja_invoke_bad
    JA_ZEROS 48,2
    mov edi,3
    mov esi,-1
    mov edx,4
    mov eax,436
    syscall
    jmp ja_kernel_return

/* Convert only admitted offset/length string vectors to kernel pointer tables. */
ca_vector:
    JA_SAVE
    mov rbp,rsi
    mov rbx,rdx
    mov esi,8
    call ja_span
    mov r13,[rax]
    test rbx,rbx
    jz ca_vector_count
    test r13,r13
    jz ja_invoke_bad
ca_vector_count:
    mov rax,0x0fffffffffffffff
    cmp r13,rax
    ja ja_invoke_bad
    mov rsi,r13
    shl rsi,4
    add rsi,8
    call ja_span
    mov r12,rax
    lea rsi,[r13 + 1]
    shl rsi,3
    mov rdi,rbp
    call host_observation_grow
    test rax,rax
    jnz ca_vector_done
    xor ebx,ebx
ca_vector_each:
    cmp rbx,r13
    jae ca_vector_end
    mov rax,rbx
    shl rax,4
    mov rdi,[r12 + rax + 8]
    mov rsi,[r12 + rax + 16]
    call ja_path
    mov rcx,[rbp]
    mov [rcx + rbx * 8],rax
    inc rbx
    jmp ca_vector_each
ca_vector_end:
    mov rax,[rbp]
    mov qword ptr [rax + r13 * 8],0
ca_vector_done:
    JA_RETURN

ca_exec:
    JA_ZEROS 56,1
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    mov rdi,[r14 + 24]
    mov rsi,[r14 + 32]
    call ja_path
    mov [r15 + CA_EXEC_PATH],rax
    mov rdi,[r14 + 40]
    lea rsi,[r15 + CA_ARGV]
    mov edx,1
    call ca_vector
    test rax,rax
    js ja_kernel_return
    mov rdi,[r14 + 48]
    lea rsi,[r15 + CA_ENV]
    xor edx,edx
    call ca_vector
    test rax,rax
    js ja_kernel_return
    mov rdi,[r15 + CA_EXEC_PATH]
    mov rsi,[r15 + CA_ARGV]
    mov rdx,[r15 + CA_ENV]
    mov eax,59
    syscall
    jmp ja_kernel_return
ca_exit:
    JA_ZEROS 32,4
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    cmp qword ptr [r14 + 24],255
    ja ja_invoke_bad
    mov rdi,[r14 + 24]
    mov eax,60
    syscall
    ud2
ca_monotonic:
    cmp qword ptr [r14 + 32],16
    jne ja_invoke_bad
    JA_ZEROS 40,3
    mov rdi,[r14 + 24]
    mov esi,16
    call ja_span
    mov rsi,rax
    mov edi,1
    mov eax,228
    syscall
    jmp ja_kernel_return

ca_poll:
    JA_ZEROS 56,1
    mov rax,[r14 + 32]
    cmp rax,3
    ja ja_invoke_bad
    mov [r15 + CA_TEMP3],rax
    mov rsi,rax
    shl rsi,3
    mov rdi,[r14 + 48]
    call ja_span
    mov [r15 + CA_TEMP],rax
    mov rsi,[r14 + 32]
    shl rsi,4
    mov rdi,[r14 + 24]
    call ja_span
    mov [r15 + CA_TEMP2],rax
    mov rax,[r14 + 40]
    cmp rax,-1
    je ca_poll_timeout
    cmp rax,2147483647
    ja ja_invoke_bad
ca_poll_timeout:
    xor ebp,ebp
ca_poll_rows:
    cmp rbp,[r15 + CA_TEMP3]
    jae ca_poll_kernel
    mov rax,rbp
    shl rax,4
    add rax,[r15 + CA_TEMP2]
    mov r12,[rax + 8]
    cmp r12,65535
    ja ja_invoke_bad
    mov rdi,[rax]
    test rdi,rdi
    jz ca_poll_ignored
    call ja_handle
    jmp ca_poll_fd
ca_poll_ignored:
    mov eax,-1
ca_poll_fd:
    lea rdx,[r15 + CA_POLLFDS + rbp * 8]
    mov [rdx],eax
    mov [rdx + 4],r12w
    mov word ptr [rdx + 6],0
    inc rbp
    jmp ca_poll_rows
ca_poll_kernel:
    lea rdi,[r15 + CA_POLLFDS]
    mov rsi,[r15 + CA_TEMP3]
    mov rdx,[r14 + 40]
    mov eax,7
    syscall
    test rax,rax
    js ja_kernel_return
    cmp rax,[r15 + CA_TEMP3]
    ja ja_invoke_bad
    mov [r15 + CA_RESULT],rax
    xor ecx,ecx
    mov rdx,[r15 + CA_TEMP]
ca_poll_copy:
    cmp rcx,[r15 + CA_TEMP3]
    jae ca_poll_done
    movzx eax,word ptr [r15 + CA_POLLFDS + rcx * 8 + 6]
    mov [rdx + rcx * 8],rax
    inc rcx
    jmp ca_poll_copy
ca_poll_done:
    mov rax,[r15 + CA_RESULT]
    jmp ja_acknowledge_success

ca_child_handle:
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    test rdi,rdi
    jz ja_invoke_bad
    cmp [r15 + CA_CHILD_TOKEN],rdi
    jne ja_invoke_bad
    mov rax,[r15 + CA_CHILD_PID]
    test rax,rax
    jle ja_invoke_bad
    cmp rax,0x7fffffff
    ja ja_invoke_bad
    ret
ca_wait:
    JA_ZEROS 48,2
    cmp qword ptr [r14 + 40],1
    ja ja_invoke_bad
    mov rdi,[r14 + 24]
    call ca_child_handle
    mov r12,rax
    mov rdi,[r14 + 32]
    mov esi,8
    call ja_span
    mov qword ptr [rax],0
    mov rdi,r12
    mov rsi,rax
    mov rdx,[r14 + 40]
    xor r10d,r10d
    mov eax,61
    syscall
    test rax,rax
    jz ja_acknowledge_success
    js ca_wait_error
    cmp rax,r12
    jne ja_invoke_bad
    mov qword ptr [r15 + CA_CHILD_PID],0
    mov qword ptr [r15 + CA_CHILD_TOKEN],0
    mov eax,1
    jmp ja_acknowledge_success
ca_wait_error:
    cmp rax,-10
    jne ja_kernel_return
    mov qword ptr [r15 + CA_CHILD_PID],0
    mov qword ptr [r15 + CA_CHILD_TOKEN],0
    jmp ja_kernel_return
ca_kill:
    JA_ZEROS 40,3
    cmp qword ptr [r14 + 32],9
    jne ja_invoke_bad
    mov rdi,[r14 + 24]
    call ca_child_handle
    mov rdi,rax
    mov esi,9
    mov eax,62
    syscall
    jmp ja_kernel_return
ca_default_signal:
    JA_ZEROS 32,4
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    mov rax,[r14 + 24]
    cmp rax,13
    je ca_signal_admitted
    cmp rax,25
    jne ja_invoke_bad
ca_signal_admitted:
    mov qword ptr [rsp],0
    mov qword ptr [rsp + 8],0
    mov qword ptr [rsp + 16],0
    mov qword ptr [rsp + 24],0
    mov rdi,[r14 + 24]
    mov rsi,rsp
    xor edx,edx
    mov r10d,8
    mov eax,13
    syscall
    jmp ja_kernel_return
ca_getuid:
    JA_ZEROS 24,5
    mov eax,102
    syscall
    jmp ja_kernel_return

/* Exceptional teardown owns only the actual child created by this context. */
ca_cleanup_child:
    JA_SAVE
    xor ebp,ebp
    mov r12,[r15 + CA_CHILD_PID]
    test r12,r12
    jz ca_cleanup_done
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ca_cleanup_bad
    mov rdi,r12
    mov esi,9
    mov eax,62
    syscall
    test rax,rax
    jz ca_cleanup_wait
    cmp rax,-3
    je ca_cleanup_wait
    mov rbp,rax
ca_cleanup_wait:
    mov rdi,r12
    mov rsi,rsp
    xor edx,edx
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je ca_cleanup_wait
    cmp rax,r12
    je ca_cleanup_retired
    cmp rax,-10
    je ca_cleanup_retired
    test rbp,rbp
    cmovz rbp,rax
    jmp ca_cleanup_done
ca_cleanup_retired:
    mov qword ptr [r15 + CA_CHILD_PID],0
    mov qword ptr [r15 + CA_CHILD_TOKEN],0
    jmp ca_cleanup_done
ca_cleanup_bad:
    mov rbp,-22
ca_cleanup_done:
    mov rax,rbp
    JA_RETURN

/* This process never returns into an embedding host after a child-side fault. */
ca_child_abort:
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ca_child_abort_parent
    mov qword ptr [rsp],14
    mov rdi,[r15 + CA_CHILD_ERROR]
    mov rsi,rsp
    mov edx,8
    mov eax,1
    syscall
    mov edi,125
    mov eax,60
    syscall
    ud2
ca_child_abort_parent:
    ret

.global host_observation_borrow
host_observation_borrow:
    test rsi,rsi
    jz ca_borrow_invalid
    push rsi
    call ja_context
    pop rsi
    test rax,rax
    jnz ca_borrow_invalid
    cmp qword ptr [rdi + JA_LOCK],2
    jne ca_borrow_invalid
    mov rax,[rdi + JA_OUTPUT]
    test rax,rax
    jz ca_borrow_invalid
    mov rdx,0x3130535243424f48 /* HOBCRS01 */
    cmp [rax],rdx
    jne ca_borrow_invalid
    mov rax,[rdi + JA_WORK]
    mov rdx,[rdi + JA_WORK_CAP]
    mov [rsi],rax
    mov [rsi + 8],rdx
    xor eax,eax
    ret
ca_borrow_invalid:
    mov rax,-22
    ret

ca_command_result:
    cmp eax,128
    jne ja_invoke_bad
    cmp qword ptr [rdx + 8],1
    jne ja_invoke_bad
    mov rcx,[rdx + 16]
    cmp rcx,3
    ja ja_invoke_bad
    test rcx,1
    jnz ca_command_errno
    cmp qword ptr [rdx + 24],0
    jne ja_invoke_bad
    jmp ca_command_spans
ca_command_errno:
    mov rcx,[rdx + 24]
    dec rcx
    cmp rcx,4094
    ja ja_invoke_bad
ca_command_spans:
    mov rcx,[rdx + 32]
    mov ebp,ecx
    cmp rcx,rbp
    jne ja_invoke_bad
    mov rcx,[rdx + 40]
    cmp rcx,[r15 + JA_WORK_CAP]
    ja ja_invoke_bad
    mov rbp,[r15 + JA_WORK_CAP]
    sub rbp,rcx
    cmp [rdx + 48],rbp
    ja ja_invoke_bad
    add rcx,[rdx + 48]
    cmp [rdx + 56],rcx
    jne ja_invoke_bad
    mov rbp,[r15 + JA_WORK_CAP]
    sub rbp,rcx
    cmp [rdx + 64],rbp
    ja ja_invoke_bad
    mov rcx,[rdx + 72]
    cmp [rdx + 80],rcx
    jb ja_invoke_bad
    cmp qword ptr [rdx + 88],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 96],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 104],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 112],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 120],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_LIVE],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_TOKEN],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    jmp ja_result_ready
