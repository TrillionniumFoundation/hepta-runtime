/* Child-only raw FD capabilities. All fallback, retry and error policy is HIA. */
pc_fd_effect:
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_INPUT_LENGTH],128
    jb ja_invoke_bad
    mov rdx,[r15 + JA_INPUT]
    mov rax,0x3130515243504f48 /* HOPCRQ01 */
    cmp [rdx],rax
    jne ja_invoke_bad
    mov rax,[r14 + 24]
    cmp rax,1
    je pc_fd_query
    cmp rax,2
    je pc_fd_limit
    cmp rax,3
    je pc_fd_range
    cmp rax,4
    je pc_fd_close
    cmp rax,5
    je pc_fd_getflag
    cmp rax,6
    je pc_fd_setflag
    jmp ja_invoke_bad
pc_fd_query:
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    call ja_handle
    jmp ja_acknowledge_success
pc_fd_limit:
    cmp qword ptr [r14 + 32],7
    jne ja_invoke_bad
    cmp qword ptr [r14 + 48],16
    jne ja_invoke_bad
    JA_ZEROS 56,1
    mov rdi,[r14 + 40]
    mov esi,16
    call ja_span
    mov r10,rax
    xor edi,edi
    mov esi,7
    xor edx,edx
    mov eax,302
    syscall
    jmp ja_kernel_return
pc_fd_range:
    JA_ZEROS 48,2
    cmp qword ptr [r14 + 32],3
    jb ja_invoke_bad
    cmp qword ptr [r14 + 32],2147483647
    ja ja_invoke_bad
    cmp qword ptr [r14 + 40],2147483647
    ja ja_invoke_bad
    mov rdi,[r14 + 32]
    mov rsi,[r14 + 40]
    xor edx,edx
    mov eax,436
    syscall
    jmp ja_kernel_return
pc_fd_close:
    JA_ZEROS 40,3
    cmp qword ptr [r14 + 32],3
    jb ja_invoke_bad
    cmp qword ptr [r14 + 32],2147483647
    ja ja_invoke_bad
    mov rdi,[r14 + 32]
    mov eax,3
    syscall
    jmp ja_kernel_return
pc_fd_getflag:
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    call ja_handle
    mov rdi,rax
    mov esi,1
    xor edx,edx
    mov eax,72
    syscall
    jmp ja_kernel_return
pc_fd_setflag:
    JA_ZEROS 48,2
    JA_U32 40
    mov rdi,[r14 + 32]
    call ja_handle
    mov rdi,rax
    mov esi,2
    mov rdx,[r14 + 40]
    mov eax,72
    syscall
    jmp ja_kernel_return

/* New raw-command frame. Complete raw spans retain the original admission. */
pc_command_result:
    cmp qword ptr [r15 + JA_INPUT_LENGTH],128
    jb ja_invoke_bad
    mov r12,[r15 + JA_INPUT]
    mov rcx,0x3130515243504f48 /* HOPCRQ01 */
    cmp [r12],rcx
    jne ja_invoke_bad
    cmp eax,128
    jne ja_invoke_bad
    cmp qword ptr [rdx + 8],1
    jne ja_invoke_bad
    mov rcx,[rdx + 16]
    cmp rcx,3
    ja ja_invoke_bad
    test rcx,1
    jnz pc_command_errno
    cmp qword ptr [rdx + 24],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 96],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 104],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 112],0
    jne ja_invoke_bad
    jmp pc_command_spans
pc_command_errno:
    mov rcx,[rdx + 24]
    dec rcx
    cmp rcx,4094
    ja ja_invoke_bad
    mov rcx,[rdx + 96]
    dec rcx
    cmp rcx,254
    ja ja_invoke_bad
    mov rcx,[rdx + 104]
    dec rcx
    cmp rcx,40
    ja ja_invoke_bad
    cmp qword ptr [rdx + 112],1
    ja ja_invoke_bad
pc_command_spans:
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
    mov rcx,0x3130525245435048 /* HPCERR01 */
    cmp [rdx + 88],rcx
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

.global host_python_capture_create
host_python_capture_create:
    jmp host_service_timed_retained_base_create
.global host_python_capture_invoke
host_python_capture_invoke:
    jmp host_service_timed_retained_base_invoke
.global host_python_capture_output
host_python_capture_output:
    jmp host_service_timed_retained_base_output
.global host_python_capture_release
host_python_capture_release:
    jmp host_service_timed_retained_base_release
.global host_python_capture_destroy
host_python_capture_destroy:
    jmp host_service_timed_retained_base_destroy
.global host_python_capture_borrow
host_python_capture_borrow:
    test rsi,rsi
    jz pc_borrow_invalid
    push rsi
    call ja_context
    pop rsi
    test rax,rax
    jnz pc_borrow_invalid
    cmp qword ptr [rdi + JA_LOCK],2
    jne pc_borrow_invalid
    mov rax,[rdi + JA_OUTPUT]
    test rax,rax
    jz pc_borrow_invalid
    mov rdx,0x3130535243504f48 /* HOPCRS01 */
    cmp [rax],rdx
    jne pc_borrow_invalid
    mov rax,[rdi + JA_WORK]
    mov rdx,[rdi + JA_WORK_CAP]
    mov [rsi],rax
    mov [rsi + 8],rdx
    xor eax,eax
    ret
pc_borrow_invalid:
    mov rax,-22
    ret
