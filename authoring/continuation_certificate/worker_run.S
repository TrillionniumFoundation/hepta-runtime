    /* Immutable private request: actual worker start and installed source roots. */
    mov rdi,[r14+bwx_T_INPUT_LEN]
    add rdi,128
    jc bwx_fatal
    mov [r14+bwx_T_COMMIT_IN_LEN],rdi
    call bwx_map_rw
    mov [r14+bwx_T_COMMIT_IN],rax
    mov rdi,rax
    mov rax,0x313051524f435748
    mov [rdi],rax
    mov qword ptr [rdi+8],1
    mov rax,[r14+bwx_T_JOB]
    mov [rdi+16],rax
    mov rax,[r14+bwx_T_START]
    mov [rdi+24],rax
    mov qword ptr [rdi+32],0
    mov rax,[r14+bwx_T_INPUT_LEN]
    mov [rdi+40],rax
    mov qword ptr [rdi+48],0
    mov qword ptr [rdi+56],0
    add rdi,64
    lea rsi,[rip+bwx_implementation_digest]
    mov ecx,64
    rep movsb
    mov rsi,[r14+bwx_T_INPUT]
    mov rcx,[r14+bwx_T_INPUT_LEN]
    rep movsb
    mov rdi,[r14+bwx_T_COMMIT_IN]
    mov rsi,[r14+bwx_T_COMMIT_IN_LEN]
    mov edx,1
    mov eax,10
    syscall
    test rax,rax
    jnz bwx_fatal
    mov edi,bwx_COMMIT_WORK_BYTES
    call bwx_map_rw
    mov [r14+bwx_T_COMMIT_WORK],rax
    mov edi,bwx_RENDER_BYTES
    call bwx_map_rw
    mov [r14+bwx_T_RENDER_WORK],rax

bwx_core_loop:
    mov rdi,[r14+bwx_T_COMMIT_IN]
    mov rsi,[r14+bwx_T_COMMIT_IN_LEN]
    mov rdx,[r14+bwx_T_CORE_OUT]
    mov ecx,bwx_CORE_OUT_BYTES
    mov r8,[r14+bwx_T_CORE_WORK]
    mov r9d,bwx_CORE_WORK_BYTES
    call bwx_core_entry
    mov edx,eax
    cmp rax,rdx
    jne bwx_fatal
    cmp eax,0xffffffe0
    je bwx_core_clock
    cmp eax,0xfffffff0
    je bwx_core_child
    cmp eax,0xffff0000
    jae bwx_worker_result
    cmp eax,64
    jb bwx_fatal
    cmp eax,bwx_CORE_OUT_BYTES
    ja bwx_fatal
    mov [r14+bwx_T_CORE_LEN],rax
    mov rdx,[r14+bwx_T_CORE_OUT]
    mov rax,0x313053524f435748
    cmp [rdx],rax
    jne bwx_fatal
    mov rax,[r14+bwx_T_CORE_LEN]
    sub rax,64
    cmp [rdx+16],rax
    jne bwx_fatal
    mov rax,[rdx+32]
    mov [r14+bwx_T_ELAPSED],rax
    mov rcx,[r14+bwx_T_CORE_WORK]
    mov rax,[rcx+16432]
    mov [r14+bwx_T_ELAPSED_NS],rax
    xor eax,eax
    jmp bwx_worker_result

bwx_core_clock:
    mov r12,[r14+bwx_T_CORE_WORK]
    add r12,4096
    mov rax,0x31304b4356435748
    cmp [r12],rax
    jne bwx_fatal
    call bwx_core_sequence
    mov rax,[r14+bwx_T_JOB]
    cmp [r12+16],rax
    jne bwx_fatal
    cmp qword ptr [r14+bwx_T_HOLD_MODE],2
    jne bwx_clock_hold_writer
    cmp qword ptr [r12+24],100
    jne bwx_clock_actual
    call bwx_held_wait
    jmp bwx_clock_actual
bwx_clock_hold_writer:
    cmp qword ptr [r14+bwx_T_HOLD_MODE],3
    jne bwx_clock_hold_elapsed
    cmp qword ptr [r12+24],101
    jne bwx_clock_actual
    cmp qword ptr [r14+352],0
    jne bwx_clock_actual
    mov qword ptr [r14+352],1
    call bwx_held_wait
    jmp bwx_clock_actual
bwx_clock_hold_elapsed:
    cmp qword ptr [r14+bwx_T_HOLD_MODE],4
    jne bwx_clock_actual
    cmp qword ptr [r12+24],106
    jne bwx_clock_actual
    call bwx_held_wait
bwx_clock_actual:
    mov edi,1
    mov rsi,r12
    call bwx_clock_effect
    mov [r12+72],rax
    mov rax,[r12+8]
    mov [r12+64],rax
    mov qword ptr [r12+80],0
    mov qword ptr [r12+88],0
    mov qword ptr [r12+96],0
    mov qword ptr [r12+104],0
    jmp bwx_core_loop

bwx_core_child:
    mov r12,[r14+bwx_T_CORE_WORK]
    add r12,4096
    mov rax,0x3130434156435748
    cmp [r12],rax
    jne bwx_fatal
    call bwx_core_sequence
    cmp qword ptr [r12+24],0
    jne bwx_fatal
    cmp qword ptr [r12+32],2097152
    jne bwx_fatal
    cmp qword ptr [r12+40],134217856
    ja bwx_fatal
    cmp qword ptr [r12+48],138412032
    jne bwx_fatal
    mov rdi,[r14+bwx_T_CORE_WORK]
    add rdi,[r12+32]
    mov rsi,[r12+40]
    mov rdx,[r14+bwx_T_CORE_WORK]
    add rdx,[r12+48]
    mov rcx,[r12+56]
    cmp qword ptr [r12+16],0
    je bwx_child_params
    cmp qword ptr [r12+16],1
    je bwx_child_arithmetic
    cmp qword ptr [r12+16],2
    jne bwx_fatal
    cmp rcx,24
    jne bwx_fatal
    lea r8,[r13+512]
    mov r9d,32
    call bwx_elapsed_entry
    jmp bwx_child_complete
bwx_child_params:
    cmp rcx,272629760
    jne bwx_fatal
    mov r8,[r14+bwx_T_COMMIT_WORK]
    mov r9d,bwx_COMMIT_WORK_BYTES
    call bwx_params_entry
    jmp bwx_child_complete
bwx_child_arithmetic:
    cmp rcx,524288
    jne bwx_fatal
    mov r8,[r14+bwx_T_RENDER_WORK]
    mov r9d,bwx_RENDER_BYTES
    call bwx_arithmetic_entry
bwx_child_complete:
    mov edx,eax
    cmp rax,rdx
    jne bwx_fatal
    mov [r12+72],rax
    xor edx,edx
    cmp eax,0xffff0000
    jae bwx_child_extent
    cmp rax,[r12+56]
    ja bwx_fatal
    mov rdx,rax
bwx_child_extent:
    mov [r12+96],rdx
    mov rax,[r12+8]
    mov [r12+64],rax
    mov qword ptr [r12+80],0
    mov qword ptr [r12+88],0
    mov qword ptr [r12+104],0
    jmp bwx_core_loop

bwx_core_sequence:
    mov rax,[r14+344]
    inc rax
    jz bwx_fatal
    cmp [r12+8],rax
    jne bwx_fatal
    mov [r14+344],rax
    ret

