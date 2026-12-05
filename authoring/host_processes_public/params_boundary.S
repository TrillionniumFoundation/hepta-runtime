/* The HIA process parameter owner returns a 256-byte HPPRR001 header.
 * The boundary retains after_pid and limit; it never parses arguments
 * or chooses an SSH target. Global descriptor assignment is separate. */
runtime_grow_process_params_result:
    cmp eax,256
    jne runtime_grow_bad
    cmp qword ptr [rbx+40],256
    jb runtime_grow_bad
    mov rdx,0x3130305252505048 /* HPPRR001 */
    cmp [r13],rdx
    jne runtime_grow_bad
    cmp qword ptr [r13+16],1
    jne runtime_grow_bad
    mov rdx,[r13+40]
    or rdx,[r13+48]
    or rdx,[r13+64]
    mov ecx,88
runtime_grow_process_params_reserved:
    or rdx,[r13+rcx]
    add ecx,8
    cmp ecx,256
    jb runtime_grow_process_params_reserved
    test rdx,rdx
    jnz runtime_grow_bad
    mov rax,[r13+8]
    cmp rax,4
    ja runtime_grow_bad
    test rax,rax
    jz runtime_grow_process_params_success
    mov rdx,[r13+24]
    or rdx,[r13+32]
    jnz runtime_grow_bad
    cmp qword ptr [r13+56],0
    jne runtime_grow_bad
    cmp rax,1
    je runtime_grow_process_params_error
    cmp qword ptr [r13+72],0
    jne runtime_grow_bad
    cmp rax,4
    je runtime_grow_resource
    mov rdx,[r13+80]
    lea rsi,[rax-1]
    jmp runtime_grow_resize_requested
runtime_grow_process_params_error:
    cmp qword ptr [r13+80],0
    jne runtime_grow_bad
    mov rax,[r13+72]
    add rax,256
    jc runtime_grow_bad
    jmp runtime_grow_extent_ready
runtime_grow_process_params_success:
    mov rdx,[r13+24]
    shr rdx,32
    jnz runtime_grow_bad
    mov rdx,[r13+32]
    dec rdx
    cmp rdx,127
    ja runtime_grow_bad
    mov rdx,[r13+72]
    or rdx,[r13+80]
    jnz runtime_grow_bad
    mov rax,[r13+56]
    add rax,256
    jc runtime_grow_bad
    jmp runtime_grow_extent_ready
