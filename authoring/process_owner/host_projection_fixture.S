/* Private mechanical join: actual installed borrow to the complete HIA leaf.
 * Input40 HCFHBQ01, selector magic, unchanged opaque, owner token, legacy token.
 * No host fields, permissions, action names, or JSON are interpreted here. */
process_host_borrow_prepare:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov r12,rdi
    mov rbx,rdx
    cmp rsi,40
    jne process_host_borrow_invalid
    mov rax,0x3130514248464348 /* HCFHBQ01 */
    cmp [r12],rax
    jne process_host_borrow_invalid
    mov rdi,rbx
    mov rsi,[r12+24]
    mov rdx,[r12+32]
    call runtime_configuration_borrow_typed
    test rax,rax
    jnz process_host_borrow_done
    mov r13,r8
    mov r14,r9
    mov rbp,r9
    add rbp,24+4095
    jc process_host_borrow_invalid
    and rbp,-4096
    test rbp,rbp
    jle process_host_borrow_invalid
    mov rdi,rbp
    call view_allocate
    cmp rax,-4095
    jae process_host_borrow_done
    mov r15,rax
    mov rax,[r12+8]
    mov [r15],rax
    mov rax,[r12+16]
    mov [r15+8],rax
    mov [r15+16],r14
    lea rdi,[r15+24]
    mov rsi,r13
    mov rcx,r14
    cld
    rep movsb
    mov rax,r15
    lea rdx,[r14+24]
    mov r8,rbp
    jmp process_host_borrow_done
process_host_borrow_invalid:
    mov rax,-22
process_host_borrow_done:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

process_grow_host_result:
    cmp eax,64
    jne runtime_grow_bad
    cmp qword ptr [rbx+40],64
    jb runtime_grow_bad
    mov rdx,0x3130525048464348 /* HCFHPR01 */
    cmp [r13],rdx
    jne runtime_grow_bad
    cmp qword ptr [r13+8],0
    jne runtime_grow_bad
    mov rax,[r13+16]
    add rax,64
    jc runtime_grow_bad
    jmp runtime_grow_extent_ready
