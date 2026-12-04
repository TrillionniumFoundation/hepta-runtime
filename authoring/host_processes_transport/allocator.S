.intel_syntax noprefix
.section .text
.global view_allocate
.global view_resize
view_allocate:
    push rbx
    mov rbx, rdi
    test rbx, rbx
    jz view_allocate_invalid
    test rbx, 4095
    jnz view_allocate_invalid
    test rbx, rbx
    js view_allocate_invalid
    lea rsi, [rbx + 4096]
    cmp rsi, rbx
    jb view_allocate_invalid
    xor edi, edi
    mov edx, 3
    mov r10d, 34
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae view_allocate_done
    push rax
    lea rdi, [rax + rbx]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    js view_allocate_protection_failed
    pop rax
    jmp view_allocate_done
view_allocate_protection_failed:
    mov r8, rax
    pop rdi
    lea rsi, [rbx + 4096]
    mov eax, 11
    syscall
    mov rax, r8
    jmp view_allocate_done
view_allocate_invalid:
    mov rax, -12
view_allocate_done:
    pop rbx
    ret

/* rdi old mapping, rsi old capacity, rdx larger page-aligned capacity.
 * The old mapping remains intact if allocation fails. No alias crosses call. */
view_resize:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    cmp r14, r13
    jbe view_resize_invalid
    mov rdi, r14
    call view_allocate
    cmp rax, -4095
    jae view_resize_done
    mov rbx, rax
    mov rdi, rax
    mov rsi, r12
    mov rcx, r13
    cld
    rep movsb
    mov rdi, r12
    lea rsi, [r13 + 4096]
    mov eax, 11
    syscall
    test rax, rax
    js view_resize_unmap_failed
    mov rax, rbx
    jmp view_resize_done
view_resize_unmap_failed:
    mov [rsp], rax
    mov rdi, rbx
    lea rsi, [r14 + 4096]
    mov eax, 11
    syscall
    mov rax, [rsp]
    jmp view_resize_done
view_resize_invalid:
    mov rax, -12
view_resize_done:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
