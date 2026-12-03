/* Private scratch contains the actual BufferedReader readahead. HIA selects
 * every read extent, offset, copied prefix, retry and logical-read boundary. */
.Lbrd_os_isatty:
    mov rax, [rbp+40]
    or rax, [rbp+48]
    or rax, [rbp+56]
    jnz .Lbrd_os_bad
    mov rdi, [rbp+32]
    mov esi, 0x802c542a /* TCGETS2: target glibc >= 2.42 isatty path. */
    mov rdx, [r12+120]
    add rdx, 96
    mov eax, 16
    syscall
    jmp .Lbrd_os_return_raw
.Lbrd_os_tell:
    mov rax, [rbp+40]
    or rax, [rbp+48]
    or rax, [rbp+56]
    jnz .Lbrd_os_bad
    mov rdi, [rbp+32]
    xor esi, esi
    mov edx, 1
    mov eax, 8
    syscall
    jmp .Lbrd_os_return_raw
.Lbrd_os_buffer_reserve:
    cmp r15d, 8
    jae .Lbrd_os_bad
    cmp qword ptr [r12+416], 0
    jne .Lbrd_os_bad
    mov rax, [rbp+48]
    or rax, [rbp+56]
    jnz .Lbrd_os_bad
    mov r14, [rbp+40]
    cmp r14, 131072
    jb .Lbrd_os_bad
    cmp r14, 8388608
    ja .Lbrd_os_bad
    add r14, 4095
    and r14, -4096
    mov rdi, r14
    call .Lbrd_map
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lbrd_os_ok
    mov [r12+416], rax
    mov [r12+424], r14
    mov rax, [rbp+40]
    mov [r12+432], rax
    mov rax, [rbp+32]
    mov [r12+440], rax
    mov qword ptr [r12+448], 0
    mov qword ptr [r12+232], 0
    jmp .Lbrd_os_ok
.Lbrd_os_buffer_read:
    cmp r15d, 8
    jae .Lbrd_os_bad
    cmp qword ptr [r12+416], 0
    je .Lbrd_os_bad
    mov rax, [rbp+32]
    cmp [r12+440], rax
    jne .Lbrd_os_bad
    cmp qword ptr [rbp+56], 0
    jne .Lbrd_os_bad
    mov r14, [rbp+48]
    test r14, r14
    jz .Lbrd_os_bad
    cmp r14, 1048576
    ja .Lbrd_os_bad
    mov r13, [rbp+40]
    cmp r13, [r12+432]
    jae .Lbrd_os_bad
    test r13, r13
    jz .Lbrd_os_buffer_read_reset
    cmp r13, [r12+448]
    jne .Lbrd_os_bad
    jmp .Lbrd_os_buffer_read_call
.Lbrd_os_buffer_read_reset:
    mov qword ptr [r12+448], 0
.Lbrd_os_buffer_read_call:
    mov rdx, [r12+432]
    sub rdx, r13
    mov rdi, [rbp+32]
    mov rsi, [r12+416]
    add rsi, r13
    xor eax, eax
    syscall
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lbrd_os_ok
    cmp rax, rdx
    ja .Lbrd_os_bad
    lea rcx, [rax+r13]
    mov [r12+448], rcx
    cmp rax, r14
    cmova rax, r14
    mov [r12+240], rax
    mov rcx, rax
    mov rsi, [r12+416]
    add rsi, r13
    mov rdi, [r12+120]
    add rdi, 96
    rep movsb
    /* Capture the complete initialized scratch span, including any suffix
     * that HIA deliberately retains for a later logical read. */
    mov edx, 18
    mov rcx, [r12+416]
    mov r8, [r12+448]
    call .Lbrd_emit
    test rax, rax
    jnz .Lbrd_os_bad
    jmp .Lbrd_os_ok
.Lbrd_os_buffer_copy:
    cmp r15d, 8
    jae .Lbrd_os_bad
    cmp qword ptr [r12+416], 0
    je .Lbrd_os_bad
    mov rax, [rbp+32]
    cmp [r12+440], rax
    jne .Lbrd_os_bad
    cmp qword ptr [rbp+56], 0
    jne .Lbrd_os_bad
    mov r13, [rbp+40]
    cmp r13, [r12+448]
    ja .Lbrd_os_bad
    mov rcx, [rbp+48]
    test rcx, rcx
    jz .Lbrd_os_bad
    cmp rcx, 1048576
    ja .Lbrd_os_bad
    mov rax, [r12+448]
    sub rax, r13
    cmp rcx, rax
    ja .Lbrd_os_bad
    mov [r12+232], rcx
    mov [r12+240], rcx
    mov rsi, [r12+416]
    add rsi, r13
    mov rdi, [r12+120]
    add rdi, 96
    rep movsb
    jmp .Lbrd_os_ok
.Lbrd_os_buffer_release:
    cmp qword ptr [r12+416], 0
    je .Lbrd_os_bad
    mov rdi, [rbp+32]
    cmp [r12+440], rdi
    jne .Lbrd_os_bad
    call .Lbrd_fd_find
    cmp rax, -1
    jne .Lbrd_os_bad
    mov rax, [rbp+40]
    or rax, [rbp+48]
    or rax, [rbp+56]
    jnz .Lbrd_os_bad
    mov rdi, [r12+416]
    mov rsi, [r12+424]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbrd_os_resource
    lea rdi, [r12+416]
    mov ecx, 5
    xor eax, eax
    rep stosq
    mov qword ptr [r12+232], 0
    jmp .Lbrd_os_ok
