/* Stat the fixed nofollow intent marker relative to an owned directory handle. */
ja_stat_intent_marker:
    JA_ZEROS 24,2
    cmp qword ptr [r14 + 48], 256
    jne ja_invoke_bad
    mov rdi, [r14 + 56]
    call ja_handle
    mov r12, rax
    mov rdi, [r14 + 40]
    mov esi, 144
    call ja_span
    mov rdx, rax
    mov rdi, r12
    lea rsi, [rip + ja_intent_marker]
    mov r10d, 256
    mov eax, 262
    syscall
    jmp ja_kernel_return
ja_intent_marker:
    .asciz ".hia-intent.active"
