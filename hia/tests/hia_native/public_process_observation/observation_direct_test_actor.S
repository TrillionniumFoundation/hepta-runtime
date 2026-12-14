/* Test-only actor ABI endpoints. No production SSH actor is executed. */
.intel_syntax noprefix
.section .text
.p2align 5
.global observation_test_actor_table
observation_test_actor_table:
    jmp observation_test_start
    .p2align 5
    jmp .Ltest_submit
    .p2align 5
    jmp observation_test_capture
    .p2align 5
    jmp observation_test_release
    .p2align 5
    jmp observation_test_shutdown
    .p2align 5
    jmp observation_test_join
.Ltest_submit:
    mov rax,rsp
    and eax,15
    mov [rip+observation_test_alignment],rax
    jmp observation_test_submit

/* Invoke the real new start with every SysV callee-saved register marked. */
.global observation_test_start_abi
.type observation_test_start_abi,@function
observation_test_start_abi:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov ebp,0x12345001
    mov ebx,0x12345002
    mov r12d,0x12345003
    mov r13d,0x12345004
    mov r14d,0x12345005
    mov r15d,0x12345006
    call runtime_observation_direct_start_native
    mov [rsp],rax
    cmp rbp,0x12345001
    jne .Ltest_abi_bad
    cmp rbx,0x12345002
    jne .Ltest_abi_bad
    cmp r12,0x12345003
    jne .Ltest_abi_bad
    cmp r13,0x12345004
    jne .Ltest_abi_bad
    cmp r14,0x12345005
    jne .Ltest_abi_bad
    cmp r15,0x12345006
    jne .Ltest_abi_bad
    mov rax,[rsp]
    jmp .Ltest_abi_return
.Ltest_abi_bad:
    mov rax,0x12345678badbad00
.Ltest_abi_return:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.size observation_test_start_abi,.-observation_test_start_abi
.section .note.GNU-stack,"",@progbits
