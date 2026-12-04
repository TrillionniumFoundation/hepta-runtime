/* Effect 40 is an absolute CLOCK_MONOTONIC sleep of the HIA-admitted timespec. */
pt_clock_nanosleep:
    cmp qword ptr [r14 + 32],16
    jne ja_invoke_bad
    JA_ZEROS 40,3
    mov rdi,[r14 + 24]
    mov esi,16
    call ja_span
    mov rdx,rax
    cmp qword ptr [rdx],0
    jl ja_invoke_bad
    cmp qword ptr [rdx + 8],1000000000
    jae ja_invoke_bad
    mov edi,1
    mov esi,1
    xor r10d,r10d
    mov eax,230
    syscall
    jmp ja_kernel_return
