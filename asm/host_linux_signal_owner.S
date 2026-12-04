/* Mechanical Linux x86-64 syscall and growing workspace adapter. */
.intel_syntax noprefix
.section .text
.global _start
.equ INITIAL_STATE_BYTES,2097152
_start:
    cmp qword ptr [rsp],1
    jne invalid
    sub rsp,64
    mov r13d,INITIAL_STATE_BYTES
    mov eax,9
    xor edi,edi
    lea rsi,[r13+8192]
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    syscall
    cmp rax,-4095
    jae invalid
    mov r15,rax
    lea r14,[rax+r13]
    lea rdi,[r14+4096]
    mov esi,4096
    xor edx,edx
    mov eax,10
    syscall
    test rax,rax
    jnz invalid
advance:
    lea rdi,[r14+128]
    xor esi,esi
    mov rdx,r14
    mov ecx,64
    mov r8,r15
    mov r9,r13
    call host_signal_policy
    mov eax,eax
    cmp eax,6
    je advance
    cmp eax,7
    je grow
    cmp eax,1
    jne invalid
    xor ebx,ebx
    mov rbp,[r14+56]
argument:
    mov rax,[r14+8+rbx*8]
    mov rcx,rbp
    and ecx,3
    shr rbp,2
    test ecx,ecx
    jz ready
    cmp ecx,3
    jne invalid
    cmp rax,r13
    jae invalid
    add rax,r15
ready:
    mov [rsp+rbx*8],rax
    inc ebx
    cmp ebx,6
    jb argument
    test rbp,rbp
    jne invalid
    mov rax,[r14]
    mov rdi,[rsp]
    mov rsi,[rsp+8]
    mov rdx,[rsp+16]
    mov r10,[rsp+24]
    mov r8,[rsp+32]
    mov r9,[rsp+40]
    syscall
    mov [r15+8],rax
    jmp advance
grow:
    mov rax,[r14]
    cmp rax,r13
    jbe invalid
    test rax,4095
    jnz invalid
    mov [rsp+48],rax
    add rax,8192
    jc invalid
    test rax,rax
    js invalid
    mov rsi,rax
    xor edi,edi
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae grow_failed
    mov r12,rax
    mov rdi,[rsp+48]
    add rdi,r12
    add rdi,4096
    mov esi,4096
    xor edx,edx
    mov eax,10
    syscall
    test rax,rax
    jnz protect_failed
    mov rdi,r12
    mov rsi,r15
    mov rcx,r13
    shr rcx,3
    rep movsq
    mov rdi,r15
    lea rsi,[r13+8192]
    mov r15,r12
    mov r13,[rsp+48]
    lea r14,[r15+r13]
    mov eax,11
    syscall
    test rax,rax
    jnz invalid
    mov qword ptr [r15+8],0
    jmp advance
protect_failed:
    mov [rsp+56],rax
    mov rdi,r12
    mov rsi,[rsp+48]
    add rsi,8192
    mov eax,11
    syscall
    mov rax,[rsp+56]
grow_failed:
    mov [r15+8],rax
    jmp advance
invalid:
    mov eax,60
    mov edi,65
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
