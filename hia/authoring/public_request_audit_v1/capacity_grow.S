/* Mechanical grow action. HIA selects the new extent and shared capability.
 * Relocation occurs only at the HIA session's quiescent pre-admission phase.
 * The prior mapping remains live on every allocation/remap failure.
 */
root_grow_action:
    mov rax,[r14]
    cmp rax,[rsp+144]
    jbe invalid
    test rax,4095
    jnz invalid
    mov rbx,0x7fffffffffffefff
    cmp rax,rbx
    ja invalid
    mov [rsp+88],rax
    mov rax,[r14+8]
    test rax,4095
    jnz invalid
    cmp rax,[rsp+144]
    jae invalid
    mov [rsp+96],rax
    mov rdx,[rsp+144]
    sub rdx,rax
    mov rax,[r14+16]
    test rax,rax
    jz invalid
    test rax,4095
    jnz invalid
    cmp rax,rdx
    ja invalid
    mov [rsp+104],rax
    mov rax,[r14+24]
    cmp rax,3
    jb invalid
    cmp rax,0x7fffffff
    ja invalid
    mov [rsp+112],rax
    mov eax,9
    xor edi,edi
    mov rsi,[rsp+88]
    add rsi,4096
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    syscall
    cmp rax,-4095
    jae root_grow_failed
    mov [rsp+80],rax
    mov rdi,rax
    mov rsi,r15
    mov rcx,[rsp+144]
    cld
    rep movsb
    mov rdi,[rsp+80]
    add rdi,[rsp+96]
    mov rsi,[rsp+104]
    mov edx,3
    mov r10d,17
    mov r8,[rsp+112]
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae root_grow_shared_failed
    mov rdx,[rsp+80]
    add rdx,[rsp+96]
    cmp rax,rdx
    jne invalid
    mov rdi,r15
    mov rsi,[rsp+144]
    add rsi,4096
    mov eax,11
    syscall
    test rax,rax
    jnz invalid
    mov r15,[rsp+80]
    mov rax,[rsp+88]
    mov [rsp+144],rax
    lea r14,[r15+rax]
    lea r12,[r14+512]
    xor r13d,r13d
    mov QWORD PTR [r15+8],0
    jmp advance
root_grow_shared_failed:
    mov [rsp+120],rax
    mov rdi,[rsp+80]
    mov rsi,[rsp+88]
    add rsi,4096
    mov eax,11
    syscall
    mov rax,[rsp+120]
root_grow_failed:
    mov [r15+8],rax
    jmp advance
