/* Test-only real ELF child. Readiness is delivered after signal setup. */
.intel_syntax noprefix
.text
.global _start
_start:
    mov r12, rsp
    xor r13d, r13d
    cmp qword ptr [r12], 2
    jb .Lready
    mov rax, [r12+16]
    cmp byte ptr [rax], 'i'
    jne .Lexitmode
    sub rsp, 32
    mov qword ptr [rsp], 1
    mov qword ptr [rsp+8], 0
    mov qword ptr [rsp+16], 0
    mov qword ptr [rsp+24], 0
    mov eax, 13
    mov edi, 15
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    syscall
    add rsp, 32
    test rax, rax
    jne .Lbad
    jmp .Lready
.Lexitmode:
    cmp byte ptr [rax], 'e'
    jne .Lready
    mov r13d, 1
.Lready:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+.Lmagic]
    mov edx, 8
    syscall
    cmp rax, 8
    jne .Lbad
    test r13d, r13d
    jne .Ldelay
.Lpause:
    mov eax, 34
    syscall
    jmp .Lpause
.Ldelay:
    sub rsp, 32
    mov qword ptr [rsp], 0
    mov qword ptr [rsp+8], 500000000
.Lsleep:
    mov eax, 35
    mov rdi, rsp
    lea rsi, [rsp+16]
    syscall
    cmp rax, -4
    jne .Lexit
    mov rax, [rsp+16]
    mov [rsp], rax
    mov rax, [rsp+24]
    mov [rsp+8], rax
    jmp .Lsleep
.Lexit:
    mov edi, 23
    mov eax, 60
    syscall
.Lbad:
    mov edi, 126
    mov eax, 60
    syscall
.Lmagic:
    .ascii "HPOCRDY1"
.section .note.GNU-stack,"",@progbits
