# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Mechanical startup effects for the process host. No role, path equivalence,
# manifest or publication decision is implemented here.
# int run(work, size, aligned_pointer_cell, getenv, realpath, errno_location)
.intel_syntax noprefix
.section .text
.global runtime_controller_startup_effect
.type runtime_controller_startup_effect,@function
runtime_controller_startup_effect:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,24
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    mov [rsp],r9
    cmp r13,352
    jb .Lbad
    lea rbx,[r12+256]
    movabs rax,0x3130305852534348      /* HCSRX001 */
    cmp [rbx],rax
    jne .Lbad
    mov rdi,[rbx+32]
    cmp rdi,r13
    ja .Lbad
    mov rax,r13
    sub rax,rdi
    cmp [rbx+40],rax
    ja .Lbad
    mov rsi,[rbx+48]
    cmp rsi,r13
    ja .Lbad
    mov rax,r13
    sub rax,rsi
    cmp [rbx+56],rax
    ja .Lbad
    mov rax,[rbx+16]
    cmp rax,1
    je .Lenv
    cmp rax,2
    je .Lcanonical
    cmp rax,6
    je .Lclose
    cmp rax,7
    je .Lpublish
    jmp .Lbad
.Lenv:
    test r15,r15
    jz .Lbad
    call .Lcstring
    test eax,eax
    jnz .Lbad
    call r15
    test rax,rax
    setnz al
    movzx eax,al
    jmp .Lack
.Lcanonical:
    test rbp,rbp
    jz .Lbad
    cmp qword ptr [rsp],0
    je .Lbad
    cmp qword ptr [rbx+56],4096
    jb .Lbad
    call .Lcstring
    test eax,eax
    jnz .Lbad
    add rsi,r12
    call rbp
    test rax,rax
    jz .Lerrno
    mov rcx,[rbx+56]
    mov rsi,[rbx+48]
    add rsi,r12
    xor edx,edx
.Llength:
    cmp rdx,rcx
    jae .Lbad
    cmp byte ptr [rsi+rdx],0
    je .Lcanonical_ok
    inc rdx
    jmp .Llength
.Lcanonical_ok:
    mov [rbx+88],rdx
    xor eax,eax
    jmp .Lack
.Lerrno:
    call [rsp]
    mov eax,[rax]
    jmp .Lack
.Lclose:
    mov rdi,[rbx+64]
    cmp rdi,2147483647
    ja .Lbad
    mov eax,3                           /* close */
    syscall
    jmp .Lack
.Lpublish:
    test r14,r14
    jz .Lbad
    test r14,7
    jnz .Lbad
    xor eax,eax
    lock cmpxchg [r14],r12
    setnz al
    movzx eax,al
.Lack:
    mov [rbx+80],rax
    movabs rax,0x3130304152534348      /* HCSRA001 */
    mov [rbx],rax
    xor eax,eax
    jmp .Lreturn
.Lbad:
    mov eax,0xffffffff
.Lreturn:
    add rsp,24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.Lcstring:
    mov rax,[rbx+40]
    add rax,rdi
    cmp rax,r13
    jae .Lnot_string
    cmp byte ptr [r12+rax],0
    jne .Lnot_string
    add rdi,r12
    xor eax,eax
    ret
.Lnot_string:
    mov eax,1
    ret
.size runtime_controller_startup_effect, .-runtime_controller_startup_effect
.section .note.GNU-stack,"",@progbits
