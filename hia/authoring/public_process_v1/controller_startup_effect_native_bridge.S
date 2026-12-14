# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Mechanical startup effects for the process host. No role, path equivalence,
# manifest or publication decision is implemented here.
# int run(work, size, aligned_pointer_cell, images, actual_process_capabilities)
.intel_syntax noprefix
.section .text
.global runtime_controller_startup_effect_text
.type runtime_controller_startup_effect_text,@function
runtime_controller_startup_effect_text:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,40
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    /* r15=images; rbp=actual process capabilities. */
    cmp r13,352
    jb .Lsce_bad
    lea rbx,[r12+256]
    movabs rax,0x3130305852534348      /* HCSRX001 */
    cmp [rbx],rax
    jne .Lsce_bad
    mov rdi,[rbx+32]
    cmp rdi,r13
    ja .Lsce_bad
    mov rax,r13
    sub rax,rdi
    cmp [rbx+40],rax
    ja .Lsce_bad
    mov rsi,[rbx+48]
    cmp rsi,r13
    ja .Lsce_bad
    mov rax,r13
    sub rax,rsi
    cmp [rbx+56],rax
    ja .Lsce_bad
    mov rax,[rbx+16]
    cmp rax,1
    je .Lsce_env
    cmp rax,2
    je .Lsce_canonical
    cmp rax,6
    je .Lsce_close
    cmp rax,7
    je .Lsce_publish
    jmp .Lsce_bad
.Lsce_env:
    test rbp,rbp
    jz .Lsce_bad
    cmp qword ptr [rbp],0
    je .Lsce_bad
    call .Lsce_cstring
    test eax,eax
    jnz .Lsce_bad
    mov rsi,[rbp]
    call .Lsce_environment_present
    jmp .Lsce_ack
.Lsce_canonical:
    test r15,r15
    jz .Lsce_bad
    test rbp,rbp
    jz .Lsce_bad
    cmp qword ptr [r15+40],0
    je .Lsce_bad
    cmp qword ptr [rbp+8],1
    ja .Lsce_bad
    cmp qword ptr [rbx+56],4096
    jb .Lsce_bad
    call .Lsce_cstring
    test eax,eax
    jnz .Lsce_bad
    mov rdx,rdi
    mov rcx,[rbx+40]
    mov r8,[rbx+48]
    add r8,r12
    mov r9,[rbx+56]
    lea rax,[rbx+88]
    mov [rsp],rax
    mov rdi,[r15+40]
    mov rsi,[rbp+8]
    call runtime_controller_startup_canonical_text
    cmp rax,4095
    ja .Lsce_bad
    jmp .Lsce_ack
.Lsce_close:
    mov rdi,[rbx+64]
    cmp rdi,2147483647
    ja .Lsce_bad
    mov eax,3                           /* close */
    syscall
    jmp .Lsce_ack
.Lsce_publish:
    test r14,r14
    jz .Lsce_bad
    test r14,7
    jnz .Lsce_bad
    xor eax,eax
    lock cmpxchg [r14],r12
    setnz al
    movzx eax,al
.Lsce_ack:
    mov [rbx+80],rax
    movabs rax,0x3130304152534348      /* HCSRA001 */
    mov [rbx],rax
    xor eax,eax
    jmp .Lsce_return
.Lsce_bad:
    mov eax,0xffffffff
.Lsce_return:
    add rsp,40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.Lsce_cstring:
    mov rax,[rbx+40]
    add rax,rdi
    cmp rax,r13
    jae .Lsce_not_string
    cmp byte ptr [r12+rax],0
    jne .Lsce_not_string
    add rdi,r12
    xor eax,eax
    ret
.Lsce_not_string:
    mov eax,1
    ret
.size runtime_controller_startup_effect_text, .-runtime_controller_startup_effect_text
/* Mechanical getenv presence over the process entry's actual NULL-terminated
 * environment vector. Empty values remain present. There is no copied profile,
 * public environment argument or mutable cache. HIA selects the fixed names. */
.Lsce_environment_present:
    cmp byte ptr [rdi],0
    je .Lsce_environment_absent
.Lsce_environment_entry:
    mov r8,[rsi]
    test r8,r8
    jz .Lsce_environment_absent
    xor ecx,ecx
.Lsce_environment_compare:
    mov al,[rdi+rcx]
    test al,al
    jz .Lsce_environment_name_end
    cmp al,[r8+rcx]
    jne .Lsce_environment_next
    inc rcx
    jmp .Lsce_environment_compare
.Lsce_environment_name_end:
    cmp byte ptr [r8+rcx],61
    je .Lsce_environment_found
.Lsce_environment_next:
    add rsi,8
    jmp .Lsce_environment_entry
.Lsce_environment_found:
    mov eax,1
    ret
.Lsce_environment_absent:
    xor eax,eax
    ret
.section .note.GNU-stack,"",@progbits
