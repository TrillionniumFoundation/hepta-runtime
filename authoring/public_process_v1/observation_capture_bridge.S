# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Mechanical Linux x86-64 bridge for one HIA sealed-role effect. The descriptor
# remains borrowed. This bridge does not select a role, verify a pin, interpret
# a syscall result, or decide when a captured mapping becomes a cache entry.
# int bridge(work, work_capacity, borrowed_fd, hia_sha256, hia_errno)
.intel_syntax noprefix
.section .text
.global runtime_observation_capture_effect
.type runtime_observation_capture_effect,@function
runtime_observation_capture_effect:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,168
    mov r12,rdi
    mov rbx,rsi
    mov r13,rdx
    mov r15,rcx
    mov rbp,r8
    cmp rbx,8192
    jb .Lcapture_invalid
    lea r14,[r12+256]
    mov rax,0x3130305843534a50   /* PJSCX001 */
    cmp [r14],rax
    jne .Lcapture_invalid
    cmp qword ptr [r14+8],0
    je .Lcapture_invalid
    mov rax,[r14+64]
    or rax,[r14+72]
    or rax,[r14+80]
    jnz .Lcapture_invalid
    mov rax,[r14+24]
    cmp rax,rbx
    ja .Lcapture_invalid
    mov rcx,rbx
    sub rcx,rax
    cmp [r14+32],rcx
    ja .Lcapture_invalid
    mov rax,[r14+16]
    cmp rax,1
    je .Lcapture_seals
    cmp rax,2
    je .Lcapture_size
    cmp rax,3
    je .Lcapture_read
    cmp rax,4
    je .Lcapture_hash
    cmp rax,5
    je .Lcapture_freeze
    cmp rax,6
    je .Lcapture_errno
    jmp .Lcapture_invalid

.Lcapture_seals:
    mov rdi,r13
    mov esi,1034               /* F_GET_SEALS */
    xor edx,edx
    mov eax,72                 /* fcntl */
    syscall
    jmp .Lcapture_ack

.Lcapture_size:
    mov rdi,r13
    mov rsi,rsp
    mov eax,5                  /* fstat */
    syscall
    test rax,rax
    jne .Lcapture_ack
    mov rcx,[rsp+48]           /* x86-64 Linux struct stat st_size */
    mov [r14+72],rcx
    jmp .Lcapture_ack

.Lcapture_read:
    mov rax,[r14+24]
    sub rax,8192
    jc .Lcapture_invalid
    mov r10,[r14+40]
    cmp rax,r10
    jne .Lcapture_invalid
    add rax,8192
    lea rsi,[r12+rax]
    mov rdi,r13
    mov rdx,[r14+32]
    mov eax,17                 /* pread64 */
    syscall
    jmp .Lcapture_ack

.Lcapture_hash:
    test r15,r15
    jz .Lcapture_invalid
    cmp qword ptr [r14+24],8192
    jne .Lcapture_invalid
    lea rdi,[r12+8192]
    mov rsi,[r14+32]
    lea rdx,[r12+128]
    mov ecx,32
    lea r8,[r12+1024]
    mov r9d,1088
    call r15
    jmp .Lcapture_ack

.Lcapture_freeze:
    cmp qword ptr [r14+24],8192
    jne .Lcapture_invalid
    lea rdi,[r12+8192]
    test rdi,4095
    jnz .Lcapture_invalid
    mov rsi,[r14+32]
    mov edx,1                 /* PROT_READ */
    mov eax,10                /* mprotect */
    syscall
    jmp .Lcapture_ack

.Lcapture_errno:
    test rbp,rbp
    jz .Lcapture_invalid
    cmp qword ptr [r14+24],4096
    jne .Lcapture_invalid
    cmp qword ptr [r14+32],4096
    jne .Lcapture_invalid
    mov rax,0x3130515245444d48  /* HMDERQ01 */
    mov [rsp],rax
    mov rax,[r14+40]
    mov [rsp+8],rax
    mov rdi,rsp
    mov esi,16
    lea rdx,[r12+4096]
    mov ecx,4096
    sub rsp,4096
    mov r8,rsp
    mov r9d,4096
    call rbp
    add rsp,4096
    lea rcx,[rax-24]
    mov [r14+72],rcx

.Lcapture_ack:
    mov [r14+64],rax
    mov rax,0x3130304143534a50   /* PJSCA001 */
    mov [r14],rax
    xor eax,eax
    jmp .Lcapture_return
.Lcapture_invalid:
    mov eax,0xffffffff
.Lcapture_return:
    add rsp,168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.size runtime_observation_capture_effect, .-runtime_observation_capture_effect
.section .note.GNU-stack,"",@progbits
