# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Raw Linux x86-64 startup effects. HIA supplies open/memfd/mode/seal flags,
# chooses when to close or publish, and interprets all raw results and bytes.
# int bridge(work, capacity, const char *anchored_path, hia_sha256)
.intel_syntax noprefix
.section .text
.global runtime_controller_role_file_effect
.type runtime_controller_role_file_effect,@function
runtime_controller_role_file_effect:
    push r12
    push r13
    push r14
    sub rsp,144
    mov r12,rdi
    mov r13,rdx
    cmp rsi,8200
    jb .Linvalid
    lea r14,[r12+256]
    mov rax,0x3130305846524348     /* HCRFX001 */
    cmp [r14],rax
    jne .Linvalid
    mov rax,[r14+32]
    cmp rax,rsi
    ja .Linvalid
    sub rsi,rax
    cmp [r14+40],rsi
    ja .Linvalid
    mov rax,[r14+16]
    cmp rax,1
    je .Lopen
    cmp rax,2
    je .Lstat
    cmp rax,3
    je .Leuid
    cmp rax,4
    je .Lread
    cmp rax,5
    je .Lclose
    cmp rax,6
    je .Lhash
    cmp rax,7
    je .Lmemfd
    cmp rax,8
    je .Lwrite
    cmp rax,9
    je .Lmode
    cmp rax,10
    je .Lseal
    cmp rax,11
    je .Lrewind
    cmp rax,12
    je .Lclose
    jmp .Linvalid
.Lopen:
    test r13,r13
    jz .Linvalid
    mov edi,-100                 /* AT_FDCWD */
    mov rsi,r13
    mov rdx,[r14+48]
    xor r10d,r10d
    mov eax,257                  /* openat */
    syscall
    jmp .Lack
.Lstat:
    mov edi,[r14+24]
    mov rsi,rsp
    xor rax,rax
    mov [rsp+24],rax
    mov [rsp+48],rax
    mov eax,5                    /* fstat */
    syscall
    mov rdx,[rsp+24]             /* st_mode | st_uid << 32 */
    mov [r14+72],rdx
    mov rdx,[rsp+48]             /* st_size */
    mov [r14+80],rdx
    jmp .Lack
.Leuid:
    mov eax,107                  /* geteuid */
    syscall
    jmp .Lack
.Lread:
    xor eax,eax                  /* read */
    jmp .Ltransfer
.Lwrite:
    mov eax,1                    /* write */
.Ltransfer:
    mov rsi,[r14+32]
    cmp rsi,8192
    jb .Linvalid
    add rsi,r12
    mov rdx,[r14+40]
    mov edi,[r14+24]
    syscall
    jmp .Lack
.Lclose:
    mov edi,[r14+24]
    mov eax,3                    /* close */
    syscall
    jmp .Lack
.Lhash:
    test rcx,rcx
    jz .Linvalid
    cmp qword ptr [r14+32],8192
    jne .Linvalid
    mov rax,rcx
    lea rdi,[r12+8192]
    mov rsi,[r14+40]
    lea rdx,[r12+128]
    mov ecx,32
    lea r8,[r12+1024]
    mov r9d,1088
    call rax
    jmp .Lack
.Lmemfd:
    lea rdi,[rip+.Lname]
    mov esi,[r14+48]
    mov eax,319                  /* memfd_create */
    syscall
    jmp .Lack
.Lmode:
    mov edi,[r14+24]
    mov esi,[r14+48]
    mov eax,91                   /* fchmod */
    syscall
    jmp .Lack
.Lseal:
    mov edi,[r14+24]
    mov esi,1033                 /* F_ADD_SEALS */
    mov edx,[r14+48]
    mov eax,72                   /* fcntl */
    syscall
    jmp .Lack
.Lrewind:
    mov edi,[r14+24]
    xor esi,esi
    xor edx,edx                  /* SEEK_SET */
    mov eax,8                    /* lseek */
    syscall
.Lack:
    mov [r14+64],rax
    mov rax,0x3130304146524348    /* HCRFA001 */
    mov [r14],rax
    xor eax,eax
    jmp .Lreturn
.Linvalid:
    mov eax,0xffffffff
.Lreturn:
    add rsp,144
    pop r14
    pop r13
    pop r12
    ret
.size runtime_controller_role_file_effect, .-runtime_controller_role_file_effect
.section .rodata
.Lname:
    .asciz "hia-controller-release"
.section .note.GNU-stack,"",@progbits
