# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Raw Linux x86-64 startup effects. HIA supplies open/memfd/mode/seal flags,
# chooses when to close or publish, and interprets all raw results and bytes.
# int bridge(work, capacity, anchored_path, hia_sha256, metadata_image, shared_anchor)
.intel_syntax noprefix
.section .text
.global runtime_controller_role_file_effect_text
.type runtime_controller_role_file_effect_text,@function
runtime_controller_role_file_effect_text:
    push r12
    push r13
    push r14
    sub rsp,240
    mov r12,rdi
    mov r13,rdx
    mov [rsp+224],r8
    mov [rsp+232],r9
    cmp rsi,8200
    jb .Lscrole_invalid
    lea r14,[r12+256]
    mov rax,0x3130305846524348     /* HCRFX001 */
    cmp [r14],rax
    jne .Lscrole_invalid
    mov rax,[r14+32]
    cmp rax,rsi
    ja .Lscrole_invalid
    sub rsi,rax
    cmp [r14+40],rsi
    ja .Lscrole_invalid
    mov rax,[r14+16]
    cmp rax,1
    je .Lscrole_open
    cmp rax,2
    je .Lscrole_stat
    cmp rax,3
    je .Lscrole_euid
    cmp rax,4
    je .Lscrole_read
    cmp rax,5
    je .Lscrole_close
    cmp rax,6
    je .Lscrole_hash
    cmp rax,7
    je .Lscrole_memfd
    cmp rax,8
    je .Lscrole_write
    cmp rax,9
    je .Lscrole_mode
    cmp rax,10
    je .Lscrole_seal
    cmp rax,11
    je .Lscrole_rewind
    cmp rax,12
    je .Lscrole_close
    jmp .Lscrole_invalid
.Lscrole_open:
    test r13,r13
    jz .Lscrole_invalid
    mov edi,-100                 /* AT_FDCWD */
    mov rsi,r13
    mov rdx,[r14+48]
    xor r10d,r10d
    mov eax,257                  /* openat */
    syscall
    jmp .Lscrole_ack
.Lscrole_stat:
    /* The actual Rust File::metadata call shares the process statx owner.
     * Keep this descriptor borrowed; the unchanged role HIA owns its close. */
    mov rdi,[rsp+224]
    mov rsi,[rsp+232]
    xor edx,edx
    mov ecx,[r14+24]
    xor r8d,r8d
    xor r9d,r9d
    lea rax,[rsp]
    sub rsp,16
    mov [rsp],rax
    mov qword ptr [rsp+8],224
    call runtime_statx_metadata_native
    add rsp,16
    mov eax,eax
    cmp rax,224
    je .Lscrole_metadata_frame
    mov edx,0xfffffffc
    cmp rax,rdx
    je .Lscrole_metadata_resource
    jmp .Lscrole_invalid
.Lscrole_metadata_frame:
    mov rax,0x3130524d53524a50
    cmp [rsp],rax
    jne .Lscrole_invalid
    cmp qword ptr [rsp+200],0
    jne .Lscrole_invalid
    cmp qword ptr [rsp+208],0
    jne .Lscrole_invalid
    cmp qword ptr [rsp+216],0
    jne .Lscrole_invalid
    cmp qword ptr [rsp+8],0
    jne .Lscrole_metadata_error
    cmp qword ptr [rsp+16],0
    jne .Lscrole_invalid
    cmp qword ptr [rsp+24],1
    ja .Lscrole_invalid
    je .Lscrole_metadata_copy
    cmp qword ptr [rsp+176],0
    jne .Lscrole_invalid
    cmp qword ptr [rsp+184],0
    jne .Lscrole_invalid
    cmp qword ptr [rsp+192],0
    jne .Lscrole_invalid
.Lscrole_metadata_copy:
    mov rdx,[rsp+56]
    mov [r14+72],rdx
    mov rdx,[rsp+80]
    mov [r14+80],rdx
    xor eax,eax
    jmp .Lscrole_ack
.Lscrole_metadata_error:
    cmp qword ptr [rsp+8],1
    jne .Lscrole_invalid
    mov rax,[rsp+16]
    test rax,rax
    jz .Lscrole_invalid
    cmp rax,4095
    ja .Lscrole_invalid
    lea rsi,[rsp+24]
    mov ecx,25
.Lscrole_metadata_error_zero:
    cmp qword ptr [rsi],0
    jne .Lscrole_invalid
    add rsi,8
    dec ecx
    jnz .Lscrole_metadata_error_zero
    mov qword ptr [r14+72],0
    mov qword ptr [r14+80],0
    neg rax
    jmp .Lscrole_ack
.Lscrole_metadata_resource:
    mov eax,0xfffffffc
    jmp .Lscrole_return
.Lscrole_euid:
    mov eax,107                  /* geteuid */
    syscall
    jmp .Lscrole_ack
.Lscrole_read:
    xor eax,eax                  /* read */
    jmp .Lscrole_transfer
.Lscrole_write:
    mov eax,1                    /* write */
.Lscrole_transfer:
    mov rsi,[r14+32]
    cmp rsi,8192
    jb .Lscrole_invalid
    add rsi,r12
    mov rdx,[r14+40]
    mov edi,[r14+24]
    syscall
    jmp .Lscrole_ack
.Lscrole_close:
    mov edi,[r14+24]
    mov eax,3                    /* close */
    syscall
    jmp .Lscrole_ack
.Lscrole_hash:
    test rcx,rcx
    jz .Lscrole_invalid
    cmp qword ptr [r14+32],8192
    jne .Lscrole_invalid
    mov rax,rcx
    lea rdi,[r12+8192]
    mov rsi,[r14+40]
    lea rdx,[r12+128]
    mov ecx,32
    lea r8,[r12+1024]
    mov r9d,1088
    call rax
    jmp .Lscrole_ack
.Lscrole_memfd:
    lea rdi,[rip+.Lscrole_name]
    mov esi,[r14+48]
    mov eax,319                  /* memfd_create */
    syscall
    jmp .Lscrole_ack
.Lscrole_mode:
    mov edi,[r14+24]
    mov esi,[r14+48]
    mov eax,91                   /* fchmod */
    syscall
    jmp .Lscrole_ack
.Lscrole_seal:
    mov edi,[r14+24]
    mov esi,1033                 /* F_ADD_SEALS */
    mov edx,[r14+48]
    mov eax,72                   /* fcntl */
    syscall
    jmp .Lscrole_ack
.Lscrole_rewind:
    mov edi,[r14+24]
    xor esi,esi
    xor edx,edx                  /* SEEK_SET */
    mov eax,8                    /* lseek */
    syscall
.Lscrole_ack:
    mov [r14+64],rax
    mov rax,0x3130304146524348    /* HCRFA001 */
    mov [r14],rax
    xor eax,eax
    jmp .Lscrole_return
.Lscrole_invalid:
    mov eax,0xffffffff
.Lscrole_return:
    add rsp,240
    pop r14
    pop r13
    pop r12
    ret
.size runtime_controller_role_file_effect_text, .-runtime_controller_role_file_effect_text
.section .text
.Lscrole_name:
    .asciz "hia-controller-release"
.section .note.GNU-stack,"",@progbits
