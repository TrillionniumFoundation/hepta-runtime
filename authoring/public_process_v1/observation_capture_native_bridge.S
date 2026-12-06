# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Mechanical Linux x86-64 bridge for one HIA sealed-role effect. The descriptor
# remains borrowed. This bridge does not select a role, verify a pin, interpret
# a syscall result, or decide when a captured mapping becomes a cache entry.
# New private text(work, cap, borrowed_fd, sha, errno, metadata, shared_anchor)
.intel_syntax noprefix
.section .text
.global runtime_observation_capture_effect_text
.hidden runtime_observation_capture_effect_text
.type runtime_observation_capture_effect_text,@function
runtime_observation_capture_effect_text:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,408
    mov r12,rdi
    mov rbx,rsi
    mov r13,rdx
    mov r15,rcx
    mov rbp,r8
    mov [rsp+168],r9
    mov rax,[rsp+464]
    mov [rsp+176],rax
    cmp qword ptr [rsp+168],0
    je .Lcapture_text_invalid
    mov rdi,rax
    call hia_runtime_statx_native_validate
    test eax,eax
    jne .Lcapture_text_invalid
    cmp rbx,8192
    jb .Lcapture_text_invalid
    lea r14,[r12+256]
    mov rax,0x3130305843534a50   /* PJSCX001 */
    cmp [r14],rax
    jne .Lcapture_text_invalid
    cmp qword ptr [r14+8],0
    je .Lcapture_text_invalid
    mov rax,[r14+64]
    or rax,[r14+72]
    or rax,[r14+80]
    jnz .Lcapture_text_invalid
    mov rax,[r14+24]
    cmp rax,rbx
    ja .Lcapture_text_invalid
    mov rcx,rbx
    sub rcx,rax
    cmp [r14+32],rcx
    ja .Lcapture_text_invalid
    mov rax,[r14+16]
    cmp rax,1
    je .Lcapture_text_seals
    cmp rax,2
    je .Lcapture_text_size
    cmp rax,3
    je .Lcapture_text_read
    cmp rax,4
    je .Lcapture_text_hash
    cmp rax,5
    je .Lcapture_text_freeze
    cmp rax,6
    je .Lcapture_text_errno
    jmp .Lcapture_text_invalid

.Lcapture_text_seals:
    mov rdi,r13
    mov esi,1034               /* F_GET_SEALS */
    xor edx,edx
    mov eax,72                 /* fcntl */
    syscall
    jmp .Lcapture_text_ack

.Lcapture_text_size:
    mov rdi,[rsp+168]
    mov rsi,[rsp+176]
    xor edx,edx                /* mode 0; descriptor remains borrowed */
    mov ecx,r13d
    xor r8d,r8d
    xor r9d,r9d
    lea rax,[rsp+184]
    sub rsp,16
    mov [rsp],rax
    mov qword ptr [rsp+8],224
    call runtime_statx_metadata_native
    add rsp,16
    mov eax,eax                /* uint32 effect API; owned HIA checked u64 */
    cmp rax,224
    je .Lcapture_text_metadata_frame
    mov edx,0xfffffffc
    cmp rax,rdx
    jne .Lcapture_text_invalid
    mov rax,-12                /* the original raw errno acknowledgement */
    jmp .Lcapture_text_ack
.Lcapture_text_metadata_frame:
    mov rax,0x3130524d53524a50  /* PJRSMR01 */
    cmp [rsp+184],rax
    jne .Lcapture_text_invalid
    cmp qword ptr [rsp+384],0
    jne .Lcapture_text_invalid
    cmp qword ptr [rsp+392],0
    jne .Lcapture_text_invalid
    cmp qword ptr [rsp+400],0
    jne .Lcapture_text_invalid
    cmp qword ptr [rsp+192],0
    jne .Lcapture_text_metadata_error
    cmp qword ptr [rsp+200],0
    jne .Lcapture_text_invalid
    cmp qword ptr [rsp+208],1
    ja .Lcapture_text_invalid
    je .Lcapture_text_metadata_size
    cmp qword ptr [rsp+360],0
    jne .Lcapture_text_invalid
    cmp qword ptr [rsp+368],0
    jne .Lcapture_text_invalid
    cmp qword ptr [rsp+376],0
    jne .Lcapture_text_invalid
.Lcapture_text_metadata_size:
    mov rcx,[rsp+264]          /* complete frame + stat64.st_size */
    mov [r14+72],rcx
    xor eax,eax
    jmp .Lcapture_text_ack
.Lcapture_text_metadata_error:
    cmp qword ptr [rsp+192],1
    jne .Lcapture_text_invalid
    mov rax,[rsp+200]
    test rax,rax
    jz .Lcapture_text_invalid
    cmp rax,4095
    ja .Lcapture_text_invalid
    lea rsi,[rsp+208]
    mov ecx,25
.Lcapture_text_metadata_error_zero:
    cmp qword ptr [rsi],0
    jne .Lcapture_text_invalid
    add rsi,8
    dec ecx
    jnz .Lcapture_text_metadata_error_zero
    neg rax
    jmp .Lcapture_text_ack

.Lcapture_text_read:
    mov rax,[r14+24]
    sub rax,8192
    jc .Lcapture_text_invalid
    mov r10,[r14+40]
    cmp rax,r10
    jne .Lcapture_text_invalid
    add rax,8192
    lea rsi,[r12+rax]
    mov rdi,r13
    mov rdx,[r14+32]
    mov eax,17                 /* pread64 */
    syscall
    jmp .Lcapture_text_ack

.Lcapture_text_hash:
    test r15,r15
    jz .Lcapture_text_invalid
    cmp qword ptr [r14+24],8192
    jne .Lcapture_text_invalid
    lea rdi,[r12+8192]
    mov rsi,[r14+32]
    lea rdx,[r12+128]
    mov ecx,32
    lea r8,[r12+1024]
    mov r9d,1088
    call r15
    jmp .Lcapture_text_ack

.Lcapture_text_freeze:
    cmp qword ptr [r14+24],8192
    jne .Lcapture_text_invalid
    lea rdi,[r12+8192]
    test rdi,4095
    jnz .Lcapture_text_invalid
    mov rsi,[r14+32]
    mov edx,1                 /* PROT_READ */
    mov eax,10                /* mprotect */
    syscall
    jmp .Lcapture_text_ack

.Lcapture_text_errno:
    test rbp,rbp
    jz .Lcapture_text_invalid
    cmp qword ptr [r14+24],4096
    jne .Lcapture_text_invalid
    cmp qword ptr [r14+32],4096
    jne .Lcapture_text_invalid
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

.Lcapture_text_ack:
    mov [r14+64],rax
    mov rax,0x3130304143534a50   /* PJSCA001 */
    mov [r14],rax
    xor eax,eax
    jmp .Lcapture_text_return
.Lcapture_text_invalid:
    mov eax,0xffffffff
.Lcapture_text_return:
    add rsp,408
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.size runtime_observation_capture_effect_text, .-runtime_observation_capture_effect_text
.section .note.GNU-stack,"",@progbits
