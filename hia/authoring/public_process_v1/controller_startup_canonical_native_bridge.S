/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Call the existing complete HIA raw canonical owner from startup. Assemble
 * this file in the same translation unit as the exact jobs-audit common pump
 * and canonical dispatcher; their allocation and thirteen effects are reused.
 * This adapter only frames bytes, validates complete results and owns maps. */
.intel_syntax noprefix
.section .text
.global jobs_audit_grow
.hidden jobs_audit_grow
.global runtime_controller_startup_canonical_text
.hidden runtime_controller_startup_canonical_text
.type runtime_controller_startup_canonical_text,@function
/* image, AT_SECURE, path bytes, path length, output, capacity, used.
 * Success is zero, filesystem errors are actual positive errno, and private
 * native contract/resource failures retain their distinct HIA error code.
 * Like the original realpath(path, provided_buffer), the returned C string
 * must fit the platform PATH_MAX=4096. The caller already supplies that span. */
runtime_controller_startup_canonical_text:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,216
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbx,r8
    mov rbp,r9
    mov rax,[rsp+272]
    mov [rsp+192],rax
    test rax,rax
    jz .Lscanon_invalid_return
    mov qword ptr [rax],0
    test r12,r12
    jz .Lscanon_invalid_return
    test r14,r14
    jz .Lscanon_invalid_return
    test rbx,rbx
    jz .Lscanon_invalid_return
    cmp r13,1
    ja .Lscanon_invalid_return
    cmp rbp,4096
    jb .Lscanon_invalid_return
    mov rsi,r15
    add rsi,64
    jc .Lscanon_invalid_return
    mov [rsp+160],rsi
    mov rdi,rsp
    xor eax,eax
    mov ecx,20
    cld
    rep stosq
    mov eax,0xfffffffc
    mov [rsp+200],rax
    mov [rsp+64],r13
    mov qword ptr [rsp+72],-1
    mov qword ptr [rsp+80],-1
    mov [rsp+128],r12
    mov rdi,rsp
    mov rsi,[rsp+160]
    call jobs_audit_grow
    test rax,rax
    jnz .Lscanon_cleanup
    mov rdi,[rsp]
    xor eax,eax
    mov ecx,8
    cld
    rep stosq
    mov rdi,[rsp]
    mov rax,0x3130514c4e435248 /* HRCNLQ01 */
    mov [rdi],rax
    mov qword ptr [rdi+8],1
    mov [rdi+16],r15
    add rdi,64
    mov rsi,r14
    mov rcx,r15
    rep movsb
    mov rax,[rsp+160]
    mov [rsp+48],rax
    mov rdi,rsp
    call jobs_audit_canonical_run
    mov edx,eax
    cmp rax,rdx
    jne .Lscanon_invalid
    cmp eax,0xfffffffc
    je .Lscanon_cleanup
    cmp eax,0xffff0000
    jae .Lscanon_invalid
    cmp rax,32
    jb .Lscanon_invalid
    cmp rax,[rsp+40]
    ja .Lscanon_invalid
    cmp qword ptr [rsp+72],-1
    jne .Lscanon_invalid
    cmp qword ptr [rsp+80],-1
    jne .Lscanon_invalid
    mov rsi,[rsp+32]
    mov rdx,0x3130524c4e435248 /* HRCNLR01 */
    cmp [rsi],rdx
    jne .Lscanon_invalid
    sub rax,32
    cmp [rsi+16],rax
    jne .Lscanon_invalid
    cmp qword ptr [rsi+8],0
    je .Lscanon_success
    cmp qword ptr [rsi+8],1
    jne .Lscanon_invalid
    mov rax,[rsi+24]
    test rax,rax
    jz .Lscanon_invalid
    cmp rax,4095
    ja .Lscanon_invalid
    mov [rsp+200],rax
    jmp .Lscanon_cleanup
.Lscanon_success:
    cmp qword ptr [rsi+24],0
    jne .Lscanon_invalid
    test rax,rax
    jz .Lscanon_invalid
    cmp rax,4096
    jae .Lscanon_long
    mov rdx,rax
    add rsi,32
    xor ecx,ecx
.Lscanon_no_nul:
    cmp rcx,rdx
    jae .Lscanon_copy
    cmp byte ptr [rsi+rcx],0
    je .Lscanon_invalid
    inc rcx
    jmp .Lscanon_no_nul
.Lscanon_copy:
    mov rdi,rbx
    mov rcx,rdx
    cld
    rep movsb
    mov byte ptr [rdi],0
    mov rax,[rsp+192]
    mov [rax],rdx
    mov qword ptr [rsp+200],0
    jmp .Lscanon_cleanup
.Lscanon_long:
    mov qword ptr [rsp+200],36 /* Original provided-buffer ENAMETOOLONG. */
    jmp .Lscanon_cleanup
.Lscanon_invalid:
    mov eax,0xffffffff
    mov [rsp+200],rax
.Lscanon_cleanup:
    lea r12,[rsp+72]
    mov r13d,2
.Lscanon_cleanup_fd:
    mov rdi,[r12]
    cmp rdi,-1
    je .Lscanon_cleanup_fd_next
    mov qword ptr [r12],-1
    mov eax,3
    syscall
.Lscanon_cleanup_fd_next:
    add r12,8
    dec r13d
    jnz .Lscanon_cleanup_fd
    mov r12,rsp
    mov r13d,3
.Lscanon_cleanup_map:
    mov rdi,[r12]
    test rdi,rdi
    jz .Lscanon_cleanup_map_next
    mov rsi,[r12+8]
    add rsi,4096
    mov eax,11
    syscall
.Lscanon_cleanup_map_next:
    add r12,16
    dec r13d
    jnz .Lscanon_cleanup_map
    mov rax,[rsp+200]
    jmp .Lscanon_return
.Lscanon_invalid_return:
    mov eax,0xffffffff
.Lscanon_return:
    add rsp,216
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.size runtime_controller_startup_canonical_text,.-runtime_controller_startup_canonical_text
.section .note.GNU-stack,"",@progbits
