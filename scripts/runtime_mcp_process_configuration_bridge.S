/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Public slot113 mechanical callable join. r15 is the unchanged HRGENG02
 * engine; [r15+24] is its original installed configuration control.
 * Six native buffer arguments are unchanged. Input is exactly40 bytes:
 * HCFHBQ01, selector magic HCFHPQ01/02, original opaque, owner/legacy tokens.
 * The strict getter resolves the original pair on every entry. No FD effects,
 * host-field interpretation, JSON construction, or retained pointer occurs.
 * Workspace partitions are a copied24+arena request (16-byte aligned) followed
 * by the unchanged HIA leaf workspace. HGRWS002 asks for exact total growth.
 * The builder fills the sole8-byte image address table before code sealing.
 */
.intel_syntax noprefix
.section .text
.global runtime_process_host_projection_entry
runtime_process_host_projection_entry:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,72
    mov [rsp],rdi
    mov [rsp+8],rdx
    mov [rsp+16],rcx
    mov [rsp+24],r8
    mov [rsp+32],r9
    cmp rsi,40
    jne rph_invalid
    mov rax,0x3130514243464348 /* HCFCBQ01 */
    cmp [rdi],rax
    jne rph_hosts_map_selector
    mov rax,0x3130515043464348 /* HCFCPQ01 */
    cmp [rdi+8],rax
    jne rph_invalid
    jmp rph_configuration_zero_selector
rph_hosts_map_selector:
    mov rax,0x313051424d464348 /* HCFMBQ01 */
    cmp [rdi],rax
    jne rph_original_host_selector
    mov rax,0x313051504d464348 /* HCFMPQ01 */
    cmp [rdi+8],rax
    jne rph_invalid
rph_configuration_zero_selector:
    cmp qword ptr [rdi+16],0
    jne rph_invalid
    jmp rph_selector_ready
rph_original_host_selector:
    mov rax,0x3130514248464348 /* HCFHBQ01 */
    cmp [rdi],rax
    jne rph_invalid
    mov rax,0x3130515048464348 /* HCFHPQ01 */
    cmp [rdi+8],rax
    je rph_selector_ready
    mov rax,0x3230515048464348 /* HCFHPQ02 */
    cmp [rdi+8],rax
    jne rph_invalid
rph_selector_ready:
    cmp rcx,32
    jb rph_capacity
    test r15,r15
    jz rph_invalid
    mov rax,0x3230474e45475248 /* HRGENG02 */
    cmp [r15+40],rax
    jne rph_invalid
    mov rax,[rip+runtime_process_host_projection_image]
    test rax,rax
    jz rph_invalid
    mov [rsp+64],rax
    mov rsi,[rdi+24]
    mov rdx,[rdi+32]
    mov rdi,[r15+24]
    call runtime_configuration_borrow_typed
    test rax,rax
    jnz rph_invalid
    mov [rsp+40],r8
    mov [rsp+48],r9
    mov rax,r9
    add rax,39
    jc rph_invalid
    and rax,-16
    mov [rsp+56],rax
    add rax,r9
    jc rph_invalid
    add rax,32768
    jc rph_invalid
    test rax,rax
    js rph_invalid
    cmp [rsp+32],rax
    jb rph_grow
    mov rbx,[rsp+24]
    mov r12,[rsp]
    mov rax,[r12+8]
    mov [rbx],rax
    mov rax,[r12+16]
    mov [rbx+8],rax
    mov rax,[rsp+48]
    mov [rbx+16],rax
    lea rdi,[rbx+24]
    mov rsi,[rsp+40]
    mov rcx,rax
    cld
    rep movsb
    mov rdi,rbx
    mov rsi,[rsp+48]
    add rsi,24
    mov rdx,[rsp+8]
    mov rcx,[rsp+16]
    mov r8,[rsp+56]
    mov r9,[rsp+32]
    sub r9,r8
    add r8,rbx
    call qword ptr [rsp+64]
    cmp eax,0xffffffd0
    jne rph_done
    mov rbx,[rsp+8]
    mov rdx,0x3230305357524748
    cmp [rbx],rdx
    jne rph_invalid
    cmp qword ptr [rbx+8],1
    jne rph_done
    mov rdx,[rbx+16]
    add rdx,[rsp+56]
    jc rph_invalid
    mov [rbx+16],rdx
    jmp rph_done
rph_grow:
    mov rbx,[rsp+8]
    mov rdx,0x3230305357524748 /* HGRWS002 */
    mov [rbx],rdx
    mov qword ptr [rbx+8],1
    mov [rbx+16],rax
    mov qword ptr [rbx+24],0
    mov eax,0xffffffd0
    jmp rph_done
rph_capacity:
    mov eax,0xfffffffe
    jmp rph_done
rph_invalid:
    mov eax,0xffffffff
rph_done:
    add rsp,72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.balign 8
.global runtime_process_host_projection_image
runtime_process_host_projection_image:
    .quad 0
