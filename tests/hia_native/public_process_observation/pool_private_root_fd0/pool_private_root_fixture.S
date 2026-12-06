/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * TEST ONLY: actual Profile plus PrivateRoot in the same retained engine.
 * The original Profile selectors and its sole-thread query lease are retained.
 */
.intel_syntax noprefix
.section .text
pool_private_root_fixture_call:
    lea rdi,[r12+704]
    xor eax,eax
    mov ecx,144
    rep stosb
    cmp qword ptr [r12+88],32
    jne fs_fixture_failure
    mov rbx,[r12+24]
    mov rax,0x31305154524f5048 /* HPORTQ01 */
    cmp [rbx],rax
    jne fs_fixture_failure
    mov rax,[rbx+16]
    or rax,[rbx+24]
    jnz fs_fixture_failure
    mov rax,[r12+72]
    lea r13,[r12+rax*8+512]
    lea r14,[r12+rax*8+880]
    mov rax,[rbx+8]
    cmp rax,0
    je .Lprf_create
    cmp rax,1
    je .Lprf_verify
    cmp rax,2
    je .Lprf_drop
    cmp rax,3
    je .Lprf_remove
    cmp rax,4
    je .Lprf_free
    cmp rax,5
    je .Lprf_view
    cmp rax,6
    je .Lprf_fd0_transport
    jmp fs_fixture_failure
/* Test transport only. Slot 976 is zero until this exact selector. */
.Lprf_fd0_transport:
    cmp qword ptr [r12+984],0
    jne fs_fixture_failure
    cmp qword ptr [r14],0
    jne fs_fixture_failure
    mov eax,72
    xor edi,edi
    mov esi,1030 /* F_DUPFD_CLOEXEC */
    mov edx,64
    syscall
    cmp rax,-4095
    jae fs_fixture_failure
    cmp rax,64
    jb fs_fixture_failure
    mov [r12+976],rax
    mov qword ptr [r12+984],1
    mov eax,3
    xor edi,edi
    syscall
    test rax,rax
    jnz fs_fixture_failure
    jmp .Lprf_result
.Lprf_create:
    cmp qword ptr [r14],0
    jne fs_fixture_failure
    cmp qword ptr [r13],0
    je fs_fixture_failure
    lea rdi,[rip+pool_private_root_fixture_images]
    mov rsi,[r13]
    lea rdx,[r12+912]
    lea rcx,[r12+544]
    mov r8,r14
    lea r9,[r12+704]
    call runtime_pool_private_root_create_native
    jmp .Lprf_result
.Lprf_verify:
    mov rdi,[r14]
    lea rsi,[r12+704]
    call runtime_pool_private_root_verify_native
    jmp .Lprf_result
.Lprf_drop:
    mov rdi,[r14]
    lea rsi,[r12+704]
    call runtime_pool_private_root_drop_native
    jmp .Lprf_result
.Lprf_remove:
    mov rdi,[r14]
    lea rsi,[r12+704]
    call runtime_pool_private_root_remove_empty_native
    jmp .Lprf_result
.Lprf_free:
    mov rdi,[r14]
    call runtime_pool_private_root_free_native
    test rax,rax
    jnz .Lprf_result
    mov qword ptr [r14],0
    jmp .Lprf_result
.Lprf_view:
    mov rdi,[r14]
    lea rsi,[r12+816]
    lea rdx,[r12+824]
    call runtime_pool_private_root_view_native
    jmp .Lprf_borrowed_result
.Lprf_result:
    mov rdx,[r12+704]
    mov [r12+816],rdx
    mov rdx,[r12+712]
    mov [r12+824],rdx
.Lprf_borrowed_result:
    mov [r12+832],rax
    cmp qword ptr [r12+848],0
    jne fs_fixture_failure
    mov rax,[r12+856]
    cmp rax,[r12+864]
    jne fs_fixture_failure
    mov rdx,[r12+816]
    mov rcx,[r12+824]
    test rcx,rcx
    jz .Lprf_empty
    test rdx,rdx
    jz fs_fixture_failure
    add rdx,rcx
    jc fs_fixture_failure
.Lprf_empty:
    lea rdi,[r12+192]
    xor eax,eax
    mov ecx,104
    rep stosb
    mov rax,0x3230525846534648
    mov [r12+192],rax
    mov rax,[r12+72]
    mov [r12+200],rax
    mov rax,[r12+80]
    mov [r12+208],rax
    mov rax,[r12+832]
    mov [r12+216],rax
    mov rax,[r12+824]
    mov [r12+224],rax
    mov [r12+288],rax
    mov rax,[r12+856]
    mov [r12+232],rax
    mov rax,[r12+864]
    mov [r12+240],rax
    mov rax,[r12+720]
    mov [r12+248],rax
    mov rax,[r12+728]
    mov [r12+256],rax
    mov rax,[r12+736]
    mov [r12+264],rax
    mov rax,[r12+752]
    mov [r12+272],rax
    mov edi,1
    lea rsi,[r12+192]
    mov edx,104
    call view_write_all_flat
    test rax,rax
    jnz fs_fixture_failure
    cmp qword ptr [r12+824],0
    je .Lprf_written
    mov edi,1
    mov rsi,[r12+816]
    mov rdx,[r12+824]
    call view_write_all_flat
    test rax,rax
    jnz fs_fixture_failure
.Lprf_written:
    cmp qword ptr [r12+704],0
    je fs_fixture_next
    lea rdi,[r12+704]
    call runtime_pool_private_root_result_free_native
    test rax,rax
    jnz fs_fixture_failure
    jmp fs_fixture_next

pool_private_root_fixture_finish:
    xor r13d,r13d
.Lprf_finish_next:
    mov rdi,[r12+r13*8+880]
    test rdi,rdi
    jz .Lprf_finish_empty
    call runtime_pool_private_root_free_native
    test rax,rax
    jnz fs_fixture_failure
    mov qword ptr [r12+r13*8+880],0
.Lprf_finish_empty:
    inc r13d
    cmp r13d,2
    jb .Lprf_finish_next
    cmp qword ptr [r12+984],0
    je .Lprf_fd0_finish_done
    mov rdi,[r12+976]
    mov qword ptr [r12+976],0
    mov qword ptr [r12+984],0
    mov eax,3
    syscall
    test rax,rax
    jnz fs_fixture_failure
.Lprf_fd0_finish_done:
    jmp pool_private_root_fixture_original_finish

.balign 8
pool_private_root_fixture_images:
    .zero 48
.section .note.GNU-stack,"",@progbits
