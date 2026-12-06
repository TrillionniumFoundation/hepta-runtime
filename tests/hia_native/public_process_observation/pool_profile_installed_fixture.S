/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * TEST ONLY: two retained Profile handles in the complete original fixture.
 * These selectors never enter the public stdio graph. The fixture executes
 * every original and new query synchronously on its sole owner thread.
 */
.intel_syntax noprefix
.section .text

/* One serial lease shared by both existing engines and these new calls. The
 * original fixture is serial; this does not qualify a multithread dispatcher. */
pool_capability_fixture_enter:
    xor eax,eax
    mov edx,1
    lock cmpxchg qword ptr [rdi],rdx
    jne .Lpcf_lease_bad
    inc qword ptr [rdi+8]
    xor eax,eax
    ret
pool_capability_fixture_leave:
    mov eax,1
    xor edx,edx
    lock cmpxchg qword ptr [rdi],rdx
    jne .Lpcf_lease_bad
    inc qword ptr [rdi+16]
    xor eax,eax
    ret
.Lpcf_lease_bad:
    mov eax,0xffffffff
    ret

/* r12 is the original fixture control; r15 is its selected actual engine. */
pool_capability_fixture_call:
    lea rdi,[r12+704]
    xor eax,eax
    mov ecx,144
    rep stosb
    cmp qword ptr [r12+80],1001
    je .Lpcf_query
    mov rbx,[r12+24]
    cmp qword ptr [r12+88],64
    jb fs_fixture_failure
    mov rax,0x31305154504f5048 /* HPOPTQ01 */
    cmp [rbx],rax
    jne fs_fixture_failure
    cmp qword ptr [rbx+56],0
    jne fs_fixture_failure
    mov rax,[r12+88]
    sub rax,64
    cmp rax,[rbx+48]
    jne fs_fixture_failure
    mov rax,[r12+72]
    lea r13,[r12+rax*8+512]
    mov rax,[rbx+8]
    cmp rax,0
    je .Lpcf_create
    cmp rax,1
    je .Lpcf_verify
    cmp rax,2
    je .Lpcf_free
    cmp rax,3
    je .Lpcf_view
    jmp fs_fixture_failure
.Lpcf_create:
    cmp qword ptr [r13],0
    jne fs_fixture_failure
    mov rax,[rbx+16]
    or rax,[rbx+24]
    or rax,[rbx+32]
    or rax,[rbx+40]
    jnz fs_fixture_failure
    mov [r12+576],r15
    lea rax,[r12+848]
    mov [r12+584],rax
    lea rax,[rip+pool_capability_fixture_enter]
    mov [r12+592],rax
    lea rax,[rip+pool_capability_fixture_leave]
    mov [r12+600],rax
    lea rdi,[rip+pool_capability_fixture_images]
    lea rsi,[r12+576]
    mov rdx,[r12+496]
    lea rcx,[r12+544]
    lea r8,[rbx+64]
    mov r9,[rbx+48]
    sub rsp,16
    mov [rsp],r13
    lea rax,[r12+704]
    mov [rsp+8],rax
    call runtime_pool_profile_create_native
    add rsp,16
    jmp .Lpcf_result
.Lpcf_verify:
    cmp qword ptr [rbx+48],0
    jne fs_fixture_failure
    mov rdi,[r13]
    mov rsi,[rbx+16]
    mov rdx,[rbx+24]
    mov rcx,[rbx+32]
    mov rax,[rbx+40]
    mov [r12+840],rax
    lea r8,[r12+840]
    lea r9,[r12+704]
    call runtime_pool_profile_verify_native
    jmp .Lpcf_result
.Lpcf_free:
    mov rax,[rbx+16]
    or rax,[rbx+24]
    or rax,[rbx+32]
    or rax,[rbx+40]
    or rax,[rbx+48]
    jnz fs_fixture_failure
    mov rdi,[r13]
    call runtime_pool_profile_free_native
    test rax,rax
    jnz .Lpcf_result
    mov qword ptr [r13],0
    jmp .Lpcf_result
.Lpcf_view:
    mov rax,[rbx+16]
    or rax,[rbx+24]
    or rax,[rbx+32]
    or rax,[rbx+40]
    or rax,[rbx+48]
    jnz fs_fixture_failure
    mov rdi,[r13]
    lea rsi,[r12+816]
    lea rdx,[r12+824]
    call runtime_pool_profile_view_native
    jmp .Lpcf_borrowed_result
.Lpcf_query:
    mov rdi,r15
    mov rsi,[r12+24]
    mov rdx,[r12+88]
    lea rcx,[r12+816]
    lea r8,[r12+824]
    call runtime_pool_profile_installed_config_query
    jmp .Lpcf_borrowed_result
.Lpcf_result:
    mov rdx,[r12+704]
    mov [r12+816],rdx
    mov rdx,[r12+712]
    mov [r12+824],rdx
.Lpcf_borrowed_result:
    mov [r12+832],rax
    cmp qword ptr [r12+848],0
    jne fs_fixture_failure
    mov rax,[r12+856]
    cmp rax,[r12+864]
    jne fs_fixture_failure
    mov rdx,[r12+816]
    mov rcx,[r12+824]
    test rcx,rcx
    jz .Lpcf_empty
    test rdx,rdx
    jz fs_fixture_failure
    add rdx,rcx
    jc fs_fixture_failure
.Lpcf_empty:
    lea rdi,[r12+192]
    xor eax,eax
    mov ecx,104
    rep stosb
    mov rax,0x3230525846534648 /* HFSFXR02 */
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
    mov rax,[r12+720] /* actual Profile action count */
    mov [r12+248],rax
    mov rax,[r12+728] /* actual file reads */
    mov [r12+256],rax
    mov rax,[r12+736] /* actual bytes read */
    mov [r12+264],rax
    mov rax,[r12+752] /* actual original check_current calls */
    mov [r12+272],rax
    mov edi,1
    lea rsi,[r12+192]
    mov edx,104
    call view_write_all_flat
    test rax,rax
    jnz fs_fixture_failure
    cmp qword ptr [r12+824],0
    je .Lpcf_written
    mov edi,1
    mov rsi,[r12+816]
    mov rdx,[r12+824]
    call view_write_all_flat
    test rax,rax
    jnz fs_fixture_failure
.Lpcf_written:
    cmp qword ptr [r12+704],0
    je fs_fixture_next
    lea rdi,[r12+704]
    call runtime_pool_profile_result_free_native
    test rax,rax
    jnz fs_fixture_failure
    jmp fs_fixture_next

pool_capability_fixture_finish:
    xor r13d,r13d
.Lpcf_finish_next:
    mov rdi,[r12+r13*8+512]
    test rdi,rdi
    jz .Lpcf_finish_empty
    call runtime_pool_profile_free_native
    test rax,rax
    jnz fs_fixture_failure
    mov qword ptr [r12+r13*8+512],0
.Lpcf_finish_empty:
    inc r13d
    cmp r13d,2
    jb .Lpcf_finish_next
    cmp qword ptr [r12+848],0
    jne fs_fixture_failure
    mov rax,[r12+856]
    cmp rax,[r12+864]
    jne fs_fixture_failure
    jmp pool_capability_fixture_original_finish

.balign 8
pool_capability_fixture_images:
    .zero 80
.section .note.GNU-stack,"",@progbits
