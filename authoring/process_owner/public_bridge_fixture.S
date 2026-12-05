/* Qualification-only real installed owner carrier. Public slot110/component
 * sources below remain whole. No fake lock registry or alternate child owner. */
.section .text
process_fixture_call:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,40
    mov rbx,rdi
    mov r12,rsi
    mov [rsp],r15
    cmp r12,32
    jb .Lpfix_invalid
    mov rax,0x3130584946525048 /* HPRFIX01 */
    cmp [rbx],rax
    jne .Lpfix_invalid
    cmp qword ptr [rbx+8],0
    je .Lpfix_create
    mov r15,[rip+process_fixture_engine]
    test r15,r15
    jz .Lpfix_invalid
    mov rax,[rbx+8]
    cmp rax,6
    je .Lpfix_unbind_probe
    cmp rax,1
    je .Lpfix_start
    cmp rax,2
    jb .Lpfix_invalid
    cmp rax,5
    ja .Lpfix_invalid
    cmp r12,32
    jne .Lpfix_invalid
    cmp qword ptr [rbx+16],0
    jne .Lpfix_invalid
    cmp qword ptr [rbx+24],0
    jne .Lpfix_invalid
    mov rdi,[rip+process_fixture_request]
    mov rsi,[rip+process_fixture_request_len]
    test rdi,rdi
    jz .Lpfix_invalid
    mov edx,2
    cmp rax,3
    jne .Lpfix_not_drop
    mov edx,3
.Lpfix_not_drop:
    cmp rax,4
    jne .Lpfix_not_bad_pointer
    inc rdi
.Lpfix_not_bad_pointer:
    cmp rax,5
    jne .Lpfix_resume
    inc rsi
.Lpfix_resume:
    call runtime_process_public_resume
    jmp .Lpfix_copy
.Lpfix_unbind_probe:
    cmp r12,32
    jne .Lpfix_invalid
    cmp qword ptr [rbx+16],0
    jne .Lpfix_invalid
    cmp qword ptr [rbx+24],0
    jne .Lpfix_invalid
    mov rdi,[rip+process_fixture_cell]
    mov rsi,r15
    call runtime_process_hub_unbind
    test rax,rax
    jnz .Lpfix_plain
    /* Counterexample only: an accepted unbind authorizes close/destroy.
     * A late engine reset must never retain a pointer into that freed cell. */
.Lpfix_unbind_close:
    mov rdi,[rip+process_fixture_cell]
    call runtime_process_hub_close
    cmp rax,1
    jne .Lpfix_unbind_destroy
    call process_fixture_pause
    jmp .Lpfix_unbind_close
.Lpfix_unbind_destroy:
    test rax,rax
    jnz .Lpfix_plain
    mov rdi,[rip+process_fixture_cell]
    call runtime_process_hub_destroy
    test rax,rax
    jnz .Lpfix_plain
    mov qword ptr [rip+process_fixture_cell],0
    call runtime_process_public_destroy
    mov rax,-71
.Lpfix_plain:
    mov rdx,[rsp]
    mov rdx,[rdx+8]
    add rdx,18*64
    mov [rdx+48],rax
    mov qword ptr [rdx+56],0
    jmp .Lpfix_done
.Lpfix_start:
    cmp qword ptr [rbx+24],0
    jne .Lpfix_invalid
    mov r13,[rbx+16]
    lea rax,[r13+32]
    cmp rax,r12
    jne .Lpfix_invalid
    cmp r13,80
    jb .Lpfix_invalid
    mov rax,[r15+8]
    mov rax,[rax+110*64+8]
    test rax,rax
    jz .Lpfix_start_idle
    cmp qword ptr [rax+8],1
    je .Lpfix_invalid
.Lpfix_start_idle:
    mov rdi,[rip+process_fixture_request]
    test rdi,rdi
    jz .Lpfix_start_allocate
    mov rsi,[rip+process_fixture_request_len]
    add rsi,4096
    mov eax,11
    syscall
    test rax,rax
    jnz .Lpfix_invalid
    mov qword ptr [rip+process_fixture_request],0
.Lpfix_start_allocate:
    lea rdi,[r13+4095]
    and rdi,-4096
    call view_allocate
    cmp rax,-4095
    jae .Lpfix_invalid
    mov [rip+process_fixture_request],rax
    mov [rip+process_fixture_request_len],r13
    mov rdi,rax
    lea rsi,[rbx+32]
    mov rcx,r13
    rep movsb
    mov rdi,rax
    mov rsi,r13
    call runtime_process_public_owned
.Lpfix_copy:
    mov rdx,[r15+8]
    add rdx,110*64
    mov rcx,[rsp]
    mov rcx,[rcx+8]
    add rcx,18*64
    mov r8,[rdx+8]
    mov [rcx+8],r8
    mov r8,[rdx+16]
    mov [rcx+16],r8
    mov r8,[rdx+32]
    mov [rcx+32],r8
    mov r8,[rdx+40]
    mov [rcx+40],r8
    mov [rcx+48],rax
    mov r8,[rdx+56]
    /* Invalid resume is observational only, never publishes stale output. */
    mov r9d,0xffffffff
    cmp rax,r9
    jne .Lpfix_extent
    xor r8d,r8d
.Lpfix_extent:
    mov [rcx+56],r8
    jmp .Lpfix_done
.Lpfix_create:
    cmp qword ptr [rip+process_fixture_cell],0
    jne .Lpfix_invalid
    cmp r12,64
    jb .Lpfix_invalid
    cmp qword ptr [rbx+56],0
    jne .Lpfix_invalid
    cmp qword ptr [rbx+24],64
    jne .Lpfix_invalid
    cmp qword ptr [rbx+32],PHX_IMAGE_BYTES
    jne .Lpfix_invalid
    mov rax,[rbx+16]
    add rax,[rbx+24]
    jc .Lpfix_invalid
    add rax,[rbx+32]
    jc .Lpfix_invalid
    add rax,[rbx+48]
    jc .Lpfix_invalid
    add rax,64
    jc .Lpfix_invalid
    cmp rax,r12
    jne .Lpfix_invalid
    mov r13,[rbx+40]
    mov rax,[rbx+48]
    xor edx,edx
    mov ecx,9
    div rcx
    cmp r13,rax
    ja .Lpfix_invalid
    lea rdi,[r13*8+8+4095]
    and rdi,-4096
    mov [rsp+16],rdi
    call view_allocate
    cmp rax,-4095
    jae .Lpfix_invalid
    mov rbp,rax
    mov [rsp+8],rax
    lea rsi,[rbx+64]
    add rsi,[rbx+16]
    add rsi,[rbx+24]
    add rsi,[rbx+32]
    lea r14,[rbx+r12]
    xor ecx,ecx
.Lpfix_env:
    cmp rcx,r13
    je .Lpfix_env_end
    mov rax,r14
    sub rax,rsi
    cmp rax,9
    jb .Lpfix_env_bad
    mov rdx,[rsi]
    sub rax,9
    cmp rdx,rax
    ja .Lpfix_env_bad
    add rsi,8
    cmp byte ptr [rsi+rdx],0
    jne .Lpfix_env_bad
    mov [rbp+rcx*8],rsi
    lea rsi,[rsi+rdx+1]
    inc rcx
    jmp .Lpfix_env
.Lpfix_env_end:
    cmp rsi,r14
    jne .Lpfix_env_bad
    mov qword ptr [rbp+rcx*8],0
    lea rdi,[rbx+64]
    mov rsi,[rbx+16]
    lea rdx,[rdi+rsi]
    mov ecx,64
    mov r8,rbp
    lea r9,[rdx+64]
    call runtime_process_public_hub_create
    mov [rsp+24],rax
    mov rdi,rbp
    mov rsi,[rsp+16]
    add rsi,4096
    mov eax,11
    syscall
    test rax,rax
    jnz .Lpfix_invalid
    mov rax,[rsp+24]
    cmp rax,-4095
    jae .Lpfix_invalid
    mov [rip+process_fixture_cell],rax
    mov edi,16384
    call view_allocate
    cmp rax,-4095
    jae .Lpfix_invalid
    mov [rip+process_fixture_engine],rax
    mov r15,rax
    mov rax,[rsp]
    mov rax,[rax+24]
    mov [r15+24],rax
    mov rax,0x3230474e45475248
    mov [r15+40],rax
    mov edi,8192
    call view_allocate
    cmp rax,-4095
    jae .Lpfix_invalid
    mov [r15+8],rax
    mov rdi,[rip+process_fixture_cell]
    mov rsi,r15
    call runtime_process_hub_bind
    test rax,rax
    jnz .Lpfix_invalid
    xor eax,eax
    jmp .Lpfix_copy
.Lpfix_env_bad:
    mov rdi,rbp
    mov rsi,[rsp+16]
    add rsi,4096
    mov eax,11
    syscall
.Lpfix_invalid:
    mov eax,0xffffffff
    mov rdx,[rsp]
    mov rdx,[rdx+8]
    add rdx,18*64
    mov [rdx+48],rax
    mov qword ptr [rdx+56],0
.Lpfix_done:
    add rsp,40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

process_fixture_pause:
    sub rsp,24
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],1000000
    mov rdi,rsp
    xor esi,esi
    mov eax,35
    syscall
    add rsp,24
    ret
process_fixture_close:
    push rbx
    push r12
    push r15
    mov r12,r15
    mov rbx,[rip+process_fixture_cell]
    test rbx,rbx
    jz .Lpfix_closed
    mov r15,[rip+process_fixture_engine]
    test r15,r15
    jz .Lpfix_close_hub
.Lpfix_cancel:
    cmp qword ptr [r15+512+110*64],0
    je .Lpfix_reset
    mov rdi,[rip+process_fixture_request]
    mov rsi,[rip+process_fixture_request_len]
    mov edx,3
    call runtime_process_public_resume
    cmp eax,0xffffffdf
    jne .Lpfix_reset
    call process_fixture_pause
    jmp .Lpfix_cancel
.Lpfix_reset:
    call runtime_process_public_destroy
    test rax,rax
    jnz .Lpfix_close_bad
    mov rdi,rbx
    mov rsi,r15
    call runtime_process_hub_unbind
    test rax,rax
    jnz .Lpfix_close_bad
    mov rdi,[r15+8]
    mov rax,[rdi+110*64+8]
    test rax,rax
    jz .Lpfix_free_desc
    mov rdi,rax
    mov esi,8192
    mov eax,11
    syscall
    test rax,rax
    jnz .Lpfix_close_bad
.Lpfix_free_desc:
    mov rdi,[r15+8]
    mov esi,12288
    mov eax,11
    syscall
    test rax,rax
    jnz .Lpfix_close_bad
    mov rdi,r15
    mov esi,20480
    mov eax,11
    syscall
    test rax,rax
    jnz .Lpfix_close_bad
    mov qword ptr [rip+process_fixture_engine],0
.Lpfix_close_hub:
    mov rdi,rbx
    call runtime_process_public_hub_close
    cmp rax,1
    jne .Lpfix_destroy
    call process_fixture_pause
    jmp .Lpfix_close_hub
.Lpfix_destroy:
    test rax,rax
    jnz .Lpfix_close_bad
    mov rdi,rbx
    call runtime_process_public_hub_destroy
    test rax,rax
    jnz .Lpfix_close_bad
    mov qword ptr [rip+process_fixture_cell],0
    mov rdi,[rip+process_fixture_request]
    test rdi,rdi
    jz .Lpfix_clear_alias
    mov rsi,[rip+process_fixture_request_len]
    add rsi,4096
    mov eax,11
    syscall
    test rax,rax
    jnz .Lpfix_close_bad
.Lpfix_clear_alias:
    mov rdi,[r12+8]
    add rdi,18*64
    mov ecx,64
    xor eax,eax
    rep stosb
.Lpfix_closed:
    xor eax,eax
    jmp .Lpfix_close_done
.Lpfix_close_bad:
    mov rax,-22
.Lpfix_close_done:
    pop r15
    pop r12
    pop rbx
    ret
.section .bss
.balign 8
process_fixture_engine: .zero 8
process_fixture_cell: .zero 8
process_fixture_request: .zero 8
process_fixture_request_len: .zero 8
.section .note.GNU-stack,"",@progbits
