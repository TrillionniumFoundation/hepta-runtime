/* Fixed Linux effects emitted by acquisition, finally, apply and recover. */
.section .text
.Lim_effect:
    IM_ENTER
    mov r13,[r12+56]
    mov r14,[r12+8]
    mov rbp,[r12+104]
    mov r15,[rbp+24]
    mov esi,8
    mov rdx,rbp
    mov rcx,[r12+72]
    mov r8,r14
    xor r9d,r9d
    call .Lim_observe
    test rax,rax
    jnz .Lim_effect_bad
    mov edi,136
    mov esi,4096
    mov edx,67108864
    call .Lim_grow
    test eax,eax
    jnz .Lim_effect_end
    mov rdi,[r12+136]
    xor eax,eax
    mov ecx,26
    rep stosq
    mov qword ptr [r12+216],0
    cmp r14,1
    je .Lim_effect_acquire
    cmp r14,2
    je .Lim_effect_finally
    cmp r14,6
    je .Lim_effect_branch
    cmp r14,7
    jne .Lim_effect_bad
.Lim_effect_branch:
    cmp qword ptr [rbp+56],0
    jne .Lim_effect_bad
    cmp r15,1
    je .Lim_effect_pread
    cmp r14,7
    jne .Lim_effect_bad
    mov rax,[rbp+40]
    or rax,[rbp+48]
    jnz .Lim_effect_bad
    cmp r15,2
    je .Lim_effect_branch_stat
    cmp r15,3
    jne .Lim_effect_bad
    cmp qword ptr [rbp+32],0
    jne .Lim_effect_bad
    mov eax,107
    syscall
    mov rbx,rax
    xor r14d,r14d
    jmp .Lim_effect_branch_stat_header
.Lim_effect_branch_stat:
    mov rdi,r13
    mov rsi,[rbp+32]
    call .Lim_fd_find
    test rax,rax
    jz .Lim_effect_bad
    mov rdi,[rbp+32]
    mov rsi,[r12+136]
    add rsi,64
    mov eax,5
    syscall
    mov rbx,rax
    xor r14d,r14d
    test rbx,rbx
    jnz .Lim_effect_branch_stat_header
    mov r14d,144
.Lim_effect_branch_stat_header:
    mov rdi,[r12+136]
    movabs rax,0x31305246414e4948
    mov [rdi],rax
    mov [rdi+8],rbx
    mov [rdi+16],r15
    mov [rdi+56],r14
    add r14,64
    mov [r12+216],r14
    mov [r12+224],r14
    jmp .Lim_effect_done
.Lim_effect_pread:
    mov rdi,r13
    mov rsi,[rbp+32]
    call .Lim_fd_find
    test rax,rax
    jz .Lim_effect_bad
    mov rsi,[rbp+40]
    cmp rsi,6291456
    ja .Lim_effect_bad
    add rsi,64
    mov edi,136
    mov edx,67108864
    call .Lim_grow
    test eax,eax
    jnz .Lim_effect_end
    mov rdi,[rbp+32]
    mov rsi,[r12+136]
    add rsi,64
    mov rdx,[rbp+40]
    mov r10,[rbp+48]
    mov eax,17
    syscall
    mov rbx,rax
    xor r14d,r14d
    test rax,rax
    js .Lim_effect_pread_header
    cmp rax,[rbp+40]
    ja .Lim_effect_bad
    mov r14,rax
.Lim_effect_pread_header:
    mov rdi,[r12+136]
    movabs rax,0x31303052504e4948
    mov [rdi],rax
    mov [rdi+8],rbx
    mov rax,[rbp+40]
    mov [rdi+16],rax
    mov rax,[rbp+48]
    mov [rdi+24],rax
    mov [rdi+56],r14
    add r14,64
    mov [r12+216],r14
    mov [r12+224],r14
    jmp .Lim_effect_done
.Lim_effect_finally:
    cmp r15,1
    je .Lim_effect_finally_common
    cmp r15,2
    jne .Lim_effect_bad
.Lim_effect_finally_common:
    mov rax,[rbp+48]
    or rax,[rbp+56]
    jnz .Lim_effect_bad
    mov rax,[rbp+32]
    dec rax
    cmp rax,2
    ja .Lim_effect_bad
    mov rdi,r13
    mov rsi,[rbp+40]
    call .Lim_fd_find
    test rax,rax
    jz .Lim_effect_bad
    cmp r15,2
    je .Lim_effect_finally_orphan
    mov rdi,[rbp+40]
    mov eax,3
    syscall
    mov rbx,rax
    mov rdi,r13
    mov rsi,[rbp+40]
    call .Lim_fd_retire
    test eax,eax
    jnz .Lim_effect_bad
    mov [r12+224],rbx
    jmp .Lim_effect_done
.Lim_effect_finally_orphan:
    mov rdi,r13
    mov rsi,[rbp+40]
    call .Lim_fd_orphan
    test eax,eax
    jnz .Lim_effect_end
    mov qword ptr [r12+224],0
    jmp .Lim_effect_done
.Lim_effect_acquire:
    cmp r15,1
    je .Lim_effect_open
    mov rax,[rbp+48]
    or rax,[rbp+56]
    jnz .Lim_effect_bad
    cmp r15,3
    je .Lim_effect_uid
    mov rdi,r13
    mov rsi,[rbp+32]
    call .Lim_fd_find
    test rax,rax
    jz .Lim_effect_bad
    cmp r15,5
    je .Lim_effect_flock
    cmp qword ptr [rbp+40],0
    jne .Lim_effect_bad
    cmp r15,2
    je .Lim_effect_stat
    cmp r15,4
    je .Lim_effect_close
    cmp r15,6
    jne .Lim_effect_bad
    mov rdi,r13
    mov rsi,[rbp+32]
    call .Lim_fd_orphan
    test eax,eax
    jnz .Lim_effect_end
    mov qword ptr [r12+224],0
    jmp .Lim_effect_done
.Lim_effect_uid:
    mov rax,[rbp+32]
    or rax,[rbp+40]
    jnz .Lim_effect_bad
    mov eax,107
    syscall
    mov [r12+224],rax
    jmp .Lim_effect_done
.Lim_effect_stat:
    mov rdi,[rbp+32]
    mov rsi,[r12+136]
    mov eax,5
    syscall
    mov [r12+224],rax
    test rax,rax
    jnz .Lim_effect_done
    mov qword ptr [r12+216],144
    jmp .Lim_effect_done
.Lim_effect_close:
    mov rdi,[rbp+32]
    mov eax,3
    syscall
    mov rbx,rax
    mov rdi,r13
    mov rsi,[rbp+32]
    call .Lim_fd_retire
    test eax,eax
    jnz .Lim_effect_bad
    mov [r12+224],rbx
    jmp .Lim_effect_done
.Lim_effect_flock:
    cmp qword ptr [rbp+40],6
    jne .Lim_effect_bad
    mov rdi,[rbp+32]
    mov esi,6
    mov eax,73
    syscall
    mov [r12+224],rax
    jmp .Lim_effect_done
.Lim_effect_open:
    cmp qword ptr [rbp+48],384
    jne .Lim_effect_bad
    mov rax,[rbp+40]
    cmp rax,657408
    je .Lim_effect_open_flags
    cmp rax,657410
    je .Lim_effect_open_flags
    cmp rax,657474
    jne .Lim_effect_bad
.Lim_effect_open_flags:
    mov rdi,r13
    mov rsi,[rbp+32]
    call .Lim_fd_find
    test rax,rax
    jz .Lim_effect_bad
    mov rcx,[rbp+56]
    test rcx,rcx
    jz .Lim_effect_bad
    lea rdi,[rbp+64]
    cmp byte ptr [rdi+rcx-1],0
    jne .Lim_effect_bad
    dec rcx
    jz .Lim_effect_open_call
    xor eax,eax
    repne scasb
    je .Lim_effect_bad
.Lim_effect_open_call:
    mov rdi,[rbp+32]
    lea rsi,[rbp+64]
    mov rdx,[rbp+40]
    mov r10d,384
    mov eax,257
    syscall
    mov rbx,rax
    mov [r12+224],rax
    test rax,rax
    js .Lim_effect_done
    mov rdi,r13
    mov rsi,rbx
    mov rdx,r12
    call .Lim_fd_add
    test eax,eax
    jz .Lim_effect_done
    mov rdi,rbx
    mov eax,3
    syscall
    jmp .Lim_effect_bad
.Lim_effect_done:
    mov esi,9
    mov rdx,[r12+136]
    mov rcx,[r12+216]
    mov r8,[r12+8]
    mov r9,[r12+224]
    call .Lim_observe
    test rax,rax
    jnz .Lim_effect_bad
    xor eax,eax
    jmp .Lim_effect_end
.Lim_effect_bad:
    mov eax,IM_FAULT
.Lim_effect_end:
    IM_LEAVE

/* Fixed child graph. IDs below 23 are native HIA images; capabilities have
 * IDs 256..261. No handler name, executable or function pointer comes from
 * external input. Child results are copied before their leases are released.
 */
.Lim_dispatch:
    IM_ENTER
    mov rbp,[r12+104]
    mov r14,[r12+56]
    cmp qword ptr [rbp+48],0
    jne .Lim_dispatch_bad
    mov rax,[rbp+24]
    cmp rax,16
    ja .Lim_dispatch_bad
    mov rcx,[r12+8]
    cmp rcx,9
    jae .Lim_dispatch_bad
    imul rcx,rcx,17
    add rcx,rax
    lea rax,[rip+.Lim_routes]
    movsxd r13,dword ptr [rax+rcx*4]
    test r13,r13
    js .Lim_dispatch_bad
    mov esi,5
    lea rdx,[rbp+64]
    mov rcx,[rbp+56]
    mov r8,[r12+8]
    mov r9,r13
    call .Lim_observe
    test rax,rax
    jnz .Lim_dispatch_bad
    call .Lim_route_validate
    test eax,eax
    jnz .Lim_dispatch_end
    cmp r13,256
    jae .Lim_dispatch_cap
    mov rdi,r14
    mov esi,r13d
    lea rdx,[rbp+64]
    mov rcx,[rbp+56]
    call .Lim_run_node
    test eax,eax
    jnz .Lim_dispatch_end
    mov rax,r13
    shl rax,8
    lea rbx,[r14+rax+IM_NODES]
    mov rsi,[rbx+104]
    mov rdx,[rbx+72]
    call .Lim_copy_reply
    test eax,eax
    jnz .Lim_dispatch_end
    mov r15,r12
    mov r12,rbx
    call .Lim_drop_node
    mov r12,r15
    test eax,eax
    jnz .Lim_dispatch_end
    jmp .Lim_dispatch_observe
.Lim_dispatch_cap:
    cmp r13,256
    je .Lim_dispatch_parent
    cmp r13,257
    je .Lim_dispatch_hash
    cmp r13,258
    je .Lim_dispatch_capture
    cmp r13,259
    je .Lim_dispatch_rights
    cmp r13,260
    je .Lim_dispatch_journal
    cmp r13,261
    jne .Lim_dispatch_bad
    call .Lim_cap_writer
    jmp .Lim_dispatch_cap_done
.Lim_dispatch_parent:
    call .Lim_cap_parent
    jmp .Lim_dispatch_cap_done
.Lim_dispatch_hash:
    call .Lim_cap_hash
    jmp .Lim_dispatch_cap_done
.Lim_dispatch_capture:
    call .Lim_cap_capture
    jmp .Lim_dispatch_cap_done
.Lim_dispatch_rights:
    call .Lim_cap_rights
    jmp .Lim_dispatch_cap_done
.Lim_dispatch_journal:
    call .Lim_cap_journal
.Lim_dispatch_cap_done:
    test eax,eax
    jnz .Lim_dispatch_end
.Lim_dispatch_observe:
    mov esi,6
    mov rdx,[r12+136]
    mov rcx,[r12+216]
    mov r8,[r12+8]
    mov r9,r13
    call .Lim_observe
    test rax,rax
    jnz .Lim_dispatch_bad
    xor eax,eax
    jmp .Lim_dispatch_end
.Lim_dispatch_bad:
    mov eax,IM_FAULT
.Lim_dispatch_end:
    IM_LEAVE

/* Static edge argument admission; FD membership is checked before borrowing. */
.Lim_route_validate:
    cmp r13,256
    je .Lim_route_no_fd
    cmp r13,257
    je .Lim_route_one_fd
    cmp r13,258
    je .Lim_route_one_fd
    cmp r13,259
    je .Lim_route_rights
    cmp r13,260
    je .Lim_route_one_fd
    cmp r13,261
    je .Lim_route_one_fd
    cmp r13,3
    je .Lim_route_transaction
    cmp r13,4
    je .Lim_route_status
    cmp r13,5
    je .Lim_route_branch
    cmp r13,6
    je .Lim_route_branch
    cmp r13,7
    je .Lim_route_branch
.Lim_route_no_fd:
    mov rax,[rbp+32]
    or rax,[rbp+40]
    jnz .Lim_route_bad
    xor eax,eax
    ret
.Lim_route_one_fd:
    cmp qword ptr [rbp+40],0
    jne .Lim_route_bad
    jmp .Lim_route_fd_a
.Lim_route_transaction:
    cmp qword ptr [rbp+56],96
    jb .Lim_route_bad
    mov rax,[rbp+32]
    cmp rax,[rbp+64+32]
    jne .Lim_route_bad
    mov rax,[rbp+40]
    cmp rax,[rbp+64+24]
    jne .Lim_route_bad
    jmp .Lim_route_two_fd
.Lim_route_branch:
    cmp qword ptr [rbp+56],96
    jb .Lim_route_bad
    mov rax,[rbp+32]
    cmp rax,[rbp+64+32]
    jne .Lim_route_bad
    mov rax,[rbp+40]
    cmp rax,[rbp+64+40]
    jne .Lim_route_bad
    jmp .Lim_route_two_fd
.Lim_route_status:
    cmp qword ptr [rbp+56],96
    jb .Lim_route_bad
    mov rax,[rbp+32]
    cmp rax,[rbp+64+32]
    jne .Lim_route_bad
    jmp .Lim_route_one_fd
.Lim_route_rights:
    cmp qword ptr [rbp+56],96
    jb .Lim_route_bad
    mov rax,[rbp+64+24]
    cmp rax,2
    je .Lim_route_no_fd
    cmp rax,5
    je .Lim_route_one_fd
    cmp rax,3
    je .Lim_route_rights_same
    cmp rax,7
    jne .Lim_route_bad
.Lim_route_rights_same:
    mov rax,[rbp+32]
    cmp rax,[rbp+40]
    jne .Lim_route_bad
    jmp .Lim_route_fd_a
.Lim_route_two_fd:
    mov rdi,r14
    mov rsi,[rbp+40]
    sub rsp,8
    call .Lim_fd_find
    add rsp,8
    test rax,rax
    jz .Lim_route_bad
.Lim_route_fd_a:
    mov rdi,r14
    mov rsi,[rbp+32]
    sub rsp,8
    call .Lim_fd_find
    add rsp,8
    test rax,rax
    jz .Lim_route_bad
    xor eax,eax
    ret
.Lim_route_bad:
    mov eax,IM_FAULT
    ret
