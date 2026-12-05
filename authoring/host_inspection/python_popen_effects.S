/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Explicit Popen mechanics. HIA selects all fallbacks, close order, signal
 * restoration and orphan lifetime. Earlier scopes cannot call effect 45. */
.section .text
.equ PN_SCOPE,13400
.equ PN_CHILD,13408
.equ PN_STACK,13424
.equ PN_ORPHANS,13440
.equ PN_READY,13448
.equ PN_VCHILD,13456
.equ PN_TID,13464
.equ PN_SCRATCH,13472
.equ PN_MAGIC,0x313043564e505048
.equ PN_STACK_BYTES,8392704

pn_scope:
    mov rax,PN_MAGIC
    cmp [r15 + PN_SCOPE],rax
    jne ja_invoke_bad
    ret

.global host_python_popen_capture_create
host_python_popen_capture_create:
    sub rsp,8
    call host_python_capture_create
    add rsp,8
    test rax,rax
    js pn_capture_create_done
    mov rdx,PN_MAGIC
    mov [rax + PN_SCOPE],rdx
pn_capture_create_done:
    ret
.global host_python_popen_create
host_python_popen_create:
    JA_SAVE
    sub rsp,256
    test rdi,rdi
    jz pn_create_invalid
    cmp rsi,272
    jne pn_create_invalid
    cmp qword ptr [rdi + 264],0
    jne pn_create_invalid
    mov rbx,[rdi + 256]
    test rbx,rbx
    jz pn_create_invalid
    mov rax,PN_MAGIC
    cmp [rdi],rax
    jne pn_create_invalid
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,32
    cld
    rep movsq
    mov rax,0x313043564d435048
    mov [rsp],rax
    mov rdi,rsp
    mov esi,256
    call host_python_helper_create
    test rax,rax
    js pn_create_done
    mov rdx,PN_MAGIC
    mov [rax + PN_SCOPE],rdx
    mov rcx,[rax + BA_COMMAND]
    mov [rcx + PN_SCOPE],rdx
    mov [rcx + JA_NAMESPACE],rbx
    jmp pn_create_done
pn_create_invalid:
    mov rax,-22
pn_create_done:
    add rsp,256
    JA_RETURN
.global host_python_popen_invoke
host_python_popen_invoke:
    jmp host_service_timed_retained_base_invoke
.global host_python_popen_output
host_python_popen_output:
    jmp host_service_timed_retained_base_output
.global host_python_popen_release
host_python_popen_release:
    jmp host_service_timed_retained_base_release
.global host_python_popen_destroy
host_python_popen_destroy:
    jmp host_service_timed_retained_base_destroy

/* Selector ABI: selector at24, then four complete scalar/span operands.
 * 0 prepare private vfork arenas; 1 raw pipe2/pipe; 2 owned fcntl FD flags;
 * 3 owned lseek; 4 rt_sigprocmask; 5 raw rt_sigaction; 6 vfork; 7 fork clone;
 * 8 retained owned close; 9 retire owned descriptor; 10 adopt current child;
 * 11 next orphan token; 12 raw orphan wait; 13 retire orphan;
 * 14 retire current child; 15 resolve an owned descriptor.
 */
pn_effect:
    call pn_scope
    mov rax,[r14 + 24]
    cmp rax,19
    ja ja_invoke_bad
    lea rdx,[rip + pn_effect_table]
    movsxd rax,dword ptr [rdx + rax * 4]
    add rax,rdx
    jmp rax
.balign 4
pn_effect_table:
    .long pn_prepare - pn_effect_table, pn_pipe - pn_effect_table
    .long pn_fcntl - pn_effect_table, pn_lseek - pn_effect_table
    .long pn_mask - pn_effect_table, pn_sigaction - pn_effect_table
    .long pn_vfork - pn_effect_table, pn_fork - pn_effect_table
    .long pn_close - pn_effect_table, pn_retire_fd - pn_effect_table
    .long pn_adopt - pn_effect_table, pn_next - pn_effect_table
    .long pn_wait - pn_effect_table, pn_retire_orphan - pn_effect_table
    .long pn_retire_child - pn_effect_table, pn_resolve - pn_effect_table
    .long pn_ioctl - pn_effect_table, pn_wait_current - pn_effect_table
    .long pn_dup_stdio - pn_effect_table, pn_promote_cycle - pn_effect_table

pn_parent:
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    ret
pn_pipe:
    call pn_parent
    JA_ZEROS 56,1
    cmp qword ptr [r14 + 40],16
    jne ja_invoke_bad
    mov rax,[r14 + 48]
    cmp rax,524288
    je pn_pipe_shape
    test rax,rax
    jnz ja_invoke_bad
pn_pipe_shape:
    mov rdi,[r14 + 32]
    mov esi,16
    call ja_span
    mov [r15 + CA_TEMP],rax
    cmp qword ptr [r15 + JA_LIVE],JA_HANDLES-2
    ja ja_invoke_registry_full
    lea rdx,[r15 + JA_REGISTRY]
    mov ecx,JA_HANDLES
    xor eax,eax
pn_pipe_free_count:
    cmp qword ptr [rdx],0
    jne pn_pipe_free_next
    inc eax
pn_pipe_free_next:
    add rdx,16
    dec ecx
    jnz pn_pipe_free_count
    cmp eax,2
    jb ja_invoke_registry_full
    mov rax,[r15 + JA_NEXT_HANDLE]
    add rax,2
    jc ja_invoke_registry_full
    mov qword ptr [r15 + CA_PIPE],-1
    lea rdi,[r15 + CA_PIPE]
    mov rsi,[r14 + 48]
    mov eax,293
pn_pipe_kernel:
    syscall
    test rax,rax
    jnz ja_kernel_return
    mov eax,[r15 + CA_PIPE]
    call ca_register
    mov [r15 + CA_TEMP2],rax
    mov eax,[r15 + CA_PIPE + 4]
    call ca_register
    mov rdx,[r15 + CA_TEMP]
    mov rcx,[r15 + CA_TEMP2]
    mov [rdx],rcx
    mov [rdx + 8],rax
    mov qword ptr [r15 + CA_PIPE],-1
    xor eax,eax
    jmp ja_acknowledge_success

pn_fcntl:
    JA_ZEROS 56,1
    mov rax,[r14 + 40]
    cmp rax,1
    je pn_fcntl_get
    cmp rax,2
    jne ja_invoke_bad
    mov eax,4294967295
    cmp [r14 + 48],rax
    ja ja_invoke_bad
    jmp pn_fcntl_fd
pn_fcntl_get:
    cmp qword ptr [r14 + 48],0
    jne ja_invoke_bad
pn_fcntl_fd:
    mov rdi,[r14 + 32]
    call ja_handle
    mov rdi,rax
    mov rsi,[r14 + 40]
    mov rdx,[r14 + 48]
    mov eax,72
    syscall
    jmp ja_kernel_return
pn_lseek:
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    call ja_handle
    mov rdi,rax
    xor esi,esi
    mov edx,1
    mov eax,8
    syscall
    jmp ja_kernel_return

pn_mask:
    cmp qword ptr [r14 + 56],0
    jne ja_invoke_bad
    cmp qword ptr [r14 + 32],2
    ja ja_invoke_bad
    mov rdi,[r14 + 40]
    mov esi,8
    call ja_span
    mov r12,rax
    mov rdi,[r14 + 48]
    mov esi,8
    call ja_span
    mov rdi,[r14 + 32]
    mov rsi,r12
    mov rdx,rax
    mov r10d,8
    mov eax,14
    syscall
    jmp ja_kernel_return
pn_sigaction:
    mov rdi,[r14 + 32]
    dec rdi
    cmp rdi,63
    ja ja_invoke_bad
    cmp qword ptr [r14 + 56],1
    ja ja_invoke_bad
    mov rdi,[r14 + 40]
    mov esi,32
    call ja_span
    mov r12,rax
    mov rdi,[r14 + 48]
    mov esi,32
    call ja_span
    mov rdx,rax
    mov rsi,r12
    cmp qword ptr [r14 + 56],1
    je pn_sigaction_kernel
    xor esi,esi
pn_sigaction_kernel:
    mov rdi,[r14 + 32]
    mov r10d,8
    mov eax,13
    syscall
    jmp ja_kernel_return

/* A closed token remains a capability only for the original raw close
 * cleanup. All ordinary effects reject its high-bit tombstone. */
pn_handle:
    test rdi,rdi
    jz ja_invoke_bad
    lea rdx,[r15 + JA_REGISTRY]
    mov ecx,JA_HANDLES
pn_handle_loop:
    cmp [rdx],rdi
    je pn_handle_found
    add rdx,16
    dec ecx
    jnz pn_handle_loop
    jmp ja_invoke_bad
pn_handle_found:
    mov rax,[rdx + 8]
    btr rax,63
    cmp rax,2147483647
    ja ja_invoke_bad
    ret
pn_close:
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    call pn_handle
    bts qword ptr [rdx + 8],63
    jc pn_close_kernel
    cmp qword ptr [r15 + JA_LIVE],0
    je ja_invoke_bad
    dec qword ptr [r15 + JA_LIVE]
pn_close_kernel:
    mov rdi,rax
    mov eax,3
    syscall
    jmp ja_kernel_return
pn_retire_fd:
    JA_ZEROS 48,2
    cmp qword ptr [r14 + 40],1
    ja ja_invoke_bad
    mov rdi,[r14 + 32]
    call pn_handle
    bt qword ptr [rdx + 8],63
    jc pn_retire_fd_clear
    cmp qword ptr [r14 + 40],1
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_LIVE],0
    je ja_invoke_bad
    dec qword ptr [r15 + JA_LIVE]
pn_retire_fd_clear:
    mov qword ptr [rdx],0
    mov qword ptr [rdx + 8],-1
    xor eax,eax
    jmp ja_acknowledge_success
pn_resolve:
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    call pn_handle
    jmp ja_acknowledge_success

/* The parent prepares every writable arena before blocking signals. The
 * vfork child never touches the parent's native stack or writable buffers.
 * The arenas are retained across requests; no post-exec cleanup can replace
 * the successful fork result with a mechanical memory error. */
pn_prepare:
    call pn_parent
    JA_ZEROS 48,2
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + BA_MAGIC],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_CANONICAL_PENDING],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_NAMESPACE_ACTIVE],1
    ja ja_invoke_bad
    mov qword ptr [r15 + PN_READY],0
    lea rdi,[r15 + PN_CHILD]
    mov esi,JA_BYTES
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    lea rdi,[r15 + PN_STACK]
    mov esi,PN_STACK_BYTES
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    mov rdi,[r15 + PN_STACK]
    mov esi,4096
    xor edx,edx
    mov eax,10
    syscall
    test rax,rax
    jnz ja_invoke_resource
    xor ebp,ebp
pn_prepare_pair:
    lea rax,[rip + ja_owned_pairs]
    mov rbx,[rax + rbp * 8]
    mov r12,[r15 + PN_CHILD]
    mov rsi,[r15 + rbx + 8]
    test rsi,rsi
    jz pn_prepare_pair_next
    cmp rbx,JA_INPUT
    jne pn_prepare_pair_grow
    mov rdi,[r12 + rbx]
    test rdi,rdi
    jz pn_prepare_pair_grow
    mov rsi,[r12 + rbx + 8]
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz ja_invoke_resource
    mov rsi,[r15 + rbx + 8]
pn_prepare_pair_grow:
    lea rdi,[r12 + rbx]
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
pn_prepare_pair_next:
    inc ebp
    cmp ebp,15
    jb pn_prepare_pair
    mov r12,[r15 + PN_CHILD]
    mov rsi,[r14 + 32]
    cmp rsi,67108863
    ja ja_invoke_bad
    inc rsi
    shl rsi,3
    lea rdi,[r12 + CA_ARGV]
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    mov rsi,[r14 + 40]
    cmp rsi,67108863
    ja ja_invoke_bad
    inc rsi
    shl rsi,3
    lea rdi,[r12 + CA_ENV]
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    mov qword ptr [r15 + PN_READY],1
    xor eax,eax
    jmp ja_acknowledge_success

pn_refresh:
    JA_SAVE
    sub rsp,240
    mov r12,[r15 + PN_CHILD]
    xor ebp,ebp
pn_refresh_save:
    lea rax,[rip + ja_owned_pairs]
    mov rbx,[rax + rbp * 8]
    mov rax,rbp
    shl rax,4
    mov rcx,[r12 + rbx]
    mov [rsp + rax],rcx
    mov rcx,[r12 + rbx + 8]
    mov [rsp + rax + 8],rcx
    cmp rcx,[r15 + rbx + 8]
    jb ja_invoke_bad
    inc ebp
    cmp ebp,15
    jb pn_refresh_save
    mov rdi,r12
    mov rsi,r15
    mov ecx,JA_BYTES/8
    cld
    rep movsq
    xor ebp,ebp
pn_refresh_restore:
    lea rax,[rip + ja_owned_pairs]
    mov rbx,[rax + rbp * 8]
    mov rax,rbp
    shl rax,4
    mov rdi,[rsp + rax]
    mov [r12 + rbx],rdi
    mov rcx,[rsp + rax + 8]
    mov [r12 + rbx + 8],rcx
    mov rcx,[r15 + rbx + 8]
    test rcx,rcx
    jz pn_refresh_next
    mov rsi,[r15 + rbx]
    cld
    rep movsb
pn_refresh_next:
    inc ebp
    cmp ebp,15
    jb pn_refresh_restore
    mov qword ptr [r12 + PN_CHILD],0
    mov qword ptr [r12 + PN_CHILD + 8],0
    mov qword ptr [r12 + PN_STACK],0
    mov qword ptr [r12 + PN_STACK + 8],0
    mov qword ptr [r12 + PN_ORPHANS],0
    mov qword ptr [r12 + PN_READY],0
    mov qword ptr [r12 + PN_VCHILD],1
    mov rdi,[r12 + JA_INPUT]
    mov rsi,[r12 + JA_INPUT_CAP]
    mov edx,1
    mov eax,10
    syscall
    test rax,rax
    jnz ja_invoke_resource
    add rsp,240
    JA_RETURN

pn_fork_args:
    call pn_parent
    JA_ZEROS 40,3
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_NEXT_CHILD],-1
    je ja_invoke_registry_full
    mov rdi,[r14 + 32]
    call ja_handle
    mov [r15 + CA_CHILD_ERROR],rax
    ret
pn_vfork:
    call pn_fork_args
    cmp qword ptr [r15 + PN_READY],1
    jne ja_invoke_bad
    call pn_refresh
    mov r12,[r15 + PN_CHILD]
    mov r13,[r15 + PN_STACK]
    add r13,[r15 + PN_STACK + 8]
    sub r13,192
    mov [r12 + JA_FRAME_STACK],r13
    mov eax,58
    syscall
    test rax,rax
    jnz pn_fork_parent
    /* Only register operations precede the private stack switch. */
    mov rsp,r13
    mov r15,r12
    mov rbx,[r15 + JA_WORK]
    lea r14,[rbx + 256]
    jmp pn_fork_child
pn_fork:
    call pn_fork_args
    mov edi,0x1200011 /* glibc Linux fork: CHILD_SETTID | CHILD_CLEARTID | SIGCHLD */
    xor esi,esi
    xor edx,edx
    lea r10,[r15 + PN_TID]
    xor r8d,r8d
    mov eax,56
    syscall
    test rax,rax
    jz pn_fork_child
pn_fork_parent:
    test rax,rax
    js ja_kernel_return
    cmp rax,2147483647
    ja ja_invoke_bad
    mov [r15 + CA_CHILD_PID],rax
    mov rax,[r15 + CA_NEXT_CHILD]
    inc rax
    mov [r15 + CA_NEXT_CHILD],rax
    mov [r15 + CA_CHILD_TOKEN],rax
    jmp ja_acknowledge_success
pn_fork_child:
    mov eax,186
    syscall
    mov [r15 + JA_TID],rax
    jmp ca_fork_child

/* Context-owned process handles are monotonic. Iteration selects token order,
 * matching the original creation-ordered _active list even after slot reuse.
 * Neither adoption nor retirement sends a signal or performs a wait. */
pn_orphan_find:
    mov rdx,[r15 + PN_ORPHANS]
pn_orphan_find_page:
    test rdx,rdx
    jz ja_invoke_bad
    lea rcx,[rdx + 16]
    lea rax,[rdx + 4096]
pn_orphan_find_row:
    cmp [rcx],rdi
    je pn_orphan_found
    add rcx,16
    cmp rcx,rax
    jb pn_orphan_find_row
    mov rdx,[rdx]
    jmp pn_orphan_find_page
pn_orphan_found:
    mov rax,[rcx + 8]
    btr rax,32 /* HIA-owned exception-cycle class, outside the kernel pid. */
    test rax,rax
    jle ja_invoke_bad
    cmp rax,2147483647
    ja ja_invoke_bad
    ret
pn_adopt:
    call pn_parent
    JA_ZEROS 48,2
    cmp qword ptr [r14 + 40],1
    ja ja_invoke_bad
    mov rdi,[r14 + 32]
    call ca_child_handle
    mov r12,rax
    mov r13,[r15 + CA_CHILD_TOKEN]
    mov rdx,[r15 + PN_ORPHANS]
pn_adopt_page:
    test rdx,rdx
    jz pn_adopt_new
    lea rcx,[rdx + 16]
    lea rax,[rdx + 4096]
pn_adopt_row:
    cmp qword ptr [rcx],0
    je pn_adopt_store
    add rcx,16
    cmp rcx,rax
    jb pn_adopt_row
    mov rdx,[rdx]
    jmp pn_adopt_page
pn_adopt_new:
    mov edi,4096
    call host_service_timed_retained_base_map
    test rax,rax
    js ja_invoke_resource
    mov rdx,[r15 + PN_ORPHANS]
    mov [rax],rdx
    mov [r15 + PN_ORPHANS],rax
    lea rcx,[rax + 16]
pn_adopt_store:
    mov [rcx],r13
    mov rax,[r14 + 40]
    shl rax,32
    or rax,r12
    mov [rcx + 8],rax
    mov qword ptr [r15 + CA_CHILD_PID],0
    mov qword ptr [r15 + CA_CHILD_TOKEN],0
    mov rax,r13
    jmp ja_acknowledge_success
pn_next:
    call pn_parent
    JA_ZEROS 48,2
    cmp qword ptr [r14 + 40],1
    ja ja_invoke_bad
    mov r12,[r14 + 32]
    xor ebp,ebp
    mov rdx,[r15 + PN_ORPHANS]
pn_next_page:
    test rdx,rdx
    jz pn_next_done
    lea rcx,[rdx + 16]
    lea r13,[rdx + 4096]
pn_next_row:
    mov rax,[rcx + 8]
    shr rax,32
    cmp rax,[r14 + 40]
    jne pn_next_skip
    mov rax,[rcx]
    cmp rax,r12
    jbe pn_next_skip
    test rbp,rbp
    jz pn_next_choose
    cmp rax,rbp
    jae pn_next_skip
pn_next_choose:
    mov rbp,rax
pn_next_skip:
    add rcx,16
    cmp rcx,r13
    jb pn_next_row
    mov rdx,[rdx]
    jmp pn_next_page
pn_next_done:
    mov rax,rbp
    jmp ja_acknowledge_success
pn_wait:
    call pn_parent
    JA_ZEROS 48,2
    mov rdi,[r14 + 32]
    test rdi,rdi
    jz ja_invoke_bad
    call pn_orphan_find
    mov r12,rax
    mov rdi,[r14 + 40]
    mov esi,8
    call ja_span
    mov qword ptr [rax],0
    mov rdi,r12
    mov rsi,rax
    mov edx,1
    xor r10d,r10d
    mov eax,61
    syscall
    test rax,rax
    jz ja_acknowledge_success
    js ja_kernel_return
    cmp rax,r12
    jne ja_invoke_bad
    mov eax,1
    jmp ja_acknowledge_success
pn_retire_orphan:
    call pn_parent
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    test rdi,rdi
    jz ja_invoke_bad
    call pn_orphan_find
    mov qword ptr [rcx],0
    mov qword ptr [rcx + 8],0
    xor eax,eax
    jmp ja_acknowledge_success
pn_retire_child:
    call pn_parent
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    call ca_child_handle
    mov qword ptr [r15 + CA_CHILD_PID],0
    mov qword ptr [r15 + CA_CHILD_TOKEN],0
    xor eax,eax
    jmp ja_acknowledge_success

/* Mechanical destruction retains live orphan capabilities. HIA is the only
 * caller that decides when to wait, forget or finish their lifetime. */
pn_cleanup:
    JA_SAVE
    mov rax,PN_MAGIC
    cmp [r15 + PN_SCOPE],rax
    jne pn_cleanup_empty
    xor ebp,ebp
    lea r12,[r15 + JA_REGISTRY]
    mov r13d,JA_HANDLES
pn_cleanup_closed:
    cmp qword ptr [r12],0
    je pn_cleanup_closed_next
    bt qword ptr [r12 + 8],63
    jnc pn_cleanup_closed_next
    mov qword ptr [r12],0
    mov qword ptr [r12 + 8],-1
pn_cleanup_closed_next:
    add r12,16
    dec r13d
    jnz pn_cleanup_closed
    mov r12,[r15 + PN_ORPHANS]
pn_cleanup_check_page:
    test r12,r12
    jz pn_cleanup_free_pages
    lea rdx,[r12 + 16]
    lea rcx,[r12 + 4096]
pn_cleanup_check_row:
    cmp qword ptr [rdx],0
    jne pn_cleanup_busy
    add rdx,16
    cmp rdx,rcx
    jb pn_cleanup_check_row
    mov r12,[r12]
    jmp pn_cleanup_check_page
pn_cleanup_busy:
    mov rbp,-16
    jmp pn_cleanup_child_memory
pn_cleanup_free_pages:
    mov r12,[r15 + PN_ORPHANS]
    test r12,r12
    jz pn_cleanup_child_memory
    mov r13,[r12]
    mov rdi,r12
    mov esi,8192
    mov eax,11
    syscall
    test rax,rax
    jnz pn_cleanup_pages_failed
    mov [r15 + PN_ORPHANS],r13
    jmp pn_cleanup_free_pages
pn_cleanup_pages_failed:
    mov rbp,rax
pn_cleanup_child_memory:
    mov r12,[r15 + PN_CHILD]
    test r12,r12
    jz pn_cleanup_stack
    xor r13d,r13d
pn_cleanup_child_pair:
    lea rax,[rip + ja_owned_pairs]
    mov rbx,[rax + r13 * 8]
    add rbx,r12
    mov rdi,[rbx]
    test rdi,rdi
    jz pn_cleanup_child_pair_next
    mov rsi,[rbx + 8]
    add rsi,4096
    mov eax,11
    syscall
    test rax,rax
    jnz pn_cleanup_child_pair_failed
    mov qword ptr [rbx],0
    mov qword ptr [rbx + 8],0
    jmp pn_cleanup_child_pair_next
pn_cleanup_child_pair_failed:
    test rbp,rbp
    cmovz rbp,rax
pn_cleanup_child_pair_next:
    inc r13d
    cmp r13d,15
    jb pn_cleanup_child_pair
    test rbp,rbp
    jnz pn_cleanup_stack
    mov rdi,r12
    mov rsi,[r15 + PN_CHILD + 8]
    add rsi,4096
    mov eax,11
    syscall
    test rax,rax
    jnz pn_cleanup_child_header_failed
    mov qword ptr [r15 + PN_CHILD],0
    mov qword ptr [r15 + PN_CHILD + 8],0
    jmp pn_cleanup_stack
pn_cleanup_child_header_failed:
    mov rbp,rax
pn_cleanup_stack:
    mov rdi,[r15 + PN_STACK]
    test rdi,rdi
    jz pn_cleanup_result
    mov rsi,[r15 + PN_STACK + 8]
    add rsi,4096
    mov eax,11
    syscall
    test rax,rax
    jnz pn_cleanup_stack_failed
    mov qword ptr [r15 + PN_STACK],0
    mov qword ptr [r15 + PN_STACK + 8],0
    jmp pn_cleanup_result
pn_cleanup_stack_failed:
    test rbp,rbp
    cmovz rbp,rax
pn_cleanup_result:
    mov qword ptr [r15 + PN_READY],0
    mov rax,rbp
    jmp pn_cleanup_done
pn_cleanup_empty:
    xor eax,eax
pn_cleanup_done:
    JA_RETURN

/* Exact raw Linux ioctl boundary for the two fixed CPython IO calls. */
pn_ioctl:
    mov rdi,[r14 + 32]
    call ja_handle
    mov r12,rax
    cmp qword ptr [r14 + 40],21585 /* FIOCLEX */
    je pn_ioctl_cloexec
    mov eax,2150388778 /* actual glibc 2.43 isatty: TCGETS2 */
    cmp qword ptr [r14 + 40],rax
    jne ja_invoke_bad
    cmp qword ptr [r14 + 56],44
    jne ja_invoke_bad
    mov rdi,[r14 + 48]
    mov esi,44
    call ja_span
    mov rdx,rax
    jmp pn_ioctl_kernel
pn_ioctl_cloexec:
    JA_ZEROS 48,2
    xor edx,edx
pn_ioctl_kernel:
    mov rdi,r12
    mov rsi,[r14 + 40]
    mov eax,16
    syscall
    jmp ja_kernel_return

/* Constructor waitpid must retain the capability even on ECHILD. Its
 * subsequent original __del__ may issue another WNOHANG observation. */
pn_wait_current:
    call pn_parent
    JA_ZEROS 56,1
    cmp qword ptr [r14 + 48],1
    ja ja_invoke_bad
    mov rdi,[r14 + 32]
    call ca_child_handle
    mov r12,rax
    mov rdi,[r14 + 40]
    mov esi,8
    call ja_span
    mov qword ptr [rax],0
    mov rdi,r12
    mov rsi,rax
    mov rdx,[r14 + 48]
    xor r10d,r10d
    mov eax,61
    syscall
    test rax,rax
    jz ja_acknowledge_success
    js ja_kernel_return
    cmp rax,r12
    jne ja_invoke_bad
    mov eax,1
    jmp ja_acknowledge_success

/* Owned child-only dup2. The HIA owner chooses low-descriptor and FD_CLOEXEC policy. */
pn_dup_stdio:
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    JA_ZEROS 48,2
    cmp qword ptr [r14 + 40],2
    ja ja_invoke_bad
    mov rdi,[r14 + 32]
    call ja_handle
    mov rdi,rax
    mov rsi,[r14 + 40]
    mov eax,33
    syscall
    jmp ja_kernel_return

/* Transfer one already-owned live cycle child into the original _active
 * class. HIA alone issues this after a collection-time WNOHANG result. */
pn_promote_cycle:
    call pn_parent
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    test rdi,rdi
    jz ja_invoke_bad
    call pn_orphan_find
    bt qword ptr [rcx + 8],32
    jnc ja_invoke_bad
    btr qword ptr [rcx + 8],32
    xor eax,eax
    jmp ja_acknowledge_success

/* Refuse destruction before any owned arena or child-context is altered.
 * This is ownership admission only; HIA still decides every collection,
 * poll, promotion and retirement. The caller already holds JA_LOCK == 3. */
pn_destroy_preflight:
    mov rax,PN_MAGIC
    cmp [r15 + PN_SCOPE],rax
    jne pn_destroy_preflight_clear
    mov rdi,r15
    call pn_owned_orphans_present
    test eax,eax
    jnz pn_destroy_preflight_busy
    cmp qword ptr [r15 + BA_MAGIC],0
    je pn_destroy_preflight_clear
    mov rdi,[r15 + BA_COMMAND]
    test rdi,rdi
    jz pn_destroy_preflight_clear
    mov rax,PN_MAGIC
    cmp [rdi + PN_SCOPE],rax
    jne pn_destroy_preflight_clear
    call pn_owned_orphans_present
    test eax,eax
    jnz pn_destroy_preflight_busy
pn_destroy_preflight_clear:
    xor eax,eax
    ret
pn_destroy_preflight_busy:
    mov rax,-16
    ret
pn_owned_orphans_present:
    mov rdx,[rdi + PN_ORPHANS]
pn_owned_orphans_page:
    test rdx,rdx
    jz pn_owned_orphans_empty
    lea rcx,[rdx + 16]
    lea rsi,[rdx + 4096]
pn_owned_orphans_row:
    cmp qword ptr [rcx],0
    jne pn_owned_orphans_found
    add rcx,16
    cmp rcx,rsi
    jb pn_owned_orphans_row
    mov rdx,[rdx]
    jmp pn_owned_orphans_page
pn_owned_orphans_empty:
    xor eax,eax
    ret
pn_owned_orphans_found:
    mov eax,1
    ret
pn_destroy_refused:
    mov qword ptr [r15 + JA_LOCK],0
    jmp ja_destroy_done
