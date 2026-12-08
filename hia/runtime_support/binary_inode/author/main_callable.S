/* Inode main fixed native transport. All business decisions are HIA.
 * Private contexts are process-bound, non-reentrant, and lease their result.
 * File descriptors are explicit owned tokens; original semantic orphans are
 * transferred to the shared process pool and never closed by this context.
 */
.intel_syntax noprefix
.section .text
.macro IM_ENTER
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
.endm
.macro IM_LEAVE
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.endm
.equ IM_MAGIC,0x315854434d4e4948
.equ IM_INVALID,0xffffffff
.equ IM_BUSY,0xfffffffd
.equ IM_RESOURCE,0xfffffffc
.equ IM_FAULT,0xfffffffb
.equ IM_CONTEXT_SIZE,16384
.equ IM_NODES,4096
.equ IM_NODE_SIZE,256
.equ IM_NODE_COUNT,28
.equ IM_REGISTRY,512
.equ IM_TOKEN_COUNT,32

/* Root: magic0/pid8/observer16/opaque24/pool32/entropy40/lock48/state52,
 * generation56/journal64/capture72/rights80/parent88/hash96/writer104,
 * leasedptr112/leasedsize120/failure128. Registry entries are 32 bytes:
 * fd+1, generation, origin, uncertain-record pointer (zero means owned).
 * Tail page12288 stores immutable failed-close records. A record transferred
 * to the process pool retains that page for the pool's process lifetime.
 * Node layout is documented in ABI.md.
 */
.Lim_lock:
    test r12,r12
    jz .Lim_invalid_return
    test r12,4095
    jnz .Lim_invalid_return
    movabs rax,IM_MAGIC
    cmp [r12],rax
    jne .Lim_invalid_return
    mov eax,39
    syscall
    cmp [r12+8],rax
    jne .Lim_invalid_return
    xor eax,eax
    mov edx,1
    lock cmpxchg dword ptr [r12+48],edx
    jnz .Lim_busy_return
    xor eax,eax
    ret
.Lim_invalid_return:
    mov eax,IM_INVALID
    ret
.Lim_busy_return:
    mov eax,IM_BUSY
    ret

/* observer(opaque,event,span,length,owner,aux); r12 is node. */
.Lim_observe:
    mov rax,[r12+56]
    mov rdi,[rax+24]
    mov rax,[rax+16]
    test rax,rax
    jz .Lim_zero_return
    sub rsp,8
    call rax
    add rsp,8
    ret
.Lim_zero_return:
    xor eax,eax
    ret

/* Five-argument retained capability observer. The original context and
 * complete span are forwarded unchanged; the event number marks that ABI.
 */
.Lim_observer_five:
    mov r10,rdi
    mov r11,rsi
    mov rsi,rdx
    add rsi,4096
    mov rdx,rcx
    mov rcx,r8
    mov r8,r11
    xor r9d,r9d
    mov rdi,[r10+24]
    mov rax,[r10+16]
    test rax,rax
    jz .Lim_zero_return
    jmp rax
.Lim_observer_six:
    mov rax,[rdi+16]
    mov rdi,[rdi+24]
    add rsi,8192
    test rax,rax
    jz .Lim_zero_return
    jmp rax

/* Find owned token: rdi=root,rsi=fd -> rax=entry, or zero. */
.Lim_fd_find:
    cmp rsi,2147483647
    ja .Lim_zero_return
    lea rdx,[rsi+1]
    lea rax,[rdi+IM_REGISTRY]
    mov ecx,IM_TOKEN_COUNT
.Lim_fd_find_loop:
    cmp [rax],rdx
    jne .Lim_fd_find_next
    cmp qword ptr [rax+24],0
    je .Lim_fd_found
    xor eax,eax
    ret
.Lim_fd_find_next:
    add rax,32
    loop .Lim_fd_find_loop
    xor eax,eax
.Lim_fd_found:
    ret
/* Register actual newly opened fd; rdx=origin, returns0 or fault. */
.Lim_fd_add:
    IM_ENTER
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    cmp r13,2147483647
    ja .Lim_fd_add_bad
    call .Lim_fd_find
    test rax,rax
    jnz .Lim_fd_add_bad
    lea rbx,[r12+IM_REGISTRY]
    mov ecx,IM_TOKEN_COUNT
.Lim_fd_add_loop:
    cmp qword ptr [rbx],0
    je .Lim_fd_add_install
    add rbx,32
    loop .Lim_fd_add_loop
    jmp .Lim_fd_add_bad
.Lim_fd_add_install:
    mov rax,[r12+56]
    add rax,1
    jc .Lim_fd_add_bad
    mov [r12+56],rax
    mov [rbx+8],rax
    mov [rbx+16],r14
    lea rax,[r13+1]
    mov [rbx],rax
    xor eax,eax
    IM_LEAVE
.Lim_fd_add_bad:
    mov eax,IM_FAULT
    IM_LEAVE
/* Retire after an actual close, including an error. Never retry a close. */
.Lim_fd_retire:
    call .Lim_fd_find
    test rax,rax
    jz .Lim_invalid_return
    mov qword ptr [rax],0
    xor eax,eax
    ret
/* rdi=root,rsi=fd -> append existing token to process orphan pool. */
.Lim_fd_orphan:
    IM_ENTER
    mov r12,rdi
    mov r13,rsi
    call .Lim_fd_find
    test rax,rax
    jz .Lim_fd_orphan_bad
    mov rbx,rax
    mov rdi,[r12+32]
    mov rsi,r13
    mov rdx,[rbx+16]
    mov rcx,[rbx+8]
    call hia_process_orphans_append
    test rax,rax
    jnz .Lim_fd_orphan_bad
    mov qword ptr [rbx],0
    xor eax,eax
    IM_LEAVE
.Lim_fd_orphan_bad:
    mov eax,IM_FAULT
    IM_LEAVE

/* Free only registered mappings. A failed unmap stays owned for retry.
 * r12=node, returns zero when all six arenas were released. */
.Lim_drop_node:
    IM_ENTER
    xor r13d,r13d
    xor ebx,ebx
    lea rbp,[rip+.Lim_arena_offsets]
.Lim_drop_next:
    movzx r14d,byte ptr [rbp+rbx]
    mov rdi,[r12+r14]
    test rdi,rdi
    jz .Lim_drop_advance
    mov rsi,[r12+r14+8]
    add rsi,4096
    mov eax,11
    syscall
    test rax,rax
    jnz .Lim_drop_failed
    mov qword ptr [r12+r14],0
    mov qword ptr [r12+r14+8],0
    jmp .Lim_drop_advance
.Lim_drop_failed:
    mov r13d,IM_RESOURCE
.Lim_drop_advance:
    inc ebx
    cmp ebx,6
    jb .Lim_drop_next
    test r13d,r13d
    jnz .Lim_drop_done
    mov qword ptr [r12],0
    mov qword ptr [r12+64],0
    mov qword ptr [r12+72],0
.Lim_drop_done:
    mov eax,r13d
    IM_LEAVE
.Lim_arena_offsets:
    .byte 80,104,120,136,152,184

/* Copy a complete returned child frame into parent-owned scratch before
 * releasing the child lease. r12=node,rsi=source,rdx=length. */
.Lim_copy_reply:
    IM_ENTER
    mov r13,rsi
    mov r14,rdx
    test r14,r14
    jz .Lim_copy_reply_bad
    mov edi,136
    mov rsi,r14
    mov rax,[r12+8]
    shl rax,5
    lea rdx,[rip+.Lim_module_limits]
    mov rdx,[rdx+rax]
    call .Lim_grow
    test eax,eax
    jnz .Lim_copy_reply_end
    mov rdi,[r12+136]
    mov rsi,r13
    mov rcx,r14
    rep movsb
    mov [r12+216],r14
    xor eax,eax
    jmp .Lim_copy_reply_end
.Lim_copy_reply_bad:
    mov eax,IM_FAULT
.Lim_copy_reply_end:
    IM_LEAVE

/* Pure leaf capacity formula: returns rsi=output,rdx=workspace.
 * All formulas are bounded again by each immutable module manifest. */
.Lim_leaf_sizes:
    mov rax,[r12+8]
    mov rbx,[r12+80]
    mov rcx,[r12+64]
    cmp eax,9
    je .Lim_size_bytes
    cmp eax,10
    je .Lim_size_policy
    cmp eax,11
    je .Lim_size_result
    cmp eax,12
    je .Lim_size_final
    cmp eax,13
    je .Lim_size_ir
    cmp eax,14
    je .Lim_size_decode
    cmp eax,15
    je .Lim_size_base64
    cmp eax,16
    je .Lim_size_pread
    cmp eax,17
    je .Lim_size_request
    cmp eax,18
    je .Lim_size_codec
    cmp eax,19
    je .Lim_size_error
    cmp eax,20
    je .Lim_size_stat
    cmp eax,21
    je .Lim_size_encode
    cmp eax,22
    je .Lim_size_prepared
    mov eax,IM_INVALID
    ret
.Lim_size_bytes:
    lea rsi,[rcx*4+64]
    mov eax,512
    cmp rsi,rax
    cmovb rsi,rax
    mov edx,1024
    xor eax,eax
    ret
.Lim_size_policy:
    mov rax,[rbx+16]
    lea rsi,[rax*4+128]
    imul rdx,rax,72
    add rdx,16480
    xor eax,eax
    ret
.Lim_size_result:
    imul rsi,rcx,6
    add rsi,2112
    mov edx,16480
    xor eax,eax
    ret
.Lim_size_final:
    mov rax,[rbx+16]
    imul rsi,rax,12
    add rsi,320
    imul rdx,rax,72
    add rdx,16480
    xor eax,eax
    ret
.Lim_size_ir:
    imul rsi,rcx,6
    add rsi,320
    mov edx,16480
    xor eax,eax
    ret
.Lim_size_decode:
    mov rax,[rbx+16]
    mov esi,4268352
    imul rdx,rax,72
    add rdx,4284768
    xor eax,eax
    ret
.Lim_size_base64:
    xor eax,eax
    cmp qword ptr [rbx+16],5
    jne .Lim_size_base64_points
    mov rax,[rbx+40]
.Lim_size_base64_points:
    lea rsi,[rax+64]
    mov edx,256
    cmp rsi,rdx
    cmovb rsi,rdx
    lea rdx,[rax+rax*4+16480]
    xor eax,eax
    ret
.Lim_size_pread:
    mov esi,256
    mov edx,16
    xor eax,eax
    ret
.Lim_size_request:
    imul rsi,rcx,6
    add rsi,384
    xor edx,edx
    xor eax,eax
    ret
.Lim_size_codec:
    mov esi,128
    cmp qword ptr [rbx+8],5
    jne .Lim_size_codec_end
    mov esi,32
.Lim_size_codec_end:
    mov edx,4096
    xor eax,eax
    ret
.Lim_size_error:
    imul rsi,rcx,12
    add rsi,128
    mov eax,8192
    cmp rsi,rax
    cmovb rsi,rax
    mov edx,12288
    xor eax,eax
    ret
.Lim_size_stat:
    mov esi,256
    mov edx,256
    xor eax,eax
    ret
.Lim_size_encode:
    mov esi,8388608
    lea rdx,[rcx-64]
    xor eax,eax
    ret
.Lim_size_prepared:
    cmp qword ptr [rbx+8],1
    jne .Lim_size_prepared_full
    lea rdx,[rcx-64]
    lea rax,[rdx+2]
    mov r8,rdx
    xor edx,edx
    mov esi,3
    div rsi
    lea rsi,[rax*4+66]
    mov rdx,r8
    xor eax,eax
    ret
.Lim_size_prepared_full:
    mov rsi,[rbx+48]
    add rsi,[rbx+56]
    imul rsi,rsi,6
    add rsi,[rbx+64]
    add rsi,[rbx+72]
    add rsi,[rbx+80]
    add rsi,1024
    xor edx,edx
    xor eax,eax
    ret

/* Run fixed module ID, without recursively interpreting application data.
 * rdi=root,esi=id,rdx=immutable input,rcx=length.
 * A successful result remains leased in that node until copied by its caller.
 */
.Lim_run_node:
    IM_ENTER
    mov r13,rdi
    mov r14,rdx
    mov r15,rcx
    cmp esi,23
    jae .Lim_run_bad
    mov ebx,esi
    shl rsi,8
    lea r12,[r13+rsi+IM_NODES]
    cmp qword ptr [r12],0
    jne .Lim_run_bad
    mov qword ptr [r12],1
    mov [r12+8],rbx
    mov [r12+56],r13
    mov [r12+64],r15
    mov qword ptr [r12+48],0
    lea rbp,[rip+.Lim_module_limits]
    mov rax,rbx
    shl rax,5
    add rbp,rax
    test r15,r15
    jz .Lim_run_bad
    cmp r15,[rbp]
    ja .Lim_run_bad
    lea rdx,[rip+.Lim_module_entries]
    movsxd rax,dword ptr [rdx+rbx*4]
    add rax,rdx
    mov [r12+16],rax
    mov edi,80
    mov rsi,r15
    mov rdx,[rbp]
    call .Lim_grow
    test eax,eax
    jnz .Lim_run_end
    mov rdi,[r12+80]
    mov rsi,r14
    mov rcx,r15
    rep movsb
    cmp ebx,9
    jae .Lim_run_leaf_init
    mov esi,64
    mov r14d,1024
    lea rax,[rip+.Lim_actor_tags]
    mov edx,ebx
    imul edx,edx,24
    add rax,rdx
    mov rdx,[rax]
    mov [r12+24],rdx
    mov rdx,[rax+8]
    mov [r12+32],rdx
    mov rdx,[rax+16]
    mov [r12+40],rdx
    jmp .Lim_run_sizes
.Lim_run_leaf_init:
    call .Lim_leaf_sizes
    test eax,eax
    jnz .Lim_run_end
    mov r14,rdx
.Lim_run_sizes:
    mov edi,104
    mov rdx,[rbp+8]
    call .Lim_grow
    test eax,eax
    jnz .Lim_run_end
    mov edi,120
    mov rsi,r14
    test rsi,rsi
    jnz .Lim_run_work_nonzero
    mov esi,1
.Lim_run_work_nonzero:
    mov rdx,[rbp+16]
    test rdx,rdx
    jnz .Lim_run_work_bound
    mov edx,4096
.Lim_run_work_bound:
    call .Lim_grow
    test eax,eax
    jnz .Lim_run_end
    mov rdi,[r12+120]
    mov rcx,[r12+128]
    xor eax,eax
    rep stosb
.Lim_run_call:
    mov esi,1
    mov rdx,[r12+80]
    mov rcx,[r12+64]
    mov r8,[r12+8]
    xor r9d,r9d
    call .Lim_observe
    test rax,rax
    jnz .Lim_run_fault
    mov esi,3
    mov rdx,[r12+120]
    mov rcx,[r12+128]
    mov r8,[r12+8]
    xor r9d,r9d
    call .Lim_observe
    test rax,rax
    jnz .Lim_run_fault
    mov rdi,[r12+104]
    mov rcx,[r12+112]
    mov al,0xc7
    rep stosb
    mov rdi,[r12+80]
    mov rsi,[r12+64]
    mov rdx,[r12+104]
    mov rcx,[r12+112]
    mov r8,[r12+120]
    mov r9,[r12+128]
    call qword ptr [r12+16]
    mov eax,eax
    mov [r12+96],rax
    mov esi,2
    mov rdx,[r12+104]
    mov rcx,[r12+112]
    mov r8,[r12+8]
    mov r9,rax
    call .Lim_observe
    test rax,rax
    jnz .Lim_run_fault
    mov esi,4
    mov rdx,[r12+120]
    mov rcx,[r12+128]
    mov r8,[r12+8]
    mov r9,[r12+96]
    call .Lim_observe
    test rax,rax
    jnz .Lim_run_fault
    mov rax,[r12+96]
    cmp qword ptr [r12+8],9
    jae .Lim_run_leaf_done
    cmp rax,64
    jne .Lim_run_native_rejected
    mov rbx,[r12+104]
    mov rax,[r12+32]
    cmp [rbx],rax
    jne .Lim_run_fault
    mov rax,[rbx+8]
    cmp rax,4
    je .Lim_run_grow_work
    cmp rax,5
    je .Lim_run_grow_out
    mov rcx,[rbx+56]
    add rcx,64
    jc .Lim_run_fault
    cmp rcx,[r12+112]
    ja .Lim_run_fault
    mov [r12+72],rcx
    test rax,rax
    jz .Lim_run_terminal
    cmp rax,3
    je .Lim_run_terminal
    cmp rax,1
    je .Lim_run_effect
    cmp rax,2
    jne .Lim_run_fault
    mov rax,[rbx+16]
    mov [r12+48],rax
    call .Lim_dispatch
    test eax,eax
    jnz .Lim_run_end
    mov rax,[r12+216]
    mov [r12+224],rax
    jmp .Lim_run_resume
.Lim_run_effect:
    mov rax,[rbx+16]
    mov [r12+48],rax
    call .Lim_effect
    test eax,eax
    jnz .Lim_run_end
.Lim_run_resume:
    mov rsi,[r12+216]
    add rsi,96
    jc .Lim_run_fault
    mov r14,rsi
    mov edi,80
    mov rdx,[rbp]
    call .Lim_grow
    test eax,eax
    jnz .Lim_run_end
    mov rdi,[r12+80]
    xor eax,eax
    mov ecx,12
    rep stosq
    mov rdi,[r12+80]
    mov rax,[r12+24]
    mov [rdi],rax
    mov qword ptr [rdi+8],2
    mov rax,[r12+48]
    mov [rdi+16],rax
    mov rax,[r12+224]
    mov [rdi+24],rax
    mov rcx,[r12+216]
    mov [rdi+88],rcx
    add rdi,96
    mov rsi,[r12+136]
    rep movsb
    mov [r12+64],r14
    jmp .Lim_run_call
.Lim_run_grow_work:
    mov edi,120
    mov rdx,[rbp+16]
    jmp .Lim_run_grow_common
.Lim_run_grow_out:
    mov edi,104
    mov rdx,[rbp+8]
.Lim_run_grow_common:
    mov rax,[rbx+16]
    or rax,[rbx+24]
    or rax,[rbx+40]
    or rax,[rbx+48]
    or rax,[rbx+56]
    jnz .Lim_run_fault
    mov rsi,[rbx+32]
    cmp rsi,[r12+rdi+8]
    jbe .Lim_run_fault
    call .Lim_grow
    test eax,eax
    jnz .Lim_run_end
    jmp .Lim_run_call
.Lim_run_terminal:
    mov rax,[rbx+24]
    cmp rax,[r12+40]
    jne .Lim_run_fault
    mov rax,[rbx+32]
    or rax,[rbx+40]
    or rax,[rbx+48]
    jnz .Lim_run_fault
    jmp .Lim_run_success
.Lim_run_leaf_done:
    cmp rax,[r12+112]
    ja .Lim_run_fault
    mov [r12+72],rax
.Lim_run_success:
    mov qword ptr [r12],2
    xor eax,eax
    jmp .Lim_run_end
.Lim_run_bad:
    mov eax,IM_INVALID
    jmp .Lim_run_end
.Lim_run_native_rejected:
    /* An untouched outer start rejected by its native admission is a private
     * invalid request. A rejection after any continuation remains a fault. */
    cmp eax,IM_INVALID
    jne .Lim_run_fault
    cmp qword ptr [r12+8],0
    jne .Lim_run_fault
    cmp qword ptr [r12+48],0
    jne .Lim_run_fault
    mov eax,IM_INVALID
    jmp .Lim_run_end
.Lim_run_fault:
    mov eax,IM_FAULT
.Lim_run_end:
    IM_LEAVE

/* Lifecycle cleanup. r12=root. A live lease is rejected by public destroy.
 * On faults only owned tokens are closed, exactly once. A failed close cannot
 * safely be retried by FD number. Its preallocated immutable record preserves
 * the FD, original origin, generation and raw errno; failed pool publication
 * retains the uncertain token, so a later destroy retries publication only.
 */
.Lim_cleanup:
    IM_ENTER
    xor r13d,r13d
    lea rbx,[r12+IM_REGISTRY]
    mov ebp,IM_TOKEN_COUNT
.Lim_cleanup_fd:
    mov rdi,[rbx]
    test rdi,rdi
    jz .Lim_cleanup_fd_next
    cmp qword ptr [rbx+24],0
    jne .Lim_cleanup_uncertain
    dec rdi
    mov eax,3
    syscall
    test rax,rax
    jz .Lim_cleanup_retire
    mov r13d,IM_RESOURCE
    mov edx,IM_TOKEN_COUNT
    sub edx,ebp
    shl edx,6
    lea r14,[r12+rdx+12288]
    movabs rdx,0x313030434e554d49 /* IMUNC001 */
    mov [r14],rdx
    mov rdx,[rbx]
    dec rdx
    mov [r14+8],rdx
    mov rdx,[rbx+16]
    mov [r14+16],rdx
    mov rdx,[rbx+8]
    mov [r14+24],rdx
    mov [r14+32],rax
    mov [rbx+24],r14
.Lim_cleanup_uncertain:
    mov r14,[rbx+24]
    mov rdi,[r12+32]
    mov rsi,[r14+8]
    mov rdx,r14
    mov rcx,[r14+24]
    call hia_process_orphans_append
    test rax,rax
    jnz .Lim_cleanup_publish_failed
    mov qword ptr [r12+152],1
.Lim_cleanup_retire:
    mov qword ptr [rbx],0
    mov qword ptr [rbx+24],0
    jmp .Lim_cleanup_fd_next
.Lim_cleanup_publish_failed:
    mov r13d,IM_RESOURCE
.Lim_cleanup_fd_next:
    add rbx,32
    dec ebp
    jnz .Lim_cleanup_fd
    call .Lim_cleanup_capabilities
    test eax,eax
    jz .Lim_cleanup_nodes
    mov r13d,eax
.Lim_cleanup_nodes:
    mov r14,r12
    xor ebx,ebx
.Lim_cleanup_node:
    mov eax,ebx
    shl eax,8
    lea r12,[r14+rax+IM_NODES]
    call .Lim_drop_node
    test eax,eax
    jz .Lim_cleanup_node_next
    mov r13d,eax
.Lim_cleanup_node_next:
    inc ebx
    cmp ebx,IM_NODE_COUNT
    jb .Lim_cleanup_node
    mov r12,r14
    mov qword ptr [r12+112],0
    mov qword ptr [r12+120],0
    mov eax,r13d
    IM_LEAVE

.global inode_main_create
.type inode_main_create,@function
inode_main_create:
    IM_ENTER
    mov r13,rdi
    mov r14,rsi
    mov r15,rdx
    mov rbx,rcx
    test r15,r15
    jz .Lim_create_bad
    test rbx,rbx
    jz .Lim_create_bad
    xor edi,edi
    mov esi,IM_CONTEXT_SIZE
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lim_create_resource
    mov r12,rax
    movabs rax,IM_MAGIC
    mov [r12],rax
    mov eax,39
    syscall
    mov [r12+8],rax
    mov [r12+16],r13
    mov [r12+24],r14
    mov [r12+32],r15
    mov [r12+40],rbx
    mov rax,r12
    IM_LEAVE
.Lim_create_bad:
    mov eax,IM_INVALID
    IM_LEAVE
.Lim_create_resource:
    mov eax,IM_RESOURCE
    IM_LEAVE
.size inode_main_create,.-inode_main_create

.global inode_main_invoke
.type inode_main_invoke,@function
inode_main_invoke:
    IM_ENTER
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    call .Lim_lock
    test eax,eax
    jnz .Lim_invoke_end
    cmp dword ptr [r12+52],2
    je .Lim_invoke_busy
    cmp dword ptr [r12+52],0
    jne .Lim_invoke_fault_code
    test r13,r13
    jz .Lim_invoke_invalid
    cmp r14,256
    jb .Lim_invoke_invalid
    movabs rax,0x313051414d4e4948
    cmp [r13],rax
    jne .Lim_invoke_invalid
    cmp qword ptr [r13+8],1
    jne .Lim_invoke_invalid
    cmp qword ptr [r13+16],0
    jne .Lim_invoke_invalid
    mov rdi,r12
    xor esi,esi
    mov rdx,r13
    mov rcx,r14
    call .Lim_run_node
    test eax,eax
    jnz .Lim_invoke_failed
    lea rbx,[r12+IM_REGISTRY]
    mov ecx,IM_TOKEN_COUNT
.Lim_invoke_owned_check:
    cmp qword ptr [rbx],0
    jne .Lim_invoke_fault_code
    add rbx,32
    loop .Lim_invoke_owned_check
    mov rax,[r12+IM_NODES+104]
    mov [r12+112],rax
    mov rax,[r12+IM_NODES+72]
    mov [r12+120],rax
    mov dword ptr [r12+52],2
    mov eax,64
    jmp .Lim_invoke_unlock
.Lim_invoke_failed:
    mov [r12+128],rax
    mov dword ptr [r12+52],3
    call .Lim_cleanup
    test eax,eax
    jnz .Lim_invoke_unlock
    mov rax,[r12+128]
    cmp eax,IM_INVALID
    jne .Lim_invoke_unlock
    mov dword ptr [r12+52],0
    jmp .Lim_invoke_unlock
.Lim_invoke_fault_code:
    mov eax,IM_FAULT
    jmp .Lim_invoke_failed
.Lim_invoke_busy:
    mov eax,IM_BUSY
    jmp .Lim_invoke_unlock
.Lim_invoke_invalid:
    mov eax,IM_INVALID
.Lim_invoke_unlock:
    mov dword ptr [r12+48],0
.Lim_invoke_end:
    IM_LEAVE
.size inode_main_invoke,.-inode_main_invoke

.global inode_main_output
.type inode_main_output,@function
inode_main_output:
    IM_ENTER
    mov r12,rdi
    call .Lim_lock
    test eax,eax
    jnz .Lim_output_end
    mov eax,IM_INVALID
    cmp dword ptr [r12+52],2
    jne .Lim_output_unlock
    mov rax,[r12+112]
.Lim_output_unlock:
    mov dword ptr [r12+48],0
.Lim_output_end:
    IM_LEAVE
.size inode_main_output,.-inode_main_output
.global inode_main_output_length
.type inode_main_output_length,@function
inode_main_output_length:
    IM_ENTER
    mov r12,rdi
    call .Lim_lock
    test eax,eax
    jnz .Lim_length_end
    mov eax,IM_INVALID
    cmp dword ptr [r12+52],2
    jne .Lim_length_unlock
    mov rax,[r12+120]
.Lim_length_unlock:
    mov dword ptr [r12+48],0
.Lim_length_end:
    IM_LEAVE
.size inode_main_output_length,.-inode_main_output_length

.global inode_main_release
.type inode_main_release,@function
inode_main_release:
    IM_ENTER
    mov r12,rdi
    call .Lim_lock
    test eax,eax
    jnz .Lim_release_end
    mov eax,IM_INVALID
    cmp dword ptr [r12+52],2
    jne .Lim_release_unlock
    call .Lim_cleanup
    test eax,eax
    jnz .Lim_release_failed
    mov dword ptr [r12+52],0
    jmp .Lim_release_unlock
.Lim_release_failed:
    mov dword ptr [r12+52],3
.Lim_release_unlock:
    mov dword ptr [r12+48],0
.Lim_release_end:
    IM_LEAVE
.size inode_main_release,.-inode_main_release

.global inode_main_destroy
.type inode_main_destroy,@function
inode_main_destroy:
    IM_ENTER
    mov r12,rdi
    call .Lim_lock
    test eax,eax
    jnz .Lim_destroy_end
    cmp dword ptr [r12+52],2
    je .Lim_destroy_busy
    mov dword ptr [r12+52],3
    call .Lim_cleanup
    test eax,eax
    jnz .Lim_destroy_unlock
    mov rdi,r12
    mov esi,IM_CONTEXT_SIZE
    cmp qword ptr [r12+152],0
    je .Lim_destroy_unmap
    mov esi,12288
.Lim_destroy_unmap:
    mov eax,11
    syscall
    test rax,rax
    jz .Lim_destroy_end
    mov eax,IM_RESOURCE
    jmp .Lim_destroy_unlock
.Lim_destroy_busy:
    mov eax,IM_BUSY
.Lim_destroy_unlock:
    mov dword ptr [r12+48],0
.Lim_destroy_end:
    IM_LEAVE
.size inode_main_destroy,.-inode_main_destroy
