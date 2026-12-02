/* Fixed inode parent syscall carrier; HIA owns path semantics. */
.intel_syntax noprefix
.section .text
.macro W_ENTER
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
.endm
.macro W_LEAVE
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.endm
.equ W_MAGIC, 0x3130494354574248 /* HBWTCI01 */
.equ W_INVALID, 0xffffffff
.equ W_BUSY, 0xfffffffd
.equ W_RESOURCE, 0xfffffffc
.equ W_MAX_WORK, 268435456
.equ W_MAX_OUT, 134217728
.equ W_MAX_INPUT, 134217728
.equ W_REPLY_CAP, 4096
.equ W_CHILD_OUT, 4096

/* rdi nonzero page-aligned capacity; return a zeroed RW arena plus an inaccessible
 * final guard page. No input bytes select a mapping or a code entry. */
.Lbw_map:
    test rdi, rdi
    jz .Lbw_map_bad
    test rdi, 4095
    jnz .Lbw_map_bad
    cmp rdi, W_MAX_WORK
    ja .Lbw_map_bad
    push rbx
    mov rbx, rdi
    lea rsi, [rdi+4096]
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .Lbw_map_done
    push rax
    lea rdi, [rax+rbx]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    jnz .Lbw_map_guard_failed
    pop rax
    jmp .Lbw_map_done
.Lbw_map_guard_failed:
    pop rdi
    lea rsi, [rbx+4096]
    mov eax, 11
    syscall
    mov rax, -12
.Lbw_map_done:
    pop rbx
    ret
.Lbw_map_bad:
    mov rax, -22
    ret

/* Grow a pointer/capacity pair in a private context. rdi points to the pair,
 * rsi is the required extent. Every old byte is copied, the extension is zero.
 * The old mapping is retired only after allocation and copy are complete. */
.Lbw_grow:
    W_ENTER
    mov r12, rdi
    mov r13, rsi
    test r13, r13
    jz .Lbw_grow_bad
    cmp r13, W_MAX_WORK
    ja .Lbw_grow_bad
    add r13, 4095
    jc .Lbw_grow_bad
    and r13, -4096
    cmp r13, [r12+8]
    jbe .Lbw_grow_ok
    mov rdi, r13
    call .Lbw_map
    cmp rax, -4095
    jae .Lbw_grow_resource
    mov r14, rax
    mov rdi, rax
    mov rsi, [r12]
    mov rcx, [r12+8]
    test rcx, rcx
    jz .Lbw_grow_install
    test rsi, rsi
    jz .Lbw_grow_new_failed
    rep movsb
    mov rdi, [r12]
    mov rsi, [r12+8]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbw_grow_new_failed
.Lbw_grow_install:
    mov [r12], r14
    mov [r12+8], r13
.Lbw_grow_ok:
    xor eax, eax
    jmp .Lbw_grow_done
.Lbw_grow_new_failed:
    mov rdi, r14
    lea rsi, [r13+4096]
    mov eax, 11
    syscall
.Lbw_grow_resource:
    mov eax, W_RESOURCE
    jmp .Lbw_grow_done
.Lbw_grow_bad:
    mov eax, W_INVALID
.Lbw_grow_done:
    W_LEAVE

/* Callback is observational and cannot replace any effect or child result. */
.Lbw_emit:
    W_ENTER
    mov rbx, [r12+40]
    test rbx, rbx
    jz .Lbw_emit_ok
    mov rdi, [r12+48]
    mov rsi, r12
    call rbx
    jmp .Lbw_emit_return
.Lbw_emit_ok:
    xor eax, eax
.Lbw_emit_return:
    W_LEAVE

.Lbw_name:
    test rsi, rsi
    jz .Lbw_name_bad
    mov rcx, rsi
    xor eax, eax
    repne scasb
    jne .Lbw_name_bad
    test rcx, rcx
    jnz .Lbw_name_bad
    xor eax, eax
    ret
.Lbw_name_bad:
    mov eax, W_INVALID
    ret

/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Fixed private parent capabilities. Path policy, order, retry, cleanup and
 * child/final-close error precedence are exclusively in the HIA controller.
 * The byte-exact retained write boundary supplies mapping helpers and child.
 */
.intel_syntax noprefix
.section .text
.equ P_MAGIC, 0x31303043504e4948 /* HINPC001 */

/* create(HIA entry, observer-or-zero, opaque, shared process orphan pool).
 * Entries and pool are immutable bindings of the native graph, never input. */
.global inode_parent_transfer_create
inode_parent_transfer_create:
    W_ENTER
    mov r13, rdi
    mov r14, rsi
    mov r15, rdx
    mov rbx, rcx
    test r13, r13
    jz .Lbp_create_bad
    test rbx, rbx
    jz .Lbp_create_bad
    test rbx, 4095
    jnz .Lbp_create_bad
    mov rax, 0x31303050524f5048
    cmp [rbx], rax
    jne .Lbp_create_bad
    cmp qword ptr [rbx+8], 4096
    jne .Lbp_create_bad
    mov eax, 39
    syscall
    cmp [rbx+16], rax
    jne .Lbp_create_bad
    mov edi, 4096
    call .Lbw_map
    cmp rax, -4095
    jae .Lbp_create_return
    mov r12, rax
    mov rax, P_MAGIC
    mov [r12], rax
    mov qword ptr [r12+8], 4096
    mov [r12+16], r13
    mov [r12+40], r14
    mov [r12+48], r15
    mov [r12+376], rbx
    mov rax, [rbx+16]
    mov [r12+480], rax
    mov qword ptr [r12+256], -1
    mov qword ptr [r12+264], -1
    mov qword ptr [r12+496], -1
    lea rdi, [r12+88]
    mov esi, 4096
    call .Lbw_grow
    test eax, eax
    jnz .Lbp_create_failed
    lea rdi, [r12+104]
    mov esi, 4096
    call .Lbw_grow
    test eax, eax
    jnz .Lbp_create_failed
    lea rdi, [r12+120]
    mov esi, 4096
    call .Lbw_grow
    test eax, eax
    jnz .Lbp_create_failed
    mov rax, r12
    jmp .Lbp_create_return
.Lbp_create_failed:
    mov rdi, r12
    call inode_parent_transfer_destroy
    mov rax, -12
    jmp .Lbp_create_return
.Lbp_create_bad:
    mov rax, -22
.Lbp_create_return:
    W_LEAVE

/* A successful HIA handoff remains an owned pending token until take().
 * Release and destroy reject it. Taking is permitted once per completed lease.
 * No take path invokes close, dup, open, fcntl, or any observer. */
.global inode_parent_transfer_take
inode_parent_transfer_take:
    test rdi, rdi
    jz .Lbp_take_bad
    mov rax, P_MAGIC
    cmp [rdi], rax
    jne .Lbp_take_bad
    cmp qword ptr [rdi+8], 4096
    jne .Lbp_take_bad
    mov eax, 39
    syscall
    cmp [rdi+480], rax
    jne .Lbp_take_bad
    cmp qword ptr [rdi+56], 2
    jne .Lbp_take_bad
    cmp qword ptr [rdi+504], 1
    jne .Lbp_take_bad
    mov rax, [rdi+496]
    cmp rax, 2147483647
    ja .Lbp_take_bad
    mov rdx, [rdi+104]
    cmp qword ptr [rdx+8], 0
    jne .Lbp_take_bad
    cmp [rdx+16], rax
    jne .Lbp_take_bad
    mov qword ptr [rdi+496], -1
    mov qword ptr [rdi+504], 0
    ret
.Lbp_take_bad:
    mov eax, W_INVALID
    ret

.global inode_parent_transfer_output
inode_parent_transfer_output:
    test rdi, rdi
    jz .Lbp_output_bad
    mov rax, P_MAGIC
    cmp [rdi], rax
    jne .Lbp_output_bad
    cmp qword ptr [rdi+8], 4096
    jne .Lbp_output_bad
    mov eax, 39
    syscall
    cmp [rdi+480], rax
    jne .Lbp_output_bad
    cmp qword ptr [rdi+56], 2
    jne .Lbp_output_bad
    mov rax, [rdi+104]
    ret
.Lbp_output_bad:
    xor eax, eax
    ret

.global inode_parent_transfer_release
inode_parent_transfer_release:
    test rdi, rdi
    jz .Lbp_release_bad
    mov rax, P_MAGIC
    cmp [rdi], rax
    jne .Lbp_release_bad
    cmp qword ptr [rdi+8], 4096
    jne .Lbp_release_bad
    mov eax, 39
    syscall
    cmp [rdi+480], rax
    jne .Lbp_release_bad
    cmp qword ptr [rdi+56], 2
    jne .Lbp_release_bad
    cmp qword ptr [rdi+496], -1
    jne .Lbp_release_bad
    cmp qword ptr [rdi+504], 0
    jne .Lbp_release_bad
    cmp qword ptr [rdi+184], 0
    jne .Lbp_release_bad
    cmp qword ptr [rdi+256], -1
    jne .Lbp_release_bad
    cmp qword ptr [rdi+264], -1
    jne .Lbp_release_bad
    mov rax, [rdi+272]
    or rax, [rdi+280]
    jnz .Lbp_release_bad
    mov qword ptr [rdi+56], 0
    mov qword ptr [rdi+168], 0
    mov qword ptr [rdi+176], 0
    xor eax, eax
    ret
.Lbp_release_bad:
    mov eax, W_INVALID
    ret

.global inode_parent_transfer_destroy
inode_parent_transfer_destroy:
    W_ENTER
    mov r12, rdi
    test r12, r12
    jz .Lbp_destroy_bad
    mov rax, P_MAGIC
    cmp [r12], rax
    jne .Lbp_destroy_bad
    cmp qword ptr [r12+8], 4096
    jne .Lbp_destroy_bad
    mov eax, 39
    syscall
    cmp [r12+480], rax
    jne .Lbp_destroy_bad
    cmp qword ptr [r12+496], -1
    jne .Lbp_destroy_busy
    cmp qword ptr [r12+504], 0
    jne .Lbp_destroy_busy
    cmp qword ptr [r12+56], 0
    je .Lbp_destroy_state_ok
    cmp qword ptr [r12+56], 3
    jne .Lbp_destroy_busy
.Lbp_destroy_state_ok:
    /* A private failure never invents target cleanup. An unresolved token
     * requires process exit; destroy cannot silently close or reuse it. */
    cmp qword ptr [r12+184], 0
    jne .Lbp_destroy_busy
    cmp qword ptr [r12+256], -1
    jne .Lbp_destroy_busy
    cmp qword ptr [r12+264], -1
    jne .Lbp_destroy_busy
    mov rax, [r12+272]
    or rax, [r12+280]
    jnz .Lbp_destroy_busy
.Lbp_destroy_pairs:
    xor ebx, ebx
.Lbp_destroy_pair:
    lea rax, [rip+.Lbp_pairs]
    mov r13, [rax+rbx*8]
    mov rdi, [r12+r13]
    test rdi, rdi
    jz .Lbp_destroy_next
    mov rsi, [r12+r13+8]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbp_destroy_resource
    mov qword ptr [r12+r13], 0
    mov qword ptr [r12+r13+8], 0
.Lbp_destroy_next:
    inc ebx
    cmp ebx, 4
    jb .Lbp_destroy_pair
    mov qword ptr [r12], 0
    mov rdi, r12
    mov esi, 8192
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbp_destroy_resource
    xor eax, eax
    jmp .Lbp_destroy_return
.Lbp_destroy_bad:
    mov eax, W_INVALID
    jmp .Lbp_destroy_return
.Lbp_destroy_busy:
    mov eax, W_BUSY
    jmp .Lbp_destroy_return
.Lbp_destroy_resource:
    mov eax, W_RESOURCE
.Lbp_destroy_return:
    W_LEAVE
.Lbp_pairs:
    .quad 64,88,104,120

/* HIA output packet is at rbp; r12 is the admitted private context. */
.Lbp_capability:
    W_ENTER
    mov qword ptr [r12+240], 0
    mov rbx, [rbp+24]
    cmp qword ptr [rbp+48], 0
    jne .Lbp_cap_bad
    cmp rbx, 1
    je .Lbp_cap_root
    mov rax, [rbp+32]
    cmp rbx, 4
    je .Lbp_cap_orphan
    cmp rax, [r12+256]
    jne .Lbp_cap_bad
    cmp rax, 2147483647
    ja .Lbp_cap_bad
    cmp rbx, 2
    je .Lbp_cap_child
    cmp rbx, 3
    je .Lbp_cap_close
    cmp rbx, 5
    je .Lbp_cap_transfer
    jmp .Lbp_cap_bad
.Lbp_cap_root:
    cmp qword ptr [r12+184], 0
    jne .Lbp_cap_bad
    cmp qword ptr [r12+256], -1
    jne .Lbp_cap_bad
    cmp qword ptr [r12+264], -1
    jne .Lbp_cap_bad
    cmp qword ptr [rbp+32], 0
    jne .Lbp_cap_bad
    cmp qword ptr [rbp+40], 720896
    jne .Lbp_cap_bad
    cmp qword ptr [rbp+56], 2
    jne .Lbp_cap_bad
    cmp word ptr [rbp+64], 47
    jne .Lbp_cap_bad
    mov rax, [r12+88]
    cmp qword ptr [rax+8], 2
    jne .Lbp_cap_bad
    mov edi, -100
    lea rsi, [rbp+64]
    mov edx, 720896
    xor r10d, r10d /* actual original glibc openat mode without O_CREAT */
    mov eax, 257
    syscall
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lbp_cap_ok
    cmp rax, 2147483647
    ja .Lbp_cap_bad
    mov [r12+256], rax
    mov qword ptr [r12+184], 1
    jmp .Lbp_cap_ok
.Lbp_cap_child:
    cmp qword ptr [r12+184], 1
    jne .Lbp_cap_bad
    cmp qword ptr [r12+264], -1
    jne .Lbp_cap_bad
    cmp qword ptr [r12+272], 0
    jne .Lbp_cap_bad
    cmp qword ptr [r12+280], 0
    jne .Lbp_cap_bad
    cmp qword ptr [rbp+40], 720896
    jne .Lbp_cap_bad
    mov rax, [r12+88]
    cmp qword ptr [rax+8], 4
    jne .Lbp_cap_bad
    mov rcx, [rax+264]
    test rcx, rcx
    jz .Lbp_cap_bad
    lea rdx, [rcx+1]
    cmp [rbp+56], rdx
    jne .Lbp_cap_bad
    mov rsi, [rax+112]
    add rsi, [rax+256]
    add rsi, rax
    lea rdi, [rbp+64]
    repe cmpsb
    jne .Lbp_cap_bad
    lea rdi, [rbp+64]
    mov rsi, [rbp+56]
    call .Lbw_name
    test eax, eax
    jnz .Lbp_cap_bad
    mov rdi, [r12+256]
    lea rsi, [rbp+64]
    mov edx, 720896
    xor r10d, r10d
    mov eax, 257
    syscall
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lbp_cap_ok
    cmp rax, 2147483647
    ja .Lbp_cap_bad
    mov [r12+264], rax
    mov qword ptr [r12+184], 2
    jmp .Lbp_cap_ok
.Lbp_cap_close:
    cmp qword ptr [rbp+56], 0
    jne .Lbp_cap_bad
    cmp qword ptr [r12+280], 0
    jne .Lbp_cap_bad
    cmp qword ptr [rbp+40], 1
    je .Lbp_cap_second_close
    cmp qword ptr [rbp+40], 0
    jne .Lbp_cap_bad
    cmp qword ptr [r12+272], 0
    jne .Lbp_cap_bad
    mov rax, [r12+88]
    mov rax, [rax+8]
    cmp qword ptr [r12+264], -1
    je .Lbp_cap_final_close
    cmp qword ptr [r12+184], 2
    jne .Lbp_cap_bad
    cmp rax, 5
    jne .Lbp_cap_bad
    mov rdi, [r12+256]
    mov eax, 3
    syscall
    mov [r12+232], rax
    test rax, rax
    jnz .Lbp_cap_close_failed
    mov rax, [r12+264]
    mov [r12+256], rax
    mov qword ptr [r12+264], -1
    dec qword ptr [r12+184]
    jmp .Lbp_cap_ok
.Lbp_cap_close_failed:
    mov qword ptr [r12+272], 1
    jmp .Lbp_cap_ok
.Lbp_cap_final_close:
    cmp qword ptr [r12+184], 1
    jne .Lbp_cap_bad
    cmp rax, 9
    je .Lbp_cap_final_perform
    cmp rax, 91
    jne .Lbp_cap_bad
.Lbp_cap_final_perform:
    mov rdi, [r12+256]
    mov eax, 3
    syscall
    mov [r12+232], rax
    mov qword ptr [r12+256], -1
    mov qword ptr [r12+184], 0
    jmp .Lbp_cap_ok
.Lbp_cap_second_close:
    cmp qword ptr [r12+272], 1
    jne .Lbp_cap_bad
    cmp qword ptr [r12+184], 2
    jne .Lbp_cap_bad
    cmp qword ptr [r12+264], -1
    je .Lbp_cap_bad
    mov rax, [r12+88]
    cmp qword ptr [rax+8], 6
    jne .Lbp_cap_bad
    /* This is exactly the old numeric FD, not the opened unassigned child. */
    mov rdi, [r12+256]
    mov eax, 3
    syscall
    mov [r12+232], rax
    mov qword ptr [r12+256], -1
    mov qword ptr [r12+272], 0
    mov qword ptr [r12+280], 1
    dec qword ptr [r12+184]
    jmp .Lbp_cap_ok
.Lbp_cap_orphan:
    cmp [r12+264], rax
    jne .Lbp_cap_bad
    cmp rax, 2147483647
    ja .Lbp_cap_bad
    cmp qword ptr [r12+256], -1
    jne .Lbp_cap_bad
    cmp qword ptr [r12+272], 0
    jne .Lbp_cap_bad
    cmp qword ptr [r12+280], 1
    jne .Lbp_cap_bad
    cmp qword ptr [r12+184], 1
    jne .Lbp_cap_bad
    mov rdx, [rbp+40]
    or rdx, [rbp+56]
    jnz .Lbp_cap_bad
    mov rdx, [r12+88]
    cmp qword ptr [rdx+8], 7
    jne .Lbp_cap_bad
    cmp qword ptr [r12+400], -1
    je .Lbp_cap_resource
    mov rdi, [r12+376]
    mov rsi, rax
    mov rdx, r12
    mov rcx, [r12+192]
    call hia_process_orphans_append
    test rax, rax
    jnz .Lbp_cap_resource
    mov [r12+232], rax
    mov qword ptr [r12+264], -1
    mov qword ptr [r12+280], 0
    mov qword ptr [r12+184], 0
    inc qword ptr [r12+400]
    jmp .Lbp_cap_ok
.Lbp_cap_transfer:
    cmp qword ptr [r12+184], 1
    jne .Lbp_cap_bad
    cmp qword ptr [r12+264], -1
    jne .Lbp_cap_bad
    cmp qword ptr [r12+496], -1
    jne .Lbp_cap_bad
    mov rdx, [r12+272]
    or rdx, [r12+280]
    or rdx, [r12+504]
    or rdx, [rbp+40]
    or rdx, [rbp+56]
    jnz .Lbp_cap_bad
    mov rdx, [r12+88]
    cmp qword ptr [rdx+8], 8
    jne .Lbp_cap_bad
    mov [r12+496], rax
    mov qword ptr [r12+504], 1
    mov qword ptr [r12+256], -1
    mov qword ptr [r12+184], 0
    mov qword ptr [r12+232], 0
    jmp .Lbp_cap_ok
.Lbp_cap_ok:
    xor eax, eax
    jmp .Lbp_cap_return
.Lbp_cap_bad:
    mov eax, W_INVALID
    jmp .Lbp_cap_return
.Lbp_cap_resource:
    mov eax, W_RESOURCE
.Lbp_cap_return:
    W_LEAVE

/* rdi admitted context, rsi immutable HINPAQ01 request, rdx full extent.
 * No public/request FD or caller-chosen child entry exists. */
.global inode_parent_transfer_invoke
inode_parent_transfer_invoke:
    W_ENTER
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    test r12, r12
    jz .Lbp_invoke_reject
    mov rax, P_MAGIC
    cmp [r12], rax
    jne .Lbp_invoke_reject
    cmp qword ptr [r12+8], 4096
    jne .Lbp_invoke_reject
    cmp qword ptr [r12+56], 0
    jne .Lbp_invoke_busy
    cmp qword ptr [r12+184], 0
    jne .Lbp_invoke_reject
    cmp qword ptr [r12+256], -1
    jne .Lbp_invoke_reject
    cmp qword ptr [r12+264], -1
    jne .Lbp_invoke_reject
    mov rax, [r12+272]
    or rax, [r12+280]
    or rax, [r12+504]
    jnz .Lbp_invoke_reject
    cmp qword ptr [r12+496], -1
    jne .Lbp_invoke_reject
    test r13, r13
    jz .Lbp_invoke_reject
    cmp r14, 96
    jb .Lbp_invoke_reject
    cmp r14, W_MAX_INPUT
    ja .Lbp_invoke_reject
    mov rax, 0x31305141504e4948 /* HINPAQ01 */
    cmp [r13], rax
    jne .Lbp_invoke_reject
    cmp qword ptr [r13+8], 1
    jne .Lbp_invoke_reject
    cmp qword ptr [r13+24], 1
    jne .Lbp_invoke_reject
    mov rax, [r13+16]
    or rax, [r13+72]
    or rax, [r13+80]
    jnz .Lbp_invoke_reject
    mov rax, r14
    sub rax, 96
    cmp [r13+88], rax
    jne .Lbp_invoke_reject
    cmp [r13+32], rax
    ja .Lbp_invoke_reject
    sub rax, [r13+32]
    cmp [r13+40], rax
    ja .Lbp_invoke_reject
    sub rax, [r13+40]
    cmp [r13+48], rax
    ja .Lbp_invoke_reject
    sub rax, [r13+48]
    cmp [r13+56], rax
    jne .Lbp_invoke_reject
    mov rax, [r13+48]
    or rax, [r13+56]
    or rax, [r13+64]
    jnz .Lbp_invoke_reject
    cmp qword ptr [r12+192], -1
    je .Lbp_invoke_reject
    mov eax, 39
    syscall
    cmp [r12+480], rax
    jne .Lbp_invoke_reject
    lea rdi, [r12+64]
    mov rsi, r14
    call .Lbw_grow
    test eax, eax
    jnz .Lbp_invoke_return
    mov rdi, [r12+64]
    mov rsi, r13
    mov rcx, r14
    rep movsb
    mov [r12+80], r14
    mov rax, [r12+64]
    mov [r12+200], rax
    mov [r12+208], r14
    inc qword ptr [r12+192]
    mov qword ptr [r12+248], 0
    mov qword ptr [r12+56], 1
    mov qword ptr [r12+168], 0
    mov qword ptr [r12+176], 0
.Lbp_invoke_loop:
    inc qword ptr [r12+248]
    jz .Lbp_invoke_failed
    mov rdi, [r12+104]
    mov rcx, [r12+112]
    shr rcx, 3
    mov rax, 0xa5a5a5a5a5a5a5a5
    rep stosq
    mov edx, 1
    mov rcx, [r12+200]
    mov r8, [r12+208]
    call .Lbw_emit
    test rax, rax
    jnz .Lbp_invoke_failed
    mov edx, 10
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbw_emit
    test rax, rax
    jnz .Lbp_invoke_failed
    mov edx, 12
    mov rcx, [r12+104]
    mov r8, [r12+112]
    call .Lbw_emit
    test rax, rax
    jnz .Lbp_invoke_failed
    mov rdi, [r12+200]
    mov rsi, [r12+208]
    mov rdx, [r12+104]
    mov rcx, [r12+112]
    mov r8, [r12+88]
    mov r9, [r12+96]
    call qword ptr [r12+16]
    mov [r12+176], rax
    mov edx, 2
    mov rcx, [r12+104]
    mov r8, [r12+112]
    call .Lbw_emit
    test rax, rax
    jnz .Lbp_invoke_failed
    mov edx, 11
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbw_emit
    test rax, rax
    jnz .Lbp_invoke_failed
    cmp qword ptr [r12+176], 64
    jne .Lbp_invoke_failed
    mov rbp, [r12+104]
    mov rax, 0x31305241504e4948 /* HINPAR01 */
    cmp [rbp], rax
    jne .Lbp_invoke_failed
    mov rax, [r12+112]
    sub rax, 64
    cmp [rbp+56], rax
    ja .Lbp_invoke_failed
    mov rbx, [rbp+8]
    cmp rbx, 5
    ja .Lbp_invoke_failed
    test rbx, rbx
    jz .Lbp_invoke_final
    cmp rbx, 3
    je .Lbp_invoke_final
    cmp rbx, 4
    jae .Lbp_invoke_growth
    mov rax, [rbp+16]
    mov [r12+216], rax
    mov rax, [rbp+24]
    mov [r12+224], rax
    cmp rbx, 2
    je .Lbp_invoke_failed
    mov edx, 8
    mov rcx, rbp
    mov r8, [rbp+56]
    add r8, 64
    call .Lbw_emit
    test rax, rax
    jnz .Lbp_invoke_failed
    call .Lbp_capability
    cmp eax, W_RESOURCE
    je .Lbp_invoke_resource
    test eax, eax
    jnz .Lbp_invoke_failed
    jmp .Lbp_invoke_reply
.Lbp_invoke_reply:
    mov rbx, [r12+120]
    mov rax, 0x31305141504e4948
    mov [rbx], rax
    mov qword ptr [rbx+8], 2
    mov rax, [r12+216]
    mov [rbx+16], rax
    mov rax, [r12+232]
    mov [rbx+24], rax
    mov qword ptr [rbx+32], 0
    mov qword ptr [rbx+40], 0
    mov qword ptr [rbx+48], 0
    mov qword ptr [rbx+56], 0
    mov qword ptr [rbx+64], 0
    mov qword ptr [rbx+72], 0
    mov qword ptr [rbx+80], 0
    mov rax, [r12+240]
    mov [rbx+88], rax
    add rax, 96
    cmp rax, [r12+128]
    ja .Lbp_invoke_failed
    mov [r12+200], rbx
    mov [r12+208], rax
    mov edx, 9
    mov rcx, rbx
    mov r8, rax
    call .Lbw_emit
    test rax, rax
    jnz .Lbp_invoke_failed
    jmp .Lbp_invoke_loop
.Lbp_invoke_growth:
    mov rax, [rbp+16]
    or rax, [rbp+24]
    or rax, [rbp+40]
    or rax, [rbp+48]
    or rax, [rbp+56]
    jnz .Lbp_invoke_failed
    mov r13, [rbp+32]
    cmp rbx, 4
    jne .Lbp_invoke_output_growth
    cmp r13, [r12+96]
    jbe .Lbp_invoke_failed
    cmp r13, W_MAX_WORK
    ja .Lbp_invoke_failed
    mov edx, 3
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbw_emit
    test rax, rax
    jnz .Lbp_invoke_failed
    lea rdi, [r12+88]
    mov rsi, r13
    call .Lbw_grow
    test eax, eax
    jnz .Lbp_invoke_resource
    mov edx, 4
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbw_emit
    test rax, rax
    jnz .Lbp_invoke_failed
    jmp .Lbp_invoke_loop
.Lbp_invoke_output_growth:
    cmp r13, [r12+112]
    jbe .Lbp_invoke_failed
    cmp r13, W_MAX_OUT
    ja .Lbp_invoke_failed
    lea rdi, [r12+104]
    mov rsi, r13
    call .Lbw_grow
    test eax, eax
    jnz .Lbp_invoke_resource
    jmp .Lbp_invoke_loop
.Lbp_invoke_final:
    cmp qword ptr [r12+184], 0
    jne .Lbp_invoke_failed
    cmp qword ptr [r12+256], -1
    jne .Lbp_invoke_failed
    cmp qword ptr [r12+264], -1
    jne .Lbp_invoke_failed
    mov rax, [rbp+24]
    or rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+48]
    or rax, [r12+272]
    or rax, [r12+280]
    jnz .Lbp_invoke_failed
    cmp qword ptr [rbp+8], 3
    je .Lbp_invoke_error
    cmp qword ptr [r12+504], 1
    jne .Lbp_invoke_failed
    mov rax, [r12+496]
    cmp rax, 2147483647
    ja .Lbp_invoke_failed
    cmp [rbp+16], rax
    jne .Lbp_invoke_failed
    cmp qword ptr [rbp+56], 0
    je .Lbp_invoke_failed
    jmp .Lbp_invoke_borrow
.Lbp_invoke_error:
    cmp qword ptr [r12+504], 0
    jne .Lbp_invoke_failed
    cmp qword ptr [r12+496], -1
    jne .Lbp_invoke_failed
    mov rax, [r12+88]
    mov rax, [rax+16]
    cmp [rbp+16], rax
    jne .Lbp_invoke_failed
    cmp qword ptr [rbp+56], 64
    jb .Lbp_invoke_failed
    mov rax, 0x3130305344524248
    cmp [rbp+64], rax
    je .Lbp_invoke_error_magic
    mov rax, 0x3130305253444d48
    cmp [rbp+64], rax
    je .Lbp_invoke_error_magic
    mov rax, 0x3130305245534f48
    cmp [rbp+64], rax
    jne .Lbp_invoke_failed
.Lbp_invoke_error_magic:
    cmp qword ptr [rbp+72], 3
    jne .Lbp_invoke_failed
    mov rax, [rbp+56]
    sub rax, 64
    cmp [rbp+120], rax
    jne .Lbp_invoke_failed
.Lbp_invoke_borrow:
    mov rax, [rbp+56]
    add rax, 64
    mov [r12+168], rax
    mov qword ptr [r12+56], 2
    mov eax, 64
    jmp .Lbp_invoke_return
.Lbp_invoke_resource:
    mov eax, W_RESOURCE
    jmp .Lbp_invoke_record_failure
.Lbp_invoke_failed:
    mov eax, W_INVALID
.Lbp_invoke_record_failure:
    mov [r12+176], rax
    mov qword ptr [r12+168], 0
    mov qword ptr [r12+56], 3
    jmp .Lbp_invoke_return
.Lbp_invoke_busy:
    mov eax, W_BUSY
    jmp .Lbp_invoke_return
.Lbp_invoke_reject:
    mov eax, W_INVALID
.Lbp_invoke_return:
    W_LEAVE

.section .note.GNU-stack,"",@progbits
