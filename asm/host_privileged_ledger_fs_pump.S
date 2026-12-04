/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Fixed Linux x86-64 storage/effect boundary for the HIA jobs audit owner.
 * HIA selects all filesystem policy, append ordering, retry and namespace
 * decisions. This boundary admits byte spans, owns descriptors and dispatches
 * only the twenty-two declared effects and five fixed HIA entries. */
.intel_syntax noprefix
.section .text
.equ HLF_BYTES, 16384
.equ HLF_OWNER, 8
.equ HLF_CANONICAL, 16
.equ HLF_SHA, 24
.equ HLF_NAMESPACE, 32
.equ HLF_ERRNO, 40
.equ HLF_SECURE, 48
.equ HLF_PID, 56
.equ HLF_LOCK, 64
.equ HLF_TID, 72
.equ HLF_INPUT, 80
.equ HLF_INPUT_CAP, 88
.equ HLF_INPUT_LENGTH, 96
.equ HLF_WORK, 104
.equ HLF_WORK_CAP, 112
.equ HLF_OUTPUT, 120
.equ HLF_OUTPUT_CAP, 128
.equ HLF_EXTENT, 136
.equ HLF_SEQUENCE, 144
.equ HLF_NEXT_HANDLE, 152
.equ HLF_LIVE, 160
.equ HLF_POISON, 168
.equ HLF_NATIVE_ERRNO, 176
.equ HLF_ACTIVE_ENTRY, 184
.equ HLF_CANONICAL_PENDING, 192
.equ HLF_SHA_WORK, 200
.equ HLF_NAMESPACE_ACTIVE, 216
.equ HLF_FRAME_STACK, 224
.equ HLF_ERRNO_WORK, 232
.equ HLF_PURE_OUTPUT, 248
.equ HLF_NATIVE_RETURN, 264
.equ HLF_CANONICAL_CONTEXT, 512
.equ HLF_REGISTRY, 4096
.equ HLF_HANDLES, 512
.equ HLF_FAULT, 0xfffffff9
.equ HLF_RESOURCE, 0xfffffffc

.macro HLF_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
.endm
.macro HLF_RETURN
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro HLF_ZEROS offset,count
    lea rax, [r14 + \offset]
    mov ecx, \count
.Lhlf_zero_\@:
    cmp qword ptr [rax], 0
    jne hlf_invoke_bad
    add rax, 8
    dec ecx
    jnz .Lhlf_zero_\@
.endm
.macro HLF_U32 offset
    mov rax, [r14 + \offset]
    mov edx, eax
    cmp rax, rdx
    jne hlf_invoke_bad
.endm

/* Guarded anonymous storage. All capacities are checked page multiples. */
host_ledger_fs_map:
    HLF_SAVE
    mov r12, rdi
    test r12, r12
    jz hlf_map_invalid
    test r12, 4095
    jnz hlf_map_invalid
    lea rsi, [r12 + 4096]
    cmp rsi, r12
    jbe hlf_map_invalid
    test rsi, rsi
    js hlf_map_invalid
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae hlf_map_done
    mov r13, rax
    lea rdi, [rax + r12]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    jnz hlf_map_guard_failed
    mov rax, r13
    jmp hlf_map_done
hlf_map_guard_failed:
    mov rbp, rax
    mov rdi, r13
    lea rsi, [r12 + 4096]
    mov eax, 11
    syscall
    mov rax, rbp
    jmp hlf_map_done
hlf_map_invalid:
    mov rax, -12
hlf_map_done:
    HLF_RETURN

/* rdi points to an owned pointer/capacity pair, rsi is the required extent.
 * mremap updates ownership before either protection syscall can fail, so a
 * later fault can still destroy the complete actual mapping. */
host_ledger_fs_grow:
    HLF_SAVE
    mov r12, rdi
    cmp rsi, [r12 + 8]
    jbe hlf_grow_ok
    mov r13, rsi
    add r13, 4095
    jc hlf_grow_overflow
    and r13, -4096
    test r13, r13
    jle hlf_grow_overflow
    mov rax, 0x7fffffffffffe000
    cmp r13, rax
    ja hlf_grow_overflow
    mov rdi, [r12]
    test rdi, rdi
    jz hlf_grow_first
    mov rsi, [r12 + 8]
    add rsi, 4096
    jc hlf_grow_overflow
    /* mremap requires one compatible VMA. Temporarily admit the old guard
     * under the exclusive lease, then restore a guard on either outcome. */
    mov edx, 3
    mov eax, 10
    syscall
    test rax, rax
    jnz hlf_grow_done
    mov rdi, [r12]
    mov rsi, [r12 + 8]
    add rsi, 4096
    lea rdx, [r13 + 4096]
    mov r10d, 1
    xor r8d, r8d
    mov eax, 25
    syscall
    cmp rax, -4095
    jae hlf_grow_remap_failed
    mov [r12], rax
    mov [r12 + 8], r13
    mov rdi, rax
    mov rsi, r13
    mov edx, 3
    mov eax, 10
    syscall
    test rax, rax
    jnz hlf_grow_done
    mov rdi, [r12]
    add rdi, r13
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    jmp hlf_grow_done
hlf_grow_remap_failed:
    mov rbp, rax
    mov rdi, [r12]
    add rdi, [r12 + 8]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    cmovz rax, rbp
    jmp hlf_grow_done
hlf_grow_first:
    cmp qword ptr [r12 + 8], 0
    jne hlf_grow_overflow
    mov rdi, r13
    call host_ledger_fs_map
    cmp rax, -4095
    jae hlf_grow_done
    mov [r12], rax
    mov [r12 + 8], r13
hlf_grow_ok:
    xor eax, eax
    jmp hlf_grow_done
hlf_grow_overflow:
    mov rax, -12
hlf_grow_done:
    HLF_RETURN

/* Validate the process owner without importing any external descriptor. */
hlf_context:
    test rdi, rdi
    jz hlf_context_invalid
    mov rax, 0x3130544355414a48 /* HJAUCT01 */
    cmp [rdi], rax
    jne hlf_context_invalid
    mov eax, 39
    syscall
    cmp [rdi + HLF_PID], rax
    jne hlf_context_invalid
    xor eax, eax
    ret
hlf_context_invalid:
    mov rax, -22
    ret

.global host_ledger_fs_create
host_ledger_fs_create:
    HLF_SAVE
    sub rsp, 48
    mov [rsp], rdi
    mov [rsp + 8], rsi
    mov [rsp + 16], rdx
    mov [rsp + 24], rcx
    mov [rsp + 32], r8
    mov [rsp + 40], r9
    test rdi, rdi
    jz hlf_create_invalid
    test rsi, rsi
    jz hlf_create_invalid
    test rdx, rdx
    jz hlf_create_invalid
    test rcx, rcx
    jz hlf_create_invalid
    test r8, r8
    jz hlf_create_invalid
    cmp r9, 1
    ja hlf_create_invalid
    mov edi, HLF_BYTES
    call host_ledger_fs_map
    cmp rax, -4095
    jae hlf_create_done
    mov r15, rax
    mov rax, 0x3130544355414a48
    mov [r15], rax
    lea rdi, [r15 + HLF_OWNER]
    mov rsi, rsp
    mov ecx, 6
    cld
    rep movsq
    mov eax, 39
    syscall
    mov [r15 + HLF_PID], rax
    mov rax, [r15 + HLF_CANONICAL]
    mov [r15 + HLF_CANONICAL_CONTEXT + 128], rax
    mov rax, [r15 + HLF_SECURE]
    mov [r15 + HLF_CANONICAL_CONTEXT + 64], rax
    mov qword ptr [r15 + HLF_CANONICAL_CONTEXT + 72], -1
    mov qword ptr [r15 + HLF_CANONICAL_CONTEXT + 80], -1
    mov rax, r15
    jmp hlf_create_done
hlf_create_invalid:
    mov rax, -22
hlf_create_done:
    add rsp, 48
    HLF_RETURN

/* A different thread waits for the existing lease. Reentrant invocation by
 * the lease's own thread refuses instead of replacing its borrowed result. */
hlf_acquire:
    mov eax, 186
    syscall
    mov rbp, rax
hlf_acquire_again:
    xor eax, eax
    mov edx, 1
    lock cmpxchg qword ptr [r15 + HLF_LOCK], rdx
    jz hlf_acquire_got
    cmp rax, 3
    je hlf_acquire_busy
    cmp rax, 4
    ja hlf_acquire_busy
    cmp [r15 + HLF_TID], rbp
    je hlf_acquire_busy
    mov rdx, rax
    lea rdi, [r15 + HLF_LOCK]
    mov esi, 128 /* FUTEX_WAIT_PRIVATE */
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 202
    syscall
    test rax, rax
    jz hlf_acquire_again
    cmp rax, -4
    je hlf_acquire_again
    cmp rax, -11
    je hlf_acquire_again
    ret
hlf_acquire_got:
    mov [r15 + HLF_TID], rbp
    xor eax, eax
    ret
hlf_acquire_busy:
    mov rax, -16
    ret

hlf_wake:
    lea rdi, [r15 + HLF_LOCK]
    mov esi, 129 /* FUTEX_WAKE_PRIVATE */
    mov edx, 0x7fffffff
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 202
    syscall
    ret

.global host_ledger_fs_invoke
host_ledger_fs_invoke:
    HLF_SAVE
    sub rsp, 128
    mov r15, rdi
    mov r12, rsi
    mov r13, rdx
    call hlf_context
    test rax, rax
    jnz hlf_invoke_early_invalid
    call hlf_acquire
    test rax, rax
    jnz hlf_invoke_early_resource
    mov [r15 + HLF_FRAME_STACK], rsp
    cmp qword ptr [r15 + HLF_POISON], 0
    jne hlf_invoke_poisoned
    mov qword ptr [r15 + HLF_EXTENT], 0
    mov qword ptr [r15 + HLF_CANONICAL_PENDING], 0
    mov qword ptr [r15 + HLF_NAMESPACE_ACTIVE], 0
    mov [r15 + HLF_INPUT_LENGTH], r13
    mov rax, [r15 + HLF_OWNER]
    mov [r15 + HLF_ACTIVE_ENTRY], rax
    lea rdi, [r15 + HLF_INPUT]
    mov rsi, r13
    test rsi, rsi
    jnz hlf_invoke_input_size
    mov esi, 1
hlf_invoke_input_size:
    call host_ledger_fs_grow
    test rax, rax
    jnz hlf_invoke_resource
    mov rdi, [r15 + HLF_INPUT]
    mov rsi, [r15 + HLF_INPUT_CAP]
    mov edx, 3
    mov eax, 10
    syscall
    test rax, rax
    jnz hlf_invoke_resource
    mov rdi, [r15 + HLF_INPUT]
    mov rsi, r12
    mov rcx, r13
    cld
    rep movsb
    mov rdi, [r15 + HLF_INPUT]
    mov rsi, [r15 + HLF_INPUT_CAP]
    mov edx, 1
    mov eax, 10
    syscall
    test rax, rax
    jnz hlf_invoke_resource
    lea rdi, [r15 + HLF_WORK]
    mov esi, 8192
    call host_ledger_fs_grow
    test rax, rax
    jnz hlf_invoke_resource
    lea rdi, [r15 + HLF_OUTPUT]
    mov esi, 16384
    call host_ledger_fs_grow
    test rax, rax
    jnz hlf_invoke_resource
hlf_invoke_again:
    mov rdi, [r15 + HLF_INPUT]
    mov rsi, [r15 + HLF_INPUT_LENGTH]
    mov rdx, [r15 + HLF_OUTPUT]
    mov rcx, [r15 + HLF_OUTPUT_CAP]
    mov r8, [r15 + HLF_WORK]
    mov r9, [r15 + HLF_WORK_CAP]
    call qword ptr [r15 + HLF_ACTIVE_ENTRY]
    mov edx, eax
    cmp rax, rdx
    jne hlf_invoke_bad
    mov rbx, [r15 + HLF_WORK]
    lea r14, [rbx + 256]
    cmp eax, 0xfffffff0
    je hlf_effect_admit
    cmp eax, 0xffffffed
    je hlf_namespace_return
    cmp qword ptr [r15 + HLF_NAMESPACE_ACTIVE], 0
    jne hlf_invoke_bad
    cmp eax, 0xffffffef
    je hlf_owner_grow_work
    cmp eax, 0xffffffee
    je hlf_owner_grow_output
    cmp eax, 0xffff0000
    jae hlf_invoke_abort
    cmp eax, 32
    jb hlf_invoke_bad
    cmp rax, [r15 + HLF_OUTPUT_CAP]
    ja hlf_invoke_bad
    mov rdx, [r15 + HLF_OUTPUT]
    mov rcx, 0x31303052464c5048 /* HPLFR001 */
    cmp [rdx], rcx
    je hlf_ledger_result
    mov rcx, 0x31304d4746435248 /* HRCFGM01 */
    cmp [rdx], rcx
    jne hlf_invoke_bad
    cmp qword ptr [rdx + 16], 0
    jne hlf_invoke_bad
    lea rcx, [rax - 32]
    cmp [rdx + 24], rcx
    jne hlf_invoke_bad
    cmp qword ptr [rdx + 8], 1
    ja hlf_invoke_bad
    je hlf_result_error
    cmp eax, 32
    jne hlf_invoke_bad
    cmp qword ptr [rbx + 128], 1
    jne hlf_invoke_bad
    jmp hlf_result_ready
hlf_result_error:
    mov qword ptr [rbx + 128], 0
hlf_result_ready:
    mov [r15 + HLF_EXTENT], rax
    mov qword ptr [r15 + HLF_LOCK], 2
    jmp hlf_invoke_return
/* The new byte frame carries opaque complete record bytes or original text.
 * It grants no audit publication readiness. Only HIA selects its status. */
hlf_ledger_result:
    cmp rax,64
    jb hlf_invoke_bad
    cmp qword ptr [rdx+8],1
    jne hlf_invoke_bad
    cmp qword ptr [rdx+16],3
    ja hlf_invoke_bad
    lea rcx,[rax-64]
    cmp [rdx+24],rcx
    jne hlf_invoke_bad
    mov rcx,[rdx+32]
    or rcx,[rdx+40]
    or rcx,[rdx+48]
    or rcx,[rdx+56]
    jnz hlf_invoke_bad
    mov rcx,[rdx+16]
    cmp rcx,1
    je hlf_ledger_empty
    cmp rcx,2
    jne hlf_ledger_admitted
hlf_ledger_empty:
    cmp rax,64
    jne hlf_invoke_bad
hlf_ledger_admitted:
    mov qword ptr [rbx+128],0
    jmp hlf_result_ready

hlf_namespace_return:
    cmp qword ptr [r15 + HLF_NAMESPACE_ACTIVE], 1
    jne hlf_invoke_bad
    mov qword ptr [r15 + HLF_NAMESPACE_ACTIVE], 0
    mov rax, [r15 + HLF_OWNER]
    mov [r15 + HLF_ACTIVE_ENTRY], rax
    jmp hlf_invoke_again
hlf_owner_grow_work:
    mov rsi, [rbx + 208]
    cmp rsi, [r15 + HLF_WORK_CAP]
    jbe hlf_invoke_bad
    lea rdi, [r15 + HLF_WORK]
    call host_ledger_fs_grow
    test rax, rax
    jnz hlf_invoke_resource
    jmp hlf_invoke_again
hlf_owner_grow_output:
    mov rsi, [rbx + 216]
    cmp rsi, [r15 + HLF_OUTPUT_CAP]
    jbe hlf_invoke_bad
    lea rdi, [r15 + HLF_OUTPUT]
    call host_ledger_fs_grow
    test rax, rax
    jnz hlf_invoke_resource
    jmp hlf_invoke_again

hlf_effect_admit:
    mov rax, 0x3130304155414a48 /* HJAUA001 */
    cmp [r14], rax
    jne hlf_invoke_bad
    mov rax, [r15 + HLF_SEQUENCE]
    inc rax
    jz hlf_invoke_bad
    cmp [r14 + 8], rax
    jne hlf_invoke_bad
    cmp [rbx + 16], rax
    jne hlf_invoke_bad
    mov [r15 + HLF_SEQUENCE], rax
    HLF_ZEROS 64,8
    mov rax, [r14 + 16]
    cmp rax, 1
    jb hlf_invoke_bad
    cmp rax, 23
    ja hlf_invoke_bad
    lea rdx, [rip + hlf_effect_table]
    movsxd rax, dword ptr [rdx + rax * 4 - 4]
    add rax, rdx
    jmp rax

/* Effect helpers only return admitted addresses and context-owned handles. */
hlf_span:
    mov rax, [r15 + HLF_WORK_CAP]
    cmp rdi, rax
    ja hlf_invoke_bad
    sub rax, rdi
    cmp rsi, rax
    ja hlf_invoke_bad
    mov rax, [r15 + HLF_WORK]
    add rax, rdi
    ret
hlf_path:
    mov rdx, rsi
    inc rsi
    jz hlf_invoke_bad
    call hlf_span
    cmp byte ptr [rax + rdx], 0
    jne hlf_invoke_bad
    xor ecx, ecx
hlf_path_next:
    cmp rcx, rdx
    je hlf_path_done
    cmp byte ptr [rax + rcx], 0
    je hlf_invoke_bad
    inc rcx
    jmp hlf_path_next
hlf_path_done:
    mov rsi, rdx
    ret
hlf_handle:
    test rdi, rdi
    jz hlf_invoke_bad
    lea rdx, [r15 + HLF_REGISTRY]
    mov ecx, HLF_HANDLES
hlf_handle_next:
    cmp [rdx], rdi
    je hlf_handle_found
    add rdx, 16
    dec ecx
    jnz hlf_handle_next
    jmp hlf_invoke_bad
hlf_handle_found:
    mov rax, [rdx + 8]
    cmp rax, 0x7fffffff
    ja hlf_invoke_bad
    ret
hlf_prepare_fd:
    cmp qword ptr [r15 + HLF_LIVE], HLF_HANDLES
    jae hlf_invoke_registry_full
    mov r13, [r15 + HLF_NEXT_HANDLE]
    inc r13
    jz hlf_invoke_registry_full
    lea r12, [r15 + HLF_REGISTRY]
    mov ecx, HLF_HANDLES
hlf_prepare_fd_next:
    cmp qword ptr [r12], 0
    je hlf_prepare_fd_done
    add r12, 16
    dec ecx
    jnz hlf_prepare_fd_next
    jmp hlf_invoke_bad
hlf_prepare_fd_done:
    ret
hlf_fd_return:
    test rax, rax
    js hlf_kernel_return
    cmp rax, 0x7fffffff
    ja hlf_invoke_bad
    mov [r12], r13
    mov [r12 + 8], rax
    mov [r15 + HLF_NEXT_HANDLE], r13
    inc qword ptr [r15 + HLF_LIVE]
    mov rax, r13
    jmp hlf_acknowledge_success
hlf_kernel_count_return:
    test rax, rax
    js hlf_kernel_return
    cmp rax, [r14 + 40]
    ja hlf_invoke_bad
hlf_kernel_return:
    test rax, rax
    jns hlf_acknowledge_success
    cmp rax, -4095
    jb hlf_invoke_bad
    neg rax
    mov [r14 + 80], rax
    xor eax, eax
hlf_acknowledge_success:
    mov [r14 + 72], rax
    mov rax, [r15 + HLF_SEQUENCE]
    mov [r14 + 64], rax
    jmp hlf_invoke_again

/* Closed effect implementations. No result/error is retried here. */
hlf_clock:
    cmp qword ptr [r14 + 32], 16
    jne hlf_invoke_bad
    HLF_ZEROS 40,3
    mov rdi, [r14 + 24]
    mov esi, 16
    call hlf_span
    mov rsi, rax
    xor edi, edi
    mov eax, 228
    syscall
    jmp hlf_kernel_return
hlf_mkdir:
    HLF_ZEROS 48,2
    HLF_U32 40
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call hlf_path
    mov rdi, rax
    mov rsi, [r14 + 40]
    mov eax, 83
    syscall
    jmp hlf_kernel_return
hlf_stat_path:
    HLF_ZEROS 56,1
    HLF_U32 48
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call hlf_path
    mov r12, rax
    mov rdi, [r14 + 40]
    mov esi, 144
    call hlf_span
    mov rdx, rax
    mov edi, -100
    mov rsi, r12
    mov r10, [r14 + 48]
    mov eax, 262
    syscall
    jmp hlf_kernel_return
hlf_open:
    HLF_ZEROS 56,1
    HLF_U32 40
    HLF_U32 48
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call hlf_path
    mov rbp, rax
    call hlf_prepare_fd
    mov edi, -100
    mov rsi, rbp
    mov rdx, [r14 + 40]
    mov r10, [r14 + 48]
    mov eax, 257
    syscall
    jmp hlf_fd_return
hlf_stat_fd:
    HLF_ZEROS 40,3
    mov rdi, [r14 + 24]
    call hlf_handle
    mov r12, rax
    mov rdi, [r14 + 32]
    mov esi, 144
    call hlf_span
    mov rdi, r12
    mov rsi, rax
    mov eax, 5
    syscall
    jmp hlf_kernel_return
hlf_uid:
    HLF_ZEROS 24,5
    mov eax, 107
    syscall
    jmp hlf_kernel_return
hlf_chmod:
    HLF_ZEROS 40,3
    HLF_U32 32
    mov rdi, [r14 + 24]
    call hlf_handle
    mov rdi, rax
    mov rsi, [r14 + 32]
    mov eax, 91
    syscall
    jmp hlf_kernel_return
hlf_write:
    HLF_ZEROS 48,2
    mov rdi, [r14 + 24]
    call hlf_handle
    mov r12, rax
    mov rdi, [r14 + 32]
    mov rsi, [r14 + 40]
    call hlf_span
    mov rdi, r12
    mov rsi, rax
    mov rdx, [r14 + 40]
    mov eax, 1
    syscall
    jmp hlf_kernel_count_return
hlf_fdatasync:
    HLF_ZEROS 32,4
    mov rdi, [r14 + 24]
    call hlf_handle
    mov rdi, rax
    mov eax, 75
    syscall
    jmp hlf_kernel_return
hlf_fsync:
    HLF_ZEROS 32,4
    mov rdi, [r14 + 24]
    call hlf_handle
    mov rdi, rax
    mov eax, 74
    syscall
    jmp hlf_kernel_return
hlf_close:
    HLF_ZEROS 32,4
    mov rdi, [r14 + 24]
    call hlf_handle
    mov qword ptr [rdx], 0
    mov qword ptr [rdx + 8], -1
    cmp qword ptr [r15 + HLF_LIVE], 0
    je hlf_invoke_bad
    dec qword ptr [r15 + HLF_LIVE]
    mov rdi, rax
    mov eax, 3
    syscall
    jmp hlf_kernel_return
hlf_inotify_init:
    HLF_ZEROS 32,4
    HLF_U32 24
    call hlf_prepare_fd
    mov rdi, [r14 + 24]
    mov eax, 294
    syscall
    jmp hlf_fd_return
hlf_inotify_add:
    HLF_ZEROS 48,2
    HLF_U32 40
    mov rdi, [r14 + 24]
    call hlf_handle
    mov r12, rax
    mov rdi, [r14 + 32]
    call hlf_handle
    mov r13, rax
    mov rdi, rsp
    lea rsi, [rip + hlf_proc_fd]
    mov ecx, 14
    cld
    rep movsb
    lea rdi, [rsp + 64]
    mov byte ptr [rdi], 0
    mov rax, r13
    mov r10d, 10
hlf_inotify_decimal:
    xor edx, edx
    div r10
    add dl, '0'
    dec rdi
    mov [rdi], dl
    test rax, rax
    jnz hlf_inotify_decimal
    mov rsi, rdi
    lea rcx, [rsp + 65]
    sub rcx, rsi
    lea rdi, [rsp + 14]
    rep movsb
    mov rdi, r12
    mov rsi, rsp
    mov rdx, [r14 + 40]
    mov eax, 254
    syscall
    test rax, rax
    js hlf_kernel_return
    cmp rax, 0x7fffffff
    ja hlf_invoke_bad
    jmp hlf_kernel_return
hlf_read:
    HLF_ZEROS 48,2
    mov rdi, [r14 + 24]
    call hlf_handle
    mov r12, rax
    mov rdi, [r14 + 32]
    mov rsi, [r14 + 40]
    call hlf_span
    mov rdi, r12
    mov rsi, rax
    mov rdx, [r14 + 40]
    xor eax, eax
    syscall
    jmp hlf_kernel_count_return
hlf_inotify_remove:
    HLF_ZEROS 40,3
    mov rax, [r14 + 32]
    cmp rax, 0x7fffffff
    ja hlf_invoke_bad
    mov rdi, [r14 + 24]
    call hlf_handle
    mov rdi, rax
    mov rsi, [r14 + 32]
    mov eax, 255
    syscall
    jmp hlf_kernel_return
hlf_getdents:
    HLF_ZEROS 48,2
    HLF_U32 40
    mov rdi, [r14 + 24]
    call hlf_handle
    mov r12, rax
    mov rdi, [r14 + 32]
    mov rsi, [r14 + 40]
    call hlf_span
    mov rdi, r12
    mov rsi, rax
    mov rdx, [r14 + 40]
    mov eax, 217
    syscall
    jmp hlf_kernel_count_return
hlf_open_dot:
    HLF_ZEROS 40,3
    HLF_U32 32
    mov rdi, [r14 + 24]
    call hlf_handle
    mov rbp, rax
    call hlf_prepare_fd
    mov rdi, rbp
    lea rsi, [rip + hlf_dot]
    mov rdx, [r14 + 32]
    xor r10d, r10d
    mov eax, 257
    syscall
    jmp hlf_fd_return
hlf_dup:
    HLF_ZEROS 32,4
    mov rdi, [r14 + 24]
    call hlf_handle
    mov rbp, rax
    call hlf_prepare_fd
    mov rdi, rbp
    mov esi, 1030
    xor edx, edx
    mov eax, 72
    syscall
    jmp hlf_fd_return

/* Op 23: rename two independently checked NUL-terminated workspace paths. */
hlf_rename:
    HLF_ZEROS 56,1
    mov rdi,[r14+24]
    mov rsi,[r14+32]
    call hlf_path
    mov r12,rax
    mov rdi,[r14+40]
    mov rsi,[r14+48]
    call hlf_path
    mov rdi,r12
    mov rsi,rax
    mov eax,82
    syscall
    jmp hlf_kernel_return

/* Canonicalization is an effectful fixed child. Preserve a complete result
 * and its input across output-growth retries, rather than reobserve paths. */
hlf_canonical:
    HLF_ZEROS 56,1
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call hlf_span
    mov r12, rax
    mov rdi, [r14 + 40]
    mov rsi, [r14 + 48]
    call hlf_span
    cmp qword ptr [r15 + HLF_CANONICAL_PENDING], 0
    jne hlf_canonical_retry
    lea rdi, [r15 + HLF_CANONICAL_CONTEXT]
    mov rsi, [r14 + 32]
    test rsi, rsi
    jnz hlf_canonical_input_size
    mov esi, 1
hlf_canonical_input_size:
    call host_ledger_fs_grow
    test rax, rax
    jnz hlf_invoke_resource
    mov rdi, [r15 + HLF_CANONICAL_CONTEXT]
    mov rsi, r12
    mov rcx, [r14 + 32]
    mov [r15 + HLF_CANONICAL_CONTEXT + 48], rcx
    cld
    rep movsb
    lea rdi, [r15 + HLF_CANONICAL_CONTEXT]
    call host_ledger_fs_canonical_run
    mov edx, eax
    cmp rax, rdx
    jne hlf_invoke_bad
    cmp eax, 0xffff0000
    jae hlf_invoke_abort
    cmp rax, 32
    jb hlf_invoke_bad
    cmp rax, [r15 + HLF_CANONICAL_CONTEXT + 40]
    ja hlf_invoke_bad
    mov rdx, [r15 + HLF_CANONICAL_CONTEXT + 32]
    mov rcx, 0x3130524c4e435248 /* HRCNLR01 */
    cmp [rdx], rcx
    jne hlf_invoke_bad
    lea rcx, [rax - 32]
    cmp [rdx + 16], rcx
    jne hlf_invoke_bad
    cmp qword ptr [rdx + 8], 1
    ja hlf_invoke_bad
    je hlf_canonical_error
    cmp qword ptr [rdx + 24], 0
    jne hlf_invoke_bad
    jmp hlf_canonical_full
hlf_canonical_error:
    mov rcx, [rdx + 24]
    cmp rcx, 65536
    je hlf_canonical_full
    dec rcx
    cmp rcx, 4094
    ja hlf_invoke_bad
hlf_canonical_full:
    mov [r15 + HLF_CANONICAL_CONTEXT + 136], rax
    mov qword ptr [r15 + HLF_CANONICAL_PENDING], 1
    jmp hlf_canonical_deliver
hlf_canonical_retry:
    mov rcx, [r14 + 32]
    cmp [r15 + HLF_CANONICAL_CONTEXT + 48], rcx
    jne hlf_invoke_bad
    mov rdi, [r15 + HLF_CANONICAL_CONTEXT]
    mov rsi, r12
    cld
    repe cmpsb
    jne hlf_invoke_bad
hlf_canonical_deliver:
    mov rax, [r15 + HLF_CANONICAL_CONTEXT + 136]
    cmp rax, [r14 + 48]
    ja hlf_acknowledge_success
    mov rcx, rax
    mov rsi, [r15 + HLF_CANONICAL_CONTEXT + 32]
    mov rdi, [r15 + HLF_WORK]
    add rdi, [r14 + 40]
    cld
    rep movsb
    mov qword ptr [r15 + HLF_CANONICAL_PENDING], 0
    jmp hlf_acknowledge_success

/* Pure children use independent writable arenas. Only a complete admitted
 * response is copied back; output-growth retries cannot emit partial bytes. */
hlf_sha:
    HLF_ZEROS 56,1
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call hlf_span
    mov r12, rax
    cmp qword ptr [r14 + 32], 24
    jb hlf_invoke_bad
    mov rcx, 0x314345444f435248 /* HRCODEC1 */
    cmp [r12], rcx
    jne hlf_invoke_bad
    cmp qword ptr [r12 + 16], 0
    jne hlf_invoke_bad
    mov r13, [r12 + 8]
    cmp r13, 3
    jb hlf_invoke_bad
    cmp r13, 5
    ja hlf_invoke_bad
    mov rdi, [r14 + 40]
    mov rsi, [r14 + 48]
    call hlf_span
    lea rdi, [r15 + HLF_SHA_WORK]
    mov esi, 4096
    call host_ledger_fs_grow
    test rax, rax
    jnz hlf_invoke_resource
    lea rdi, [r15 + HLF_PURE_OUTPUT]
    mov esi, 4096
    call host_ledger_fs_grow
    test rax, rax
    jnz hlf_invoke_resource
    mov rdi, r12
    mov rsi, [r14 + 32]
    mov rdx, [r15 + HLF_PURE_OUTPUT]
    mov rcx, [r15 + HLF_PURE_OUTPUT + 8]
    mov r8, [r15 + HLF_SHA_WORK]
    mov r9, [r15 + HLF_SHA_WORK + 8]
    call qword ptr [r15 + HLF_SHA]
    mov edx, eax
    cmp rax, rdx
    jne hlf_invoke_bad
    cmp eax, 0xffff0000
    jae hlf_invoke_abort
    cmp r13, 5
    je hlf_sha_digest
    cmp eax, 128
    jne hlf_invoke_bad
    mov rdx, [r15 + HLF_PURE_OUTPUT]
    mov rcx, 0x3136353241485348 /* HSHA2561 */
    cmp [rdx], rcx
    jne hlf_invoke_bad
    jmp hlf_pure_deliver
hlf_sha_digest:
    cmp eax, 32
    jne hlf_invoke_bad
    jmp hlf_pure_deliver
hlf_errno:
    HLF_ZEROS 56,1
    cmp qword ptr [r14 + 32], 16
    jne hlf_invoke_bad
    mov rdi, [r14 + 24]
    mov esi, 16
    call hlf_span
    mov r12, rax
    mov rcx, 0x3130515245444d48 /* HMDERQ01 */
    cmp [r12], rcx
    jne hlf_invoke_bad
    mov r13, [r12 + 8]
    lea rax, [r13 - 1]
    cmp rax, 4094
    ja hlf_invoke_bad
    mov rdi, [r14 + 40]
    mov rsi, [r14 + 48]
    call hlf_span
    lea rdi, [r15 + HLF_ERRNO_WORK]
    mov esi, 4096
    call host_ledger_fs_grow
    test rax, rax
    jnz hlf_invoke_resource
    lea rdi, [r15 + HLF_PURE_OUTPUT]
    mov esi, 4096
    call host_ledger_fs_grow
    test rax, rax
    jnz hlf_invoke_resource
    mov rdi, r12
    mov esi, 16
    mov rdx, [r15 + HLF_PURE_OUTPUT]
    mov rcx, [r15 + HLF_PURE_OUTPUT + 8]
    mov r8, [r15 + HLF_ERRNO_WORK]
    mov r9, [r15 + HLF_ERRNO_WORK + 8]
    call qword ptr [r15 + HLF_ERRNO]
    mov edx, eax
    cmp rax, rdx
    jne hlf_invoke_bad
    cmp eax, 0xffff0000
    jae hlf_invoke_abort
    cmp eax, 24
    jb hlf_invoke_bad
    cmp rax, [r15 + HLF_PURE_OUTPUT + 8]
    ja hlf_invoke_bad
    mov rdx, [r15 + HLF_PURE_OUTPUT]
    mov rcx, 0x3130525245444d48 /* HMDERR01 */
    cmp [rdx], rcx
    jne hlf_invoke_bad
    cmp [rdx + 8], r13
    jne hlf_invoke_bad
    lea rcx, [rax - 24]
    cmp [rdx + 16], rcx
    jne hlf_invoke_bad
hlf_pure_deliver:
    cmp rax, [r14 + 48]
    ja hlf_acknowledge_success
    mov rcx, rax
    mov rsi, [r15 + HLF_PURE_OUTPUT]
    mov rdi, [r15 + HLF_WORK]
    add rdi, [r14 + 40]
    cld
    rep movsb
    jmp hlf_acknowledge_success

/* Namespace shares the owner's buffers and monotonically increasing effect
 * chain. Its AGAIN return never restores this older outer acknowledgement. */
hlf_namespace:
    HLF_ZEROS 24,5
    cmp qword ptr [r15 + HLF_NAMESPACE_ACTIVE], 0
    jne hlf_invoke_bad
    cmp qword ptr [r15 + HLF_CANONICAL_PENDING], 0
    jne hlf_invoke_bad
    mov rax, [r15 + HLF_SEQUENCE]
    mov [r14 + 64], rax
    mov qword ptr [r15 + HLF_NAMESPACE_ACTIVE], 1
    mov rax, [r15 + HLF_NAMESPACE]
    mov [r15 + HLF_ACTIVE_ENTRY], rax
    jmp hlf_invoke_again

hlf_invoke_registry_full:
    mov rax, -24
hlf_invoke_resource:
    mov [r15 + HLF_NATIVE_ERRNO], rax
    mov eax, HLF_RESOURCE
    jmp hlf_invoke_abort
hlf_invoke_bad:
    mov eax, HLF_FAULT
hlf_invoke_abort:
    mov [r15 + HLF_NATIVE_RETURN], rax
    mov rsp, [r15 + HLF_FRAME_STACK]
    mov rbx, [r15 + HLF_WORK]
    test rbx, rbx
    jz hlf_abort_no_work
    mov qword ptr [rbx + 128], 0
hlf_abort_no_work:
    mov qword ptr [r15 + HLF_POISON], 1
    mov qword ptr [r15 + HLF_EXTENT], 0
    mov qword ptr [r15 + HLF_CANONICAL_PENDING], 0
    call hlf_cleanup_descriptors
    jmp hlf_invoke_unlock
hlf_invoke_poisoned:
    mov eax, HLF_RESOURCE
    mov [r15 + HLF_NATIVE_RETURN], rax
hlf_invoke_unlock:
    mov qword ptr [r15 + HLF_TID], 0
    mov qword ptr [r15 + HLF_LOCK], 0
    call hlf_wake
    mov rax, [r15 + HLF_NATIVE_RETURN]
    jmp hlf_invoke_return
hlf_invoke_early_invalid:
    mov eax, 0xffffffff
    jmp hlf_invoke_return
hlf_invoke_early_resource:
    mov eax, HLF_RESOURCE
hlf_invoke_return:
    add rsp, 128
    HLF_RETURN

.global host_ledger_fs_output
host_ledger_fs_output:
    sub rsp, 8
    call hlf_context
    add rsp, 8
    test rax, rax
    jnz hlf_output_none
    cmp qword ptr [rdi + HLF_LOCK], 2
    jne hlf_output_none
    mov rax, [rdi + HLF_OUTPUT]
    ret
hlf_output_none:
    xor eax, eax
    ret

.global host_ledger_fs_release
host_ledger_fs_release:
    HLF_SAVE
    mov r15, rdi
    call hlf_context
    test rax, rax
    jnz hlf_release_done
    mov eax, 2
    mov edx, 4
    lock cmpxchg qword ptr [r15 + HLF_LOCK], rdx
    jne hlf_release_invalid
    mov qword ptr [r15 + HLF_EXTENT], 0
    mov qword ptr [r15 + HLF_TID], 0
    mov qword ptr [r15 + HLF_LOCK], 0
    call hlf_wake
    test rax, rax
    js hlf_release_done
    xor eax, eax
    jmp hlf_release_done
hlf_release_invalid:
    mov rax, -22
hlf_release_done:
    HLF_RETURN

/* Every close retires its handle first, even on EINTR/EBADF. No close retry. */
hlf_cleanup_descriptors:
    HLF_SAVE
    xor ebp, ebp
    lea r12, [r15 + HLF_REGISTRY]
    mov r13d, HLF_HANDLES
hlf_cleanup_registry:
    cmp qword ptr [r12], 0
    je hlf_cleanup_registry_next
    mov rdi, [r12 + 8]
    mov qword ptr [r12], 0
    mov qword ptr [r12 + 8], -1
    mov eax, 3
    syscall
    test rax, rax
    jz hlf_cleanup_registry_next
    test rbp, rbp
    cmovz rbp, rax
hlf_cleanup_registry_next:
    add r12, 16
    dec r13d
    jnz hlf_cleanup_registry
    mov qword ptr [r15 + HLF_LIVE], 0
    lea r12, [r15 + HLF_CANONICAL_CONTEXT + 72]
    mov r13d, 2
hlf_cleanup_canonical:
    mov rdi, [r12]
    cmp rdi, -1
    je hlf_cleanup_canonical_next
    mov qword ptr [r12], -1
    mov eax, 3
    syscall
    test rax, rax
    jz hlf_cleanup_canonical_next
    test rbp, rbp
    cmovz rbp, rax
hlf_cleanup_canonical_next:
    add r12, 8
    dec r13d
    jnz hlf_cleanup_canonical
    mov rax, rbp
    HLF_RETURN

.global host_ledger_fs_destroy
host_ledger_fs_destroy:
    HLF_SAVE
    mov r15, rdi
    call hlf_context
    test rax, rax
    jnz hlf_destroy_done
    xor eax, eax
    mov edx, 3
    lock cmpxchg qword ptr [r15 + HLF_LOCK], rdx
    jne hlf_destroy_busy
    call hlf_cleanup_descriptors
    mov rbp, rax
    lea r12, [rip + hlf_owned_pairs]
    mov r13d, 9
hlf_destroy_pair:
    mov rax, [r12]
    lea rbx, [r15 + rax]
    mov rdi, [rbx]
    test rdi, rdi
    jz hlf_destroy_pair_next
    mov rsi, [rbx + 8]
    add rsi, 4096
    jc hlf_destroy_pair_invalid
    mov eax, 11
    syscall
    test rax, rax
    jnz hlf_destroy_pair_failed
    mov qword ptr [rbx], 0
    mov qword ptr [rbx + 8], 0
    jmp hlf_destroy_pair_next
hlf_destroy_pair_invalid:
    mov rax, -22
hlf_destroy_pair_failed:
    test rbp, rbp
    cmovz rbp, rax
hlf_destroy_pair_next:
    add r12, 8
    dec r13d
    jnz hlf_destroy_pair
    test rbp, rbp
    jnz hlf_destroy_retained
    mov rdi, r15
    mov esi, HLF_BYTES + 4096
    mov eax, 11
    syscall
    test rax, rax
    jz hlf_destroy_done
    mov rbp, rax
hlf_destroy_retained:
    mov qword ptr [r15 + HLF_POISON], 1
    mov qword ptr [r15 + HLF_LOCK], 0
    mov rax, rbp
    jmp hlf_destroy_done
hlf_destroy_busy:
    mov rax, -16
hlf_destroy_done:
    HLF_RETURN

.balign 8
hlf_owned_pairs:
    .quad HLF_INPUT, HLF_WORK, HLF_OUTPUT, HLF_SHA_WORK, HLF_ERRNO_WORK, HLF_PURE_OUTPUT
    .quad HLF_CANONICAL_CONTEXT, HLF_CANONICAL_CONTEXT + 16, HLF_CANONICAL_CONTEXT + 32
.balign 4
hlf_effect_table:
    .long hlf_clock - hlf_effect_table, hlf_mkdir - hlf_effect_table
    .long hlf_stat_path - hlf_effect_table, hlf_open - hlf_effect_table
    .long hlf_stat_fd - hlf_effect_table, hlf_uid - hlf_effect_table
    .long hlf_chmod - hlf_effect_table, hlf_write - hlf_effect_table
    .long hlf_fdatasync - hlf_effect_table, hlf_fsync - hlf_effect_table
    .long hlf_close - hlf_effect_table, hlf_inotify_init - hlf_effect_table
    .long hlf_inotify_add - hlf_effect_table, hlf_read - hlf_effect_table
    .long hlf_inotify_remove - hlf_effect_table, hlf_canonical - hlf_effect_table
    .long hlf_getdents - hlf_effect_table, hlf_open_dot - hlf_effect_table
    .long hlf_sha - hlf_effect_table, hlf_dup - hlf_effect_table
    .long hlf_namespace - hlf_effect_table, hlf_errno - hlf_effect_table
    .long hlf_rename - hlf_effect_table
hlf_dot:
    .asciz "."
hlf_proc_fd:
    .ascii "/proc/self/fd/"
.section .note.GNU-stack,"",@progbits
