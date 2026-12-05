/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Fixed Linux x86-64 storage/effect boundary for the HIA jobs audit owner.
 * HIA selects all filesystem policy, append ordering, retry and namespace
 * decisions. This boundary admits byte spans, owns descriptors and dispatches
 * only the twenty-two declared effects and five fixed HIA entries. */
.intel_syntax noprefix
.section .text
.equ JA_BYTES, 16384
.equ JA_OWNER, 8
.equ JA_CANONICAL, 16
.equ JA_SHA, 24
.equ JA_NAMESPACE, 32
.equ JA_ERRNO, 40
.equ JA_SECURE, 48
.equ JA_PID, 56
.equ JA_LOCK, 64
.equ JA_TID, 72
.equ JA_INPUT, 80
.equ JA_INPUT_CAP, 88
.equ JA_INPUT_LENGTH, 96
.equ JA_WORK, 104
.equ JA_WORK_CAP, 112
.equ JA_OUTPUT, 120
.equ JA_OUTPUT_CAP, 128
.equ JA_EXTENT, 136
.equ JA_SEQUENCE, 144
.equ JA_NEXT_HANDLE, 152
.equ JA_LIVE, 160
.equ JA_POISON, 168
.equ JA_NATIVE_ERRNO, 176
.equ JA_ACTIVE_ENTRY, 184
.equ JA_CANONICAL_PENDING, 192
.equ JA_SHA_WORK, 200
.equ JA_NAMESPACE_ACTIVE, 216
.equ JA_FRAME_STACK, 224
.equ JA_ERRNO_WORK, 232
.equ JA_PURE_OUTPUT, 248
.equ JA_NATIVE_RETURN, 264
.equ JA_CANONICAL_CONTEXT, 512
.equ JA_REGISTRY, 4096
.equ JA_HANDLES, 512
.equ JA_FAULT, 0xfffffff9
.equ JA_RESOURCE, 0xfffffffc

.macro JA_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
.endm
.macro JA_RETURN
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro JA_ZEROS offset,count
    lea rax, [r14 + \offset]
    mov ecx, \count
.Lja_zero_\@:
    cmp qword ptr [rax], 0
    jne ja_invoke_bad
    add rax, 8
    dec ecx
    jnz .Lja_zero_\@
.endm
.macro JA_U32 offset
    mov rax, [r14 + \offset]
    mov edx, eax
    cmp rax, rdx
    jne ja_invoke_bad
.endm

/* Guarded anonymous storage. All capacities are checked page multiples. */
host_service_timed_retained_base_map:
    JA_SAVE
    mov r12, rdi
    test r12, r12
    jz ja_map_invalid
    test r12, 4095
    jnz ja_map_invalid
    lea rsi, [r12 + 4096]
    cmp rsi, r12
    jbe ja_map_invalid
    test rsi, rsi
    js ja_map_invalid
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae ja_map_done
    mov r13, rax
    lea rdi, [rax + r12]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    jnz ja_map_guard_failed
    mov rax, r13
    jmp ja_map_done
ja_map_guard_failed:
    mov rbp, rax
    mov rdi, r13
    lea rsi, [r12 + 4096]
    mov eax, 11
    syscall
    mov rax, rbp
    jmp ja_map_done
ja_map_invalid:
    mov rax, -12
ja_map_done:
    JA_RETURN

/* rdi points to an owned pointer/capacity pair, rsi is the required extent.
 * mremap updates ownership before either protection syscall can fail, so a
 * later fault can still destroy the complete actual mapping. */
host_service_timed_retained_base_grow:
    JA_SAVE
    mov r12, rdi
    cmp rsi, [r12 + 8]
    jbe ja_grow_ok
    mov r13, rsi
    add r13, 4095
    jc ja_grow_overflow
    and r13, -4096
    test r13, r13
    jle ja_grow_overflow
    mov rax, 0x7fffffffffffe000
    cmp r13, rax
    ja ja_grow_overflow
    mov rdi, [r12]
    test rdi, rdi
    jz ja_grow_first
    mov rsi, [r12 + 8]
    add rsi, 4096
    jc ja_grow_overflow
    /* mremap requires one compatible VMA. Temporarily admit the old guard
     * under the exclusive lease, then restore a guard on either outcome. */
    mov edx, 3
    mov eax, 10
    syscall
    test rax, rax
    jnz ja_grow_done
    mov rdi, [r12]
    mov rsi, [r12 + 8]
    add rsi, 4096
    lea rdx, [r13 + 4096]
    mov r10d, 1
    xor r8d, r8d
    mov eax, 25
    syscall
    cmp rax, -4095
    jae ja_grow_remap_failed
    mov [r12], rax
    mov [r12 + 8], r13
    mov rdi, rax
    mov rsi, r13
    mov edx, 3
    mov eax, 10
    syscall
    test rax, rax
    jnz ja_grow_done
    mov rdi, [r12]
    add rdi, r13
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    jmp ja_grow_done
ja_grow_remap_failed:
    mov rbp, rax
    mov rdi, [r12]
    add rdi, [r12 + 8]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    cmovz rax, rbp
    jmp ja_grow_done
ja_grow_first:
    cmp qword ptr [r12 + 8], 0
    jne ja_grow_overflow
    mov rdi, r13
    call host_service_timed_retained_base_map
    cmp rax, -4095
    jae ja_grow_done
    mov [r12], rax
    mov [r12 + 8], r13
ja_grow_ok:
    xor eax, eax
    jmp ja_grow_done
ja_grow_overflow:
    mov rax, -12
ja_grow_done:
    JA_RETURN

/* Validate the process owner without importing any external descriptor. */
ja_context:
    test rdi, rdi
    jz ja_context_invalid
    mov rax, 0x3130544355414a48 /* HJAUCT01 */
    cmp [rdi], rax
    jne ja_context_invalid
    mov eax, 39
    syscall
    cmp [rdi + JA_PID], rax
    jne ja_context_invalid
    xor eax, eax
    ret
ja_context_invalid:
    mov rax, -22
    ret

.global host_service_timed_retained_base_create
host_service_timed_retained_base_create:
    JA_SAVE
    sub rsp, 48
    mov [rsp], rdi
    mov [rsp + 8], rsi
    mov [rsp + 16], rdx
    mov [rsp + 24], rcx
    mov [rsp + 32], r8
    mov [rsp + 40], r9
    test rdi, rdi
    jz ja_create_invalid
    test rsi, rsi
    jz ja_create_invalid
    test rdx, rdx
    jz ja_create_invalid
    test rcx, rcx
    jz ja_create_invalid
    test r8, r8
    jz ja_create_invalid
    cmp r9, 1
    ja ja_create_invalid
    mov edi, JA_BYTES
    call host_service_timed_retained_base_map
    cmp rax, -4095
    jae ja_create_done
    mov r15, rax
    mov rax, 0x3130544355414a48
    mov [r15], rax
    lea rdi, [r15 + JA_OWNER]
    mov rsi, rsp
    mov ecx, 6
    cld
    rep movsq
    mov eax, 39
    syscall
    mov [r15 + JA_PID], rax
    mov rax, [r15 + JA_CANONICAL]
    mov [r15 + JA_CANONICAL_CONTEXT + 128], rax
    mov rax, [r15 + JA_SECURE]
    mov [r15 + JA_CANONICAL_CONTEXT + 64], rax
    mov qword ptr [r15 + JA_CANONICAL_CONTEXT + 72], -1
    mov qword ptr [r15 + JA_CANONICAL_CONTEXT + 80], -1
    mov rax, r15
    jmp ja_create_done
ja_create_invalid:
    mov rax, -22
ja_create_done:
    add rsp, 48
    JA_RETURN

/* A different thread waits for the existing lease. Reentrant invocation by
 * the lease's own thread refuses instead of replacing its borrowed result. */
ja_acquire:
    mov eax, 186
    syscall
    mov rbp, rax
ja_acquire_again:
    xor eax, eax
    mov edx, 1
    lock cmpxchg qword ptr [r15 + JA_LOCK], rdx
    jz ja_acquire_got
    cmp rax, 3
    je ja_acquire_busy
    cmp rax, 4
    ja ja_acquire_busy
    cmp [r15 + JA_TID], rbp
    je ja_acquire_busy
    mov rdx, rax
    lea rdi, [r15 + JA_LOCK]
    mov esi, 128 /* FUTEX_WAIT_PRIVATE */
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 202
    syscall
    test rax, rax
    jz ja_acquire_again
    cmp rax, -4
    je ja_acquire_again
    cmp rax, -11
    je ja_acquire_again
    ret
ja_acquire_got:
    mov [r15 + JA_TID], rbp
    xor eax, eax
    ret
ja_acquire_busy:
    mov rax, -16
    ret

ja_wake:
    lea rdi, [r15 + JA_LOCK]
    mov esi, 129 /* FUTEX_WAKE_PRIVATE */
    mov edx, 0x7fffffff
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 202
    syscall
    ret

.global host_service_timed_retained_base_invoke
host_service_timed_retained_base_invoke:
    JA_SAVE
    sub rsp, 128
    mov r15, rdi
    mov r12, rsi
    mov r13, rdx
    call ja_context
    test rax, rax
    jnz ja_invoke_early_invalid
    call ja_acquire
    test rax, rax
    jnz ja_invoke_early_resource
    mov [r15 + JA_FRAME_STACK], rsp
    cmp qword ptr [r15 + JA_POISON], 0
    jne ja_invoke_poisoned
    mov qword ptr [r15 + JA_EXTENT], 0
    mov qword ptr [r15 + JA_CANONICAL_PENDING], 0
    mov qword ptr [r15 + JA_NAMESPACE_ACTIVE], 0
    mov [r15 + JA_INPUT_LENGTH], r13
    mov rax, [r15 + JA_OWNER]
    mov [r15 + JA_ACTIVE_ENTRY], rax
    lea rdi, [r15 + JA_INPUT]
    mov rsi, r13
    test rsi, rsi
    jnz ja_invoke_input_size
    mov esi, 1
ja_invoke_input_size:
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz ja_invoke_resource
    mov rdi, [r15 + JA_INPUT]
    mov rsi, [r15 + JA_INPUT_CAP]
    mov edx, 3
    mov eax, 10
    syscall
    test rax, rax
    jnz ja_invoke_resource
    mov rdi, [r15 + JA_INPUT]
    mov rsi, r12
    mov rcx, r13
    cld
    rep movsb
    mov rdi, [r15 + JA_INPUT]
    mov rsi, [r15 + JA_INPUT_CAP]
    mov edx, 1
    mov eax, 10
    syscall
    test rax, rax
    jnz ja_invoke_resource
    lea rdi, [r15 + JA_WORK]
    mov esi, 8192
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz ja_invoke_resource
    lea rdi, [r15 + JA_OUTPUT]
    mov esi, 16384
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz ja_invoke_resource
ja_invoke_again:
    mov rdi, [r15 + JA_INPUT]
    mov rsi, [r15 + JA_INPUT_LENGTH]
    mov rdx, [r15 + JA_OUTPUT]
    mov rcx, [r15 + JA_OUTPUT_CAP]
    mov r8, [r15 + JA_WORK]
    mov r9, [r15 + JA_WORK_CAP]
    call qword ptr [r15 + JA_ACTIVE_ENTRY]
    mov edx, eax
    cmp rax, rdx
    jne ja_invoke_bad
    mov rbx, [r15 + JA_WORK]
    lea r14, [rbx + 256]
    cmp eax, 0xfffffff0
    je ja_effect_admit
    cmp eax, 0xffffffed
    je ja_namespace_return
    cmp qword ptr [r15 + JA_NAMESPACE_ACTIVE], 0
    jne ja_invoke_bad
    cmp eax, 0xffffffef
    je ja_owner_grow_work
    cmp eax, 0xffffffee
    je ja_owner_grow_output
    cmp eax, 0xffff0000
    jae ja_invoke_abort
    cmp eax, 32
    jb ja_invoke_bad
    cmp rax, [r15 + JA_OUTPUT_CAP]
    ja ja_invoke_bad
    mov rdx, [r15 + JA_OUTPUT]
    mov rcx, 0x313053524c424f48 /* HOBLRS01 */
    cmp [rdx],rcx
    je ba_result
    mov rcx, 0x313053524e505048 /* HPPNRS01 */
    cmp [rdx],rcx
    je pn_command_result
    mov rcx, 0x313053524d505048 /* HPPMRS01 */
    cmp [rdx],rcx
    je pn_helper_result
    mov rcx, 0x313053524d435048 /* HPCMRS01 */
    cmp [rdx],rcx
    je ph_helper_result
    mov rcx, 0x3130535243504f48 /* HOPCRS01 */
    cmp [rdx], rcx
    je pc_command_result
    mov rcx, 0x3130535243424f48 /* HOBCRS01 */
    cmp [rdx], rcx
    je ca_command_result
    mov rcx, 0x3130535249424f48 /* HOBIRS01 */
    cmp [rdx], rcx
    je ja_observation_result
    mov rcx, 0x31304d4746435248 /* HRCFGM01 */
    cmp [rdx], rcx
    jne ja_invoke_bad
    cmp qword ptr [rdx + 16], 0
    jne ja_invoke_bad
    lea rcx, [rax - 32]
    cmp [rdx + 24], rcx
    jne ja_invoke_bad
    cmp qword ptr [rdx + 8], 1
    ja ja_invoke_bad
    je ja_result_error
    cmp eax, 32
    jne ja_invoke_bad
    cmp qword ptr [rbx + 128], 1
    jne ja_invoke_bad
    jmp ja_result_ready
/* A separate complete raw-observation response. Original audit result
 * admission remains intact above. This branch does not interpret file data. */
ja_observation_result:
    cmp eax, 64
    jb ja_invoke_bad
    mov rcx, [rdx + 8]
    dec rcx
    cmp rcx, 6
    ja ja_invoke_bad
    cmp qword ptr [rdx + 16], 1
    ja ja_invoke_bad
    lea rcx, [rax - 64]
    cmp [rdx + 32], rcx
    jne ja_invoke_bad
    cmp qword ptr [rdx + 40], 0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 48], 0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 56], 0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_LIVE], 0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 16], 0
    jne ja_observation_error
    cmp qword ptr [rdx + 24], 0
    jne ja_invoke_bad
    jmp ja_result_ready
ja_observation_error:
    cmp eax, 64
    jne ja_invoke_bad
    mov rcx, [rdx + 24]
    dec rcx
    cmp rcx, 4094
    ja ja_invoke_bad
    jmp ja_result_ready
ja_result_error:
    mov qword ptr [rbx + 128], 0
ja_result_ready:
    cmp qword ptr [r15 + BA_PENDING],0
    jne ja_invoke_bad
    mov [r15 + JA_EXTENT], rax
    mov qword ptr [r15 + JA_LOCK], 2
    jmp ja_invoke_return
ja_namespace_return:
    cmp qword ptr [r15 + JA_NAMESPACE_ACTIVE], 1
    jne ja_invoke_bad
    mov qword ptr [r15 + JA_NAMESPACE_ACTIVE], 0
    mov rax, [r15 + JA_OWNER]
    mov [r15 + JA_ACTIVE_ENTRY], rax
    jmp ja_invoke_again
ja_owner_grow_work:
    mov rsi, [rbx + 208]
    cmp rsi, [r15 + JA_WORK_CAP]
    jbe ja_invoke_bad
    lea rdi, [r15 + JA_WORK]
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz ja_invoke_resource
    jmp ja_invoke_again
ja_owner_grow_output:
    mov rsi, [rbx + 216]
    cmp rsi, [r15 + JA_OUTPUT_CAP]
    jbe ja_invoke_bad
    lea rdi, [r15 + JA_OUTPUT]
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz ja_invoke_resource
    jmp ja_invoke_again

ja_effect_admit:
    mov rax, 0x3130304155414a48 /* HJAUA001 */
    cmp [r14], rax
    jne ja_invoke_bad
    mov rax, [r15 + JA_SEQUENCE]
    inc rax
    jz ja_invoke_bad
    cmp [r14 + 8], rax
    jne ja_invoke_bad
    cmp [rbx + 16], rax
    jne ja_invoke_bad
    mov [r15 + JA_SEQUENCE], rax
    JA_ZEROS 64,8
    mov rax, [r14 + 16]
    cmp rax, 1
    jb ja_invoke_bad
    cmp rax, 45
    ja ja_invoke_bad
    lea rdx, [rip + ja_effect_table]
    movsxd rax, dword ptr [rdx + rax * 4 - 4]
    add rax, rdx
    jmp rax

/* Effect helpers only return admitted addresses and context-owned handles. */
ja_span:
    mov rax, [r15 + JA_WORK_CAP]
    cmp rdi, rax
    ja ja_invoke_bad
    sub rax, rdi
    cmp rsi, rax
    ja ja_invoke_bad
    mov rax, [r15 + JA_WORK]
    add rax, rdi
    ret
ja_path:
    mov rdx, rsi
    inc rsi
    jz ja_invoke_bad
    call ja_span
    cmp byte ptr [rax + rdx], 0
    jne ja_invoke_bad
    xor ecx, ecx
ja_path_next:
    cmp rcx, rdx
    je ja_path_done
    cmp byte ptr [rax + rcx], 0
    je ja_invoke_bad
    inc rcx
    jmp ja_path_next
ja_path_done:
    mov rsi, rdx
    ret
ja_handle:
    test rdi, rdi
    jz ja_invoke_bad
    lea rdx, [r15 + JA_REGISTRY]
    mov ecx, JA_HANDLES
ja_handle_next:
    cmp [rdx], rdi
    je ja_handle_found
    add rdx, 16
    dec ecx
    jnz ja_handle_next
    jmp ja_invoke_bad
ja_handle_found:
    mov rax, [rdx + 8]
    cmp rax, 0x7fffffff
    ja ja_invoke_bad
    ret
ja_prepare_fd:
    cmp qword ptr [r15 + JA_LIVE], JA_HANDLES
    jae ja_invoke_registry_full
    mov r13, [r15 + JA_NEXT_HANDLE]
    inc r13
    jz ja_invoke_registry_full
    lea r12, [r15 + JA_REGISTRY]
    mov ecx, JA_HANDLES
ja_prepare_fd_next:
    cmp qword ptr [r12], 0
    je ja_prepare_fd_done
    add r12, 16
    dec ecx
    jnz ja_prepare_fd_next
    jmp ja_invoke_bad
ja_prepare_fd_done:
    ret
ja_fd_return:
    test rax, rax
    js ja_kernel_return
    cmp rax, 0x7fffffff
    ja ja_invoke_bad
    mov [r12], r13
    mov [r12 + 8], rax
    mov [r15 + JA_NEXT_HANDLE], r13
    inc qword ptr [r15 + JA_LIVE]
    mov rax, r13
    jmp ja_acknowledge_success
ja_kernel_count_return:
    test rax, rax
    js ja_kernel_return
    cmp rax, [r14 + 40]
    ja ja_invoke_bad
ja_kernel_return:
    test rax, rax
    jns ja_acknowledge_success
    cmp rax, -4095
    jb ja_invoke_bad
    neg rax
    mov [r14 + 80], rax
    xor eax, eax
ja_acknowledge_success:
    mov [r14 + 72], rax
    mov rax, [r15 + JA_SEQUENCE]
    mov [r14 + 64], rax
    jmp ja_invoke_again

/* Closed effect implementations. No result/error is retried here. */
ja_clock:
    cmp qword ptr [r14 + 32], 16
    jne ja_invoke_bad
    JA_ZEROS 40,3
    mov rdi, [r14 + 24]
    mov esi, 16
    call ja_span
    mov rsi, rax
    xor edi, edi
    mov eax, 228
    syscall
    jmp ja_kernel_return
/* The sole new effect writes the exact Linux utsname structure. */
ja_uname:
    cmp qword ptr [r14 + 32], 390
    jne ja_invoke_bad
    JA_ZEROS 40,3
    mov rdi, [r14 + 24]
    mov esi, 390
    call ja_span
    mov rdi, rax
    mov eax, 63
    syscall
    jmp ja_kernel_return
ja_mkdir:
    JA_ZEROS 48,2
    JA_U32 40
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call ja_path
    mov rdi, rax
    mov rsi, [r14 + 40]
    mov eax, 83
    syscall
    jmp ja_kernel_return
ja_stat_path:
    JA_ZEROS 56,1
    JA_U32 48
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call ja_path
    mov r12, rax
    mov rdi, [r14 + 40]
    mov esi, 144
    call ja_span
    mov rdx, rax
    mov edi, -100
    mov rsi, r12
    mov r10, [r14 + 48]
    mov eax, 262
    syscall
    jmp ja_kernel_return
ja_open:
    JA_ZEROS 56,1
    JA_U32 40
    JA_U32 48
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call ja_path
    mov rbp, rax
    call ja_prepare_fd
    mov edi, -100
    mov rsi, rbp
    mov rdx, [r14 + 40]
    mov r10, [r14 + 48]
    mov eax, 257
    syscall
    jmp ja_fd_return
ja_stat_fd:
    JA_ZEROS 40,3
    mov rdi, [r14 + 24]
    call ja_handle
    mov r12, rax
    mov rdi, [r14 + 32]
    mov esi, 144
    call ja_span
    mov rdi, r12
    mov rsi, rax
    mov eax, 5
    syscall
    jmp ja_kernel_return
ja_uid:
    JA_ZEROS 24,5
    mov eax, 107
    syscall
    jmp ja_kernel_return
ja_chmod:
    JA_ZEROS 40,3
    JA_U32 32
    mov rdi, [r14 + 24]
    call ja_handle
    mov rdi, rax
    mov rsi, [r14 + 32]
    mov eax, 91
    syscall
    jmp ja_kernel_return
ja_write:
    JA_ZEROS 48,2
    mov rdi, [r14 + 24]
    call ja_handle
    mov r12, rax
    mov rdi, [r14 + 32]
    mov rsi, [r14 + 40]
    call ja_span
    mov rdi, r12
    mov rsi, rax
    mov rdx, [r14 + 40]
    mov eax, 1
    syscall
    jmp ja_kernel_count_return
ja_fdatasync:
    JA_ZEROS 32,4
    mov rdi, [r14 + 24]
    call ja_handle
    mov rdi, rax
    mov eax, 75
    syscall
    jmp ja_kernel_return
ja_fsync:
    JA_ZEROS 32,4
    mov rdi, [r14 + 24]
    call ja_handle
    mov rdi, rax
    mov eax, 74
    syscall
    jmp ja_kernel_return
ja_close:
    JA_ZEROS 32,4
    mov rdi, [r14 + 24]
    call ja_handle
    mov qword ptr [rdx], 0
    mov qword ptr [rdx + 8], -1
    cmp qword ptr [r15 + JA_LIVE], 0
    je ja_invoke_bad
    dec qword ptr [r15 + JA_LIVE]
    mov rdi, rax
    mov eax, 3
    syscall
    jmp ja_kernel_return
ja_inotify_init:
    JA_ZEROS 32,4
    JA_U32 24
    call ja_prepare_fd
    mov rdi, [r14 + 24]
    mov eax, 294
    syscall
    jmp ja_fd_return
ja_inotify_add:
    JA_ZEROS 48,2
    JA_U32 40
    mov rdi, [r14 + 24]
    call ja_handle
    mov r12, rax
    mov rdi, [r14 + 32]
    call ja_handle
    mov r13, rax
    mov rdi, rsp
    lea rsi, [rip + ja_proc_fd]
    mov ecx, 14
    cld
    rep movsb
    lea rdi, [rsp + 64]
    mov byte ptr [rdi], 0
    mov rax, r13
    mov r10d, 10
ja_inotify_decimal:
    xor edx, edx
    div r10
    add dl, '0'
    dec rdi
    mov [rdi], dl
    test rax, rax
    jnz ja_inotify_decimal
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
    js ja_kernel_return
    cmp rax, 0x7fffffff
    ja ja_invoke_bad
    jmp ja_kernel_return
ja_read:
    JA_ZEROS 48,2
    mov rdi, [r14 + 24]
    call ja_handle
    mov r12, rax
    mov rdi, [r14 + 32]
    mov rsi, [r14 + 40]
    call ja_span
    mov rdi, r12
    mov rsi, rax
    mov rdx, [r14 + 40]
    xor eax, eax
    syscall
    jmp ja_kernel_count_return
ja_inotify_remove:
    JA_ZEROS 40,3
    mov rax, [r14 + 32]
    cmp rax, 0x7fffffff
    ja ja_invoke_bad
    mov rdi, [r14 + 24]
    call ja_handle
    mov rdi, rax
    mov rsi, [r14 + 32]
    mov eax, 255
    syscall
    jmp ja_kernel_return
ja_getdents:
    JA_ZEROS 48,2
    JA_U32 40
    mov rdi, [r14 + 24]
    call ja_handle
    mov r12, rax
    mov rdi, [r14 + 32]
    mov rsi, [r14 + 40]
    call ja_span
    mov rdi, r12
    mov rsi, rax
    mov rdx, [r14 + 40]
    mov eax, 217
    syscall
    jmp ja_kernel_count_return
ja_open_dot:
    JA_ZEROS 40,3
    JA_U32 32
    mov rdi, [r14 + 24]
    call ja_handle
    mov rbp, rax
    call ja_prepare_fd
    mov rdi, rbp
    lea rsi, [rip + ja_dot]
    mov rdx, [r14 + 32]
    xor r10d, r10d
    mov eax, 257
    syscall
    jmp ja_fd_return
ja_dup:
    JA_ZEROS 32,4
    mov rdi, [r14 + 24]
    call ja_handle
    mov rbp, rax
    call ja_prepare_fd
    mov rdi, rbp
    mov esi, 1030
    xor edx, edx
    mov eax, 72
    syscall
    jmp ja_fd_return

/* Canonicalization is an effectful fixed child. Preserve a complete result
 * and its input across output-growth retries, rather than reobserve paths. */
ja_canonical:
    JA_ZEROS 56,1
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call ja_span
    mov r12, rax
    mov rdi, [r14 + 40]
    mov rsi, [r14 + 48]
    call ja_span
    cmp qword ptr [r15 + JA_CANONICAL_PENDING], 0
    jne ja_canonical_retry
    lea rdi, [r15 + JA_CANONICAL_CONTEXT]
    mov rsi, [r14 + 32]
    test rsi, rsi
    jnz ja_canonical_input_size
    mov esi, 1
ja_canonical_input_size:
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz ja_invoke_resource
    mov rdi, [r15 + JA_CANONICAL_CONTEXT]
    mov rsi, r12
    mov rcx, [r14 + 32]
    mov [r15 + JA_CANONICAL_CONTEXT + 48], rcx
    cld
    rep movsb
    lea rdi, [r15 + JA_CANONICAL_CONTEXT]
    call host_service_timed_retained_base_canonical_run
    mov edx, eax
    cmp rax, rdx
    jne ja_invoke_bad
    cmp eax, 0xffff0000
    jae ja_invoke_abort
    cmp rax, 32
    jb ja_invoke_bad
    cmp rax, [r15 + JA_CANONICAL_CONTEXT + 40]
    ja ja_invoke_bad
    mov rdx, [r15 + JA_CANONICAL_CONTEXT + 32]
    mov rcx, 0x3130524c4e435248 /* HRCNLR01 */
    cmp [rdx], rcx
    jne ja_invoke_bad
    lea rcx, [rax - 32]
    cmp [rdx + 16], rcx
    jne ja_invoke_bad
    cmp qword ptr [rdx + 8], 1
    ja ja_invoke_bad
    je ja_canonical_error
    cmp qword ptr [rdx + 24], 0
    jne ja_invoke_bad
    jmp ja_canonical_full
ja_canonical_error:
    mov rcx, [rdx + 24]
    cmp rcx, 65536
    je ja_canonical_full
    dec rcx
    cmp rcx, 4094
    ja ja_invoke_bad
ja_canonical_full:
    mov [r15 + JA_CANONICAL_CONTEXT + 136], rax
    mov qword ptr [r15 + JA_CANONICAL_PENDING], 1
    jmp ja_canonical_deliver
ja_canonical_retry:
    mov rcx, [r14 + 32]
    cmp [r15 + JA_CANONICAL_CONTEXT + 48], rcx
    jne ja_invoke_bad
    mov rdi, [r15 + JA_CANONICAL_CONTEXT]
    mov rsi, r12
    cld
    repe cmpsb
    jne ja_invoke_bad
ja_canonical_deliver:
    mov rax, [r15 + JA_CANONICAL_CONTEXT + 136]
    cmp rax, [r14 + 48]
    ja ja_acknowledge_success
    mov rcx, rax
    mov rsi, [r15 + JA_CANONICAL_CONTEXT + 32]
    mov rdi, [r15 + JA_WORK]
    add rdi, [r14 + 40]
    cld
    rep movsb
    mov qword ptr [r15 + JA_CANONICAL_PENDING], 0
    jmp ja_acknowledge_success

/* Pure children use independent writable arenas. Only a complete admitted
 * response is copied back; output-growth retries cannot emit partial bytes. */
ja_sha:
    JA_ZEROS 56,1
    mov rdi, [r14 + 24]
    mov rsi, [r14 + 32]
    call ja_span
    mov r12, rax
    cmp qword ptr [r14 + 32], 24
    jb ja_invoke_bad
    mov rcx, 0x314345444f435248 /* HRCODEC1 */
    cmp [r12], rcx
    jne ja_invoke_bad
    cmp qword ptr [r12 + 16], 0
    jne ja_invoke_bad
    mov r13, [r12 + 8]
    cmp r13, 3
    jb ja_invoke_bad
    cmp r13, 5
    ja ja_invoke_bad
    mov rdi, [r14 + 40]
    mov rsi, [r14 + 48]
    call ja_span
    lea rdi, [r15 + JA_SHA_WORK]
    mov esi, 4096
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz ja_invoke_resource
    lea rdi, [r15 + JA_PURE_OUTPUT]
    mov esi, 4096
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz ja_invoke_resource
    mov rdi, r12
    mov rsi, [r14 + 32]
    mov rdx, [r15 + JA_PURE_OUTPUT]
    mov rcx, [r15 + JA_PURE_OUTPUT + 8]
    mov r8, [r15 + JA_SHA_WORK]
    mov r9, [r15 + JA_SHA_WORK + 8]
    call qword ptr [r15 + JA_SHA]
    mov edx, eax
    cmp rax, rdx
    jne ja_invoke_bad
    cmp eax, 0xffff0000
    jae ja_invoke_abort
    cmp r13, 5
    je ja_sha_digest
    cmp eax, 128
    jne ja_invoke_bad
    mov rdx, [r15 + JA_PURE_OUTPUT]
    mov rcx, 0x3136353241485348 /* HSHA2561 */
    cmp [rdx], rcx
    jne ja_invoke_bad
    jmp ja_pure_deliver
ja_sha_digest:
    cmp eax, 32
    jne ja_invoke_bad
    jmp ja_pure_deliver
ja_errno:
    JA_ZEROS 56,1
    cmp qword ptr [r14 + 32], 16
    jne ja_invoke_bad
    mov rdi, [r14 + 24]
    mov esi, 16
    call ja_span
    mov r12, rax
    mov rcx, 0x3130515245444d48 /* HMDERQ01 */
    cmp [r12], rcx
    jne ja_invoke_bad
    mov r13, [r12 + 8]
    lea rax, [r13 - 1]
    cmp rax, 4094
    ja ja_invoke_bad
    mov rdi, [r14 + 40]
    mov rsi, [r14 + 48]
    call ja_span
    lea rdi, [r15 + JA_ERRNO_WORK]
    mov esi, 4096
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz ja_invoke_resource
    lea rdi, [r15 + JA_PURE_OUTPUT]
    mov esi, 4096
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz ja_invoke_resource
    mov rdi, r12
    mov esi, 16
    mov rdx, [r15 + JA_PURE_OUTPUT]
    mov rcx, [r15 + JA_PURE_OUTPUT + 8]
    mov r8, [r15 + JA_ERRNO_WORK]
    mov r9, [r15 + JA_ERRNO_WORK + 8]
    call qword ptr [r15 + JA_ERRNO]
    mov edx, eax
    cmp rax, rdx
    jne ja_invoke_bad
    cmp eax, 0xffff0000
    jae ja_invoke_abort
    cmp eax, 24
    jb ja_invoke_bad
    cmp rax, [r15 + JA_PURE_OUTPUT + 8]
    ja ja_invoke_bad
    mov rdx, [r15 + JA_PURE_OUTPUT]
    mov rcx, 0x3130525245444d48 /* HMDERR01 */
    cmp [rdx], rcx
    jne ja_invoke_bad
    cmp [rdx + 8], r13
    jne ja_invoke_bad
    lea rcx, [rax - 24]
    cmp [rdx + 16], rcx
    jne ja_invoke_bad
ja_pure_deliver:
    cmp rax, [r14 + 48]
    ja ja_acknowledge_success
    mov rcx, rax
    mov rsi, [r15 + JA_PURE_OUTPUT]
    mov rdi, [r15 + JA_WORK]
    add rdi, [r14 + 40]
    cld
    rep movsb
    jmp ja_acknowledge_success

/* Namespace shares the owner's buffers and monotonically increasing effect
 * chain. Its AGAIN return never restores this older outer acknowledgement. */
ja_namespace:
    JA_ZEROS 24,5
    cmp qword ptr [r15 + JA_NAMESPACE_ACTIVE], 0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_CANONICAL_PENDING], 0
    jne ja_invoke_bad
    mov rax, [r15 + JA_SEQUENCE]
    mov [r14 + 64], rax
    mov qword ptr [r15 + JA_NAMESPACE_ACTIVE], 1
    mov rax, [r15 + JA_NAMESPACE]
    mov [r15 + JA_ACTIVE_ENTRY], rax
    jmp ja_invoke_again

ja_invoke_registry_full:
    mov rax, -24
ja_invoke_resource:
    mov [r15 + JA_NATIVE_ERRNO], rax
    mov eax, JA_RESOURCE
    jmp ja_invoke_abort
ja_invoke_bad:
    mov eax, JA_FAULT
ja_invoke_abort:
    mov [r15 + JA_NATIVE_RETURN],rax
    call ca_child_abort
    mov rax,[r15 + JA_NATIVE_RETURN]
    mov [r15 + JA_NATIVE_RETURN], rax
    mov rsp, [r15 + JA_FRAME_STACK]
    mov rbx, [r15 + JA_WORK]
    test rbx, rbx
    jz ja_abort_no_work
    mov qword ptr [rbx + 128], 0
ja_abort_no_work:
    mov qword ptr [r15 + JA_POISON], 1
    mov qword ptr [r15 + JA_EXTENT], 0
    mov qword ptr [r15 + JA_CANONICAL_PENDING], 0
    call ja_cleanup_descriptors
    jmp ja_invoke_unlock
ja_invoke_poisoned:
    mov eax, JA_RESOURCE
    mov [r15 + JA_NATIVE_RETURN], rax
ja_invoke_unlock:
    mov qword ptr [r15 + JA_TID], 0
    mov qword ptr [r15 + JA_LOCK], 0
    call ja_wake
    mov rax, [r15 + JA_NATIVE_RETURN]
    jmp ja_invoke_return
ja_invoke_early_invalid:
    mov eax, 0xffffffff
    jmp ja_invoke_return
ja_invoke_early_resource:
    mov eax, JA_RESOURCE
ja_invoke_return:
    add rsp, 128
    JA_RETURN

.global host_service_timed_retained_base_output
host_service_timed_retained_base_output:
    sub rsp, 8
    call ja_context
    add rsp, 8
    test rax, rax
    jnz ja_output_none
    cmp qword ptr [rdi + JA_LOCK], 2
    jne ja_output_none
    mov rax, [rdi + JA_OUTPUT]
    ret
ja_output_none:
    xor eax, eax
    ret

.global host_service_timed_retained_base_release
host_service_timed_retained_base_release:
    JA_SAVE
    mov r15, rdi
    call ja_context
    test rax, rax
    jnz ja_release_done
    mov eax, 2
    mov edx, 4
    lock cmpxchg qword ptr [r15 + JA_LOCK], rdx
    jne ja_release_invalid
    mov qword ptr [r15 + JA_EXTENT], 0
    mov qword ptr [r15 + JA_TID], 0
    mov qword ptr [r15 + JA_LOCK], 0
    call ja_wake
    test rax, rax
    js ja_release_done
    xor eax, eax
    jmp ja_release_done
ja_release_invalid:
    mov rax, -22
ja_release_done:
    JA_RETURN

/* Every close retires its handle first, even on EINTR/EBADF. No close retry. */
ja_cleanup_descriptors:
    JA_SAVE
    call pn_cleanup
    mov rbp,rax
    call ca_cleanup_child
    test rbp,rbp
    cmovz rbp,rax
    call ba_cleanup_children
    test rbp,rbp
    cmovz rbp,rax
    call lm_cleanup_mappings
    test rbp,rbp
    cmovz rbp,rax
    call ph_cleanup_glob
    test rbp,rbp
    cmovz rbp,rax
    lea r12, [r15 + JA_REGISTRY]
    mov r13d, JA_HANDLES
ja_cleanup_registry:
    cmp qword ptr [r12], 0
    je ja_cleanup_registry_next
    mov rdi, [r12 + 8]
    mov qword ptr [r12], 0
    mov qword ptr [r12 + 8], -1
    mov eax, 3
    syscall
    test rax, rax
    jz ja_cleanup_registry_next
    test rbp, rbp
    cmovz rbp, rax
ja_cleanup_registry_next:
    add r12, 16
    dec r13d
    jnz ja_cleanup_registry
    mov qword ptr [r15 + JA_LIVE], 0
    lea r12, [r15 + JA_CANONICAL_CONTEXT + 72]
    mov r13d, 2
ja_cleanup_canonical:
    mov rdi, [r12]
    cmp rdi, -1
    je ja_cleanup_canonical_next
    mov qword ptr [r12], -1
    mov eax, 3
    syscall
    test rax, rax
    jz ja_cleanup_canonical_next
    test rbp, rbp
    cmovz rbp, rax
ja_cleanup_canonical_next:
    add r12, 8
    dec r13d
    jnz ja_cleanup_canonical
    mov rax, rbp
    JA_RETURN

.global host_service_timed_retained_base_destroy
host_service_timed_retained_base_destroy:
    JA_SAVE
    mov r15, rdi
    call ja_context
    test rax, rax
    jnz ja_destroy_done
    xor eax, eax
    mov edx, 3
    lock cmpxchg qword ptr [r15 + JA_LOCK], rdx
    jne ja_destroy_busy
    call pn_destroy_preflight
    test rax,rax
    jnz pn_destroy_refused
    call ja_cleanup_descriptors
    mov rbp, rax
    lea r12, [rip + ja_owned_pairs]
    mov r13d, 15
ja_destroy_pair:
    mov rax, [r12]
    lea rbx, [r15 + rax]
    mov rdi, [rbx]
    test rdi, rdi
    jz ja_destroy_pair_next
    mov rsi, [rbx + 8]
    add rsi, 4096
    jc ja_destroy_pair_invalid
    mov eax, 11
    syscall
    test rax, rax
    jnz ja_destroy_pair_failed
    mov qword ptr [rbx], 0
    mov qword ptr [rbx + 8], 0
    jmp ja_destroy_pair_next
ja_destroy_pair_invalid:
    mov rax, -22
ja_destroy_pair_failed:
    test rbp, rbp
    cmovz rbp, rax
ja_destroy_pair_next:
    add r12, 8
    dec r13d
    jnz ja_destroy_pair
    test rbp, rbp
    jnz ja_destroy_retained
    mov rdi, r15
    mov esi, JA_BYTES + 4096
    mov eax, 11
    syscall
    test rax, rax
    jz ja_destroy_done
    mov rbp, rax
ja_destroy_retained:
    mov qword ptr [r15 + JA_POISON], 1
    mov qword ptr [r15 + JA_LOCK], 0
    mov rax, rbp
    jmp ja_destroy_done
ja_destroy_busy:
    mov rax, -16
ja_destroy_done:
    JA_RETURN

.balign 8
ja_owned_pairs:
    .quad JA_INPUT, JA_WORK, JA_OUTPUT, JA_SHA_WORK, JA_ERRNO_WORK, JA_PURE_OUTPUT
    .quad JA_CANONICAL_CONTEXT, JA_CANONICAL_CONTEXT + 16, JA_CANONICAL_CONTEXT + 32
    .quad CA_ARGV, CA_ENV
    .quad BA_REQUEST, BA_RESULT, BA_PURE_WORK
    .quad LM_WORK
.balign 4
ja_effect_table:
    .long ja_clock - ja_effect_table, ja_mkdir - ja_effect_table
    .long ja_stat_path - ja_effect_table, ja_open - ja_effect_table
    .long ja_stat_fd - ja_effect_table, ja_uid - ja_effect_table
    .long ja_chmod - ja_effect_table, ja_write - ja_effect_table
    .long ja_fdatasync - ja_effect_table, ja_fsync - ja_effect_table
    .long ja_close - ja_effect_table, ja_inotify_init - ja_effect_table
    .long ja_inotify_add - ja_effect_table, ja_read - ja_effect_table
    .long ja_inotify_remove - ja_effect_table, ja_canonical - ja_effect_table
    .long ja_getdents - ja_effect_table, ja_open_dot - ja_effect_table
    .long ja_sha - ja_effect_table, ja_dup - ja_effect_table
    .long ja_namespace - ja_effect_table, ja_errno - ja_effect_table
    .long ja_uname - ja_effect_table
    .long ca_pipe - ja_effect_table, ca_fork - ja_effect_table
    .long ca_fcntl - ja_effect_table, ca_dup_stdio - ja_effect_table
    .long ca_close_range - ja_effect_table, ca_exec - ja_effect_table
    .long ca_exit - ja_effect_table, ca_monotonic - ja_effect_table
    .long ca_poll - ja_effect_table, ca_wait - ja_effect_table
    .long ca_kill - ja_effect_table, ca_default_signal - ja_effect_table
    .long ca_getuid - ja_effect_table
    .long ba_child_call - ja_effect_table
    .long sc_service_child - ja_effect_table
    .long sc_service_child - ja_effect_table
    .long pt_clock_nanosleep - ja_effect_table
    .long pc_fd_effect - ja_effect_table
    .long ph_glob_call - ja_effect_table /* new HPCMVC01 effect42 only */
    .long lm_mapping_effect - ja_effect_table
    .long lm_reader_effect - ja_effect_table
    .long pn_effect - ja_effect_table
ja_dot:
    .asciz "."
ja_proc_fd:
    .ascii "/proc/self/fd/"
.section .note.GNU-stack,"",@progbits

/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Generated by host_service_timed_retained_base_author_canonical.py. The complete original thirteen
 * syscall families and their two-private-descriptor checks remain unchanged.
 * Only the caller transport, guarded growth and fatal return differ. */
.intel_syntax noprefix
.section .text
.global host_service_timed_retained_base_canonical_run
.hidden host_service_timed_retained_base_canonical_run
host_service_timed_retained_base_canonical_run:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 552
    mov r15, rdi
    mov [r15 + 144], rsp
    mov qword ptr [r15 + 136], 0
    cmp qword ptr [r15 + 128], 0
    je jac_contract_fail
    cmp qword ptr [r15 + 72], -1
    jne jac_contract_fail
    cmp qword ptr [r15 + 80], -1
    jne jac_contract_fail
    lea rdi, [r15 + 16]
    mov esi, 1056768
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz jac_memory_fail
    lea rdi, [r15 + 32]
    mov esi, 4096
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz jac_memory_fail
    mov rdi, [r15 + 16]
    xor eax, eax
    mov ecx, 128
    cld
    rep stosq
    mov rbx, [r15 + 16]
    mov rax, [r15 + 64]
    mov [rbx + 176], rax
    mov qword ptr [r15 + 88], 0
    jmp jac_invoke
jac_invoke:
    mov rdi, qword ptr [r15]
    mov rsi, qword ptr [r15 + 48]
    mov rdx, qword ptr [r15 + 32]
    mov rcx, qword ptr [r15 + 40]
    mov r8, qword ptr [r15 + 16]
    mov r9, qword ptr [r15 + 24]
    call qword ptr [r15 + 128]
    mov edx, eax
    cmp rax, rdx
    jne jac_contract_fail
    mov rbx, qword ptr [r15 + 16]
    cmp eax, 0xffffffef
    je jac_grow_workspace
    cmp eax, 0xffffffee
    je jac_grow_output
    cmp eax, 0xfffffff0
    je jac_admit_effect
    cmp eax, 0xffffffff
    je jac_refusal
    cmp eax, 0xfffffffe
    je jac_refusal
    cmp eax, 0xfffffff9
    je jac_contract_fail
    cmp eax, 32
    jb jac_contract_fail
    cmp rax, qword ptr [r15 + 40]
    ja jac_contract_fail
    cmp qword ptr [rbx], 100
    jne jac_contract_fail
    mov rdx, qword ptr [r15 + 32]
    mov rcx, 0x3130524c4e435248
    cmp qword ptr [rdx], rcx
    jne jac_contract_fail
    lea rcx, [rax - 32]
    cmp qword ptr [rdx + 16], rcx
    jne jac_contract_fail
    cmp qword ptr [rdx + 8], 0
    je jac_result_success
    cmp qword ptr [rdx + 8], 1
    jne jac_contract_fail
    mov rcx, qword ptr [rdx + 24]
    test rcx, rcx
    jz jac_contract_fail
    cmp rcx, 65536
    je jac_result_status_valid
    cmp rcx, 4095
    ja jac_contract_fail
    jmp jac_result_status_valid
jac_result_success:
    cmp qword ptr [rdx + 24], 0
    jne jac_contract_fail
jac_result_status_valid:
    cmp qword ptr [r15 + 72], -1
    jne jac_contract_fail
    cmp qword ptr [r15 + 80], -1
    jne jac_contract_fail
    mov [r15 + 136], rax
    jmp jac_callable_return
jac_refusal:
    mov [r15 + 136], rax
    call jac_cleanup
    mov rax, [r15 + 136]
    jmp jac_callable_return

jac_grow_workspace:
    mov rsi, [rbx + 40]
    cmp rsi, [rbx + 32]
    jbe jac_contract_fail
    mov rax, 0x1ffffffffffbfeff
    cmp rsi, rax
    ja jac_memory_fail
    shl rsi, 2
    add rsi, 1049600
    jc jac_memory_fail
    lea rdi, [r15 + 16]
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz jac_memory_fail
    jmp jac_invoke
jac_grow_output:
    mov rsi, [rbx + 48]
    cmp rsi, [r15 + 40]
    jbe jac_contract_fail
    mov eax, 0xffffffef
    cmp rsi, rax
    ja jac_contract_fail
    lea rdi, [r15 + 32]
    call host_service_timed_retained_base_grow
    test rax, rax
    jnz jac_memory_fail
    jmp jac_invoke

jac_admit_effect:
    mov rax, qword ptr [r15 + 48]
    cmp qword ptr [rbx + 8], rax
    jne jac_contract_fail
    mov rax, qword ptr [r15 + 40]
    cmp qword ptr [rbx + 16], rax
    jne jac_contract_fail
    mov rax, qword ptr [r15 + 24]
    cmp qword ptr [rbx + 24], rax
    jne jac_contract_fail
    mov rax, qword ptr [rbx + 40]
    or rax, qword ptr [rbx + 48]
    jnz jac_contract_fail
    mov rax, qword ptr [rbx + 32]
    cmp rax, 1024
    jb jac_contract_fail
    lea rcx, [rax - 1]
    test rcx, rax
    jnz jac_contract_fail
    cmp qword ptr [rbx + 96], rax
    jae jac_contract_fail
    mov rcx, 0x1ffffffffffbfeff
    cmp rax, rcx
    ja jac_contract_fail
    shl rax, 2
    add rax, 1049600
    jc jac_contract_fail
    cmp rax, qword ptr [r15 + 24]
    ja jac_contract_fail
    mov rax, 0x584659454b4c4648
    cmp qword ptr [rbx + 512], rax
    jne jac_contract_fail
    inc qword ptr [r15 + 88]
    jz jac_contract_fail
    mov rax, qword ptr [r15 + 88]
    cmp qword ptr [rbx + 520], rax
    jne jac_contract_fail
    cmp qword ptr [rbx + 56], rax
    jne jac_contract_fail
    mov rax, qword ptr [rbx + 568]
    or rax, qword ptr [rbx + 576]
    or rax, qword ptr [rbx + 584]
    or rax, qword ptr [rbx + 592]
    or rax, qword ptr [rbx + 600]
    or rax, qword ptr [rbx + 608]
    or rax, qword ptr [rbx + 616]
    or rax, qword ptr [rbx + 624]
    or rax, qword ptr [rbx + 632]
    jnz jac_contract_fail
    mov r14, qword ptr [rbx + 528]
    cmp r14, 1
    je jac_get_current
    cmp r14, 2
    je jac_read_link
    cmp r14, 3
    je jac_access_path
    cmp r14, 4
    je jac_access_path
    cmp r14, 5
    je jac_lstat_path
    cmp r14, 6
    je jac_access_path
    cmp r14, 7
    je jac_open_parent
    cmp r14, 8
    je jac_stat_descriptor
    cmp r14, 9
    je jac_close_descriptor
    cmp r14, 10
    je jac_get_flags
    cmp r14, 11
    je jac_set_cloexec
    cmp r14, 12
    je jac_directory_entries
    cmp r14, 13
    je jac_rewind_directory
    jmp jac_contract_fail

jac_get_current:
    cmp qword ptr [rbx], 10
    jne jac_contract_fail
    call jac_resolved_argument
    mov rdx, qword ptr [rbx + 552]
    or rdx, qword ptr [rbx + 560]
    jnz jac_contract_fail
    mov rsi, qword ptr [rbx + 544]
    cmp rsi, qword ptr [rbx + 152]
    jne jac_contract_fail
    cmp rsi, 1024
    jb jac_contract_fail
    cmp rsi, qword ptr [rbx + 32]
    ja jac_contract_fail
    mov eax, 79
    syscall
    jmp jac_value_completion

jac_read_link:
    cmp qword ptr [rbx], 3
    jne jac_contract_fail
    call jac_resolved_argument
    mov rcx, qword ptr [rbx + 544]
    cmp rcx, qword ptr [rbx + 96]
    jne jac_contract_fail
    call jac_cstring
    mov rax, qword ptr [rbx + 32]
    lea rax, [rax + rax + 1024]
    cmp qword ptr [rbx + 552], rax
    jne jac_contract_fail
    lea rsi, [rbx + rax]
    mov rdx, qword ptr [rbx + 144]
    cmp rdx, 1024
    jb jac_contract_fail
    dec rdx
    cmp rdx, qword ptr [rbx + 560]
    jne jac_contract_fail
    cmp rdx, qword ptr [rbx + 32]
    jae jac_contract_fail
    mov eax, 89
    syscall
    jmp jac_value_completion

jac_access_path:
    cmp qword ptr [rbx], 4
    jne jac_contract_fail
    call jac_resolved_argument
    mov rcx, qword ptr [rbx + 96]
    inc rcx
    cmp rcx, qword ptr [rbx + 32]
    jae jac_contract_fail
    cmp rcx, qword ptr [rbx + 544]
    jne jac_contract_fail
    call jac_cstring
    mov rax, qword ptr [rbx + 552]
    or rax, qword ptr [rbx + 560]
    jnz jac_contract_fail
    mov rsi, rdi
    mov edi, -100
    xor edx, edx
    mov r10d, 512
    mov eax, 439
    cmp r14, 3
    je jac_access_go
    cmp r14, 4
    jne jac_stat_access
    cmp qword ptr [r15 + 64], 0
    jne jac_contract_fail
    mov eax, 269
jac_access_go:
    syscall
    jmp jac_zero_completion
jac_stat_access:
    cmp qword ptr [r15 + 64], 1
    jne jac_contract_fail
    xor r10d, r10d
    jmp jac_stat_at

jac_lstat_path:
    mov rax, qword ptr [rbx]
    cmp rax, 12
    je jac_lstat_fixed
    cmp rax, 13
    je jac_lstat_fixed
    cmp rax, 24
    jne jac_contract_fail
    mov rax, qword ptr [rbx + 32]
    lea rax, [rax * 4 + 1024]
    add rax, qword ptr [rbx + 368]
    jc jac_contract_fail
    cmp rax, qword ptr [rbx + 536]
    jne jac_contract_fail
    mov rcx, qword ptr [rbx + 376]
    cmp rcx, qword ptr [rbx + 544]
    jne jac_contract_fail
    mov rdx, qword ptr [rbx + 552]
    cmp rdx, qword ptr [rbx + 160]
    jne jac_contract_fail
    jmp jac_lstat_arguments
jac_lstat_fixed:
    mov rax, qword ptr [rbx + 32]
    lea rax, [rax + rax + 1024]
    cmp rax, qword ptr [rbx + 536]
    jne jac_contract_fail
    mov ecx, 1
    cmp qword ptr [rbx + 544], 1
    jne jac_contract_fail
    cmp qword ptr [rbx + 552], 0
    jne jac_contract_fail
    xor edx, edx
    cmp qword ptr [rbx], 12
    jne jac_lstat_root
    cmp byte ptr [rbx + rax], 46
    jne jac_contract_fail
    jmp jac_lstat_arguments
jac_lstat_root:
    cmp byte ptr [rbx + rax], 47
    jne jac_contract_fail
jac_lstat_arguments:
    cmp qword ptr [rbx + 560], 0
    jne jac_contract_fail
    lea rdi, [rbx + rax]
    call jac_cstring
    mov rsi, rdi
    mov edi, -100
    test rdx, rdx
    jz jac_lstat_cwd
    call jac_descriptor
jac_lstat_cwd:
    mov r10d, 256
jac_stat_at:
    mov r12, rsi
    mov r13, rdi
    mov rdi, rsp
    xor eax, eax
    mov ecx, 32
    rep stosq
    mov rdi, r13
    mov rsi, r12
    mov rdx, rsp
    mov eax, 262
    syscall
    jmp jac_stat_completion

jac_open_parent:
    cmp qword ptr [rbx], 15
    jne jac_contract_fail
    mov rax, qword ptr [rbx + 552]
    or rax, qword ptr [rbx + 560]
    jnz jac_contract_fail
    mov r12, qword ptr [rbx + 536]
    cmp r12, 1
    jb jac_contract_fail
    cmp r12, 2
    ja jac_contract_fail
    cmp qword ptr [r15 + r12 * 8 + 64], -1
    jne jac_contract_fail
    mov rdx, qword ptr [rbx + 544]
    cmp rdx, qword ptr [rbx + 160]
    jne jac_contract_fail
    cmp rdx, r12
    je jac_contract_fail
    mov edi, -100
    test rdx, rdx
    jz jac_open_parent_cwd
    call jac_descriptor
jac_open_parent_cwd:
    lea rsi, [rip + jac_parent_name]
    xor edx, edx
    xor r10d, r10d
    mov eax, 257
    syscall
    test rax, rax
    js jac_error_completion
    cmp rax, 0x7fffffff
    ja jac_contract_fail
    mov qword ptr [r15 + r12 * 8 + 64], rax
    mov rax, r12
    jmp jac_value_completion

jac_stat_descriptor:
    mov rax, qword ptr [rbx]
    cmp rax, 16
    je jac_stat_descriptor_phase
    cmp rax, 18
    jne jac_contract_fail
jac_stat_descriptor_phase:
    call jac_zero_trailing_args
    mov rdx, qword ptr [rbx + 536]
    cmp rdx, qword ptr [rbx + 168]
    jne jac_contract_fail
    call jac_descriptor
    mov r13, rdi
    mov rdi, rsp
    xor eax, eax
    mov ecx, 32
    rep stosq
    mov rdi, r13
    mov rsi, rsp
    mov eax, 5
    syscall
jac_stat_completion:
    test rax, rax
    js jac_error_completion
    test rax, rax
    jnz jac_contract_fail
    mov rax, qword ptr [rsp]
    mov qword ptr [rbx + 584], rax
    mov rax, qword ptr [rsp + 8]
    mov qword ptr [rbx + 592], rax
    mov eax, dword ptr [rsp + 24]
    mov qword ptr [rbx + 600], rax
    mov rax, qword ptr [rsp + 56]
    mov qword ptr [rbx + 616], rax
    jmp jac_acknowledge

jac_close_descriptor:
    mov rax, qword ptr [rbx]
    cmp rax, 17
    je jac_close_phase
    cmp rax, 27
    je jac_close_phase
    cmp rax, 29
    jne jac_contract_fail
jac_close_phase:
    call jac_zero_trailing_args
    mov rdx, qword ptr [rbx + 536]
    call jac_descriptor
    mov qword ptr [r15 + rdx * 8 + 64], -1
    mov eax, 3
    syscall
    jmp jac_zero_completion

jac_get_flags:
    cmp qword ptr [rbx], 19
    jne jac_contract_fail
    call jac_zero_trailing_args
    mov rdx, qword ptr [rbx + 536]
    cmp rdx, qword ptr [rbx + 168]
    jne jac_contract_fail
    call jac_descriptor
    mov esi, 3
    xor edx, edx
    mov eax, 72
    syscall
    jmp jac_value_completion
jac_set_cloexec:
    cmp qword ptr [rbx], 20
    jne jac_contract_fail
    call jac_zero_trailing_args
    mov rdx, qword ptr [rbx + 536]
    cmp rdx, qword ptr [rbx + 168]
    jne jac_contract_fail
    call jac_descriptor
    mov esi, 2
    mov edx, 1
    mov eax, 72
    syscall
    jmp jac_zero_completion

jac_directory_entries:
    cmp qword ptr [rbx], 22
    jne jac_contract_fail
    cmp qword ptr [rbx + 560], 0
    jne jac_contract_fail
    mov rax, qword ptr [rbx + 32]
    lea rax, [rax * 4 + 1024]
    cmp rax, qword ptr [rbx + 544]
    jne jac_contract_fail
    mov r12, qword ptr [rbx + 552]
    cmp r12, 32768
    jb jac_contract_fail
    cmp r12, 1048576
    ja jac_contract_fail
    cmp r12, qword ptr [rbx + 336]
    jne jac_contract_fail
    lea rsi, [rbx + rax]
    mov rdx, qword ptr [rbx + 536]
    cmp rdx, qword ptr [rbx + 160]
    jne jac_contract_fail
    call jac_descriptor
    mov rdx, r12
    mov eax, 217
    syscall
    jmp jac_value_completion
jac_rewind_directory:
    cmp qword ptr [rbx], 23
    jne jac_contract_fail
    call jac_zero_trailing_args
    mov rdx, qword ptr [rbx + 536]
    cmp rdx, qword ptr [rbx + 160]
    jne jac_contract_fail
    call jac_descriptor
    xor esi, esi
    xor edx, edx
    mov eax, 8
    syscall
    jmp jac_value_completion

jac_resolved_argument:
    mov rax, qword ptr [rbx + 32]
    add rax, 1024
    cmp qword ptr [rbx + 536], rax
    jne jac_contract_fail
    lea rdi, [rbx + rax]
    ret
jac_zero_trailing_args:
    mov rax, qword ptr [rbx + 544]
    or rax, qword ptr [rbx + 552]
    or rax, qword ptr [rbx + 560]
    jnz jac_contract_fail
    ret
# logical slot in rdx -> real jac_descriptor in rdi, preserving other arguments.
jac_descriptor:
    cmp rdx, 1
    jb jac_contract_fail
    cmp rdx, 2
    ja jac_contract_fail
    mov rdi, qword ptr [r15 + rdx * 8 + 64]
    test rdi, rdi
    js jac_contract_fail
    ret
# Exact span containment and unique final NUL.  rdx is preserved for dirfd.
jac_cstring:
    mov rax, rdi
    sub rax, rbx
    jc jac_contract_fail
    cmp rax, qword ptr [r15 + 24]
    jae jac_contract_fail
    mov r11, qword ptr [r15 + 24]
    sub r11, rax
    cmp rcx, r11
    jae jac_contract_fail
    cmp byte ptr [rdi + rcx], 0
    jne jac_contract_fail
    xor eax, eax
jac_cstring_loop:
    cmp rax, rcx
    je jac_cstring_done
    cmp byte ptr [rdi + rax], 0
    je jac_contract_fail
    inc rax
    jmp jac_cstring_loop
jac_cstring_done:
    ret
jac_value_completion:
    test rax, rax
    js jac_error_completion
    mov qword ptr [rbx + 568], rax
    jmp jac_acknowledge
jac_zero_completion:
    test rax, rax
    js jac_error_completion
    test rax, rax
    jnz jac_contract_fail
    jmp jac_acknowledge
jac_error_completion:
    neg rax
    cmp rax, 4095
    ja jac_contract_fail
    mov qword ptr [rbx + 576], rax
jac_acknowledge:
    mov qword ptr [rbx + 608], 1
    jmp jac_invoke

jac_cleanup:
    mov rdi, qword ptr [r15 + 72]
    mov qword ptr [r15 + 72], -1
    test rdi, rdi
    js jac_cleanup_second
    mov eax, 3
    syscall
jac_cleanup_second:
    mov rdi, qword ptr [r15 + 80]
    mov qword ptr [r15 + 80], -1
    test rdi, rdi
    js jac_cleanup_done
    mov eax, 3
    syscall
jac_cleanup_done:
    ret

jac_contract_fail:
    call jac_cleanup
    mov eax, 0xfffffff9
    jmp jac_callable_return
jac_memory_fail:
    mov [r15 + 152], rax
    call jac_cleanup
    mov eax, 0xfffffffc
    jmp jac_callable_return
jac_io_fail:
    mov [r15 + 152], rax
    call jac_cleanup
    mov eax, 0xfffffffc
jac_callable_return:
    mov rsp, [r15 + 144]
    add rsp, 552
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
jac_parent_name:
    .asciz ".."

.section .text

/* Raw subprocess resources. No PATH, timeout, retry, decoding or tool policy. */
.equ CA_CHILD_PID,272
.equ CA_CHILD_TOKEN,280
.equ CA_NEXT_CHILD,288
.equ CA_ARGV,296
.equ CA_ENV,312
.equ CA_PIPE,328
.equ CA_POLLFDS,360
.equ CA_CHILD_MODE,400
.equ CA_TEMP,408
.equ CA_TEMP2,416
.equ CA_TEMP3,424
.equ CA_CHILD_ERROR,448
.equ CA_EXEC_PATH,456
.equ CA_RESULT,464

ca_pipe:
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    cmp qword ptr [r14 + 32],16
    jne ja_invoke_bad
    cmp qword ptr [r14 + 40],524288
    jne ja_invoke_bad
    JA_ZEROS 48,2
    mov rdi,[r14 + 24]
    mov esi,16
    call ja_span
    mov [r15 + CA_TEMP],rax
    cmp qword ptr [r15 + JA_LIVE],JA_HANDLES-2
    ja ja_invoke_registry_full
    mov rax,[r15 + JA_NEXT_HANDLE]
    add rax,2
    jc ja_invoke_registry_full
    mov qword ptr [r15 + CA_PIPE],-1
    lea rdi,[r15 + CA_PIPE]
    mov esi,524288
    mov eax,293
    syscall
    test rax,rax
    jnz ja_kernel_return
    mov edi,[r15 + CA_PIPE]
    call ca_pipe_normalize
    test rax,rax
    js ca_pipe_failed
    mov [r15 + CA_PIPE],eax
    mov edi,[r15 + CA_PIPE + 4]
    call ca_pipe_normalize
    test rax,rax
    js ca_pipe_failed
    mov [r15 + CA_PIPE + 4],eax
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
ca_pipe_normalize:
    cmp edi,3
    jae ca_pipe_normalized
    mov rbp,rdi
    mov esi,1030
    mov edx,3
    mov eax,72
    syscall
    test rax,rax
    js ca_pipe_normalized_return
    mov rbx,rax
    mov rdi,rbp
    mov eax,3
    syscall
    mov rax,rbx
    ret
ca_pipe_normalized:
    mov eax,edi
ca_pipe_normalized_return:
    ret
ca_pipe_failed:
    mov rbp,rax
    mov edi,[r15 + CA_PIPE]
    mov eax,3
    syscall
    mov edi,[r15 + CA_PIPE + 4]
    mov eax,3
    syscall
    mov qword ptr [r15 + CA_PIPE],-1
    mov rax,rbp
    jmp ja_kernel_return
ca_register:
    mov rbp,rax
    call ja_prepare_fd
    mov [r12],r13
    mov [r12 + 8],rbp
    mov [r15 + JA_NEXT_HANDLE],r13
    inc qword ptr [r15 + JA_LIVE]
    mov rax,r13
    ret

ca_fork:
    JA_ZEROS 32,4
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_NEXT_CHILD],-1
    je ja_invoke_registry_full
    mov rdi,[r14 + 24]
    call ja_handle
    mov [r15 + CA_CHILD_ERROR],rax
    mov eax,57
    syscall
    test rax,rax
    js ja_kernel_return
    jz ca_fork_child
    cmp rax,0x7fffffff
    ja ja_invoke_bad
    mov [r15 + CA_CHILD_PID],rax
    mov rax,[r15 + CA_NEXT_CHILD]
    inc rax
    mov [r15 + CA_NEXT_CHILD],rax
    mov [r15 + CA_CHILD_TOKEN],rax
    jmp ja_acknowledge_success
ca_fork_child:
    mov qword ptr [r15 + CA_CHILD_MODE],1
    mov qword ptr [r15 + CA_CHILD_PID],0
    mov qword ptr [r15 + CA_CHILD_TOKEN],0
    mov eax,39
    syscall
    mov [r15 + JA_PID],rax
    xor eax,eax
    jmp ja_acknowledge_success

ca_fcntl:
    JA_ZEROS 48,2
    mov rax,[r14 + 32]
    cmp rax,3
    je ca_fcntl_get
    cmp rax,4
    jne ja_invoke_bad
    JA_U32 40
    jmp ca_fcntl_admitted
ca_fcntl_get:
    cmp qword ptr [r14 + 40],0
    jne ja_invoke_bad
ca_fcntl_admitted:
    mov rdi,[r14 + 24]
    call ja_handle
    mov rdi,rax
    mov rsi,[r14 + 32]
    mov rdx,[r14 + 40]
    mov eax,72
    syscall
    jmp ja_kernel_return
ca_dup_stdio:
    JA_ZEROS 40,3
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    cmp qword ptr [r14 + 32],2
    ja ja_invoke_bad
    mov rdi,[r14 + 24]
    call ja_handle
    cmp rax,3
    jb ja_invoke_bad
    mov rdi,rax
    mov rsi,[r14 + 32]
    mov eax,33
    syscall
    jmp ja_kernel_return
ca_close_range:
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    cmp qword ptr [r14 + 24],3
    jne ja_invoke_bad
    mov rax,4294967295
    cmp [r14 + 32],rax
    jne ja_invoke_bad
    cmp qword ptr [r14 + 40],4
    jne ja_invoke_bad
    JA_ZEROS 48,2
    mov edi,3
    mov esi,-1
    mov edx,4
    mov eax,436
    syscall
    jmp ja_kernel_return

/* Convert only admitted offset/length string vectors to kernel pointer tables. */
ca_vector:
    JA_SAVE
    mov rbp,rsi
    mov rbx,rdx
    mov esi,8
    call ja_span
    mov r13,[rax]
    test rbx,rbx
    jz ca_vector_count
    test r13,r13
    jz ja_invoke_bad
ca_vector_count:
    mov rax,0x0fffffffffffffff
    cmp r13,rax
    ja ja_invoke_bad
    mov rsi,r13
    shl rsi,4
    add rsi,8
    call ja_span
    mov r12,rax
    lea rsi,[r13 + 1]
    shl rsi,3
    mov rdi,rbp
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ca_vector_done
    xor ebx,ebx
ca_vector_each:
    cmp rbx,r13
    jae ca_vector_end
    mov rax,rbx
    shl rax,4
    mov rdi,[r12 + rax + 8]
    mov rsi,[r12 + rax + 16]
    call ja_path
    mov rcx,[rbp]
    mov [rcx + rbx * 8],rax
    inc rbx
    jmp ca_vector_each
ca_vector_end:
    mov rax,[rbp]
    mov qword ptr [rax + r13 * 8],0
ca_vector_done:
    JA_RETURN

ca_exec:
    JA_ZEROS 56,1
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    mov rdi,[r14 + 24]
    mov rsi,[r14 + 32]
    call ja_path
    mov [r15 + CA_EXEC_PATH],rax
    mov rdi,[r14 + 40]
    lea rsi,[r15 + CA_ARGV]
    mov edx,1
    call ca_vector
    test rax,rax
    js ja_kernel_return
    mov rdi,[r14 + 48]
    lea rsi,[r15 + CA_ENV]
    xor edx,edx
    call ca_vector
    test rax,rax
    js ja_kernel_return
    mov rdi,[r15 + CA_EXEC_PATH]
    mov rsi,[r15 + CA_ARGV]
    mov rdx,[r15 + CA_ENV]
    mov eax,59
    syscall
    jmp ja_kernel_return
ca_exit:
    JA_ZEROS 32,4
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    cmp qword ptr [r14 + 24],255
    ja ja_invoke_bad
    mov rdi,[r14 + 24]
    mov eax,60
    syscall
    ud2
ca_monotonic:
    cmp qword ptr [r14 + 32],16
    jne ja_invoke_bad
    JA_ZEROS 40,3
    mov rdi,[r14 + 24]
    mov esi,16
    call ja_span
    mov rsi,rax
    mov edi,1
    mov eax,228
    syscall
    jmp ja_kernel_return

ca_poll:
    JA_ZEROS 56,1
    mov rax,[r14 + 32]
    cmp rax,3
    ja ja_invoke_bad
    mov [r15 + CA_TEMP3],rax
    mov rsi,rax
    shl rsi,3
    mov rdi,[r14 + 48]
    call ja_span
    mov [r15 + CA_TEMP],rax
    mov rsi,[r14 + 32]
    shl rsi,4
    mov rdi,[r14 + 24]
    call ja_span
    mov [r15 + CA_TEMP2],rax
    mov rax,[r14 + 40]
    cmp rax,-1
    je ca_poll_timeout
    cmp rax,2147483647
    ja ja_invoke_bad
ca_poll_timeout:
    xor ebp,ebp
ca_poll_rows:
    cmp rbp,[r15 + CA_TEMP3]
    jae ca_poll_kernel
    mov rax,rbp
    shl rax,4
    add rax,[r15 + CA_TEMP2]
    mov r12,[rax + 8]
    cmp r12,65535
    ja ja_invoke_bad
    mov rdi,[rax]
    test rdi,rdi
    jz ca_poll_ignored
    call ja_handle
    jmp ca_poll_fd
ca_poll_ignored:
    mov eax,-1
ca_poll_fd:
    lea rdx,[r15 + CA_POLLFDS + rbp * 8]
    mov [rdx],eax
    mov [rdx + 4],r12w
    mov word ptr [rdx + 6],0
    inc rbp
    jmp ca_poll_rows
ca_poll_kernel:
    lea rdi,[r15 + CA_POLLFDS]
    mov rsi,[r15 + CA_TEMP3]
    mov rdx,[r14 + 40]
    mov eax,7
    syscall
    test rax,rax
    js ja_kernel_return
    cmp rax,[r15 + CA_TEMP3]
    ja ja_invoke_bad
    mov [r15 + CA_RESULT],rax
    xor ecx,ecx
    mov rdx,[r15 + CA_TEMP]
ca_poll_copy:
    cmp rcx,[r15 + CA_TEMP3]
    jae ca_poll_done
    movzx eax,word ptr [r15 + CA_POLLFDS + rcx * 8 + 6]
    mov [rdx + rcx * 8],rax
    inc rcx
    jmp ca_poll_copy
ca_poll_done:
    mov rax,[r15 + CA_RESULT]
    jmp ja_acknowledge_success

ca_child_handle:
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    test rdi,rdi
    jz ja_invoke_bad
    cmp [r15 + CA_CHILD_TOKEN],rdi
    jne ja_invoke_bad
    mov rax,[r15 + CA_CHILD_PID]
    test rax,rax
    jle ja_invoke_bad
    cmp rax,0x7fffffff
    ja ja_invoke_bad
    ret
ca_wait:
    JA_ZEROS 48,2
    cmp qword ptr [r14 + 40],1
    ja ja_invoke_bad
    mov rdi,[r14 + 24]
    call ca_child_handle
    mov r12,rax
    mov rdi,[r14 + 32]
    mov esi,8
    call ja_span
    mov qword ptr [rax],0
    mov rdi,r12
    mov rsi,rax
    mov rdx,[r14 + 40]
    xor r10d,r10d
    mov eax,61
    syscall
    test rax,rax
    jz ja_acknowledge_success
    js ca_wait_error
    cmp rax,r12
    jne ja_invoke_bad
    mov qword ptr [r15 + CA_CHILD_PID],0
    mov qword ptr [r15 + CA_CHILD_TOKEN],0
    mov eax,1
    jmp ja_acknowledge_success
ca_wait_error:
    cmp rax,-10
    jne ja_kernel_return
    mov qword ptr [r15 + CA_CHILD_PID],0
    mov qword ptr [r15 + CA_CHILD_TOKEN],0
    jmp ja_kernel_return
ca_kill:
    JA_ZEROS 40,3
    cmp qword ptr [r14 + 32],9
    jne ja_invoke_bad
    mov rdi,[r14 + 24]
    call ca_child_handle
    mov rdi,rax
    mov esi,9
    mov eax,62
    syscall
    jmp ja_kernel_return
ca_default_signal:
    JA_ZEROS 32,4
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    mov rax,[r14 + 24]
    cmp rax,13
    je ca_signal_admitted
    cmp rax,25
    jne ja_invoke_bad
ca_signal_admitted:
    mov qword ptr [rsp],0
    mov qword ptr [rsp + 8],0
    mov qword ptr [rsp + 16],0
    mov qword ptr [rsp + 24],0
    mov rdi,[r14 + 24]
    mov rsi,rsp
    xor edx,edx
    mov r10d,8
    mov eax,13
    syscall
    jmp ja_kernel_return
ca_getuid:
    JA_ZEROS 24,5
    mov eax,102
    syscall
    jmp ja_kernel_return

/* Exceptional teardown owns only the actual child created by this context. */
ca_cleanup_child:
    JA_SAVE
    xor ebp,ebp
    mov r12,[r15 + CA_CHILD_PID]
    test r12,r12
    jz ca_cleanup_done
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ca_cleanup_bad
    mov rdi,r12
    mov esi,9
    mov eax,62
    syscall
    test rax,rax
    jz ca_cleanup_wait
    cmp rax,-3
    je ca_cleanup_wait
    mov rbp,rax
ca_cleanup_wait:
    mov rdi,r12
    mov rsi,rsp
    xor edx,edx
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je ca_cleanup_wait
    cmp rax,r12
    je ca_cleanup_retired
    cmp rax,-10
    je ca_cleanup_retired
    test rbp,rbp
    cmovz rbp,rax
    jmp ca_cleanup_done
ca_cleanup_retired:
    mov qword ptr [r15 + CA_CHILD_PID],0
    mov qword ptr [r15 + CA_CHILD_TOKEN],0
    jmp ca_cleanup_done
ca_cleanup_bad:
    mov rbp,-22
ca_cleanup_done:
    mov rax,rbp
    JA_RETURN

/* This process never returns into an embedding host after a child-side fault. */
ca_child_abort:
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ca_child_abort_parent
    mov qword ptr [rsp],14
    mov rdi,[r15 + CA_CHILD_ERROR]
    mov rsi,rsp
    mov edx,8
    mov eax,1
    syscall
    mov edi,125
    mov eax,60
    syscall
    ud2
ca_child_abort_parent:
    ret

.global host_service_timed_retained_base_borrow
host_service_timed_retained_base_borrow:
    test rsi,rsi
    jz ca_borrow_invalid
    push rsi
    call ja_context
    pop rsi
    test rax,rax
    jnz ca_borrow_invalid
    cmp qword ptr [rdi + JA_LOCK],2
    jne ca_borrow_invalid
    mov rax,[rdi + JA_OUTPUT]
    test rax,rax
    jz ca_borrow_invalid
    mov rdx,0x3130535243424f48 /* HOBCRS01 */
    cmp [rax],rdx
    jne ca_borrow_invalid
    mov rax,[rdi + JA_WORK]
    mov rdx,[rdi + JA_WORK_CAP]
    mov [rsi],rax
    mov [rsi + 8],rdx
    xor eax,eax
    ret
ca_borrow_invalid:
    mov rax,-22
    ret

ca_command_result:
    cmp eax,128
    jne ja_invoke_bad
    cmp qword ptr [rdx + 8],1
    jne ja_invoke_bad
    mov rcx,[rdx + 16]
    cmp rcx,3
    ja ja_invoke_bad
    test rcx,1
    jnz ca_command_errno
    cmp qword ptr [rdx + 24],0
    jne ja_invoke_bad
    jmp ca_command_spans
ca_command_errno:
    mov rcx,[rdx + 24]
    dec rcx
    cmp rcx,4094
    ja ja_invoke_bad
ca_command_spans:
    mov rcx,[rdx + 32]
    mov ebp,ecx
    cmp rcx,rbp
    jne ja_invoke_bad
    mov rcx,[rdx + 40]
    cmp rcx,[r15 + JA_WORK_CAP]
    ja ja_invoke_bad
    mov rbp,[r15 + JA_WORK_CAP]
    sub rbp,rcx
    cmp [rdx + 48],rbp
    ja ja_invoke_bad
    add rcx,[rdx + 48]
    cmp [rdx + 56],rcx
    jne ja_invoke_bad
    mov rbp,[r15 + JA_WORK_CAP]
    sub rbp,rcx
    cmp [rdx + 64],rbp
    ja ja_invoke_bad
    mov rcx,[rdx + 72]
    cmp [rdx + 80],rcx
    jb ja_invoke_bad
    cmp qword ptr [rdx + 88],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 96],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 104],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 112],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 120],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_LIVE],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_TOKEN],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    jmp ja_result_ready

.section .note.GNU-stack,"",@progbits

.section .text

/* Fixed child table for native observation collectors. The HIA root chooses
 * every operation; this boundary only holds complete child results across
 * caller growth and relocates explicitly admitted raw-buffer spans. */
.equ BA_MAGIC,12288
.equ BA_IO,12296
.equ BA_COMMAND,12304
.equ BA_TEXT,12312
.equ BA_FIELDS,12320
.equ BA_LEX,12328
.equ BA_VALUE,12336
.equ BA_PENDING,12344
.equ BA_REQUEST,12352
.equ BA_REQUEST_LENGTH,12368
.equ BA_RESULT,12376
.equ BA_EXTENT,12392
.equ BA_PURE_WORK,12400
.equ BA_PENDING_CHILD,12416
.equ BA_ENTRY,12424
.equ BA_DESTINATION,12432

.global host_service_timed_retained_create
host_service_timed_retained_create:
    JA_SAVE
    sub rsp,128
    test rdi,rdi
    jz ba_create_invalid
    cmp rsi,128
    jne ba_create_invalid
    mov rax,0x313046434c424f48 /* HOBLCF01 */
    cmp [rdi],rax
    jne ba_create_invalid
    cmp qword ptr [rdi + 8],1
    jne ba_create_invalid
    cmp qword ptr [rdi + 104],1
    ja ba_create_invalid
    cmp qword ptr [rdi + 112],0
    jne ba_create_invalid
    cmp qword ptr [rdi + 120],0
    jne ba_create_invalid
    mov ecx,16
ba_create_pointer:
    cmp qword ptr [rdi + rcx],0
    je ba_create_invalid
    add ecx,8
    cmp ecx,96
    jbe ba_create_pointer
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,16
    cld
    rep movsq
    mov rdi,[rsp + 16]
    mov rsi,[rsp + 72]
    mov rdx,[rsp + 80]
    mov rcx,[rsp + 88]
    mov r8,[rsp + 96]
    mov r9,[rsp + 104]
    call host_service_timed_retained_base_create
    test rax,rax
    js ba_create_done
    mov r15,rax
    mov rax,0x313054534c424f48 /* HOBLST01 */
    mov [r15 + BA_MAGIC],rax
    lea rdi,[r15 + BA_TEXT]
    lea rsi,[rsp + 40]
    mov ecx,4
    rep movsq
    mov rdi,[rsp + 24]
    mov rsi,[rsp + 72]
    mov rdx,[rsp + 80]
    mov rcx,[rsp + 88]
    mov r8,[rsp + 96]
    mov r9,[rsp + 104]
    call host_service_timed_retained_base_create
    test rax,rax
    js ba_create_child_failed
    mov [r15 + BA_IO],rax
    mov rdi,[rsp + 32]
    mov rsi,[rsp + 72]
    mov rdx,[rsp + 80]
    mov rcx,[rsp + 88]
    mov r8,[rsp + 96]
    mov r9,[rsp + 104]
    call host_service_timed_retained_base_create
    test rax,rax
    js ba_create_child_failed
    mov [r15 + BA_COMMAND],rax
    mov rax,r15
    jmp ba_create_done
ba_create_child_failed:
    mov r12,rax
    mov rdi,r15
    call host_service_timed_retained_base_destroy
    mov rax,r12
    jmp ba_create_done
ba_create_invalid:
    mov rax,-22
ba_create_done:
    add rsp,128
    JA_RETURN
.global host_service_timed_retained_invoke
host_service_timed_retained_invoke:
    jmp host_service_timed_retained_base_invoke
.global host_service_timed_retained_output
host_service_timed_retained_output:
    jmp host_service_timed_retained_base_output
.global host_service_timed_retained_release
host_service_timed_retained_release:
    jmp host_service_timed_retained_base_release
.global host_service_timed_retained_destroy
host_service_timed_retained_destroy:
    jmp host_service_timed_retained_base_destroy

ba_child_call:
    mov rax,0x313054534c424f48
    cmp [r15 + BA_MAGIC],rax
    jne ja_invoke_bad
    mov rax,[r14 + 24]
    dec rax
    cmp rax,5
    jbe la_role_admitted
    cmp rax,11
    ja ph_role_admit
    mov rcx,0x323054534c424f48 /* HOBLST02 */
    cmp [r15 + LA_MAGIC],rcx
    jne ja_invoke_bad
la_role_admitted:
    mov rdi,[r14 + 32]
    mov rsi,[r14 + 40]
    call ja_span
    mov r12,rax
    mov rdi,[r14 + 48]
    mov rsi,[r14 + 56]
    call ja_span
    cmp qword ptr [r15 + BA_PENDING],0
    jne ba_retry
    /* Copy and protect the complete child request once. */
    lea rdi,[r15 + BA_REQUEST]
    mov rsi,[r14 + 40]
    test rsi,rsi
    jnz ba_request_size
    mov esi,1
ba_request_size:
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,[r15 + BA_REQUEST + 8]
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz ja_invoke_resource
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,r12
    mov rcx,[r14 + 40]
    cld
    rep movsb
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,[r15 + BA_REQUEST + 8]
    mov edx,1
    mov eax,10
    syscall
    test rax,rax
    jnz ja_invoke_resource
    mov rax,[r14 + 40]
    mov [r15 + BA_REQUEST_LENGTH],rax
    mov rax,[r14 + 24]
    mov [r15 + BA_PENDING],rax
    cmp rax,17
    je ph_glob_selected
    cmp rax,2
    ja ba_pure_begin
    mov rdi,[r15 + BA_IO]
    cmp rax,1
    je ba_effectful_selected
    mov rdi,[r15 + BA_COMMAND]
ba_effectful_selected:
    test rdi,rdi
    jz ja_invoke_bad
    mov [r15 + BA_PENDING_CHILD],rdi
    mov rsi,[r15 + BA_REQUEST]
    mov rdx,[r15 + BA_REQUEST_LENGTH]
    call host_service_timed_retained_base_invoke
    mov edx,eax
    cmp rax,rdx
    jne ja_invoke_bad
    cmp eax,0xffff0000
    jae ja_invoke_abort
    mov r12,[r15 + BA_PENDING_CHILD]
    cmp [r12 + JA_EXTENT],rax
    jne ja_invoke_bad
    cmp rax,[r12 + JA_OUTPUT_CAP]
    ja ja_invoke_bad
    cmp qword ptr [r12 + JA_LOCK],2
    jne ja_invoke_bad
    cmp qword ptr [r15 + BA_PENDING],1
    je ba_effectful_extent
    cmp qword ptr [r15 + BA_PENDING],17
    je ba_effectful_extent
    cmp eax,128
    jne ja_invoke_bad
    mov rdx,[r12 + JA_OUTPUT]
    mov rcx,0x3130535243424f48 /* HOBCRS01 */
    cmp [rdx],rcx
    je pc_bundle_command_extent
    mov rcx,0x3130535243504f48 /* HOPCRS01 */
    cmp [rdx],rcx
    je pc_bundle_command_extent
    mov rcx,0x313053524e505048 /* HPPNRS01 */
    cmp [rdx],rcx
    jne ja_invoke_bad
    mov rbp,rax
    call pn_scope
    mov rax,rbp
pc_bundle_command_extent:
    mov rax,[rdx + 48]
    add rax,[rdx + 64]
    jc ja_invoke_bad
    add rax,128
    jc ja_invoke_bad
ba_effectful_extent:
    mov [r15 + BA_EXTENT],rax
    jmp ba_deliver

ba_pure_begin:
    cmp rax,6
    ja la_pure_selected
    sub rax,3
    mov rax,[r15 + BA_TEXT + rax * 8]
    jmp la_pure_address
la_pure_selected:
    cmp rax,12
    ja ph_pure_selected
    sub rax,7
    mov rax,[r15 + LA_ENTRIES + rax * 8]
la_pure_address:
    test rax,rax
    jz ja_invoke_bad
    mov [r15 + BA_ENTRY],rax
    lea rdi,[r15 + BA_PURE_WORK]
    mov esi,8192
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    lea rdi,[r15 + BA_RESULT]
    mov esi,16384
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
ba_pure_invoke:
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,[r15 + BA_REQUEST_LENGTH]
    mov rdx,[r15 + BA_RESULT]
    mov rcx,[r15 + BA_RESULT + 8]
    mov r8,[r15 + BA_PURE_WORK]
    mov r9,[r15 + BA_PURE_WORK + 8]
    call qword ptr [r15 + BA_ENTRY]
    mov edx,eax
    cmp rax,rdx
    jne ja_invoke_bad
    cmp eax,0xfffffffe
    je ph_pure_short
    cmp qword ptr [r15 + BA_PENDING],13
    jb ph_pure_original_growth
    cmp qword ptr [r15 + BA_PENDING],15
    ja ph_pure_original_growth
    cmp eax,0xffffffd0
    je ph_pure_hgrws
ph_pure_original_growth:
    cmp qword ptr [r15 + BA_PENDING],7
    jb la_pure_raw
    cmp qword ptr [r15 + BA_PENDING],12
    ja la_pure_raw
    cmp eax,0xffffffef
    je la_pure_grow_work
    cmp eax,0xffffffee
    je la_pure_grow_output
la_pure_raw:
    cmp eax,0xffff0000
    jae ja_invoke_abort
    cmp rax,[r15 + BA_RESULT + 8]
    ja ja_invoke_bad
    mov [r15 + BA_EXTENT],rax
    jmp ba_deliver
ba_pure_grow:
    mov rsi,[r15 + BA_RESULT + 8]
    shl rsi,1
    jc ja_invoke_registry_full
    lea rdi,[r15 + BA_RESULT]
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke

ba_retry:
    mov rax,[r14 + 24]
    cmp [r15 + BA_PENDING],rax
    jne ja_invoke_bad
    mov rcx,[r14 + 40]
    cmp [r15 + BA_REQUEST_LENGTH],rcx
    jne ja_invoke_bad
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,r12
    cld
    repe cmpsb
    jne ja_invoke_bad
ba_deliver:
    mov rax,[r15 + BA_EXTENT]
    cmp rax,[r14 + 56]
    ja ja_acknowledge_success
    mov rdi,[r15 + JA_WORK]
    add rdi,[r14 + 48]
    mov [r15 + BA_DESTINATION],rdi
    mov r12,[r15 + BA_PENDING_CHILD]
    test r12,r12
    jz ba_deliver_pure
    cmp qword ptr [r15 + BA_PENDING],2
    je ba_deliver_command
    mov rsi,[r12 + JA_OUTPUT]
    mov rcx,[r15 + BA_EXTENT]
    cld
    rep movsb
    jmp ba_delivered_child
ba_deliver_pure:
    mov rsi,[r15 + BA_RESULT]
    mov rcx,[r15 + BA_EXTENT]
    cld
    rep movsb
    jmp ba_delivered
ba_deliver_command:
    mov rsi,[r12 + JA_OUTPUT]
    mov r13,rsi
    mov ecx,128
    cld
    rep movsb
    mov rdx,[r15 + BA_DESTINATION]
    mov rax,0x3130505243424f48 /* HOBCRP01: packed raw buffers */
    mov rcx,0x3130535243504f48 /* HOPCRS01 */
    cmp [r13],rcx
    je pn_packed_original
    mov rcx,0x313053524e505048 /* HPPNRS01 */
    cmp [r13],rcx
    jne pc_bundle_command_packed
    mov rax,0x313050524e505048 /* HPPNRP01 */
    jmp pc_bundle_command_packed
pn_packed_original:
    mov rax,0x3130505243504f48 /* HOPCRP01 */
pc_bundle_command_packed:
    mov [rdx],rax
    mov qword ptr [rdx + 40],128
    mov rax,[r13 + 48]
    add rax,128
    mov [rdx + 56],rax
    mov rsi,[r12 + JA_WORK]
    add rsi,[r13 + 40]
    mov rcx,[r13 + 48]
    rep movsb
    mov rsi,[r12 + JA_WORK]
    add rsi,[r13 + 56]
    mov rcx,[r13 + 64]
    rep movsb
ba_delivered_child:
    mov rdi,r12
    call host_service_timed_retained_base_release
    test rax,rax
    jnz ja_invoke_bad
ba_delivered:
    mov qword ptr [r15 + BA_PENDING_CHILD],0
    mov qword ptr [r15 + BA_PENDING],0
    mov qword ptr [r15 + BA_REQUEST_LENGTH],0
    mov rax,[r15 + BA_EXTENT]
    jmp ja_acknowledge_success

ba_cleanup_children:
    JA_SAVE
    xor ebp,ebp
    mov rax,0x313054534c424f48
    cmp [r15 + BA_MAGIC],rax
    jne ba_cleanup_done
    mov r12,[r15 + BA_PENDING_CHILD]
    test r12,r12
    jz ba_cleanup_owned
    cmp qword ptr [r12 + JA_LOCK],2
    jne ba_cleanup_owned
    mov rdi,r12
    call host_service_timed_retained_base_release
    test rax,rax
    jz ba_cleanup_owned
    mov rbp,rax
ba_cleanup_owned:
    lea r13,[r15 + BA_IO]
    mov ebx,2
ba_cleanup_next:
    mov rdi,[r13]
    test rdi,rdi
    jz ba_cleanup_advance
    call host_service_timed_retained_base_destroy
    test rax,rax
    jnz ba_cleanup_failed
    mov qword ptr [r13],0
    jmp ba_cleanup_advance
ba_cleanup_failed:
    test rbp,rbp
    cmovz rbp,rax
ba_cleanup_advance:
    add r13,8
    dec ebx
    jnz ba_cleanup_next
    test rbp,rbp
    jnz ba_cleanup_done
    mov qword ptr [r15 + BA_MAGIC],0
    mov qword ptr [r15 + BA_PENDING_CHILD],0
    mov qword ptr [r15 + BA_PENDING],0
ba_cleanup_done:
    mov rax,rbp
    JA_RETURN

ba_result:
    cmp eax,32
    jb ja_invoke_bad
    cmp qword ptr [rdx + 8],1
    jne ja_invoke_bad
    lea rcx,[rax - 32]
    cmp [rdx + 16],rcx
    jne ja_invoke_bad
    cmp qword ptr [rdx + 24],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + BA_PENDING],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_LIVE],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    jmp ja_result_ready

.section .note.GNU-stack,"",@progbits

.section .text

/* Fixed service result children. The HIA coordinator owns all service
 * arguments, environment values, deadlines, output selection and JSON. */
.equ SC_LINUX,12440
.equ SC_MAC,12448

.global host_service_timed_collector_create
host_service_timed_collector_create:
    JA_SAVE
    sub rsp,160
    test rdi,rdi
    jz sc_create_invalid
    cmp rsi,144
    jne sc_create_invalid
    mov rax,0x3130304346435348 /* HSCFC001 */
    cmp [rdi],rax
    jne sc_create_invalid
    cmp qword ptr [rdi + 128],0
    je sc_create_invalid
    cmp qword ptr [rdi + 136],0
    je sc_create_invalid
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,18
    cld
    rep movsq
    mov rax,0x313046434c424f48 /* HOBLCF01 */
    mov [rsp],rax
    mov rdi,rsp
    mov esi,128
    call host_service_timed_retained_create
    test rax,rax
    js sc_create_done
    mov rdx,[rsp + 128]
    mov [rax + SC_LINUX],rdx
    mov rdx,[rsp + 136]
    mov [rax + SC_MAC],rdx
    jmp sc_create_done
sc_create_invalid:
    mov rax,-22
sc_create_done:
    add rsp,160
    JA_RETURN

.global host_service_timed_collector_invoke
host_service_timed_collector_invoke:
    jmp host_service_timed_retained_invoke
.global host_service_timed_collector_output
host_service_timed_collector_output:
    jmp host_service_timed_retained_output
.global host_service_timed_collector_release
host_service_timed_collector_release:
    jmp host_service_timed_retained_release
.global host_service_timed_collector_destroy
host_service_timed_collector_destroy:
    jmp host_service_timed_retained_destroy

sc_service_child:
    mov rax,0x313054534c424f48 /* HOBLST01 */
    cmp [r15 + BA_MAGIC],rax
    jne ja_invoke_bad
    JA_ZEROS 24,1
    mov rdi,[r14 + 32]
    mov rsi,[r14 + 40]
    call ja_span
    mov r12,rax
    mov rdi,[r14 + 48]
    mov rsi,[r14 + 56]
    call ja_span
    cmp qword ptr [r15 + BA_PENDING],0
    jne sc_retry
    lea rdi,[r15 + BA_REQUEST]
    mov rsi,[r14 + 40]
    test rsi,rsi
    jnz sc_request_size
    mov esi,1
sc_request_size:
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,[r15 + BA_REQUEST + 8]
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz ja_invoke_resource
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,r12
    mov rcx,[r14 + 40]
    cld
    rep movsb
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,[r15 + BA_REQUEST + 8]
    mov edx,1
    mov eax,10
    syscall
    test rax,rax
    jnz ja_invoke_resource
    mov rax,[r14 + 40]
    mov [r15 + BA_REQUEST_LENGTH],rax
    mov rax,[r14 + 16]
    mov [r15 + BA_PENDING],rax
    mov rdx,[r15 + SC_LINUX]
    cmp eax,38
    je sc_entry_selected
    mov rdx,[r15 + SC_MAC]
sc_entry_selected:
    test rdx,rdx
    jz ja_invoke_bad
    mov [r15 + BA_ENTRY],rdx
    lea rdi,[r15 + BA_PURE_WORK]
    mov rsi,[r15 + BA_REQUEST_LENGTH]
    add rsi,2048
    jc ja_invoke_bad
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    lea rdi,[r15 + BA_RESULT]
    mov esi,16384
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke
sc_retry:
    mov rax,[r14 + 16]
    cmp [r15 + BA_PENDING],rax
    jne ja_invoke_bad
    mov rcx,[r14 + 40]
    cmp [r15 + BA_REQUEST_LENGTH],rcx
    jne ja_invoke_bad
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,r12
    cld
    repe cmpsb
    jne ja_invoke_bad
    jmp ba_deliver

.section .note.GNU-stack,"",@progbits

.section .text
/* Effect 40 is an absolute CLOCK_MONOTONIC sleep of the HIA-admitted timespec. */
pt_clock_nanosleep:
    cmp qword ptr [r14 + 32],16
    jne ja_invoke_bad
    JA_ZEROS 40,3
    mov rdi,[r14 + 24]
    mov esi,16
    call ja_span
    mov rdx,rax
    cmp qword ptr [rdx],0
    jl ja_invoke_bad
    cmp qword ptr [rdx + 8],1000000000
    jae ja_invoke_bad
    mov edi,1
    mov esi,1
    xor r10d,r10d
    mov eax,230
    syscall
    jmp ja_kernel_return

.section .note.GNU-stack,"",@progbits

.section .text
/* Explicit locale child profile. All file, locale and encoding policy is HIA.
 * The fixed entry addresses are admitted by the source-bound constructor.
 * Legacy 128-byte descriptors retain their original role domain. */
.equ LA_MAGIC,12792
.equ LA_ENTRIES,12800

.global host_observation_locale_bundle_create
host_observation_locale_bundle_create:
    JA_SAVE
    sub rsp,128
    test rdi,rdi
    jz la_create_invalid
    cmp rsi,192
    jne la_create_invalid
    mov rax,0x323046434c424f48 /* HOBLCF02 */
    cmp [rdi],rax
    jne la_create_invalid
    cmp qword ptr [rdi + 8],2
    jne la_create_invalid
    cmp qword ptr [rdi + 176],0
    jne la_create_invalid
    cmp qword ptr [rdi + 184],0
    jne la_create_invalid
    mov ecx,128
la_create_pointer:
    cmp qword ptr [rdi + rcx],0
    je la_create_invalid
    add ecx,8
    cmp ecx,168
    jbe la_create_pointer
    mov r12,rdi
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,16
    cld
    rep movsq
    mov rax,0x313046434c424f48 /* HOBLCF01 */
    mov [rsp],rax
    mov qword ptr [rsp + 8],1
    mov rdi,rsp
    mov esi,128
    call host_service_timed_retained_create
    test rax,rax
    js la_create_done
    mov r15,rax
    mov rax,0x323054534c424f48 /* HOBLST02 */
    mov [r15 + LA_MAGIC],rax
    lea rdi,[r15 + LA_ENTRIES]
    lea rsi,[r12 + 128]
    mov ecx,6
    cld
    rep movsq
    mov rax,r15
    jmp la_create_done
la_create_invalid:
    mov rax,-22
la_create_done:
    add rsp,128
    JA_RETURN
.global host_observation_locale_bundle_invoke
host_observation_locale_bundle_invoke:
    jmp host_service_timed_retained_invoke
.global host_observation_locale_bundle_output
host_observation_locale_bundle_output:
    jmp host_service_timed_retained_output
.global host_observation_locale_bundle_release
host_observation_locale_bundle_release:
    jmp host_service_timed_retained_release
.global host_observation_locale_bundle_destroy
host_observation_locale_bundle_destroy:
    jmp host_service_timed_retained_destroy

la_pure_short:
    cmp qword ptr [r15 + BA_PENDING],7
    jb ba_pure_grow
    cmp qword ptr [r15 + BA_PENDING],12
    ja ba_pure_grow
    mov rsi,[r15 + BA_PURE_WORK + 8]
    shl rsi,1
    jc ja_invoke_registry_full
    lea rdi,[r15 + BA_PURE_WORK]
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_grow

la_pure_grow_work:
    mov rax,[r15 + BA_PURE_WORK]
    mov rsi,[rax + 208]
    cmp rsi,[r15 + BA_PURE_WORK + 8]
    jbe ja_invoke_bad
    lea rdi,[r15 + BA_PURE_WORK]
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke

la_pure_grow_output:
    mov rax,[r15 + BA_PURE_WORK]
    mov rsi,[rax + 216]
    cmp rsi,[r15 + BA_RESULT + 8]
    jbe ja_invoke_bad
    lea rdi,[r15 + BA_RESULT]
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke

.section .text
/* Combined immutable entry descriptor. No locale or service policy is in ASM. */
.global host_observation_locale_service_create
host_observation_locale_service_create:
    JA_SAVE
    sub rsp,224
    test rdi,rdi
    jz ls_create_invalid
    cmp rsi,208
    jne ls_create_invalid
    mov rax,0x31304356534c4f48 /* HOLSVC01 */
    cmp [rdi],rax
    jne ls_create_invalid
    cmp qword ptr [rdi + 8],1
    jne ls_create_invalid
    cmp qword ptr [rdi + 192],0
    je ls_create_invalid
    cmp qword ptr [rdi + 200],0
    je ls_create_invalid
    mov r12,rdi
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,26
    cld
    rep movsq
    mov rax,0x323046434c424f48 /* HOBLCF02 */
    mov [rsp],rax
    mov qword ptr [rsp + 8],2
    mov rdi,rsp
    mov esi,192
    call host_observation_locale_bundle_create
    test rax,rax
    js ls_create_done
    mov rdx,[r12 + 192]
    mov [rax + SC_LINUX],rdx
    mov rdx,[r12 + 200]
    mov [rax + SC_MAC],rdx
    jmp ls_create_done
ls_create_invalid:
    mov rax,-22
ls_create_done:
    add rsp,224
    JA_RETURN
.global host_observation_locale_service_invoke
host_observation_locale_service_invoke:
    jmp host_observation_locale_bundle_invoke
.global host_observation_locale_service_output
host_observation_locale_service_output:
    jmp host_observation_locale_bundle_output
.global host_observation_locale_service_release
host_observation_locale_service_release:
    jmp host_observation_locale_bundle_release
.global host_observation_locale_service_destroy
host_observation_locale_service_destroy:
    jmp host_observation_locale_bundle_destroy

/* Original fixed-six entry names retain the complete original constructor. */
.global host_observation_bundle_create
host_observation_bundle_create:
    jmp host_service_timed_retained_create
.global host_observation_bundle_invoke
host_observation_bundle_invoke:
    jmp host_service_timed_retained_invoke
.global host_observation_bundle_output
host_observation_bundle_output:
    jmp host_service_timed_retained_output
.global host_observation_bundle_release
host_observation_bundle_release:
    jmp host_service_timed_retained_release
.global host_observation_bundle_destroy
host_observation_bundle_destroy:
    jmp host_service_timed_retained_destroy

.section .note.GNU-stack,"",@progbits

.section .text
/* Child-only raw FD capabilities. All fallback, retry and error policy is HIA. */
pc_fd_effect:
    cmp qword ptr [r15 + CA_CHILD_MODE],1
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_INPUT_LENGTH],128
    jb ja_invoke_bad
    mov rdx,[r15 + JA_INPUT]
    mov rax,0x3130515243504f48 /* HOPCRQ01 */
    cmp [rdx],rax
    je pn_fd_admitted
    mov rax,0x313051524e505048 /* HPPNRQ01 */
    cmp [rdx],rax
    jne ja_invoke_bad
    call pn_scope
pn_fd_admitted:
    mov rax,[r14 + 24]
    cmp rax,1
    je pc_fd_query
    cmp rax,2
    je pc_fd_limit
    cmp rax,3
    je pc_fd_range
    cmp rax,4
    je pc_fd_close
    cmp rax,5
    je pc_fd_getflag
    cmp rax,6
    je pc_fd_setflag
    jmp ja_invoke_bad
pc_fd_query:
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    call ja_handle
    jmp ja_acknowledge_success
pc_fd_limit:
    cmp qword ptr [r14 + 32],7
    jne ja_invoke_bad
    cmp qword ptr [r14 + 48],16
    jne ja_invoke_bad
    JA_ZEROS 56,1
    mov rdi,[r14 + 40]
    mov esi,16
    call ja_span
    mov r10,rax
    xor edi,edi
    mov esi,7
    xor edx,edx
    mov eax,302
    syscall
    jmp ja_kernel_return
pc_fd_range:
    JA_ZEROS 48,2
    cmp qword ptr [r14 + 32],3
    jb ja_invoke_bad
    cmp qword ptr [r14 + 32],2147483647
    ja ja_invoke_bad
    cmp qword ptr [r14 + 40],2147483647
    ja ja_invoke_bad
    mov rdi,[r14 + 32]
    mov rsi,[r14 + 40]
    xor edx,edx
    mov eax,436
    syscall
    jmp ja_kernel_return
pc_fd_close:
    JA_ZEROS 40,3
    cmp qword ptr [r14 + 32],3
    jb ja_invoke_bad
    cmp qword ptr [r14 + 32],2147483647
    ja ja_invoke_bad
    mov rdi,[r14 + 32]
    mov eax,3
    syscall
    jmp ja_kernel_return
pc_fd_getflag:
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    call ja_handle
    mov rdi,rax
    mov esi,1
    xor edx,edx
    mov eax,72
    syscall
    jmp ja_kernel_return
pc_fd_setflag:
    JA_ZEROS 48,2
    JA_U32 40
    mov rdi,[r14 + 32]
    call ja_handle
    mov rdi,rax
    mov esi,2
    mov rdx,[r14 + 40]
    mov eax,72
    syscall
    jmp ja_kernel_return

/* New raw-command frame. Complete raw spans retain the original admission. */
pc_command_result:
    cmp qword ptr [r15 + JA_INPUT_LENGTH],128
    jb ja_invoke_bad
    mov r12,[r15 + JA_INPUT]
    mov rcx,0x3130515243504f48 /* HOPCRQ01 */
    cmp [r12],rcx
    jne ja_invoke_bad
    cmp eax,128
    jne ja_invoke_bad
    cmp qword ptr [rdx + 8],1
    jne ja_invoke_bad
    mov rcx,[rdx + 16]
    cmp rcx,3
    ja ja_invoke_bad
    test rcx,1
    jnz pc_command_errno
    cmp qword ptr [rdx + 24],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 96],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 104],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 112],0
    jne ja_invoke_bad
    jmp pc_command_spans
pc_command_errno:
    mov rcx,[rdx + 24]
    dec rcx
    cmp rcx,4094
    ja ja_invoke_bad
    mov rcx,[rdx + 96]
    dec rcx
    cmp rcx,254
    ja ja_invoke_bad
    mov rcx,[rdx + 104]
    dec rcx
    cmp rcx,40
    ja ja_invoke_bad
    cmp qword ptr [rdx + 112],1
    ja ja_invoke_bad
pc_command_spans:
    mov rcx,[rdx + 32]
    mov ebp,ecx
    cmp rcx,rbp
    jne ja_invoke_bad
    mov rcx,[rdx + 40]
    cmp rcx,[r15 + JA_WORK_CAP]
    ja ja_invoke_bad
    mov rbp,[r15 + JA_WORK_CAP]
    sub rbp,rcx
    cmp [rdx + 48],rbp
    ja ja_invoke_bad
    add rcx,[rdx + 48]
    cmp [rdx + 56],rcx
    jne ja_invoke_bad
    mov rbp,[r15 + JA_WORK_CAP]
    sub rbp,rcx
    cmp [rdx + 64],rbp
    ja ja_invoke_bad
    mov rcx,[rdx + 72]
    cmp [rdx + 80],rcx
    jb ja_invoke_bad
    mov rcx,0x3130525245435048 /* HPCERR01 */
    cmp [rdx + 88],rcx
    jne ja_invoke_bad
    cmp qword ptr [rdx + 120],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_LIVE],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_TOKEN],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    jmp ja_result_ready

.global host_python_capture_create
host_python_capture_create:
    jmp host_service_timed_retained_base_create
.global host_python_capture_invoke
host_python_capture_invoke:
    jmp host_service_timed_retained_base_invoke
.global host_python_capture_output
host_python_capture_output:
    jmp host_service_timed_retained_base_output
.global host_python_capture_release
host_python_capture_release:
    jmp host_service_timed_retained_base_release
.global host_python_capture_destroy
host_python_capture_destroy:
    jmp host_service_timed_retained_base_destroy
.global host_python_capture_borrow
host_python_capture_borrow:
    test rsi,rsi
    jz pc_borrow_invalid
    push rsi
    call ja_context
    pop rsi
    test rax,rax
    jnz pc_borrow_invalid
    cmp qword ptr [rdi + JA_LOCK],2
    jne pc_borrow_invalid
    mov rax,[rdi + JA_OUTPUT]
    test rax,rax
    jz pc_borrow_invalid
    mov rdx,0x3130535243504f48 /* HOPCRS01 */
    cmp [rax],rdx
    jne pc_borrow_invalid
    mov rax,[rdi + JA_WORK]
    mov rdx,[rdi + JA_WORK_CAP]
    mov [rsi],rax
    mov [rsi + 8],rdx
    xor eax,eax
    ret
pc_borrow_invalid:
    mov rax,-22
    ret

.section .note.GNU-stack,"",@progbits

.section .text
/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Explicit read-only file mappings and a fixed pure read-buffer entry.
 * No locale lookup, retry, file-format or codec policy is implemented here. */
.section .text
.equ LM_READER,13040
.equ LM_TABLE_TAG,13048
.equ LM_HEAD,13200
.equ LM_NEXT,13208
.equ LM_WORK,13216
.equ LM_SCOPE,13232

lm_scope:
    mov rax,0x313054534d4f4c48 /* HLOMST01 */
    cmp [r15 + LM_SCOPE],rax
    jne ja_invoke_bad
    mov rax,0x313043564d4f4c48 /* HLOMVC01 */
    cmp [r15 + LM_TABLE_TAG],rax
    jne ja_invoke_bad
    cmp qword ptr [r15 + LM_READER],0
    je ja_invoke_bad
    ret

/* rdi is a token; rax is its owned record, rdx its incoming link. */
lm_find:
    test rdi,rdi
    jz ja_invoke_bad
    lea rdx,[r15 + LM_HEAD]
lm_find_next:
    mov rax,[rdx]
    test rax,rax
    jz ja_invoke_bad
    cmp [rax + 8],rdi
    je lm_find_done
    mov rdx,rax
    jmp lm_find_next
lm_find_done:
    cmp qword ptr [rax + 24],0
    je ja_invoke_bad
    ret

/* Release only record storage. Unlink after successful munmap, never before. */
lm_free_record:
    JA_SAVE
    mov r12,rdi
    mov r13,rsi
    mov rbp,[r12]
    mov rdi,r12
    mov esi,8192
    mov eax,11
    syscall
    test rax,rax
    jnz lm_free_record_done
    mov [r13],rbp
lm_free_record_done:
    JA_RETURN

/* Effect43: a=1 map owned FD b, extent c, offset d, e=0;
 * a=2 unmap token b, c=d=e=0. The HIA owner decides all retries. */
lm_mapping_effect:
    call lm_scope
    cmp qword ptr [r14 + 24],1
    je lm_map_file
    cmp qword ptr [r14 + 24],2
    je lm_unmap_file
    jmp ja_invoke_bad
lm_map_file:
    JA_ZEROS 56,1
    mov rdi,[r14 + 32]
    call ja_handle
    mov rbp,rax
    mov r13,[r15 + LM_NEXT]
    inc r13
    jz ja_invoke_registry_full
    mov edi,4096
    call host_service_timed_retained_base_map
    cmp rax,-4095
    jae ja_invoke_resource
    mov r12,rax
    mov rax,[r15 + LM_HEAD]
    mov [r12],rax
    mov [r15 + LM_HEAD],r12
    xor edi,edi
    mov rsi,[r14 + 40]
    mov edx,1 /* PROT_READ */
    mov r10d,2 /* MAP_PRIVATE */
    mov r8,rbp
    mov r9,[r14 + 48]
    mov eax,9
    syscall
    cmp rax,-4095
    jae lm_map_file_failed
    mov [r12 + 8],r13
    mov [r12 + 16],rax
    mov rax,[r14 + 40]
    mov [r12 + 24],rax
    mov [r15 + LM_NEXT],r13
    mov rax,r13
    jmp ja_acknowledge_success
lm_map_file_failed:
    mov rbp,rax
    mov rdi,r12
    lea rsi,[r15 + LM_HEAD]
    call lm_free_record
    /* If record-storage munmap fails, the empty record remains owned. */
    mov rax,rbp
    jmp ja_kernel_return
lm_unmap_file:
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    call lm_find
    mov r12,rax
    mov r13,rdx
    mov rdi,[r12 + 16]
    mov rsi,[r12 + 24]
    mov eax,11
    syscall
    test rax,rax
    jnz ja_kernel_return
    mov qword ptr [r12 + 8],0
    mov qword ptr [r12 + 16],0
    mov qword ptr [r12 + 24],0
    mov rdi,r12
    mov rsi,r13
    call lm_free_record
    /* The requested file mapping is already retired; any empty cell is owned
     * until destroy retries its storage release. */
    xor eax,eax
    jmp ja_acknowledge_success

/* Effect44: token, control offset/length, reply offset/capacity.
 * The complete control is copied to private workspace, including all names.
 * The input of the fixed HIA reader is the exact read-only mapping.
 * ACK72 is the complete reply extent, or the original INVALID/SHORT value.
 * No implicit file read, parser fallback or effect retry occurs. */
lm_reader_effect:
    call lm_scope
    mov rdi,[r14 + 24]
    call lm_find
    mov r12,rax
    mov rdi,[r14 + 32]
    mov rsi,[r14 + 40]
    call ja_span
    mov rbp,rax
    mov rdi,[r14 + 48]
    mov rsi,[r14 + 56]
    call ja_span
    mov r13,rax
    mov rsi,[r14 + 40]
    shl rsi,1
    jc ja_invoke_registry_full
    add rsi,4099
    jc ja_invoke_registry_full
    cmp rsi,8192
    jae lm_reader_work_size
    mov esi,8192
lm_reader_work_size:
    lea rdi,[r15 + LM_WORK]
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    mov r8,[r15 + LM_WORK]
    mov rcx,[r14 + 40]
    mov [r8 + 4088],rcx
    lea rdi,[r8 + 4096]
    mov rsi,rbp
    cld
    rep movsb
    mov rdi,[r12 + 16]
    mov rsi,[r12 + 24]
    mov rdx,r13
    mov rcx,[r14 + 56]
    mov r8,[r15 + LM_WORK]
    mov r9,[r15 + LM_WORK + 8]
    call qword ptr [r15 + LM_READER]
    mov edx,eax
    cmp rax,rdx
    jne ja_invoke_bad
    cmp eax,0xffffffff
    je ja_acknowledge_success
    cmp eax,0xfffffffe
    je ja_acknowledge_success
    cmp eax,64
    jne ja_invoke_bad
    cmp qword ptr [r14 + 56],64
    jb ja_invoke_bad
    mov rax,0x31305352564d4c48 /* HLMVRS01 */
    cmp [r13],rax
    jne ja_invoke_bad
    cmp qword ptr [r13 + 48],0
    jne ja_invoke_bad
    cmp qword ptr [r13 + 56],0
    jne ja_invoke_bad
    mov rax,[r14 + 56]
    sub rax,64
    cmp [r13 + 16],rax
    ja ja_invoke_bad
    mov rax,[r13 + 16]
    add rax,64
    jmp ja_acknowledge_success

/* All remaining mappings and record cells stay owned on any munmap failure. */
lm_cleanup_mappings:
    JA_SAVE
    xor ebp,ebp
    lea r12,[r15 + LM_HEAD]
lm_cleanup_next:
    mov r13,[r12]
    test r13,r13
    jz lm_cleanup_done
    mov rsi,[r13 + 24]
    test rsi,rsi
    jz lm_cleanup_record
    mov rdi,[r13 + 16]
    mov eax,11
    syscall
    test rax,rax
    jnz lm_cleanup_failed
    mov qword ptr [r13 + 8],0
    mov qword ptr [r13 + 16],0
    mov qword ptr [r13 + 24],0
lm_cleanup_record:
    mov rdi,r13
    mov rsi,r12
    call lm_free_record
    test rax,rax
    jz lm_cleanup_next
lm_cleanup_failed:
    test rbp,rbp
    cmovz rbp,rax
    mov r12,r13
    jmp lm_cleanup_next
lm_cleanup_done:
    mov rax,rbp
    JA_RETURN

/* The original complete 208-byte factory remains the implementation of the
 * prefix. Six fixed entries add no new public tool or dynamic dispatch. */
.global host_observation_locale_mapping_create
host_observation_locale_mapping_create:
    JA_SAVE
    sub rsp,224
    test rdi,rdi
    jz lm_create_invalid
    cmp rsi,256
    jne lm_create_invalid
    mov rax,0x313043564d4f4c48 /* HLOMVC01 */
    cmp [rdi],rax
    jne lm_create_invalid
    cmp qword ptr [rdi + 8],1
    jne lm_create_invalid
    mov ecx,208
lm_create_pointer:
    cmp qword ptr [rdi + rcx],0
    je lm_create_invalid
    add ecx,8
    cmp ecx,248
    jbe lm_create_pointer
    mov r12,rdi
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,26
    cld
    rep movsq
    mov rax,0x31304356534c4f48 /* HOLSVC01 */
    mov [rsp],rax
    mov rdi,rsp
    mov esi,208
    call host_observation_locale_service_create
    test rax,rax
    js lm_create_done
    mov r15,rax
    lea rdi,[r15 + 13000]
    lea rsi,[r12 + 208]
    mov ecx,6
    cld
    rep movsq
    mov rax,0x313043564d4f4c48 /* HLOMVC01 */
    mov [r15 + LM_TABLE_TAG],rax
    mov rax,0x313054534d4f4c48 /* HLOMST01 */
    mov [r15 + LM_SCOPE],rax
    mov rax,r15
    jmp lm_create_done
lm_create_invalid:
    mov rax,-22
lm_create_done:
    add rsp,224
    JA_RETURN
.global host_observation_locale_mapping_invoke
host_observation_locale_mapping_invoke:
    jmp host_observation_locale_service_invoke
.global host_observation_locale_mapping_output
host_observation_locale_mapping_output:
    jmp host_observation_locale_service_output
.global host_observation_locale_mapping_release
host_observation_locale_mapping_release:
    jmp host_observation_locale_service_release
.global host_observation_locale_mapping_destroy
host_observation_locale_mapping_destroy:
    jmp host_observation_locale_service_destroy

.section .note.GNU-stack,"",@progbits

.section .text
/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Fixed native child composition. All command, text, JSON, exception and glob
 * decisions remain in HIA. This successor preserves every older scope. */
.section .text
.equ PH_TABLE,13000
.equ PH_GLOB_ENTRY,13032
.equ PH_GLOB_CHILD,13056
.equ PH_SCOPE,13064

ph_scope:
    mov rax,0x313043564d435048 /* HPCMVC01 */
    cmp [r15 + PH_SCOPE],rax
    jne ja_invoke_bad
    call lm_scope
    ret

.global host_python_helper_create
host_python_helper_create:
    JA_SAVE
    sub rsp,256
    test rdi,rdi
    jz ph_create_invalid
    cmp rsi,256
    jne ph_create_invalid
    mov rax,0x313043564d435048 /* HPCMVC01 */
    cmp [rdi],rax
    jne ph_create_invalid
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,32
    cld
    rep movsq
    mov rax,0x313043564d4f4c48 /* complete original HLOMVC01 descriptor */
    mov [rsp],rax
    mov rdi,rsp
    mov esi,256
    call host_observation_locale_mapping_create
    test rax,rax
    js ph_create_done
    mov r15,rax
    mov rdx,0x313043564d435048
    mov [r15 + PH_SCOPE],rdx
    jmp ph_create_done
ph_create_invalid:
    mov rax,-22
ph_create_done:
    add rsp,256
    JA_RETURN
.global host_python_helper_invoke
host_python_helper_invoke:
    jmp host_service_timed_retained_base_invoke
.global host_python_helper_output
host_python_helper_output:
    jmp host_service_timed_retained_base_output
.global host_python_helper_release
host_python_helper_release:
    jmp host_service_timed_retained_base_release
.global host_python_helper_destroy
host_python_helper_destroy:
    jmp host_service_timed_retained_base_destroy

/* New roles 13..16 require the explicit new factory. */
ph_role_admit:
    cmp rax,15
    ja ja_invoke_bad
    call ph_scope
    jmp la_role_admitted
ph_pure_selected:
    sub rax,13
    mov rax,[r15 + PH_TABLE + rax * 8]
    jmp la_pure_address

/* The unchanged HGRWS002 ABI carries explicit buffer extents, never policy. */
ph_pure_hgrws:
    mov rdx,[r15 + BA_RESULT]
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rdx],rax
    jne ja_invoke_bad
    cmp qword ptr [rdx + 24],0
    jne ja_invoke_bad
    mov rsi,[rdx + 16]
    cmp qword ptr [rdx + 8],1
    je ph_pure_hgrws_work
    cmp qword ptr [rdx + 8],2
    jne ja_invoke_bad
    cmp rsi,1073741824
    ja ja_invoke_bad
    cmp rsi,[r15 + BA_RESULT + 8]
    jbe ja_invoke_bad
    lea rdi,[r15 + BA_RESULT]
    jmp ph_pure_hgrws_grow
ph_pure_hgrws_work:
    cmp rsi,1207959552
    ja ja_invoke_bad
    cmp rsi,[r15 + BA_PURE_WORK + 8]
    jbe ja_invoke_bad
    lea rdi,[r15 + BA_PURE_WORK]
ph_pure_hgrws_grow:
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke
ph_pure_short:
    cmp qword ptr [r15 + BA_PENDING],16
    jne la_pure_short
    cmp qword ptr [r15 + BA_PURE_WORK + 8],8960
    jae ba_pure_grow
    lea rdi,[r15 + BA_PURE_WORK]
    mov esi,8960
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke

/* Effect42 selects only the fixed effectful glob root, never pure role37. */
ph_glob_call:
    call ph_scope
    cmp qword ptr [r14 + 24],17
    jne ja_invoke_bad
    jmp la_role_admitted
ph_glob_selected:
    mov rdi,[r15 + PH_GLOB_CHILD]
    test rdi,rdi
    jnz ba_effectful_selected
    call ph_create_glob
    test rax,rax
    js ja_invoke_resource
    mov [r15 + PH_GLOB_CHILD],rax
    mov rdi,rax
    jmp ba_effectful_selected

/* Own the nested context until destroy succeeds; a failed release is retained. */
ph_cleanup_glob:
    JA_SAVE
    mov r12,[r15 + PH_GLOB_CHILD]
    test r12,r12
    jz ph_cleanup_empty
    cmp qword ptr [r12 + JA_LOCK],2
    jne ph_cleanup_destroy
    mov rdi,r12
    call host_service_timed_retained_base_release
    test rax,rax
    jnz ph_cleanup_done
ph_cleanup_destroy:
    mov rdi,r12
    call host_service_timed_retained_base_destroy
    test rax,rax
    jnz ph_cleanup_done
    mov qword ptr [r15 + PH_GLOB_CHILD],0
ph_cleanup_empty:
    xor eax,eax
ph_cleanup_done:
    JA_RETURN

ph_helper_result:
    mov rbp,rax
    call ph_scope
    mov rax,rbp
    cmp qword ptr [r15 + JA_INPUT_LENGTH],128
    jb ja_invoke_bad
    mov rsi,[r15 + JA_INPUT]
    mov rcx,0x313051524d435048 /* HPCMRQ01 */
    cmp [rsi],rcx
    jne ja_invoke_bad
    cmp qword ptr [rsi + 8],1
    jne ja_invoke_bad
    cmp qword ptr [rdx + 8],1
    jne ja_invoke_bad
    lea rcx,[rax - 32]
    cmp [rdx + 16],rcx
    jne ja_invoke_bad
    cmp qword ptr [rdx + 24],0
    je ph_helper_extent
    cmp qword ptr [rdx + 24],2
    jne ja_invoke_bad
    cmp eax,32
    jne ja_invoke_bad
ph_helper_extent:
    cmp qword ptr [r15 + BA_PENDING],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_LIVE],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_TOKEN],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    jmp ja_result_ready

/* Reconstruct the original complete fixed locale descriptor from this parent's
 * retained child entries. The nested HIA glob uses its original codec role12. */
ph_create_glob:
    JA_SAVE
    sub rsp,192
    mov rax,0x323046434c424f48 /* HOBLCF02 */
    mov [rsp],rax
    mov qword ptr [rsp + 8],2
    mov rax,[r15 + PH_GLOB_ENTRY]
    mov [rsp + 16],rax
    mov rax,[r15 + BA_IO]
    mov rax,[rax + JA_OWNER]
    mov [rsp + 24],rax
    mov rax,[r15 + BA_COMMAND]
    mov rax,[rax + JA_OWNER]
    mov [rsp + 32],rax
    lea rdi,[rsp + 40]
    lea rsi,[r15 + BA_TEXT]
    mov ecx,4
    cld
    rep movsq
    lea rdi,[rsp + 72]
    lea rsi,[r15 + JA_CANONICAL]
    mov ecx,5
    cld
    rep movsq
    mov qword ptr [rsp + 112],0
    mov qword ptr [rsp + 120],0
    lea rdi,[rsp + 128]
    lea rsi,[r15 + LA_ENTRIES]
    mov ecx,6
    cld
    rep movsq
    mov qword ptr [rsp + 176],0
    mov qword ptr [rsp + 184],0
    mov rdi,rsp
    mov esi,192
    call host_observation_locale_bundle_create
    add rsp,192
    JA_RETURN

.section .note.GNU-stack,"",@progbits

.section .text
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

pn_command_result:
    mov rbp,rax
    call pn_scope
    mov rax,rbp
    cmp qword ptr [r15 + JA_INPUT_LENGTH],128
    jb ja_invoke_bad
    mov r12,[r15 + JA_INPUT]
    mov rcx,0x313051524e505048 /* HPPNRQ01 */
    cmp [r12],rcx
    jne ja_invoke_bad
    cmp eax,128
    jne ja_invoke_bad
    cmp qword ptr [rdx + 8],1
    jne ja_invoke_bad
    mov rcx,[rdx + 16]
    cmp rcx,4
    ja ja_invoke_bad
    test rcx,1
    jnz pn_command_errno
    cmp qword ptr [rdx + 24],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 96],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 104],0
    jne ja_invoke_bad
    cmp qword ptr [rdx + 112],0
    jne ja_invoke_bad
    jmp pn_command_spans
pn_command_errno:
    mov rcx,[rdx + 24]
    dec rcx
    cmp rcx,4094
    ja ja_invoke_bad
    mov rcx,[rdx + 96]
    dec rcx
    cmp rcx,511
    ja ja_invoke_bad
    mov rcx,[rdx + 104]
    dec rcx
    cmp rcx,44
    ja ja_invoke_bad
    cmp qword ptr [rdx + 112],1
    ja ja_invoke_bad
pn_command_spans:
    mov rcx,[rdx + 32]
    mov ebp,ecx
    cmp rcx,rbp
    jne ja_invoke_bad
    mov rcx,[rdx + 40]
    cmp rcx,[r15 + JA_WORK_CAP]
    ja ja_invoke_bad
    mov rbp,[r15 + JA_WORK_CAP]
    sub rbp,rcx
    cmp [rdx + 48],rbp
    ja ja_invoke_bad
    add rcx,[rdx + 48]
    cmp [rdx + 56],rcx
    jne ja_invoke_bad
    mov rbp,[r15 + JA_WORK_CAP]
    sub rbp,rcx
    cmp [rdx + 64],rbp
    ja ja_invoke_bad
    mov rcx,[rdx + 72]
    cmp [rdx + 80],rcx
    jb ja_invoke_bad
    mov rcx,0x3130525245435048 /* HPCERR01 */
    cmp [rdx + 88],rcx
    jne ja_invoke_bad
    cmp qword ptr [rdx + 120],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_LIVE],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_TOKEN],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    jmp ja_result_ready

.global host_python_popen_borrow
host_python_popen_borrow:
    test rsi,rsi
    jz pn_borrow_invalid
    push rsi
    call ja_context
    pop rsi
    test rax,rax
    jnz pn_borrow_invalid
    cmp qword ptr [rdi + JA_LOCK],2
    jne pn_borrow_invalid
    mov rax,[rdi + JA_OUTPUT]
    test rax,rax
    jz pn_borrow_invalid
    mov rdx,0x313053524e505048 /* HPPNRS01 */
    cmp [rax],rdx
    jne pn_borrow_invalid
    mov rax,[rdi + JA_WORK]
    mov rdx,[rdi + JA_WORK_CAP]
    mov [rsi],rax
    mov [rsi + 8],rdx
    xor eax,eax
    ret
pn_borrow_invalid:
    mov rax,-22
    ret

pn_helper_result:
    mov rbp,rax
    call pn_scope
    mov rax,rbp
    cmp qword ptr [r15 + JA_INPUT_LENGTH],128
    jb ja_invoke_bad
    mov rsi,[r15 + JA_INPUT]
    mov rcx,0x313051524d505048 /* HPPMRQ01 */
    cmp [rsi],rcx
    jne ja_invoke_bad
    cmp qword ptr [rsi + 8],1
    jne ja_invoke_bad
    cmp qword ptr [rdx + 8],1
    jne ja_invoke_bad
    lea rcx,[rax - 32]
    cmp [rdx + 16],rcx
    jne ja_invoke_bad
    cmp qword ptr [rdx + 24],0
    je pn_helper_extent
    cmp qword ptr [rdx + 24],2
    jne ja_invoke_bad
    cmp eax,32
    jne ja_invoke_bad
pn_helper_extent:
    cmp qword ptr [r15 + BA_PENDING],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_LIVE],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_TOKEN],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    jmp ja_result_ready

.section .note.GNU-stack,"",@progbits
