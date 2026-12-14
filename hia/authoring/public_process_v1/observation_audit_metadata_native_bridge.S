/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Controller-private metadata binding and fixed FileAttr byte transport.
 * HIA owns statx/cache/fallback policy. The original pump continues to own
 * every descriptor, append lease, continuation and error acknowledgement. */
.intel_syntax noprefix
.section .text
.equ JA_OBSERVATION_METADATA, 288
.equ JA_OBSERVATION_STATX_CELL, 296

/* These two immutable borrowed capabilities occupy original zeroed context
 * space after generation[272:280] and before canonical context[512:4096].
 * Startup must bind before publishing a service. No caller JSON selects it.
 * Lock state 4 is the original temporary exclusive state; waiting workers
 * keep their ordinary wait/retry behavior, and a busy owner is never changed. */
.global jobs_audit_bind_observation_metadata_native
.hidden jobs_audit_bind_observation_metadata_native
.type jobs_audit_bind_observation_metadata_native,@function
jobs_audit_bind_observation_metadata_native:
    JA_SAVE
    mov r15, rdi
    mov r12, rsi
    mov r13, rdx
    call ja_context
    test rax, rax
    jnz ja_observation_bind_done
    test r12, r12
    jz ja_observation_bind_invalid
    mov rdi, r13
    call hia_runtime_statx_native_validate
    test eax, eax
    jnz ja_observation_bind_invalid
    xor eax, eax
    mov edx, 4
    lock cmpxchg qword ptr [r15 + JA_LOCK], rdx
    jne ja_observation_bind_busy
    mov rbp, -22
    cmp qword ptr [r15 + JA_POISON], 0
    jne ja_observation_bind_unlock
    cmp qword ptr [r15 + JA_OBSERVATION_METADATA], 0
    jne ja_observation_bind_existing
    cmp qword ptr [r15 + JA_OBSERVATION_STATX_CELL], 0
    jne ja_observation_bind_unlock
    mov [r15 + JA_OBSERVATION_METADATA], r12
    mov [r15 + JA_OBSERVATION_STATX_CELL], r13
    xor ebp, ebp
    jmp ja_observation_bind_unlock
ja_observation_bind_existing:
    cmp [r15 + JA_OBSERVATION_METADATA], r12
    jne ja_observation_bind_unlock
    cmp [r15 + JA_OBSERVATION_STATX_CELL], r13
    jne ja_observation_bind_unlock
    xor ebp, ebp
ja_observation_bind_unlock:
    mov qword ptr [r15 + JA_LOCK], 0
    call ja_wake
    mov rax, rbp
    jmp ja_observation_bind_done
ja_observation_bind_busy:
    mov rax, -16
    jmp ja_observation_bind_done
ja_observation_bind_invalid:
    mov rax, -22
ja_observation_bind_done:
    JA_RETURN
.size jobs_audit_bind_observation_metadata_native,.-jobs_audit_bind_observation_metadata_native

/* r12 is the admitted parent stat64[144] destination. edx is fixed mode,
 * ecx a borrowed real descriptor, r8/r9 a fully admitted NUL-free path span.
 * A child failure never writes even a prefix of the parent's stat storage. */
ja_observation_metadata:
    mov rdi, [r15 + JA_OBSERVATION_METADATA]
    mov rsi, [r15 + JA_OBSERVATION_STATX_CELL]
    test rdi, rdi
    jz ja_invoke_bad
    test rsi, rsi
    jz ja_invoke_bad
    sub rsp, 240
    lea rax, [rsp + 16]
    mov [rsp], rax
    mov qword ptr [rsp + 8], 224
    call runtime_statx_metadata_native
    /* The fixed native effect API returns uint32_t. Canonicalize its unspecified
     * upper register bits; its internal HIA entry result is checked as u64. */
    mov eax, eax
    cmp rax, 224
    jne ja_observation_metadata_status
    mov rax, 0x3130524d53524a50 /* PJRSMR01 */
    cmp [rsp + 16], rax
    jne ja_observation_metadata_bad
    cmp qword ptr [rsp + 216], 0
    jne ja_observation_metadata_bad
    cmp qword ptr [rsp + 224], 0
    jne ja_observation_metadata_bad
    cmp qword ptr [rsp + 232], 0
    jne ja_observation_metadata_bad
    cmp qword ptr [rsp + 24], 0
    jne ja_observation_metadata_error
    cmp qword ptr [rsp + 32], 0
    jne ja_observation_metadata_bad
    cmp qword ptr [rsp + 40], 1
    ja ja_observation_metadata_bad
    je ja_observation_metadata_copy
    cmp qword ptr [rsp + 192], 0
    jne ja_observation_metadata_bad
    cmp qword ptr [rsp + 200], 0
    jne ja_observation_metadata_bad
    cmp qword ptr [rsp + 208], 0
    jne ja_observation_metadata_bad
ja_observation_metadata_copy:
    mov rdi, r12
    lea rsi, [rsp + 48]
    mov ecx, 18
    cld
    rep movsq
    add rsp, 240
    xor eax, eax
    jmp ja_kernel_return
ja_observation_metadata_error:
    cmp qword ptr [rsp + 24], 1
    jne ja_observation_metadata_bad
    mov rax, [rsp + 32]
    test rax, rax
    jz ja_observation_metadata_bad
    cmp rax, 4095
    ja ja_observation_metadata_bad
    lea rsi, [rsp + 40]
    mov ecx, 25
ja_observation_metadata_error_zero:
    cmp qword ptr [rsi], 0
    jne ja_observation_metadata_bad
    add rsi, 8
    dec ecx
    jnz ja_observation_metadata_error_zero
    neg rax
    add rsp, 240
    jmp ja_kernel_return
ja_observation_metadata_status:
    mov edx, JA_RESOURCE
    cmp rax, rdx
    jne ja_observation_metadata_bad
    add rsp, 240
    mov rax, -12
    jmp ja_invoke_resource
ja_observation_metadata_bad:
    add rsp, 240
    jmp ja_invoke_bad
