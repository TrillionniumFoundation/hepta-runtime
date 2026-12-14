/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Private capability checks and raw x86_64 relaxed byte atomics only.
 * The caller owns the sole process-lifetime RW anchor; this file owns no data.
 */
.intel_syntax noprefix
.section .text
.global hia_runtime_statx_native_validate
.global hia_runtime_statx_native_init
.global hia_runtime_statx_native_load
.global hia_runtime_statx_native_store
.hidden hia_runtime_statx_native_validate
.hidden hia_runtime_statx_native_init
.hidden hia_runtime_statx_native_load
.hidden hia_runtime_statx_native_store

.type hia_runtime_statx_native_validate, @function
hia_runtime_statx_native_validate:
    test rdi, rdi
    jz .Lstatx_anchor_invalid
    test dil, 7
    jnz .Lstatx_anchor_invalid
    cmp qword ptr [rdi], rdi
    jne .Lstatx_anchor_invalid
    mov rax, 0x3150414353524a50 /* PJRSCAP1 */
    cmp qword ptr [rdi + 8], rax
    jne .Lstatx_anchor_invalid
    /* Never include the atomic byte at +16 in capability validation. */
    cmp byte ptr [rdi + 17], 0
    jne .Lstatx_anchor_invalid
    cmp word ptr [rdi + 18], 0
    jne .Lstatx_anchor_invalid
    cmp dword ptr [rdi + 20], 0
    jne .Lstatx_anchor_invalid
    cmp qword ptr [rdi + 24], 0
    jne .Lstatx_anchor_invalid
    xor eax, eax
    ret
.Lstatx_anchor_invalid:
    mov eax, 22
    ret
.size hia_runtime_statx_native_validate, .-hia_runtime_statx_native_validate

.type hia_runtime_statx_native_init, @function
hia_runtime_statx_native_init:
    test rdi, rdi
    jz .Lstatx_anchor_invalid
    test dil, 7
    jnz .Lstatx_anchor_invalid
    mov rax, qword ptr [rdi]
    or rax, qword ptr [rdi + 8]
    or rax, qword ptr [rdi + 16]
    or rax, qword ptr [rdi + 24]
    jz .Lstatx_anchor_initialize
    sub rsp, 8
    call hia_runtime_statx_native_validate
    add rsp, 8
    test eax, eax
    jnz .Lstatx_anchor_init_return
    cmp byte ptr [rdi + 16], 2
    ja .Lstatx_anchor_invalid
    ret
.Lstatx_anchor_initialize:
    /* Startup owns this unpublished, entirely zeroed anchor exclusively. */
    mov rax, 0x3150414353524a50
    mov qword ptr [rdi + 8], rax
    mov qword ptr [rdi], rdi
    xor eax, eax
.Lstatx_anchor_init_return:
    ret
.size hia_runtime_statx_native_init, .-hia_runtime_statx_native_init

.type hia_runtime_statx_native_load, @function
hia_runtime_statx_native_load:
    test rsi, rsi
    jz .Lstatx_anchor_invalid
    sub rsp, 8
    call hia_runtime_statx_native_validate
    add rsp, 8
    test eax, eax
    jnz .Lstatx_anchor_load_return
    movzx eax, byte ptr [rdi + 16]
    mov qword ptr [rsi], rax
    xor eax, eax
.Lstatx_anchor_load_return:
    ret
.size hia_runtime_statx_native_load, .-hia_runtime_statx_native_load

.type hia_runtime_statx_native_store, @function
hia_runtime_statx_native_store:
    cmp rsi, 1
    je .Lstatx_anchor_store_valid_value
    cmp rsi, 2
    jne .Lstatx_anchor_invalid
.Lstatx_anchor_store_valid_value:
    sub rsp, 8
    call hia_runtime_statx_native_validate
    add rsp, 8
    test eax, eax
    jnz .Lstatx_anchor_store_return
    mov byte ptr [rdi + 16], sil
.Lstatx_anchor_store_return:
    ret
.size hia_runtime_statx_native_store, .-hia_runtime_statx_native_store

.ifdef HIA_STATX_NATIVE_OBSERVED
.global hia_runtime_statx_native_set_observed
.hidden hia_runtime_statx_native_set_observed
.type hia_runtime_statx_native_set_observed, @function
hia_runtime_statx_native_set_observed:
    cmp esi, 2
    ja .Lstatx_anchor_invalid
    sub rsp, 8
    call hia_runtime_statx_native_validate
    add rsp, 8
    test eax, eax
    jnz .Lstatx_anchor_observed_return
    mov byte ptr [rdi + 16], sil
.Lstatx_anchor_observed_return:
    ret
.size hia_runtime_statx_native_set_observed, .-hia_runtime_statx_native_set_observed
.endif
.section .note.GNU-stack,"",@progbits
