/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
.intel_syntax noprefix
.section .text
pool_core_fixture_call:
    mov rdi,r12
    lea rsi,[rip+pool_core_fixture_images]
    call pool_core_fixture_run_native
    test rax,rax
    jnz fs_fixture_failure
    jmp fs_fixture_next
pool_core_fixture_finish:
    mov rdi,r12
    call pool_core_fixture_cleanup_native
    test rax,rax
    jnz fs_fixture_failure
    jmp pool_core_fixture_original_finish
.balign 8
pool_core_fixture_images:
    .zero 64
.section .note.GNU-stack,"",@progbits
