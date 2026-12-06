/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Test-only exports for the unchanged private anchor operations. */
.text
.global legacy_helpers_test_anchor_init
.type legacy_helpers_test_anchor_init,@function
legacy_helpers_test_anchor_init:
    jmp hia_runtime_statx_native_init
.size legacy_helpers_test_anchor_init,.-legacy_helpers_test_anchor_init
.global legacy_helpers_test_anchor_load
.type legacy_helpers_test_anchor_load,@function
legacy_helpers_test_anchor_load:
    jmp hia_runtime_statx_native_load
.size legacy_helpers_test_anchor_load,.-legacy_helpers_test_anchor_load
.section .note.GNU-stack,"",@progbits
