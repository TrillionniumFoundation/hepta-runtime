// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
.text
.global _start
.type _start, %function
_start:
    bl test_pair
    mov x8, #93
    svc #0
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
