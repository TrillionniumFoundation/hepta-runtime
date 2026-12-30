// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
.text
.global _start
_start:
    bl check
    mov x8, #93
    svc #0
.section .note.GNU-stack,"",@progbits
