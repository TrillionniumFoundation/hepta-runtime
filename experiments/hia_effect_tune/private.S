# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
.intel_syntax noprefix
.text
#define PRIVATE
core:
    vmovq xmm7,rsi
    mov r10,[rdi+16]
    mov rsi,[rdi+48]
    mov rdx,[rdi]
    mov rcx,[r10+8232]
    mov r8,[r10+8248]
    lea rdi,[r10+16384]
    test rcx,rcx
    {disp32} jz .Lopen
    mov BYTE PTR [rdx+r8],34
.Lopen:
    inc r8
#include "gather.S"
    test rcx,rcx
    {disp32} jz .Lclose
    mov BYTE PTR [rdx+r8],34
.Lclose:
    inc r8
    mov [r10+8248],r8
    vmovq rax,xmm7
    mov QWORD PTR [rax],0
    vzeroupper
    ret
.Ltokens:
    .incbin "bytes.bin"
.section .note.GNU-stack,"",@progbits
