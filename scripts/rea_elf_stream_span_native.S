# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Development encoding reference for an explicitly bound HIA stream_span lowering.
# The production HIA stage emits these instructions and binds the complete base
# image and original function IR. This file is never a production constructor.
.intel_syntax noprefix
.section .text
.global _start
.global stream_span_native
.global stream_span_fallback_prologue
.global stream_span_fallback_jump
.global stream_span_tables
.global stream_span_end
_start:
stream_span_native:
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 sub rsp, 16
 mov r15, rdi
 mov r14, rsi
 # Require a complete metadata cell before reading its original contents.
 mov r13, qword ptr [r15+32]
 mov rcx, qword ptr [r15+40]
 cmp rcx, 792
 jb stream_span_fallback
 mov r10, r13
 add r10, rcx
 jc stream_span_fallback
 mov rdx, qword ptr [r15+48]
 sub rcx, 40
 cmp rdx, rcx
 ja stream_span_fallback
 add rdx, r13
 mov r11, qword ptr [rdx+8]
 cmp r11, 4
 ja stream_span_fallback
 mov r9, qword ptr [rdx+32]
 mov rax, qword ptr [r15+64]
 cmp rax, r9
 ja stream_span_fallback
 sub r9, rax
 mov qword ptr [rsp], r9
 mov rbx, qword ptr [r15+16]
 mov rbp, rbx
 add rbp, qword ptr [r15+24]
 jc stream_span_fallback
 mov rdi, qword ptr [r13+784]
 cmp rdi, qword ptr [r15+24]
 ja stream_span_fallback
 add rdi, rbx
 # Output and mutable parser state must have disjoint ownership.
 cmp rbx, r10
 jae stream_span_workspace_disjoint
 cmp r13, rbp
 jb stream_span_fallback
stream_span_workspace_disjoint:
 mov r12, qword ptr [r15]
 mov rcx, qword ptr [r15+8]
 cmp qword ptr [rdx+16], 0
 je stream_span_selected_source
 mov r12, r13
 mov rcx, qword ptr [r15+40]
stream_span_selected_source:
 mov r10, r12
 add r10, rcx
 jc stream_span_fallback
 cmp rbx, r10
 jae stream_span_source_disjoint
 cmp r12, rbp
 jb stream_span_fallback
stream_span_source_disjoint:
 mov r8, qword ptr [rdx+24]
 cmp r8, rcx
 ja stream_span_fallback
 sub rcx, r8
 cmp qword ptr [rdx+32], rcx
 ja stream_span_fallback
 add r12, r8
 add r12, rax
 cmp r11, 1
 jbe stream_span_raw
 lea r8, [rip+stream_span_tables]
stream_span_loop:
 test r9, r9
 jz stream_span_return
 mov r10, rbp
 sub r10, rdi
 test r10, r10
 jz stream_span_return
 movzx eax, byte ptr [r12]
 cmp r11, 4
 je stream_span_hex
 cmp eax, 34
 je stream_span_quote
 cmp eax, 92
 je stream_span_quote
 cmp eax, 32
 jb stream_span_control
 cmp r11, 3
 jne stream_span_plain
 cmp eax, 128
 jae stream_span_latin
stream_span_plain:
 mov byte ptr [rdi], al
 inc rdi
 jmp stream_span_advance
stream_span_quote:
 cmp r10, 2
 jb stream_span_return
 shl eax, 8
 or eax, 92
 mov word ptr [rdi], ax
 add rdi, 2
 jmp stream_span_advance
stream_span_control:
 movzx edx, byte ptr [r8+rax+16]
 test edx, edx
 jz stream_span_unicode
 cmp r10, 2
 jb stream_span_return
 shl edx, 8
 or edx, 92
 mov word ptr [rdi], dx
 add rdi, 2
 jmp stream_span_advance
stream_span_unicode:
 cmp r10, 6
 jb stream_span_return
 mov dword ptr [rdi], 0x3030755c
 mov edx, eax
 and edx, 15
 movzx edx, byte ptr [r8+rdx]
 shr eax, 4
 add eax, 48
 shl edx, 8
 or eax, edx
 mov word ptr [rdi+4], ax
 add rdi, 6
 jmp stream_span_advance
stream_span_latin:
 cmp r10, 2
 jb stream_span_return
 mov edx, eax
 shr edx, 6
 or edx, 192
 and eax, 63
 or eax, 128
 shl eax, 8
 or eax, edx
 mov word ptr [rdi], ax
 add rdi, 2
 jmp stream_span_advance
stream_span_hex:
 cmp r10, 2
 jb stream_span_return
 mov edx, eax
 and edx, 15
 movzx edx, byte ptr [r8+rdx]
 shr eax, 4
 movzx eax, byte ptr [r8+rax]
 shl edx, 8
 or eax, edx
 mov word ptr [rdi], ax
 add rdi, 2
stream_span_advance:
 inc r12
 dec r9
 jmp stream_span_loop
stream_span_raw:
 mov rcx, rbp
 sub rcx, rdi
 cmp rcx, r9
 cmova rcx, r9
 sub r9, rcx
 mov rsi, r12
 rep movsb
stream_span_return:
 mov rax, rdi
 sub rax, rbx
 mov qword ptr [r13+784], rax
 mov rax, qword ptr [rsp]
 sub rax, r9
 mov qword ptr [r14], rax
 add rsp, 16
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
 ret
stream_span_fallback:
 mov rdi, r15
 mov rsi, r14
 add rsp, 16
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
stream_span_fallback_prologue:
 .fill 11, 1, 0x90
stream_span_fallback_jump:
 .byte 0xe9
 .long 0
.p2align 3
stream_span_tables:
 .ascii "0123456789abcdef"
 .byte 0,0,0,0,0,0,0,0,98,116,110,0,102,114,0,0
 .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
stream_span_end:
.section .note.GNU-stack,"",@progbits
