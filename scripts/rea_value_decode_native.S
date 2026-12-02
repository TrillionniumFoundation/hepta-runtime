# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Development encoding reference only; the exact-bound HIA stage emits all code.
.intel_syntax noprefix
.section .text
.global _start, decode_drive, decode_load, decode_put, decode_end
.global drive_fallback_prologue, drive_fallback_jump
.global load_fallback_prologue, load_fallback_jump
.global put_fallback_prologue, put_fallback_jump
.global drive_grammar_call, drive_literal_call, drive_number_call
.global drive_string_call, drive_finish_call, drive_restore_call, drive_publish_call
_start:
decode_drive:
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 sub rsp, 120
 mov r12, rdi
 mov r13, rsi
 mov r14, qword ptr [r12]
 mov r15, qword ptr [r12+16]
 mov rbx, qword ptr [r12+24]
 cmp qword ptr [r12+8], 128
 jb drive_fallback
 cmp rbx, 77824
 jb drive_fallback
 mov r8, r14
 add r8, qword ptr [r12+8]
 jc drive_fallback
 mov r9, r15
 add r9, rbx
 jc drive_fallback
 mov r10, r12
 add r10, 32
 jc drive_fallback
 mov r11, r13
 add r11, 8
 jc drive_fallback
 cmp r14, r9
 jae drive_ow_disjoint
 cmp r15, r8
 jb drive_fallback
drive_ow_disjoint:
 cmp r12, r9
 jae drive_aw_disjoint
 cmp r15, r10
 jb drive_fallback
drive_aw_disjoint:
 cmp r13, r9
 jae drive_rw_disjoint
 cmp r15, r11
 jb drive_fallback
drive_rw_disjoint:
 cmp r12, r8
 jae drive_ao_disjoint
 cmp r14, r10
 jb drive_fallback
drive_ao_disjoint:
 cmp r13, r8
 jae drive_ro_disjoint
 cmp r14, r11
 jb drive_fallback
drive_ro_disjoint:
 cmp r12, r11
 jae drive_cells_disjoint
 cmp r13, r10
 jb drive_fallback
drive_cells_disjoint:
drive_loop:
 # These guards precede every direct read of the copied input or owned arena.
 cmp qword ptr [r15+40], 0
 jne drive_tail
 mov r8, qword ptr [r15+24]
 mov r9, qword ptr [r15+32]
 cmp r8, r9
 jae drive_tail
 cmp r9, 65536
 ja drive_fallback
 movzx edx, byte ptr [r15+r8+8192]
 mov rcx, qword ptr [r15+72]
 cmp rcx, 1
 jne drive_slow
 cmp qword ptr [r15+80], 0
 jne drive_slow
 cmp qword ptr [r15+88], 0
 jne drive_slow
 cmp qword ptr [r15+112], 0
 jne drive_slow
 mov r10, qword ptr [r15+312]
 cmp r10, 77824
 jb drive_slow
 cmp r10, rbx
 jae drive_slow
 # Canonical ordinary ASCII and complete simple escapes are one span.
drive_span:
 cmp r8, r9
 jae drive_commit_span
 movzx edx, byte ptr [r15+r8+8192]
 cmp edx, 32
 jb drive_commit_span
 cmp edx, 128
 jae drive_commit_span
 cmp edx, 34
 je drive_commit_span
 cmp edx, 92
 je drive_escape
 cmp r10, rbx
 jae drive_commit_span
 mov byte ptr [r15+r10], dl
 inc r10
 inc r8
 jmp drive_span
drive_escape:
 mov rax, r9
 sub rax, r8
 cmp rax, 2
 jb drive_commit_span
 movzx edx, byte ptr [r15+r8+8193]
 cmp edx, 117
 je drive_unicode
 cmp edx, 34
 je drive_short_escape
 cmp edx, 92
 je drive_short_escape
 cmp edx, 47
 je drive_short_escape
 cmp edx, 98
 je drive_escape_b
 cmp edx, 102
 je drive_escape_f
 cmp edx, 110
 je drive_escape_n
 cmp edx, 114
 je drive_escape_r
 cmp edx, 116
 je drive_escape_t
 jmp drive_commit_span
drive_escape_b:
 mov edx, 8
 jmp drive_short_escape
drive_escape_f:
 mov edx, 12
 jmp drive_short_escape
drive_escape_n:
 mov edx, 10
 jmp drive_short_escape
drive_escape_r:
 mov edx, 13
 jmp drive_short_escape
drive_escape_t:
 mov edx, 9
drive_short_escape:
 cmp r10, rbx
 jae drive_commit_span
 mov byte ptr [r15+r10], dl
 inc r10
 add r8, 2
 jmp drive_span
drive_unicode:
 cmp rax, 6
 jb drive_commit_span
 xor ebp, ebp
 xor ecx, ecx
drive_hex_loop:
 lea rax, [r8+rcx]
 movzx eax, byte ptr [r15+rax+8194]
 sub eax, 48
 cmp eax, 9
 jbe drive_hex_digit
 add eax, 48
 or eax, 32
 sub eax, 97
 cmp eax, 5
 ja drive_commit_span
 add eax, 10
drive_hex_digit:
 shl ebp, 4
 or ebp, eax
 inc ecx
 cmp ecx, 4
 jb drive_hex_loop
 lea eax, [rbp-55296]
 cmp eax, 2047
 jbe drive_commit_span
 mov eax, 1
 cmp ebp, 128
 jb drive_unicode_capacity
 mov eax, 2
 cmp ebp, 2048
 jb drive_unicode_capacity
 mov eax, 3
drive_unicode_capacity:
 mov rdx, rbx
 sub rdx, r10
 cmp rdx, rax
 jb drive_commit_span
 # The complete hex state is retained even though the scalar is emitted at once.
 mov qword ptr [r15+120], rbp
 mov qword ptr [r15+128], 4
 mov qword ptr [r15+136], 0
 cmp ebp, 128
 jb drive_unicode_one
 cmp ebp, 2048
 jb drive_unicode_two
 mov eax, ebp
 shr eax, 12
 or eax, 224
 mov byte ptr [r15+r10], al
 inc r10
 mov eax, ebp
 shr eax, 6
 and eax, 63
 or eax, 128
 mov byte ptr [r15+r10], al
 inc r10
 jmp drive_unicode_last
drive_unicode_two:
 mov eax, ebp
 shr eax, 6
 or eax, 192
 mov byte ptr [r15+r10], al
 inc r10
drive_unicode_last:
 mov eax, ebp
 and eax, 63
 or eax, 128
 mov byte ptr [r15+r10], al
 inc r10
 add r8, 6
 jmp drive_span
drive_unicode_one:
 mov byte ptr [r15+r10], bpl
 inc r10
 add r8, 6
 jmp drive_span
drive_commit_span:
 mov qword ptr [r15+312], r10
 mov qword ptr [r15+24], r8
 cmp r8, r9
 jae drive_loop
 movzx edx, byte ptr [r15+r8+8192]
 mov rcx, qword ptr [r15+72]
drive_slow:
 mov qword ptr [rsp], r15
 mov qword ptr [rsp+8], rbx
 mov qword ptr [rsp+16], rdx
 mov qword ptr [rsp+24], 0
 mov qword ptr [rsp+32], rcx
 mov qword ptr [rsp+40], 0
 lea rdi, [rsp]
 lea rsi, [rsp+48]
 cmp rcx, 0
 je drive_grammar
 cmp rcx, 7
 je drive_literal
 cmp rcx, 8
 je drive_number
drive_string_call:
 .byte 0xe8
 .long 0
 jmp drive_loop
drive_grammar:
drive_grammar_call:
 .byte 0xe8
 .long 0
 jmp drive_loop
drive_literal:
drive_literal_call:
 .byte 0xe8
 .long 0
 jmp drive_loop
drive_number:
drive_number_call:
 .byte 0xe8
 .long 0
 jmp drive_loop
drive_tail:
 cmp qword ptr [r15+40], 0
 jne drive_check_restore
 cmp qword ptr [r15+264], 1
 jne drive_check_restore
 mov qword ptr [rsp], r15
 mov qword ptr [rsp+8], rbx
 lea rdi, [rsp]
 lea rsi, [rsp+48]
drive_finish_call:
 .byte 0xe8
 .long 0
drive_check_restore:
 cmp qword ptr [r15+40], 4
 jne drive_publish
 cmp qword ptr [r15+416], 0
 je drive_publish
 mov qword ptr [rsp], r15
 mov qword ptr [rsp+8], rbx
 lea rdi, [rsp]
 lea rsi, [rsp+48]
drive_restore_call:
 .byte 0xe8
 .long 0
drive_publish:
 mov rdi, r12
 mov rsi, r13
drive_publish_call:
 .byte 0xe8
 .long 0
 add rsp, 120
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
 ret
drive_fallback:
 mov rdi, r12
 mov rsi, r13
 add rsp, 120
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
drive_fallback_prologue:
 .fill 11,1,0x90
drive_fallback_jump:
 .byte 0xe9
 .long 0
# Exact private little-endian word helpers. Incomplete/wrapping views execute
# the original byte loop, including its partial writes and SIGILL boundary.
decode_load:
 mov r8, qword ptr [rdi]
 mov r9, qword ptr [rdi+8]
 mov rcx, qword ptr [rdi+16]
 cmp r9, 8
 jb load_fallback_prologue
 mov rax, r9
 sub rax, 8
 cmp rcx, rax
 ja load_fallback_prologue
 add r9, r8
 jc load_fallback_prologue
 mov rax, qword ptr [r8+rcx]
 mov qword ptr [rsi], rax
 ret
load_fallback_prologue:
 .fill 11,1,0x90
load_fallback_jump:
 .byte 0xe9
 .long 0
decode_put:
 mov r8, qword ptr [rdi]
 mov r9, qword ptr [rdi+8]
 mov rcx, qword ptr [rdi+16]
 mov rdx, qword ptr [rdi+32]
 cmp r9, 8
 jb put_fallback_prologue
 mov rax, r9
 sub rax, 8
 cmp rcx, rax
 ja put_fallback_prologue
 add r9, r8
 jc put_fallback_prologue
 mov qword ptr [r8+rcx], rdx
 xor eax, eax
 mov qword ptr [rsi], rax
 ret
put_fallback_prologue:
 .fill 11,1,0x90
put_fallback_jump:
 .byte 0xe9
 .long 0
decode_end:
.section .note.GNU-stack,"",@progbits
