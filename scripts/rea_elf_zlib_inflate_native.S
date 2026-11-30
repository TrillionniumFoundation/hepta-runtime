# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Development encoding reference. The bound HIA lowering emits this code.
# No reference executable is used as a production constructor.
.intel_syntax noprefix
.section .text
.global _start, inflate_native, inflate_end
.global inflate_fallback_prologue, inflate_fallback_jump
.global inflate_read_block_call, inflate_stored_call, inflate_checksum_call
_start:
inflate_native:
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 sub rsp, 120
 mov r12, rdi
 mov rbx, rsi
 mov r13, qword ptr [r12]
 mov r14, qword ptr [r12+16]
 mov r15, qword ptr [r12+32]
 # All three complete views must be disjoint and non-wrapping.
 cmp qword ptr [r12+40], 200704
 jb inflate_fallback
 mov r8, r13
 add r8, qword ptr [r12+8]
 jc inflate_fallback
 mov r9, r14
 add r9, qword ptr [r12+24]
 jc inflate_fallback
 mov r10, r15
 add r10, qword ptr [r12+40]
 jc inflate_fallback
 cmp r13, r9
 jae inflate_input_output_disjoint
 cmp r14, r8
 jb inflate_fallback
inflate_input_output_disjoint:
 cmp r13, r10
 jae inflate_input_work_disjoint
 cmp r15, r8
 jb inflate_fallback
inflate_input_work_disjoint:
 cmp r14, r10
 jae inflate_views_disjoint
 cmp r15, r9
 jb inflate_fallback
inflate_views_disjoint:
 # Exactly the public HIA canonical state; all other states use the original.
 cmp qword ptr [r15], 0
 jne inflate_fallback
 mov rax, qword ptr [r15+8]
 test rax, rax
 jz inflate_fallback
 cmp rax, 536870912
 ja inflate_fallback
 lea rdx, [rax+32]
 cmp qword ptr [r12+24], rdx
 jb inflate_fallback
 mov rdx, qword ptr [r15+24]
 cmp rdx, rax
 ja inflate_fallback
 mov rcx, qword ptr [r15+32]
 cmp rcx, 16384
 ja inflate_fallback
 add rdx, rcx
 cmp qword ptr [r15+16], rdx
 jne inflate_fallback
 cmp qword ptr [r15+112], 65521
 jae inflate_fallback
 cmp qword ptr [r15+120], 65521
 jae inflate_fallback
 mov rax, qword ptr [r12+8]
 cmp qword ptr [r15+64], rax
 jne inflate_fallback
 cmp qword ptr [r15+56], rax
 ja inflate_fallback
 mov rcx, qword ptr [r15+48]
 cmp rcx, 22
 ja inflate_fallback
 mov rax, qword ptr [r15+40]
 shr rax, cl
 test rax, rax
 jnz inflate_fallback
inflate_loop:
 cmp qword ptr [r15], 0
 jne inflate_return
 mov rax, qword ptr [r15+72]
 cmp rax, 7
 je inflate_return
 cmp rax, 3
 je inflate_symbol
 cmp rax, 4
 je inflate_literal
 cmp rax, 5
 je inflate_match
 cmp rax, 1
 je inflate_read_block
 cmp rax, 2
 je inflate_stored
 cmp rax, 6
 je inflate_checksum
 jmp inflate_fallback
inflate_read_block:
 mov rax, qword ptr [r12+8]
 mov qword ptr [rsp], r13
 mov qword ptr [rsp+8], rax
 mov rax, qword ptr [r12+40]
 mov qword ptr [rsp+16], r15
 mov qword ptr [rsp+24], rax
 lea rdi, [rsp]
 lea rsi, [rsp+48]
inflate_read_block_call:
 .byte 0xe8
 .long 0
 jmp inflate_loop
inflate_stored:
 mov rdi, r12
 lea rsi, [rsp+48]
inflate_stored_call:
 .byte 0xe8
 .long 0
 jmp inflate_loop
inflate_checksum:
 mov rax, qword ptr [r12+8]
 mov qword ptr [rsp], r13
 mov qword ptr [rsp+8], rax
 mov rax, qword ptr [r12+40]
 mov qword ptr [rsp+16], r15
 mov qword ptr [rsp+24], rax
 lea rdi, [rsp]
 lea rsi, [rsp+48]
inflate_checksum_call:
 .byte 0xe8
 .long 0
 jmp inflate_loop
inflate_symbol:
 # Both maxima are admitted before consuming any symbol or extra bits.
 mov rcx, qword ptr [r15+128]
 lea rax, [rcx-1]
 cmp rax, 14
 ja inflate_fallback
 mov rax, qword ptr [r15+136]
 dec rax
 cmp rax, 14
 ja inflate_fallback
 lea rdi, [r15+4096]
 call inflate_lookup
 cmp qword ptr [r15], 0
 jne inflate_return
 cmp eax, 256
 jb inflate_symbol_literal
 je inflate_end_block
 cmp eax, 285
 ja inflate_bad_symbol
 # Compute the exact original length, retaining the base across take_bits.
 mov edx, 258
 xor ecx, ecx
 cmp eax, 264
 ja inflate_length_long
 lea edx, [eax-254]
 jmp inflate_length_base
inflate_length_long:
 cmp eax, 285
 je inflate_length_base
 sub eax, 265
 mov ecx, eax
 shr ecx, 2
 inc ecx
 and eax, 3
 shl eax, cl
 mov edx, 4
 shl edx, cl
 lea edx, [rax+rdx+3]
inflate_length_base:
 mov qword ptr [rsp+72], rdx
 call inflate_take
 add qword ptr [rsp+72], rax
 cmp qword ptr [r15], 0
 jne inflate_return
 mov rcx, qword ptr [r15+136]
 lea rdi, [r15+69632]
 call inflate_lookup
 cmp qword ptr [r15], 0
 jne inflate_return
 cmp eax, 30
 jae inflate_bad_distance_code
 lea edx, [eax+1]
 xor ecx, ecx
 cmp eax, 4
 jb inflate_distance_base
 mov ecx, eax
 shr ecx, 1
 dec ecx
 and eax, 1
 lea edx, [eax+2]
 shl edx, cl
 inc edx
inflate_distance_base:
 mov qword ptr [rsp+88], rdx
 call inflate_take
 add rax, qword ptr [rsp+88]
 cmp qword ptr [r15], 0
 jne inflate_return
 cmp rax, qword ptr [r15+16]
 ja inflate_distance_too_far
 mov qword ptr [r15+96], rax
 mov rax, qword ptr [rsp+72]
 mov qword ptr [r15+104], rax
 mov qword ptr [r15+72], 5
 jmp inflate_match
inflate_symbol_literal:
 mov qword ptr [r15+88], rax
 mov qword ptr [r15+72], 4
inflate_literal:
 mov rax, qword ptr [r15+88]
 cmp rax, 255
 ja inflate_fallback
 call inflate_write
 # This phase write also occurs after an original write_byte failure.
 mov qword ptr [r15+72], 3
 jmp inflate_loop
inflate_end_block:
 mov eax, 1
 cmp qword ptr [r15+80], 0
 je inflate_end_block_set
 mov eax, 6
inflate_end_block_set:
 mov qword ptr [r15+72], rax
 jmp inflate_loop
inflate_bad_symbol:
 mov qword ptr [r15], 15
 jmp inflate_return
inflate_bad_distance_code:
 mov qword ptr [r15], 16
 jmp inflate_return
inflate_distance_too_far:
 mov qword ptr [r15], 17
 jmp inflate_return
inflate_match:
 mov rax, qword ptr [r15+96]
 test rax, rax
 jz inflate_fallback
 cmp rax, 32768
 ja inflate_fallback
 cmp rax, qword ptr [r15+16]
 ja inflate_fallback
 cmp qword ptr [r15+104], 258
 ja inflate_fallback
inflate_match_loop:
 cmp qword ptr [r15+104], 0
 je inflate_match_done
 mov rax, qword ptr [r15+16]
 sub rax, qword ptr [r15+96]
 and eax, 32767
 movzx eax, byte ptr [r15+rax+139264]
 call inflate_write
 test eax, eax
 jz inflate_return
 dec qword ptr [r15+104]
 jmp inflate_match_loop
inflate_match_done:
 mov qword ptr [r15+72], 3
 jmp inflate_loop
# Native equivalent of lookup on canonical complete views.
# RCX is the maximum width, RDI the complete 16-bit table base.
inflate_lookup:
 mov r8, rcx
 mov r9, qword ptr [r15+40]
 mov r10, qword ptr [r15+48]
 mov r11, qword ptr [r15+56]
inflate_lookup_refill:
 cmp r10, r8
 jae inflate_lookup_refilled
 cmp r11, qword ptr [r12+8]
 jae inflate_lookup_refilled
 movzx eax, byte ptr [r13+r11]
 mov ecx, r10d
 shl rax, cl
 or r9, rax
 add r10, 8
 inc r11
 jmp inflate_lookup_refill
inflate_lookup_refilled:
 mov qword ptr [r15+40], r9
 mov qword ptr [r15+48], r10
 mov qword ptr [r15+56], r11
 mov ecx, r8d
 mov eax, 1
 shl rax, cl
 dec rax
 and rax, r9
 movzx edx, word ptr [rdi+rax*2]
 test edx, edx
 jnz inflate_lookup_packed
 mov edx, 32769
inflate_lookup_packed:
 mov ecx, edx
 and ecx, 31
 cmp rcx, r10
 ja inflate_short_input
 shr r9, cl
 sub r10, rcx
 mov qword ptr [r15+40], r9
 mov qword ptr [r15+48], r10
 mov eax, edx
 shr eax, 5
 ret
# Native equivalent of take_bits for length/distance extras (0..13).
inflate_take:
 mov r8, rcx
 mov r9, qword ptr [r15+40]
 mov r10, qword ptr [r15+48]
 mov r11, qword ptr [r15+56]
inflate_take_refill:
 cmp r10, r8
 jae inflate_take_refilled
 cmp r11, qword ptr [r12+8]
 jae inflate_take_refilled
 movzx eax, byte ptr [r13+r11]
 mov ecx, r10d
 shl rax, cl
 or r9, rax
 add r10, 8
 inc r11
 jmp inflate_take_refill
inflate_take_refilled:
 mov qword ptr [r15+40], r9
 mov qword ptr [r15+48], r10
 mov qword ptr [r15+56], r11
 cmp r10, r8
 jb inflate_short_input
 mov ecx, r8d
 mov eax, 1
 shl rax, cl
 dec rax
 and rax, r9
 shr r9, cl
 sub r10, r8
 mov qword ptr [r15+40], r9
 mov qword ptr [r15+48], r10
 ret
inflate_short_input:
 mov qword ptr [r15], 1
 xor eax, eax
 ret
# Native equivalent of write_byte. RAX is one canonical byte.
inflate_write:
 cmp qword ptr [r15+32], 16384
 jne inflate_write_ready
 push rax
 call inflate_commit
 test eax, eax
 jz inflate_write_failed
 pop rax
inflate_write_ready:
 mov r8, qword ptr [r15+16]
 mov r9, qword ptr [r15+32]
 mov edx, r8d
 and edx, 32767
 mov byte ptr [r15+rdx+139264], al
 mov byte ptr [r15+r9+172032], al
 inc r8
 inc r9
 mov qword ptr [r15+16], r8
 mov qword ptr [r15+32], r9
 add rax, qword ptr [r15+112]
 cmp rax, 65521
 jb inflate_adler_a
 sub rax, 65521
inflate_adler_a:
 mov qword ptr [r15+112], rax
 add rax, qword ptr [r15+120]
 cmp rax, 65521
 jb inflate_adler_b
 sub rax, 65521
inflate_adler_b:
 mov qword ptr [r15+120], rax
 mov eax, 1
 ret
inflate_write_failed:
 add rsp, 8
 xor eax, eax
 ret
inflate_commit:
 mov rax, qword ptr [r15+24]
 mov rdx, qword ptr [r15+8]
 sub rdx, rax
 mov rcx, qword ptr [r15+32]
 cmp rcx, rdx
 ja inflate_limit
 lea rdi, [r14+rax+32]
 lea rsi, [r15+172032]
 add rax, rcx
 rep movsb
 mov qword ptr [r15+24], rax
 mov qword ptr [r15+32], 0
 mov eax, 1
 ret
inflate_limit:
 mov qword ptr [r15], 2
 xor eax, eax
 ret
inflate_return:
 xor eax, eax
 mov qword ptr [rbx], rax
 add rsp, 120
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
 ret
inflate_fallback:
 mov rdi, r12
 mov rsi, rbx
 add rsp, 120
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
inflate_fallback_prologue:
 .fill 11,1,0x90
inflate_fallback_jump:
 .byte 0xe9
 .long 0
inflate_end:
.section .note.GNU-stack,"",@progbits
