# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Development encoding reference. The bound HIA lowering emits this code.
# No reference executable is used as a production constructor.
.intel_syntax noprefix
.section .text
.global _start, inflate_native, inflate_end
.global inflate_fallback_prologue, inflate_fallback_jump
.global inflate_checksum_call
_start:
inflate_native:
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 sub rsp, 120
 mov qword ptr [rsp+64], 0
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
 mov ecx, 3
 call inflate_take
 cmp qword ptr [r15], 0
 jne inflate_return
 mov edx, eax
 and edx, 1
 mov qword ptr [r15+80], rdx
 shr eax, 1
 cmp eax, 0
 je inflate_stored_header
 cmp eax, 1
 je inflate_fixed_header
 cmp eax, 2
 je inflate_dynamic_header
 mov qword ptr [r15], 7
 jmp inflate_return
inflate_stored_header:
 mov rcx, qword ptr [r15+48]
 and ecx, 7
 shr qword ptr [r15+40], cl
 sub qword ptr [r15+48], rcx
 mov ecx, 32
 call inflate_take
 cmp qword ptr [r15], 0
 jne inflate_return
 mov edx, eax
 and edx, 65535
 shr eax, 16
 xor eax, 65535
 cmp eax, edx
 jne inflate_bad_stored_length
 mov qword ptr [r15+104], rdx
 mov qword ptr [r15+72], 2
 jmp inflate_loop
inflate_bad_stored_length:
 mov qword ptr [r15], 8
 jmp inflate_return
inflate_fixed_header:
 cmp qword ptr [rsp+64], 1
 je inflate_fixed_ready
 call inflate_fixed_trees
 mov qword ptr [rsp+64], 1
inflate_fixed_ready:
 mov qword ptr [r15+72], 3
 jmp inflate_loop
inflate_dynamic_header:
 mov qword ptr [rsp+64], 0
 call inflate_dynamic
 test eax, eax
 jz inflate_return
 mov qword ptr [r15+72], 3
 jmp inflate_loop
inflate_stored:
 cmp qword ptr [r15+40], 0
 jne inflate_fallback
 cmp qword ptr [r15+48], 0
 jne inflate_fallback
 cmp qword ptr [r15+104], 65535
 ja inflate_fallback
inflate_stored_loop:
 cmp qword ptr [r15+104], 0
 je inflate_end_block
 cmp qword ptr [r15+32], 16384
 jne inflate_stored_read
 call inflate_commit
 test eax, eax
 jz inflate_return
inflate_stored_read:
 mov rax, qword ptr [r15+56]
 cmp rax, qword ptr [r12+8]
 jae inflate_stored_short
 movzx eax, byte ptr [r13+rax]
 call inflate_write
 inc qword ptr [r15+56]
 dec qword ptr [r15+104]
 jmp inflate_stored_loop
inflate_stored_short:
 mov qword ptr [r15], 1
 jmp inflate_return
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
# Dense canonical code tables retain the exact original workspace representation.
# Fixed tables may be reused only after this invocation built them and before
# any dynamic block can change them; all views were proved disjoint above.
inflate_fixed_trees:
 lea rdi, [r15+1024]
 mov eax, 8
 mov ecx, 144
 rep stosb
 mov eax, 9
 mov ecx, 112
 rep stosb
 mov eax, 7
 mov ecx, 24
 rep stosb
 mov eax, 8
 mov ecx, 8
 rep stosb
 mov eax, 5
 mov ecx, 32
 rep stosb
 lea rsi, [r15+1024]
 mov edx, 288
 lea rdi, [r15+4096]
 xor r8d, r8d
 call inflate_tree
 mov qword ptr [r15+128], rax
 lea rsi, [r15+1312]
 mov edx, 32
 lea rdi, [r15+69632]
 mov r8d, 1
 call inflate_tree
 mov qword ptr [r15+136], rax
 mov eax, 1
 ret
# RSI=length bytes, RDX=count, RDI=dense table, R8=kind.
inflate_tree:
 sub rsp, 64
 mov qword ptr [rsp], rsi
 mov qword ptr [rsp+8], rdx
 mov qword ptr [rsp+16], rdi
 mov qword ptr [rsp+24], r8
 xor eax, eax
 lea rdi, [r15+512]
 mov ecx, 32
 rep stosq
 xor ecx, ecx
 xor r8d, r8d
inflate_tree_count:
 cmp rcx, rdx
 jae inflate_tree_counted
 movzx eax, byte ptr [rsi+rcx]
 inc qword ptr [r15+rax*8+512]
 cmp rax, r8
 cmova r8, rax
 inc rcx
 jmp inflate_tree_count
inflate_tree_counted:
 mov qword ptr [rsp+32], r8
 test r8, r8
 jnz inflate_tree_nonempty
 mov rdi, qword ptr [rsp+16]
 mov eax, 0x80018001
 cmp qword ptr [rsp+24], 2
 jne inflate_tree_empty_write
 mov eax, 0x00010001
inflate_tree_empty_write:
 mov dword ptr [rdi], eax
 mov eax, 1
 add rsp, 64
 ret
inflate_tree_nonempty:
 mov r9d, 1
 mov ecx, 1
inflate_tree_check:
 cmp rcx, r8
 ja inflate_tree_checked
 add r9, r9
 mov rax, qword ptr [r15+rcx*8+512]
 cmp rax, r9
 ja inflate_tree_fail
 sub r9, rax
 inc rcx
 jmp inflate_tree_check
inflate_tree_checked:
 test r9, r9
 jz inflate_tree_valid
 cmp qword ptr [rsp+24], 2
 je inflate_tree_fail
 cmp r8, 1
 jne inflate_tree_fail
inflate_tree_valid:
 mov ecx, r8d
 mov edx, 2
 shl rdx, cl
 mov rcx, rdx
 mov rdi, qword ptr [rsp+16]
 xor eax, eax
 rep stosb
 xor r9d, r9d
 mov ecx, 1
inflate_tree_codes:
 cmp rcx, r8
 ja inflate_tree_assign_start
 xor eax, eax
 cmp ecx, 1
 je inflate_tree_code_step
 mov rax, qword ptr [r15+rcx*8+504]
inflate_tree_code_step:
 add r9, rax
 add r9, r9
 mov qword ptr [r15+rcx*8+640], r9
 inc rcx
 jmp inflate_tree_codes
inflate_tree_assign_start:
 mov rsi, qword ptr [rsp]
 mov r8, qword ptr [rsp+8]
 mov rdi, qword ptr [rsp+16]
 xor r10d, r10d
inflate_tree_symbol:
 cmp r10, r8
 jae inflate_tree_success
 movzx r9d, byte ptr [rsi+r10]
 test r9d, r9d
 jz inflate_tree_next_symbol
 mov rbp, qword ptr [r15+r9*8+640]
 inc qword ptr [r15+r9*8+640]
 xor r11d, r11d
 mov rcx, r9
inflate_tree_reverse:
 shr rbp, 1
 adc r11, r11
 dec rcx
 jnz inflate_tree_reverse
 mov rax, r10
 shl rax, 5
 or rax, r9
 mov rcx, r9
 mov edx, 1
 shl rdx, cl
 mov rcx, qword ptr [rsp+32]
 mov ebp, 1
 shl rbp, cl
inflate_tree_replicate:
 cmp r11, rbp
 jae inflate_tree_next_symbol
 mov word ptr [rdi+r11*2], ax
 add r11, rdx
 jmp inflate_tree_replicate
inflate_tree_next_symbol:
 inc r10
 jmp inflate_tree_symbol
inflate_tree_success:
 mov rax, qword ptr [rsp+32]
 add rsp, 64
 ret
inflate_tree_fail:
 xor eax, eax
 add rsp, 64
 ret
inflate_dynamic:
 sub rsp, 48
 mov ecx, 14
 call inflate_take
 cmp qword ptr [r15], 0
 jne inflate_dynamic_zero
 mov edx, eax
 and edx, 31
 add edx, 257
 mov qword ptr [rsp], rdx
 mov edx, eax
 shr edx, 5
 and edx, 31
 inc edx
 mov qword ptr [rsp+8], rdx
 shr eax, 10
 add eax, 4
 mov qword ptr [rsp+16], rax
 cmp qword ptr [rsp], 286
 ja inflate_dynamic_bad_counts
 cmp rdx, 30
 ja inflate_dynamic_bad_counts
 lea rdi, [r15+1536]
 xor eax, eax
 mov ecx, 19
 rep stosb
 mov qword ptr [rsp+24], 0
inflate_dynamic_codes:
 mov rax, qword ptr [rsp+24]
 cmp rax, qword ptr [rsp+16]
 jae inflate_dynamic_code_tree
 mov ecx, 3
 call inflate_take
 cmp qword ptr [r15], 0
 jne inflate_dynamic_zero
 lea rdx, [rip+inflate_code_order]
 mov rcx, qword ptr [rsp+24]
 movzx edx, byte ptr [rdx+rcx]
 mov byte ptr [r15+rdx+1536], al
 inc qword ptr [rsp+24]
 jmp inflate_dynamic_codes
inflate_dynamic_code_tree:
 lea rsi, [r15+1536]
 mov edx, 19
 lea rdi, [r15+135168]
 mov r8d, 2
 call inflate_tree
 test eax, eax
 jz inflate_dynamic_bad_code_tree
 mov rdx, rax
 mov rcx, qword ptr [rsp]
 add rcx, qword ptr [rsp+8]
 call inflate_lengths
 test eax, eax
 jz inflate_dynamic_zero
 cmp byte ptr [r15+1280], 0
 je inflate_dynamic_no_end
 lea rsi, [r15+1024]
 mov rdx, qword ptr [rsp]
 lea rdi, [r15+4096]
 xor r8d, r8d
 call inflate_tree
 test eax, eax
 jz inflate_dynamic_bad_lit_tree
 mov qword ptr [r15+128], rax
 mov rsi, qword ptr [rsp]
 lea rsi, [r15+rsi+1024]
 mov rdx, qword ptr [rsp+8]
 lea rdi, [r15+69632]
 mov r8d, 1
 call inflate_tree
 test eax, eax
 jz inflate_dynamic_bad_dist_tree
 mov qword ptr [r15+136], rax
 mov eax, 1
 add rsp, 48
 ret
inflate_dynamic_bad_counts:
 mov qword ptr [r15], 9
 jmp inflate_dynamic_zero
inflate_dynamic_bad_code_tree:
 mov qword ptr [r15], 10
 jmp inflate_dynamic_zero
inflate_dynamic_no_end:
 mov qword ptr [r15], 12
 jmp inflate_dynamic_zero
inflate_dynamic_bad_lit_tree:
 mov qword ptr [r15], 13
 jmp inflate_dynamic_zero
inflate_dynamic_bad_dist_tree:
 mov qword ptr [r15], 14
inflate_dynamic_zero:
 xor eax, eax
 add rsp, 48
 ret
# RCX=literal+distance length count, RDX=code alphabet maximum.
inflate_lengths:
 sub rsp, 48
 mov qword ptr [rsp], rcx
 mov qword ptr [rsp+8], rdx
 mov qword ptr [rsp+16], 0
inflate_lengths_loop:
 mov rax, qword ptr [rsp+16]
 cmp rax, qword ptr [rsp]
 jae inflate_lengths_done
 lea rdi, [r15+135168]
 mov rcx, qword ptr [rsp+8]
 call inflate_lookup
 cmp qword ptr [r15], 0
 jne inflate_lengths_zero
 cmp eax, 15
 ja inflate_lengths_repeat
 mov rcx, qword ptr [rsp+16]
 mov byte ptr [r15+rcx+1024], al
 inc qword ptr [rsp+16]
 jmp inflate_lengths_loop
inflate_lengths_repeat:
 mov qword ptr [rsp+24], 0
 cmp eax, 16
 je inflate_lengths_previous
 mov qword ptr [rsp+32], 3
 mov ecx, 3
 cmp eax, 17
 je inflate_lengths_zero_take
 mov qword ptr [rsp+32], 11
 mov ecx, 7
inflate_lengths_zero_take:
 call inflate_take
 cmp qword ptr [r15], 0
 jne inflate_lengths_zero
 add rax, qword ptr [rsp+32]
 jmp inflate_lengths_fill
inflate_lengths_previous:
 mov ecx, 2
 call inflate_take
 cmp qword ptr [r15], 0
 jne inflate_lengths_zero
 add rax, 3
 mov rcx, qword ptr [rsp+16]
 test rcx, rcx
 jz inflate_lengths_invalid
 movzx edx, byte ptr [r15+rcx+1023]
 mov qword ptr [rsp+24], rdx
inflate_lengths_fill:
 mov rdx, qword ptr [rsp]
 sub rdx, qword ptr [rsp+16]
 cmp rax, rdx
 ja inflate_lengths_invalid
 mov rcx, rax
 mov rdi, qword ptr [rsp+16]
 add qword ptr [rsp+16], rax
 lea rdi, [r15+rdi+1024]
 mov rax, qword ptr [rsp+24]
 rep stosb
 jmp inflate_lengths_loop
inflate_lengths_invalid:
 mov qword ptr [r15], 11
inflate_lengths_zero:
 xor eax, eax
 add rsp, 48
 ret
inflate_lengths_done:
 mov eax, 1
 add rsp, 48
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
inflate_code_order:
 .byte 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
inflate_end:
.section .note.GNU-stack,"",@progbits
