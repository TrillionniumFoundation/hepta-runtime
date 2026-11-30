.intel_syntax noprefix
.text
.global finish_string_fast
.global finish_load_fast
.global finish_put_fast
.global string_fallback
.global load_fallback
.global put_fallback
.global end_of_fast_code
# Each private call receives the pinned B3 argument pack in rdi and one u64
# result cell in rsi. All fallbacks restore the untouched call stack.
.macro DISJOINT left, sizeleft, right, sizeright, fallback
 mov rax, \left
 add rax, \sizeleft
 jc \fallback
 mov rcx, \right
 add rcx, \sizeright
 jc \fallback
 cmp rax, \right
 jbe .Ldisjoint_\@
 cmp rcx, \left
 jbe .Ldisjoint_\@
 jmp \fallback
.Ldisjoint_\@:
.endm

finish_string_fast:
 mov r8, [rdi]
 mov r9, [rdi+8]
 mov r10, [rdi+16]
 mov r11, [rdi+24]
 cmp r11, 1328
 jb string_fallback
 DISJOINT r8, r9, r10, r11, string_fallback
 DISJOINT r8, r9, rdi, 64, string_fallback
 DISJOINT r10, r11, rdi, 64, string_fallback
 DISJOINT r8, r9, rsi, 8, string_fallback
 DISJOINT r10, r11, rsi, 8, string_fallback
 DISJOINT rdi, 64, rsi, 8, string_fallback
 cmp qword ptr [r10+1320], 1
 jne string_fallback
 mov rcx, [rdi+32]
 mov rdx, [rdi+48]
 cmp rcx, rdx
 ja string_fallback
 sub rdx, rcx
 cmp rdx, 8
 jb string_fallback
 add rcx, 64
 jc string_fallback
 cmp rcx, r9
 ja string_fallback
 sub r9, rcx
 cmp r9, 8
 jb string_fallback
 mov r11, [r10+1312]
 mov rax, [r10+1304]
 cmp r11, rax
 ja string_fallback
 sub rax, r11
 cmp rax, 8
 jb string_fallback
 mov rcx, [r10+1296]
 add rcx, r11
 jc string_fallback
 mov rax, [rdi+24]
 sub rax, 8
 cmp rcx, rax
 ja string_fallback
 mov rax, [r10+rcx]
 test rax, rax
 jz .Lzero
 push rbx
 mov rbx, rax
 movabs rcx, 16204198715729174752
 and rax, rcx
 movabs r9, 72340172838076673
 mov rdx, rax
 sub rax, r9
 not rdx
 and rax, rdx
 movabs rcx, 9259542123273814144
 test rax, rcx
 jnz .Lordinary_slow
 movabs rax, 2459565876494606882
 xor rax, rbx
 mov rdx, rax
 sub rax, r9
 not rdx
 and rax, rdx
 test rax, rcx
 jnz .Lordinary_slow
 movabs rax, 6655295901103053916
 xor rax, rbx
 mov rdx, rax
 sub rax, r9
 not rdx
 and rax, rdx
 test rax, rcx
 jnz .Lordinary_slow
 mov rdx, [rdi+32]
 mov [r8+rdx+64], rbx
 add r11, 8
 mov [r10+1312], r11
 lea rax, [rdx+8]
 mov [rsi], rax
 pop rbx
 ret
.Lordinary_slow:
 pop rbx
 jmp string_fallback
.Lzero:
 cmp rdx, 48
 jb string_fallback
 cmp r9, 48
 jb string_fallback
 mov rdx, [rdi+32]
 movabs rax, 8456687183819994460
 movabs rcx, 3472404351508557872
 movabs r9, 3472328297388191792
 mov [r8+rdx+64], rax
 mov [r8+rdx+72], rcx
 mov [r8+rdx+80], r9
 mov [r8+rdx+88], rax
 mov [r8+rdx+96], rcx
 mov [r8+rdx+104], r9
 add r11, 8
 mov [r10+1312], r11
 lea rax, [rdx+48]
 mov [rsi], rax
 ret
string_fallback:
 .space 11, 0x90
 .byte 0xe9
 .long 0

.macro WORD_GUARD argbytes, fallback
 mov r8, [rdi]
 mov r9, [rdi+8]
 cmp r9, 8
 jb \fallback
 mov rdx, [rdi+16]
 mov rax, r9
 sub rax, 8
 cmp rdx, rax
 ja \fallback
 DISJOINT r8, r9, rdi, \argbytes, \fallback
 DISJOINT r8, r9, rsi, 8, \fallback
 DISJOINT rdi, \argbytes, rsi, 8, \fallback
.endm
finish_load_fast:
 WORD_GUARD 32, load_fallback
 mov rax, [r8+rdx]
 mov [rsi], rax
 ret
load_fallback:
 .space 11, 0x90
 .byte 0xe9
 .long 0
finish_put_fast:
 WORD_GUARD 48, put_fallback
 mov rax, [rdi+32]
 mov [r8+rdx], rax
 xor eax, eax
 mov [rsi], rax
 ret
put_fallback:
 .space 11, 0x90
 .byte 0xe9
 .long 0
end_of_fast_code:
.section .note.GNU-stack,"",@progbits
