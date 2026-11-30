/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 *
 * Development oracle for a HIA-emitted mechanical byte dispatcher.
 * It contains no ELF, compression, hash or JSON implementation. All those
 * decisions execute in the five pinned HIA images below. The dispatcher
 * admits only their private byte protocols, transfers bounded spans and
 * executes the resulting calls. This replay transport has an 8-MiB input
 * profile; it is not the public 512-MiB isolated worker.
 */
.intel_syntax noprefix
.section .text
.global _start
.global rea_elf_mechanical_end
.global rea_elf_parser_image
.global rea_elf_codec_image
.global rea_elf_zlib_image
.global rea_elf_zstd_image
.global rea_elf_stream_image
.global rea_elf_product_end
.equ INPUT_CAP, 8388608
.equ WORK_CAP, 33554432
.equ IN, 4096
.equ PW, IN+INPUT_CAP
.equ CI, PW+WORK_CAP
.equ CO, CI+INPUT_CAP+4096
.equ DW, CO+INPUT_CAP+4096
.equ SW, DW+WORK_CAP
.equ SO, SW+4096
.equ STREAM_CAP, 65568
.equ MEMORY, SO+69632

_start:
 cld
 xor edi, edi
 mov esi, MEMORY
 mov edx, 3
 mov r10d, 0x22
 mov r8, -1
 xor r9d, r9d
 mov eax, 9
 syscall
 cmp rax, -4095
 jae .Lfatal_resource
 mov r15, rax
 lea rax, [r15+IN]
 mov [r15+8], rax
 lea rax, [r15+PW]
 mov [r15+16], rax
 lea rax, [r15+CI]
 mov [r15+24], rax
 lea rax, [r15+CO]
 mov [r15+32], rax
 lea rax, [r15+DW]
 mov [r15+40], rax
 lea rax, [r15+SW]
 mov [r15+48], rax
 lea rax, [r15+SO]
 mov [r15+56], rax

.Lframe:
 xor edi, edi
 lea rsi, [r15+768]
 mov edx, 8
 call .Lread_exact
 cmp eax, 1
 je .Lsuccess
 test rax, rax
 jnz .Lfatal_io
 mov rax, [r15+768]
 cmp rax, 72
 jb .Lfatal_protocol
 cmp rax, INPUT_CAP
 ja .Lfatal_resource
 mov [r15], rax
 mov rdi, [r15+8]
 mov esi, INPUT_CAP
 mov edx, 3
 mov eax, 10
 syscall
 test rax, rax
 jnz .Lfatal_resource
 xor edi, edi
 mov rsi, [r15+8]
 mov rdx, [r15]
 call .Lread_exact
 test rax, rax
 jnz .Lfatal_io
 mov rdi, [r15+8]
 mov esi, INPUT_CAP
 mov edx, 1
 mov eax, 10
 syscall
 test rax, rax
 jnz .Lfatal_resource
 mov rdi, [r15+16]
 xor eax, eax
 mov ecx, 512
 cld
 rep stosq
 mov qword ptr [r15+64], 0
 mov qword ptr [r15+104], 0
 mov qword ptr [r15+112], 0

.Lparser:
 mov rdi, [r15+8]
 mov rsi, [r15]
 lea rdx, [r15+256]
 mov ecx, 128
 mov r8, [r15+16]
 mov r9d, WORK_CAP
 call rea_elf_parser_image
 cmp rax, 128
 jne .Lfatal_native
 mov rax, 0x3152464c45455248
 cmp [r15+256], rax
 je .Lparsed
 mov rax, 0x3150464c45455248
 cmp [r15+256], rax
 jne .Lfatal_protocol
 mov rax, [r15+64]
 add rax, 1
 jc .Lfatal_protocol
 cmp rax, [r15+264]
 jne .Lfatal_protocol
 mov [r15+64], rax
 mov rax, [r15+280]
 cmp rax, [r15]
 ja .Lfatal_protocol
 add rax, [r15+288]
 jc .Lfatal_protocol
 cmp rax, [r15]
 ja .Lfatal_protocol
 mov rax, [r15+312]
 cmp rax, WORK_CAP
 ja .Lfatal_protocol
 add rax, [r15+320]
 jc .Lfatal_protocol
 cmp rax, WORK_CAP
 ja .Lfatal_protocol
 cmp qword ptr [r15+328], 2048
 jne .Lfatal_protocol
 cmp qword ptr [r15+336], 512
 jne .Lfatal_protocol
 mov rax, [r15+344]
 or rax, [r15+352]
 or rax, [r15+360]
 or rax, [r15+368]
 or rax, [r15+376]
 jnz .Lfatal_protocol
 mov qword ptr [r15+400], 0
 mov qword ptr [r15+408], 0
 mov qword ptr [r15+416], 0
 mov rax, [r15+272]
 cmp rax, 1
 je .Lhash
 cmp rax, 2
 je .Ldecode
 jmp .Lfatal_protocol

.Lhash:
 cmp qword ptr [r15+296], 0
 jne .Lfatal_protocol
 cmp qword ptr [r15+304], 32
 jne .Lfatal_protocol
 cmp qword ptr [r15+312], 512
 jne .Lfatal_protocol
 cmp qword ptr [r15+320], 32
 jne .Lfatal_protocol
 mov rax, [r15+280]
 mov [r15+80], rax
 mov rax, [r15+288]
 mov [r15+88], rax
 mov rbx, [r15+24]
 mov rax, 0x314345444f435248
 mov [rbx], rax
 mov qword ptr [rbx+8], 3
 mov qword ptr [rbx+16], 0
 mov qword ptr [r15+120], 24
 call .Lsha_call
 cmp rax, 128
 jne .Lfatal_native
 mov rsi, [r15+32]
 lea rdi, [r15+128]
 mov ecx, 16
 cld
 rep movsq
.Lhash_next:
 cmp qword ptr [r15+88], 0
 je .Lhash_finish
 mov rbx, [r15+24]
 mov qword ptr [rbx+8], 4
 lea rsi, [r15+128]
 lea rdi, [rbx+24]
 mov ecx, 16
 cld
 rep movsq
 mov rax, [r15+88]
 mov edx, 1048576
 cmp rax, rdx
 cmova rax, rdx
 mov [r15+384], rax
 mov rcx, rax
 lea rdi, [rbx+152]
 mov rsi, [r15+8]
 add rsi, [r15+80]
 cld
 rep movsb
 add rax, 152
 mov [r15+120], rax
 call .Lsha_call
 cmp rax, 128
 jne .Lfatal_native
 mov rsi, [r15+32]
 lea rdi, [r15+128]
 mov ecx, 16
 cld
 rep movsq
 mov rax, [r15+384]
 add [r15+80], rax
 sub [r15+88], rax
 jmp .Lhash_next
.Lhash_finish:
 mov rbx, [r15+24]
 mov qword ptr [rbx+8], 5
 lea rsi, [r15+128]
 lea rdi, [rbx+24]
 mov ecx, 16
 cld
 rep movsq
 mov qword ptr [r15+120], 152
 call .Lsha_call
 cmp rax, 32
 jne .Lfatal_native
 mov rsi, [r15+32]
 mov rdi, [r15+16]
 add rdi, 512
 mov ecx, 4
 cld
 rep movsq
 mov qword ptr [r15+408], 32
 jmp .Lack

.Ldecode:
 mov rax, [r15+296]
 cmp rax, 1
 jb .Lfatal_protocol
 cmp rax, 2
 ja .Lfatal_protocol
 mov rax, [r15+304]
 test rax, rax
 jz .Lfatal_protocol
 cmp rax, [r15+320]
 jne .Lfatal_protocol
 cmp rax, INPUT_CAP
 ja .Lfatal_resource
 mov rbx, [r15+24]
 mov rax, 0x314f434544455248
 mov [rbx], rax
 mov rax, [r15+296]
 mov [rbx+8], rax
 mov rax, [r15+304]
 mov [rbx+16], rax
 mov rax, [r15+288]
 mov [rbx+24], rax
 mov qword ptr [rbx+32], 0
 mov qword ptr [rbx+40], 0
 mov rsi, [r15+8]
 add rsi, [r15+280]
 lea rdi, [rbx+48]
 mov rcx, rax
 cld
 rep movsb
 mov rdi, rbx
 mov rsi, [r15+288]
 add rsi, 48
 mov rdx, [r15+32]
 mov rcx, [r15+304]
 mov eax, 128
 cmp rcx, rax
 cmovb rcx, rax
 add rcx, 32
 mov r8, [r15+40]
 mov r9d, WORK_CAP
 cmp qword ptr [r15+296], 1
 jne .Lcall_zstd
 call rea_elf_zlib_image
 jmp .Ldecoded
.Lcall_zstd:
 call rea_elf_zstd_image
.Ldecoded:
 cmp rax, 32
 jb .Lfatal_native
 cmp rax, INPUT_CAP+32
 ja .Lfatal_native
 mov rbx, [r15+32]
 mov rdx, 0x3152434544455248
 cmp [rbx], rdx
 jne .Lfatal_protocol
 mov rcx, [rbx+16]
 add rcx, 32
 jc .Lfatal_protocol
 cmp rax, rcx
 jne .Lfatal_protocol
 cmp qword ptr [rbx+8], 0
 jne .Ldecode_failure
 cmp qword ptr [rbx+24], 0
 jne .Lfatal_protocol
 mov rcx, [rbx+16]
 cmp rcx, [r15+320]
 ja .Lfatal_protocol
 mov [r15+408], rcx
 lea rsi, [rbx+32]
 mov rdi, [r15+16]
 add rdi, [r15+312]
 cld
 rep movsb
 jmp .Lack
.Ldecode_failure:
 cmp qword ptr [rbx+8], 1
 jne .Lfatal_protocol
 cmp qword ptr [rbx+24], 0
 je .Lfatal_protocol
 mov rcx, [rbx+16]
 test rcx, rcx
 jz .Lfatal_protocol
 cmp rcx, 512
 ja .Lfatal_protocol
 mov [r15+416], rcx
 mov qword ptr [r15+400], 1
 xor edx, edx
.Ldiagnostic:
 mov al, [rbx+rdx+32]
 cmp al, 32
 jb .Lfatal_protocol
 cmp al, 126
 ja .Lfatal_protocol
 inc rdx
 cmp rdx, rcx
 jb .Ldiagnostic
 lea rsi, [rbx+32]
 mov rdi, [r15+16]
 add rdi, 2048
 cld
 rep movsb

.Lack:
 mov rdi, [r15+16]
 add rdi, 1024
 mov rbx, rdi
 xor eax, eax
 mov ecx, 9
 cld
 rep stosq
 mov rax, 0x3141464c45455248
 mov [rbx], rax
 mov rax, [r15+264]
 mov [rbx+8], rax
 mov rax, [r15+272]
 mov [rbx+16], rax
 mov rax, [r15+400]
 mov [rbx+24], rax
 mov rax, [r15+408]
 mov [rbx+32], rax
 mov rax, [r15+416]
 mov [rbx+40], rax
 jmp .Lparser

.Lparsed:
 mov rbx, [r15+16]
 mov qword ptr [rbx+640], 0
 mov qword ptr [rbx+752], 0
 mov eax, 3288334336
 mov [rbx+760], rax
 mov qword ptr [r15+96], 0
 mov qword ptr [r15+112], 0
.Lstream:
 mov rdi, [r15+8]
 mov rsi, [r15]
 mov rdx, [r15+56]
 mov ecx, STREAM_CAP
 mov r8, [r15+16]
 mov r9d, WORK_CAP
 call rea_elf_stream_image
 cmp rax, 32
 jb .Lfatal_native
 cmp rax, STREAM_CAP
 ja .Lfatal_native
 mov rbx, [r15+56]
 mov rdx, 0x3152525453455248
 cmp [rbx], rdx
 jne .Lfatal_protocol
 mov rdx, [rbx+16]
 add rdx, 32
 jc .Lfatal_protocol
 cmp rax, rdx
 jne .Lfatal_protocol
 cmp qword ptr [rbx+8], 1
 ja .Lfatal_protocol
 mov rax, [r15+112]
 add rax, [rbx+16]
 jc .Lfatal_protocol
 cmp rax, [rbx+24]
 jne .Lfatal_protocol
 mov [r15+112], rax
 cmp qword ptr [rbx+16], 0
 jne .Lstream_nonempty
 cmp qword ptr [rbx+8], 1
 jne .Lfatal_protocol
.Lstream_nonempty:
 cmp qword ptr [r15+96], 0
 je .Lstream_after_write
 mov edi, 1
 lea rsi, [rbx+32]
 mov rdx, [rbx+16]
 call .Lwrite_all
 test rax, rax
 jnz .Lfatal_io
.Lstream_after_write:
 cmp qword ptr [rbx+8], 0
 je .Lstream
 cmp qword ptr [r15+96], 0
 jne .Lframe_complete
 mov rax, [r15+112]
 mov [r15+104], rax
 mov edi, 1
 lea rsi, [r15+104]
 mov edx, 8
 call .Lwrite_all
 test rax, rax
 jnz .Lfatal_io
 mov rbx, [r15+16]
 mov qword ptr [rbx+640], 0
 mov qword ptr [r15+96], 1
 mov qword ptr [r15+112], 0
 jmp .Lstream
.Lframe_complete:
 mov rax, [r15+112]
 cmp rax, [r15+104]
 jne .Lfatal_protocol
 jmp .Lframe

.Lsha_call:
 sub rsp, 8
 mov rdi, [r15+24]
 mov rsi, [r15+120]
 mov rdx, [r15+32]
 mov ecx, 128
 mov r8, [r15+48]
 mov r9d, 1184
 call rea_elf_codec_image
 add rsp, 8
 ret

/* Only fixed descriptor I/O and EINTR handling occur below. */
.Lread_exact:
 mov r8, rdx
 xor r9d, r9d
.Lread_more:
 test r8, r8
 jz .Lio_ok
 mov rdx, r8
 xor eax, eax
 syscall
 cmp rax, -4
 je .Lread_more
 test rax, rax
 js .Lio_return
 jz .Lread_eof
 add rsi, rax
 sub r8, rax
 add r9, rax
 jmp .Lread_more
.Lread_eof:
 mov eax, 1
 test r9, r9
 jz .Lio_return
 mov eax, 2
 ret
.Lwrite_all:
 mov r8, rdx
.Lwrite_more:
 test r8, r8
 jz .Lio_ok
 mov rdx, r8
 mov eax, 1
 syscall
 cmp rax, -4
 je .Lwrite_more
 test rax, rax
 js .Lio_return
 jz .Lwrite_zero
 add rsi, rax
 sub r8, rax
 jmp .Lwrite_more
.Lwrite_zero:
 mov rax, -5
 ret
.Lio_ok:
 xor eax, eax
.Lio_return:
 ret
.Lsuccess:
 xor edi, edi
 jmp .Lexit
.Lfatal_protocol:
 mov edi, 111
 jmp .Lexit
.Lfatal_resource:
 mov edi, 112
 jmp .Lexit
.Lfatal_io:
 mov edi, 113
 jmp .Lexit
.Lfatal_native:
 mov edi, 114
.Lexit:
 mov eax, 60
 syscall
 ud2

.balign 16
rea_elf_mechanical_end:
rea_elf_parser_image:
 .incbin "parser.image.bin"
.balign 16
rea_elf_codec_image:
 .incbin "codec.image.bin"
.balign 16
rea_elf_zlib_image:
 .incbin "zlib.image.bin"
.balign 16
rea_elf_zstd_image:
 .incbin "zstd.image.bin"
.balign 16
rea_elf_stream_image:
 .incbin "stream.image.bin"
rea_elf_product_end:
.section .note.GNU-stack,"",@progbits
