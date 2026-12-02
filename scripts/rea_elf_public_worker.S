/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 *
 * Development reference for the HIA-emitted public ELF child transport.
 * Header/ELF/codec/hash/JSON semantics execute in the six actual HIA images.
 * Only descriptor I/O, original resource controls, memory ownership and
 * mechanically checked child calls are implemented at this syscall boundary.
 * The owning public parent and its cancellation/reap fence are separate.
 */
.intel_syntax noprefix
.section .text
.global _start
.global rea_elf_public_worker_start
.global rea_elf_install_seccomp
.global rea_elf_mechanical_end
.global rea_elf_header_image
.global rea_elf_parser_image
.global rea_elf_codec_image
.global rea_elf_zlib_image
.global rea_elf_zstd_image
.global rea_elf_stream_image
.global rea_elf_product_end
.equ META_CAP, 393216
.equ HEADER_I, 4096
.equ HEADER_O, 69632
.equ HEADER_W, 139264
.equ STREAM_CAP, 65568
.equ DECODE_WORK, 136085504

_start:
rea_elf_public_worker_start:
 cld
 call .Linstall_limits
 mov esi, META_CAP
 call .Lallocate
 mov r15, rax
 lea rax, [r15+HEADER_W]
 mov [r15+48], rax
 lea rax, [r15+HEADER_O]
 mov [r15+56], rax
 xor edi, edi
 lea rsi, [r15+768]
 mov edx, 4
 call .Lread_exact
 test rax, rax
 jnz .Lfatal_read
 mov eax, [r15+768]
 test eax, eax
 jz .Lfatal_header_bound
 cmp eax, 65536
 ja .Lfatal_header_bound
 mov [r15+480], rax
 xor edi, edi
 lea rsi, [r15+HEADER_I]
 mov rdx, rax
 call .Lread_exact
 test rax, rax
 jnz .Lfatal_read
 lea rdi, [r15+HEADER_I]
 mov rsi, [r15+480]
 lea rdx, [r15+HEADER_O]
 mov ecx, 65608
 lea r8, [r15+HEADER_W]
 mov r9d, 135168
 call rea_elf_header_image
 mov edx, 4294967293
 cmp rax, rdx
 je .Lfatal_frame_bound
 cmp rax, 72
 jb .Lfatal_header
 cmp rax, 65608
 ja .Lfatal_header
 mov [r15+472], rax
 lea rbx, [r15+HEADER_O]
 add rax, [rbx+40]
 jc .Lfatal_protocol
 mov [r15], rax
 mov rsi, rax
 call .Lallocate
 mov [r15+8], rax
 mov rdi, rax
 lea rsi, [r15+HEADER_O]
 mov rcx, [r15+472]
 cld
 rep movsb
 xor edi, edi
 mov rsi, [r15+8]
 add rsi, [r15+472]
 lea rbx, [r15+HEADER_O]
 mov rdx, [rbx+40]
 call .Lread_exact
 test rax, rax
 jnz .Lfatal_read
.Lread_extra:
 xor eax, eax
 xor edi, edi
 lea rsi, [r15+768]
 mov edx, 1
 syscall
 cmp rax, -4
 je .Lread_extra
 test rax, rax
 js .Lfatal_io
 jnz .Lfatal_trailing
 mov rdi, [r15+8]
 mov rsi, [r15]
 mov edx, 1
 mov eax, 10
 syscall
 test rax, rax
 jnz .Lfatal_resource
 call rea_elf_install_seccomp

 /* Header-admitted budgets give an aggregate virtual bound below 1.4 GiB:
  * source + (max-source+128MiB) + max(source+48,1MiB+152)
  * + max(max-source,128)+32 + 128MiB+1867776 + bounded metadata.
  * This keeps the original 2-GiB address-space ceiling unchanged.
  */
 lea rbx, [r15+HEADER_O]
 mov rsi, [rbx+24]
 sub rsi, [rbx+40]
 add rsi, 134217728
 mov [r15+432], rsi
 call .Lallocate
 mov [r15+16], rax
 lea rbx, [r15+HEADER_O]
 mov rsi, [rbx+40]
 add rsi, 48
 mov eax, 1048728
 cmp rsi, rax
 cmovb rsi, rax
 mov [r15+440], rsi
 call .Lallocate
 mov [r15+24], rax
 lea rbx, [r15+HEADER_O]
 mov rsi, [rbx+24]
 sub rsi, [rbx+40]
 mov eax, 128
 cmp rsi, rax
 cmovb rsi, rax
 add rsi, 32
 mov [r15+448], rsi
 call .Lallocate
 mov [r15+32], rax
 mov esi, DECODE_WORK
 mov [r15+456], rsi
 call .Lallocate
 mov [r15+40], rax
 mov qword ptr [r15+64], 0
 mov qword ptr [r15+112], 0

.Lparser:
 mov rdi, [r15+8]
 mov rsi, [r15]
 lea rdx, [r15+256]
 mov ecx, 128
 mov r8, [r15+16]
 mov r9, [r15+432]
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
 cmp rax, [r15+432]
 ja .Lfatal_protocol
 add rax, [r15+320]
 jc .Lfatal_protocol
 cmp rax, [r15+432]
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
 mov rax, [r15+288]
 mov rdx, [r15+440]
 sub rdx, 48
 cmp rax, rdx
 ja .Lfatal_protocol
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
 mov rdx, [r15+448]
 sub rdx, 32
 cmp rax, rdx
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
 mov r9, [r15+456]
 cmp qword ptr [r15+296], 1
 jne .Lcall_zstd
 call rea_elf_zlib_image
 jmp .Ldecoded
.Lcall_zstd:
 call rea_elf_zstd_image
.Ldecoded:
 cmp rax, 32
 jb .Lfatal_native
 cmp rax, [r15+448]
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
 mov qword ptr [rbx+752], 1
 mov eax, 3288334336
 mov [rbx+760], rax
 mov qword ptr [r15+112], 0
.Lstream:
 mov rdi, [r15+8]
 mov rsi, [r15]
 mov rdx, [r15+56]
 mov ecx, STREAM_CAP
 mov r8, [r15+16]
 mov r9, [r15+432]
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
 mov edi, 1
 lea rsi, [rbx+32]
 mov rdx, [rbx+16]
 call .Lwrite_all
 test rax, rax
 jnz .Lfatal_io
 cmp qword ptr [rbx+8], 0
 je .Lstream
 jmp .Lsuccess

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
.Lallocate:
 xor edi, edi
 mov edx, 3
 mov r10d, 0x22
 mov r8, -1
 xor r9d, r9d
 mov eax, 9
 syscall
 cmp rax, -4095
 jae .Lfatal_resource
 ret

/* Retain tighter inherited limits; never raise soft or hard allowances. */
.Linstall_limits:
 sub rsp, 64
 lea r12, [rip+.Llimit_table]
 mov r14d, 5
.Llimit_next:
 mov rdi, [r12]
 mov rsi, rsp
 mov eax, 97
 syscall
 test rax, rax
 jnz .Lfatal_limits
 mov rax, [rsp+8]
 mov rdx, [r12+8]
 cmp rax, rdx
 cmova rax, rdx
 mov [rsp+8], rax
 mov rdx, [rsp]
 cmp rdx, rax
 cmova rdx, rax
 mov [rsp], rdx
 mov rdi, [r12]
 mov rsi, rsp
 mov eax, 160
 syscall
 test rax, rax
 jnz .Lfatal_limits
 add r12, 16
 dec r14d
 jnz .Llimit_next
 mov eax, 110
 syscall
 cmp rax, 1
 je .Lfatal_parent
 mov rbx, rax
 mov edi, 1
 mov esi, 9
 xor edx, edx
 xor r10d, r10d
 xor r8d, r8d
 mov eax, 157
 syscall
 test rax, rax
 jnz .Lfatal_parent
 mov eax, 110
 syscall
 cmp rax, rbx
 jne .Lfatal_parent
 /* Rust's standard process entry ignores SIGPIPE; preserve write errors. */
 mov qword ptr [rsp], 1
 mov qword ptr [rsp+8], 0
 mov qword ptr [rsp+16], 0
 mov qword ptr [rsp+24], 0
 mov edi, 13
 mov rsi, rsp
 xor edx, edx
 mov r10d, 8
 mov eax, 13
 syscall
 test rax, rax
 jnz .Lfatal_limits
 add rsp, 64
 ret

rea_elf_install_seccomp:
 sub rsp, 24
 mov edi, 38
 mov esi, 1
 xor edx, edx
 xor r10d, r10d
 xor r8d, r8d
 mov eax, 157
 syscall
 test rax, rax
 jnz .Lfatal_seccomp
 mov word ptr [rsp], (.Lfilter_end-.Lfilter)/8
 mov word ptr [rsp+2], 0
 mov dword ptr [rsp+4], 0
 lea rax, [rip+.Lfilter]
 mov [rsp+8], rax
 mov edi, 1
 mov esi, 1
 mov rdx, rsp
 mov eax, 317
 syscall
 test rax, rax
 jnz .Lfatal_seccomp
 add rsp, 24
 ret

.Lsuccess:
 xor edi, edi
 jmp .Lexit
.Lfatal_protocol:
 lea rsi, [rip+.Lmessage_protocol]
 mov edx, .Lmessage_protocol_end-.Lmessage_protocol
 jmp .Lfatal_message
.Lfatal_resource:
 lea rsi, [rip+.Lmessage_resource]
 mov edx, .Lmessage_resource_end-.Lmessage_resource
 jmp .Lfatal_message
.Lfatal_io:
 lea rsi, [rip+.Lmessage_io]
 mov edx, .Lmessage_io_end-.Lmessage_io
 jmp .Lfatal_message
.Lfatal_native:
 lea rsi, [rip+.Lmessage_native]
 mov edx, .Lmessage_native_end-.Lmessage_native
 jmp .Lfatal_message
.Lfatal_read:
 lea rsi, [rip+.Lmessage_read]
 mov edx, .Lmessage_read_end-.Lmessage_read
 jmp .Lfatal_message
.Lfatal_header_bound:
 lea rsi, [rip+.Lmessage_header_bound]
 mov edx, .Lmessage_header_bound_end-.Lmessage_header_bound
 jmp .Lfatal_message
.Lfatal_frame_bound:
 lea rsi, [rip+.Lmessage_frame_bound]
 mov edx, .Lmessage_frame_bound_end-.Lmessage_frame_bound
 jmp .Lfatal_message
.Lfatal_header:
 lea rsi, [rip+.Lmessage_header]
 mov edx, .Lmessage_header_end-.Lmessage_header
 jmp .Lfatal_message
.Lfatal_trailing:
 lea rsi, [rip+.Lmessage_trailing]
 mov edx, .Lmessage_trailing_end-.Lmessage_trailing
 jmp .Lfatal_message
.Lfatal_limits:
 lea rsi, [rip+.Lmessage_limits]
 mov edx, .Lmessage_limits_end-.Lmessage_limits
 jmp .Lfatal_message
.Lfatal_parent:
 lea rsi, [rip+.Lmessage_parent]
 mov edx, .Lmessage_parent_end-.Lmessage_parent
 jmp .Lfatal_message
.Lfatal_seccomp:
 lea rsi, [rip+.Lmessage_seccomp]
 mov edx, .Lmessage_seccomp_end-.Lmessage_seccomp
 jmp .Lfatal_message
.Lfatal_message:
 mov edi, 2
 call .Lwrite_all
 mov edi, 1
.Lexit:
 mov eax, 60
 syscall
 ud2

.balign 8
.Llimit_table:
 .quad 9, 2147483648
 .quad 0, 20
 .quad 7, 64
 .quad 4, 0
 .quad 1, 3288334336
.Lmessage_protocol:
 .ascii "Error: HIA ELF worker child protocol is invalid\n"
.Lmessage_protocol_end:
.Lmessage_resource:
 .ascii "Error: ELF worker cannot reserve snapshot or parser memory\n"
.Lmessage_resource_end:
.Lmessage_io:
 .ascii "Error: HIA ELF worker descriptor I/O failed\n"
.Lmessage_io_end:
.Lmessage_native:
 .ascii "Error: HIA ELF worker component refused its bounded call\n"
.Lmessage_native_end:
.Lmessage_read:
 .ascii "Error: failed to fill whole buffer\n"
.Lmessage_read_end:
.Lmessage_header_bound:
 .ascii "Error: ELF worker header exceeds its bound\n"
.Lmessage_header_bound_end:
.Lmessage_frame_bound:
 .ascii "Error: ELF worker frame exceeds admitted bounds\n"
.Lmessage_frame_bound_end:
.Lmessage_header:
 .ascii "Error: ELF worker header JSON could not be decoded\n"
.Lmessage_header_end:
.Lmessage_trailing:
 .ascii "Error: ELF worker received trailing frame bytes\n"
.Lmessage_trailing_end:
.Lmessage_limits:
 .ascii "Error: cannot establish native analysis worker limits\n"
.Lmessage_limits_end:
.Lmessage_parent:
 .ascii "Error: cannot bind native analysis worker to controller lifetime\n"
.Lmessage_parent_end:
.Lmessage_seccomp:
 .ascii "Error: cannot install process-wide REA worker seccomp filter\n"
.Lmessage_seccomp_end:
.balign 8
.Lfilter:
 .short 0x20
 .byte 0,0
 .long 4
 .short 0x15
 .byte 1,0
 .long 0xc000003e
 .short 0x06
 .byte 0,0
 .long 0x80000000
 .short 0x20
 .byte 0,0
 .long 0
 .short 0x45
 .byte 0,1
 .long 0x40000000
 .short 0x06
 .byte 0,0
 .long 0x80000000
 .short 0x15
 .byte 0,1
 .long 2
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 41
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 42
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 43
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 44
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 45
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 46
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 47
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 49
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 50
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 53
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 56
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 57
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 58
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 59
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 85
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 101
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 257
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 288
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 310
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 311
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 322
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 425
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 426
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 427
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 435
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 437
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x15
 .byte 0,1
 .long 438
 .short 0x06
 .byte 0,0
 .long 0x50001
 .short 0x06
 .byte 0,0
 .long 0x7fff0000
.Lfilter_end:
.balign 16
rea_elf_mechanical_end:
rea_elf_header_image:
 .incbin "header.image.bin"
.balign 16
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
