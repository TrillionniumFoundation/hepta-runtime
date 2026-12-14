# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Static syscall boundary for one private HIA root workspace. Framing and
# actual kernel receipts only; no directory policy or recursive removal.
.intel_syntax noprefix
.section .text
.global _start
_start:
    cmp qword ptr [rsp],1
    jne mr_invalid
    and rsp,-16
mr_next_frame:
    lea rsi,[rip+mr_length]
    mov edx,8
    call mr_read_exact
    test rax,rax
    jz mr_eof
    cmp rax,8
    jne mr_failed
    mov r12,[rip+mr_length]
    cmp r12,128
    jb mr_invalid
    cmp r12,4224
    ja mr_invalid
    lea rsi,[rip+mr_input]
    mov rdx,r12
    call mr_read_exact
    cmp rax,r12
    jne mr_failed
    lea rdi,[rip+mr_input]
    mov rsi,r12
mr_invoke:
    lea rdx,[rip+mr_output]
    mov ecx,4224
    lea r8,[rip+mr_workspace]
    mov r9d,8192
    call mr_hia
    cmp eax,0xffffffdf
    jne mr_completed
    mov rax,0x31303045524d5348
    cmp [rip+mr_output],rax
    jne mr_failed
    mov r12,[rip+mr_output+16]
    mov r13,[rip+mr_output+8]
    mov rdi,[rip+mr_output+24]
    mov rsi,[rip+mr_output+32]
    xor r15d,r15d
    cmp r13,1
    je mr_open
    cmp r13,2
    je mr_fstat
    cmp r13,3
    je mr_readlink
    cmp r13,4
    je mr_close
    cmp r13,5
    je mr_entropy
    cmp r13,6
    je mr_mkdir
    cmp r13,7
    je mr_lstat
    cmp r13,8
    je mr_unlink
    cmp r13,9
    je mr_unlink
    jmp mr_failed
mr_open:
    mov rdx,rsi
    lea rsi,[rip+mr_output+64]
    xor r10d,r10d
    mov eax,257
    syscall
    jmp mr_acknowledge
mr_fstat:
    lea rsi,[rip+mr_ack+128]
    mov eax,5
    syscall
    mov r15d,144
    jmp mr_acknowledge
mr_readlink:
    mov r10,rsi
    lea rsi,[rip+mr_output+64]
    lea rdx,[rip+mr_ack+128]
    mov eax,267
    syscall
    mov r15,rax
    jmp mr_acknowledge
mr_close:
    mov eax,3
    syscall
    jmp mr_acknowledge
mr_entropy:
    mov rdx,rsi
    mov rsi,rdi
    lea rdi,[rip+mr_ack+128]
    mov eax,318
    syscall
    mov r15,rax
    jmp mr_acknowledge
mr_mkdir:
    mov rdx,rsi
    lea rsi,[rip+mr_output+64]
    mov eax,258
    syscall
    jmp mr_acknowledge
mr_lstat:
    mov r10,rsi
    lea rsi,[rip+mr_output+64]
    lea rdx,[rip+mr_ack+128]
    mov eax,262
    syscall
    mov r15d,144
    jmp mr_acknowledge
mr_unlink:
    mov rdx,rsi
    lea rsi,[rip+mr_output+64]
    mov eax,263
    syscall
mr_acknowledge:
    mov r14,rax
    test rax,rax
    jns mr_ack_header
    xor r15d,r15d
mr_ack_header:
    lea rdi,[rip+mr_ack]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov rax,0x31303041524d5348
    mov [rip+mr_ack],rax
    mov rax,[rip+mr_workspace+8]
    mov [rip+mr_ack+8],rax
    mov [rip+mr_ack+16],r12
    mov [rip+mr_ack+24],r13
    mov [rip+mr_ack+32],r14
    mov [rip+mr_ack+40],r15
    lea rdi,[rip+mr_ack]
    lea rsi,[r15+128]
    jmp mr_invoke
mr_completed:
    cmp eax,128
    jb mr_failed
    cmp eax,4224
    ja mr_invalid
    mov [rip+mr_length],rax
    lea rsi,[rip+mr_length]
    mov edx,8
    call mr_write_exact
    lea rsi,[rip+mr_output]
    mov rdx,[rip+mr_length]
    call mr_write_exact
    jmp mr_next_frame
mr_read_exact:
    mov r8,rsi
    mov r9,rdx
    xor r10d,r10d
mr_read_more:
    xor edi,edi
    lea rsi,[r8+r10]
    mov rdx,r9
    sub rdx,r10
    xor eax,eax
    syscall
    cmp rax,-4
    je mr_read_more
    test rax,rax
    js mr_failed
    jz mr_read_return
    add r10,rax
    cmp r10,r9
    jb mr_read_more
mr_read_return:
    mov rax,r10
    ret
mr_write_exact:
    mov r8,rsi
    mov r9,rdx
mr_write_more:
    mov edi,1
    mov rsi,r8
    mov rdx,r9
    mov eax,1
    syscall
    cmp rax,-4
    je mr_write_more
    test rax,rax
    jle mr_failed
    add r8,rax
    sub r9,rax
    jnz mr_write_more
    ret
mr_eof:
    xor edi,edi
    jmp mr_exit
mr_invalid:
    mov edi,64
    jmp mr_exit
mr_failed:
    mov edi,75
mr_exit:
    mov eax,231
    syscall
    ud2
.section .bss
.balign 16
mr_input: .zero 4224
mr_output: .zero 4224
mr_workspace: .zero 8192
mr_ack: .zero 4224
mr_length: .zero 8
.section .note.GNU-stack,"",@progbits
