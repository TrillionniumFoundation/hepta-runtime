# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Syscall transport for the pinned HIA JobRecord reader. No JSON/schema,
# pathname, ownership, size or timestamp decision lives in this adapter.
# int64 call(entry, input, input_size, output, output_capacity, work, work_capacity)
.intel_syntax noprefix
.section .text
.global runtime_process_record_io_call
.type runtime_process_record_io_call,@function
runtime_process_record_io_call:
    push rbp
    mov rbp,rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,88
    mov [rsp],rdi
    mov [rsp+8],rsi
    mov [rsp+16],rdx
    mov [rsp+24],rcx
    mov [rsp+32],r8
    mov [rsp+40],r9
    mov rax,[rbp+16]
    mov [rsp+48],rax
    mov qword ptr [rsp+56],-1
    mov qword ptr [rsp+72],0
.Lrecord_io_invoke:
    mov rdi,[rsp+8]
    mov rsi,[rsp+16]
    mov rdx,[rsp+24]
    mov rcx,[rsp+32]
    mov r8,[rsp+40]
    mov r9,[rsp+48]
    call qword ptr [rsp]
    mov [rsp+64],rax
    mov edx,0xfffffff0
    cmp rax,rdx
    jne .Lrecord_io_done
    mov r12,[rsp+40]
    mov r13,[rsp+48]
    cmp r13,352
    jb .Lrecord_io_invalid
    lea r14,[r12+256]
    mov rax,0x313030414f494a50
    cmp [r14],rax
    jne .Lrecord_io_invalid
    cmp qword ptr [r14+24],0
    jne .Lrecord_io_invalid
    cmp qword ptr [r14+64],0
    jne .Lrecord_io_invalid
    cmp qword ptr [r14+88],0
    jne .Lrecord_io_invalid
    mov rax,[r14+8]
    test rax,rax
    jz .Lrecord_io_invalid
    mov rcx,[rsp+72]
    test rcx,rcx
    jz .Lrecord_io_sequence
    add rcx,1
    jc .Lrecord_io_invalid
    cmp rax,rcx
    jne .Lrecord_io_invalid
.Lrecord_io_sequence:
    mov [rsp+72],rax
    mov rbx,[r14+32]
    cmp rbx,r13
    ja .Lrecord_io_invalid
    mov rax,r13
    sub rax,rbx
    cmp [r14+40],rax
    ja .Lrecord_io_invalid
    mov rax,[r14+16]
    cmp rax,1
    je .Lrecord_io_lstat
    cmp rax,2
    je .Lrecord_io_open
    cmp rax,3
    je .Lrecord_io_fstat
    cmp rax,4
    je .Lrecord_io_read
    cmp rax,5
    je .Lrecord_io_close
    jmp .Lrecord_io_invalid
.Lrecord_io_lstat:
    cmp rbx,512
    je .Lrecord_io_lstat_span
    cmp rbx,992
    jne .Lrecord_io_invalid
.Lrecord_io_lstat_span:
    cmp qword ptr [r14+56],160
    jne .Lrecord_io_invalid
    lea rax,[rbx+160]
    cmp rax,r13
    ja .Lrecord_io_invalid
    cmp qword ptr [r14+48],2112
    jne .Lrecord_io_invalid
    mov rcx,[r14+40]
    mov rax,r13
    sub rax,2112
    jc .Lrecord_io_invalid
    cmp rcx,rax
    jae .Lrecord_io_invalid
    cmp byte ptr [r12+rcx+2112],0
    jne .Lrecord_io_invalid
    lea rdi,[r12+rbx]
    xor eax,eax
    mov ecx,20
    rep stosq
    lea rdi,[r12+2112]
    lea rsi,[r12+rbx]
    mov eax,6
    syscall
    jmp .Lrecord_io_metadata
.Lrecord_io_open:
    cmp qword ptr [rsp+56],-1
    jne .Lrecord_io_invalid
    cmp rbx,2112
    jne .Lrecord_io_invalid
    cmp qword ptr [r14+48],657408
    jne .Lrecord_io_invalid
    cmp qword ptr [r14+56],0
    jne .Lrecord_io_invalid
    mov rcx,[r14+40]
    add rcx,2112
    jc .Lrecord_io_invalid
    cmp rcx,r13
    jae .Lrecord_io_invalid
    cmp byte ptr [r12+rcx],0
    jne .Lrecord_io_invalid
    lea rdi,[r12+rbx]
    mov esi,657408
    xor edx,edx
    mov eax,2
    syscall
    test rax,rax
    js .Lrecord_io_ack
    mov [rsp+56],rax
    mov eax,1
    jmp .Lrecord_io_ack
.Lrecord_io_fstat:
    cmp qword ptr [rsp+56],-1
    je .Lrecord_io_invalid
    cmp rbx,672
    je .Lrecord_io_fstat_span
    cmp rbx,832
    jne .Lrecord_io_invalid
.Lrecord_io_fstat_span:
    cmp qword ptr [r14+40],160
    jne .Lrecord_io_invalid
    cmp qword ptr [r14+56],160
    jne .Lrecord_io_invalid
    lea rdi,[r12+rbx]
    xor eax,eax
    mov ecx,20
    rep stosq
    mov rdi,[rsp+56]
    lea rsi,[r12+rbx]
    mov eax,5
    syscall
.Lrecord_io_metadata:
    test rax,rax
    js .Lrecord_io_ack
    mov r15,rax
    mov eax,107
    syscall
    mov [r12+rbx+144],rax
    mov rax,r15
    jmp .Lrecord_io_ack
.Lrecord_io_read:
    cmp qword ptr [rsp+56],-1
    je .Lrecord_io_invalid
    cmp rbx,2112
    jb .Lrecord_io_invalid
    mov rdx,[r14+40]
    test rdx,rdx
    jz .Lrecord_io_invalid
    cmp rdx,4194305
    ja .Lrecord_io_invalid
    cmp [r14+56],rdx
    jne .Lrecord_io_invalid
    mov rdi,[rsp+56]
    lea rsi,[r12+rbx]
    xor eax,eax
    syscall
    jmp .Lrecord_io_ack
.Lrecord_io_close:
    cmp qword ptr [rsp+56],-1
    je .Lrecord_io_invalid
    mov rax,[r14+32]
    or rax,[r14+40]
    or rax,[r14+48]
    or rax,[r14+56]
    jne .Lrecord_io_invalid
    mov rdi,[rsp+56]
    mov qword ptr [rsp+56],-1
    mov eax,3
    syscall
.Lrecord_io_ack:
    xor edx,edx
    test rax,rax
    jns .Lrecord_io_success
    neg rax
    mov rdx,rax
    xor eax,eax
.Lrecord_io_success:
    mov [r14+72],rax
    mov [r14+80],rdx
    mov rax,[r14+8]
    mov [r14+64],rax
    jmp .Lrecord_io_invoke
.Lrecord_io_invalid:
    mov eax,0xffffffff
    mov [rsp+64],rax
.Lrecord_io_done:
    cmp qword ptr [rsp+56],-1
    je .Lrecord_io_return
    # An invalid/aborted HIA continuation cannot strand this call's descriptor.
    mov rdi,[rsp+56]
    mov qword ptr [rsp+56],-1
    mov eax,3
    syscall
    mov eax,0xffffffff
    mov [rsp+64],rax
.Lrecord_io_return:
    mov rax,[rsp+64]
    add rsp,88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.size runtime_process_record_io_call,.-runtime_process_record_io_call
.section .note.GNU-stack,"",@progbits
