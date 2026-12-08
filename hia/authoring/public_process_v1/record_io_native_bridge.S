# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Syscall transport for the pinned HIA JobRecord reader. No JSON/schema,
# pathname, ownership, size or timestamp decision lives in this adapter.
# New private ABI: uint64 native(entry, metadata, shared_anchor, input, n, out, cap, work, workcap)
.intel_syntax noprefix
.section .text
.global runtime_process_record_io_native
.hidden runtime_process_record_io_native
.type runtime_process_record_io_native,@function
runtime_process_record_io_native:
    push rbp
    mov rbp,rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    # Original locals 0..79, immutable metadata/anchor 80/88,
    # padding 96..103 and complete child result 104..327.
    sub rsp,328
    mov [rsp],rdi
    mov [rsp+80],rsi
    mov [rsp+88],rdx
    mov [rsp+8],rcx
    mov [rsp+16],r8
    mov [rsp+24],r9
    mov rax,[rbp+16]
    mov [rsp+32],rax
    mov rax,[rbp+24]
    mov [rsp+40],rax
    mov rax,[rbp+32]
    mov [rsp+48],rax
    mov qword ptr [rsp+56],-1
    mov qword ptr [rsp+72],0
    cmp qword ptr [rsp+80],0
    je .Lrecord_io_native_invalid
    mov rdi,[rsp+88]
    call hia_runtime_statx_native_validate
    test eax,eax
    jne .Lrecord_io_native_invalid
.Lrecord_io_native_invoke:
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
    jne .Lrecord_io_native_done
    mov r12,[rsp+40]
    mov r13,[rsp+48]
    cmp r13,352
    jb .Lrecord_io_native_invalid
    lea r14,[r12+256]
    mov rax,0x313030414f494a50
    cmp [r14],rax
    jne .Lrecord_io_native_invalid
    cmp qword ptr [r14+24],0
    jne .Lrecord_io_native_invalid
    cmp qword ptr [r14+64],0
    jne .Lrecord_io_native_invalid
    cmp qword ptr [r14+88],0
    jne .Lrecord_io_native_invalid
    mov rax,[r14+8]
    test rax,rax
    jz .Lrecord_io_native_invalid
    mov rcx,[rsp+72]
    test rcx,rcx
    jz .Lrecord_io_native_sequence
    add rcx,1
    jc .Lrecord_io_native_invalid
    cmp rax,rcx
    jne .Lrecord_io_native_invalid
.Lrecord_io_native_sequence:
    mov [rsp+72],rax
    mov rbx,[r14+32]
    cmp rbx,r13
    ja .Lrecord_io_native_invalid
    mov rax,r13
    sub rax,rbx
    cmp [r14+40],rax
    ja .Lrecord_io_native_invalid
    mov rax,[r14+16]
    cmp rax,1
    je .Lrecord_io_native_lstat
    cmp rax,2
    je .Lrecord_io_native_open
    cmp rax,3
    je .Lrecord_io_native_fstat
    cmp rax,4
    je .Lrecord_io_native_read
    cmp rax,5
    je .Lrecord_io_native_close
    jmp .Lrecord_io_native_invalid
.Lrecord_io_native_lstat:
    cmp rbx,512
    je .Lrecord_io_native_lstat_span
    cmp rbx,992
    jne .Lrecord_io_native_invalid
.Lrecord_io_native_lstat_span:
    cmp qword ptr [r14+56],160
    jne .Lrecord_io_native_invalid
    lea rax,[rbx+160]
    cmp rax,r13
    ja .Lrecord_io_native_invalid
    cmp qword ptr [r14+48],2112
    jne .Lrecord_io_native_invalid
    mov rcx,[r14+40]
    mov rax,r13
    sub rax,2112
    jc .Lrecord_io_native_invalid
    cmp rcx,rax
    jae .Lrecord_io_native_invalid
    cmp byte ptr [r12+rcx+2112],0
    jne .Lrecord_io_native_invalid
    lea rdi,[r12+rbx]
    xor eax,eax
    mov ecx,20
    rep stosq
    mov edx,2
    mov ecx,-100                 # AT_FDCWD; path is borrowed.
    lea r8,[r12+2112]
    mov r9,[r14+40]
    jmp .Lrecord_io_native_statx
.Lrecord_io_native_open:
    cmp qword ptr [rsp+56],-1
    jne .Lrecord_io_native_invalid
    cmp rbx,2112
    jne .Lrecord_io_native_invalid
    cmp qword ptr [r14+48],657408
    jne .Lrecord_io_native_invalid
    cmp qword ptr [r14+56],0
    jne .Lrecord_io_native_invalid
    mov rcx,[r14+40]
    add rcx,2112
    jc .Lrecord_io_native_invalid
    cmp rcx,r13
    jae .Lrecord_io_native_invalid
    cmp byte ptr [r12+rcx],0
    jne .Lrecord_io_native_invalid
    lea rdi,[r12+rbx]
    mov esi,657408
    xor edx,edx
    mov eax,2
    syscall
    test rax,rax
    js .Lrecord_io_native_ack
    mov [rsp+56],rax
    mov eax,1
    jmp .Lrecord_io_native_ack
.Lrecord_io_native_fstat:
    cmp qword ptr [rsp+56],-1
    je .Lrecord_io_native_invalid
    cmp rbx,672
    je .Lrecord_io_native_fstat_span
    cmp rbx,832
    jne .Lrecord_io_native_invalid
.Lrecord_io_native_fstat_span:
    cmp qword ptr [r14+40],160
    jne .Lrecord_io_native_invalid
    cmp qword ptr [r14+56],160
    jne .Lrecord_io_native_invalid
    lea rdi,[r12+rbx]
    xor eax,eax
    mov ecx,20
    rep stosq
    xor edx,edx                 # mode 0, borrowed descriptor.
    mov ecx,[rsp+56]
    xor r8d,r8d
    xor r9d,r9d
.Lrecord_io_native_statx:
    mov rdi,[rsp+80]
    mov rsi,[rsp+88]
    lea rax,[rsp+104]
    sub rsp,16
    mov [rsp],rax
    mov qword ptr [rsp+8],224
    call runtime_statx_metadata_native
    add rsp,16
    # Public native effect return is uint32; its owned HIA return is u64.
    mov eax,eax
    cmp rax,224
    je .Lrecord_io_native_statx_frame
    mov edx,0xfffffffc
    cmp rax,rdx
    je .Lrecord_io_native_statx_resource
    jmp .Lrecord_io_native_invalid
.Lrecord_io_native_statx_frame:
    mov rax,0x3130524d53524a50   # PJRSMR01
    cmp [rsp+104],rax
    jne .Lrecord_io_native_invalid
    cmp qword ptr [rsp+304],0
    jne .Lrecord_io_native_invalid
    cmp qword ptr [rsp+312],0
    jne .Lrecord_io_native_invalid
    cmp qword ptr [rsp+320],0
    jne .Lrecord_io_native_invalid
    cmp qword ptr [rsp+112],0
    jne .Lrecord_io_native_statx_error
    cmp qword ptr [rsp+120],0
    jne .Lrecord_io_native_invalid
    cmp qword ptr [rsp+128],1
    ja .Lrecord_io_native_invalid
    je .Lrecord_io_native_statx_copy
    cmp qword ptr [rsp+280],0
    jne .Lrecord_io_native_invalid
    cmp qword ptr [rsp+288],0
    jne .Lrecord_io_native_invalid
    cmp qword ptr [rsp+296],0
    jne .Lrecord_io_native_invalid
.Lrecord_io_native_statx_copy:
    # Only a wholly admitted frame can write the original stat64[144].
    lea rdi,[r12+rbx]
    lea rsi,[rsp+136]
    mov ecx,18
    cld
    rep movsq
    xor eax,eax
    jmp .Lrecord_io_native_metadata
.Lrecord_io_native_statx_error:
    cmp qword ptr [rsp+112],1
    jne .Lrecord_io_native_invalid
    mov rax,[rsp+120]
    test rax,rax
    jz .Lrecord_io_native_invalid
    cmp rax,4095
    ja .Lrecord_io_native_invalid
    lea rsi,[rsp+128]
    mov ecx,25
.Lrecord_io_native_statx_error_zero:
    cmp qword ptr [rsi],0
    jne .Lrecord_io_native_invalid
    add rsi,8
    dec ecx
    jnz .Lrecord_io_native_statx_error_zero
    neg rax
    jmp .Lrecord_io_native_ack
.Lrecord_io_native_statx_resource:
    # Unlike an invalid continuation, an admitted child RESOURCE keeps its
    # code. Retire the original owned FD first, using the same close syscall.
    cmp qword ptr [rsp+56],-1
    je .Lrecord_io_native_statx_resource_done
    mov rdi,[rsp+56]
    mov qword ptr [rsp+56],-1
    mov eax,3
    syscall
.Lrecord_io_native_statx_resource_done:
    mov eax,0xfffffffc
    mov [rsp+64],rax
    jmp .Lrecord_io_native_done
.Lrecord_io_native_metadata:
    test rax,rax
    js .Lrecord_io_native_ack
    mov r15,rax
    mov eax,107
    syscall
    mov [r12+rbx+144],rax
    mov rax,r15
    jmp .Lrecord_io_native_ack
.Lrecord_io_native_read:
    cmp qword ptr [rsp+56],-1
    je .Lrecord_io_native_invalid
    cmp rbx,2112
    jb .Lrecord_io_native_invalid
    mov rdx,[r14+40]
    test rdx,rdx
    jz .Lrecord_io_native_invalid
    cmp rdx,4194305
    ja .Lrecord_io_native_invalid
    cmp [r14+56],rdx
    jne .Lrecord_io_native_invalid
    mov rdi,[rsp+56]
    lea rsi,[r12+rbx]
    xor eax,eax
    syscall
    jmp .Lrecord_io_native_ack
.Lrecord_io_native_close:
    cmp qword ptr [rsp+56],-1
    je .Lrecord_io_native_invalid
    mov rax,[r14+32]
    or rax,[r14+40]
    or rax,[r14+48]
    or rax,[r14+56]
    jne .Lrecord_io_native_invalid
    mov rdi,[rsp+56]
    mov qword ptr [rsp+56],-1
    mov eax,3
    syscall
.Lrecord_io_native_ack:
    xor edx,edx
    test rax,rax
    jns .Lrecord_io_native_success
    neg rax
    mov rdx,rax
    xor eax,eax
.Lrecord_io_native_success:
    mov [r14+72],rax
    mov [r14+80],rdx
    mov rax,[r14+8]
    mov [r14+64],rax
    jmp .Lrecord_io_native_invoke
.Lrecord_io_native_invalid:
    mov eax,0xffffffff
    mov [rsp+64],rax
.Lrecord_io_native_done:
    cmp qword ptr [rsp+56],-1
    je .Lrecord_io_native_return
    # An invalid/aborted HIA continuation cannot strand this call's descriptor.
    mov rdi,[rsp+56]
    mov qword ptr [rsp+56],-1
    mov eax,3
    syscall
    mov eax,0xffffffff
    mov [rsp+64],rax
.Lrecord_io_native_return:
    mov rax,[rsp+64]
    add rsp,328
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.size runtime_process_record_io_native,.-runtime_process_record_io_native
.section .note.GNU-stack,"",@progbits
