# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Per-request storage and one-effect dispatch for the unchanged root HIA.
# Original filesystem policy, receipts and ownership remain in that image.
.intel_syntax noprefix
.equ RA_BYTES,57344
.equ RA_MAGIC,0x3130303041525348
.equ RA_SELF,8
.equ RA_CODE,16
.equ RA_LOCK,24
.equ RA_STATUS,32
.equ RA_RESULT,40
.equ RA_ERROR,48
.equ RA_SEQUENCE,56
.equ RA_INPUT_PTR,64
.equ RA_INPUT_LEN,72
.equ RA_OBSERVER,80
.equ RA_OPAQUE,88
.equ RA_SERIAL,96
.equ RA_SYSCALLS,136
.equ RA_CALL_KIND,152
.equ RA_WORK,256
.equ RA_OUTPUT,8448
.equ RA_ACK,12672
.equ RA_INPUT,16896
.equ RA_RECORD,21120
.section .text
.macro RA_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
.endm
ra_return:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
ra_unlock_return:
    mov qword ptr [rbp+RA_LOCK],0
    jmp ra_return
ra_bad:
    mov rax,-22
    jmp ra_return
ra_bad_locked:
    mov rax,-22
    jmp ra_unlock_return
ra_busy:
    mov rax,-16
    jmp ra_return
ra_busy_locked:
    mov rax,-16
    jmp ra_unlock_return
ra_protocol:
    mov qword ptr [rbp+RA_STATUS],3
    mov qword ptr [rbp+RA_ERROR],71
    mov rax,-71
    jmp ra_unlock_return

# Requires rbp=state, rsi=the complete state extent. No effect or lock.
ra_identity:
    test rbp,rbp
    jz .Lra_identity_bad
    cmp rsi,RA_BYTES
    jne .Lra_identity_bad
    mov rax,RA_MAGIC
    cmp [rbp],rax
    jne .Lra_identity_bad
    cmp [rbp+RA_SELF],rbp
    jne .Lra_identity_bad
    cmp qword ptr [rbp+RA_CODE],0
    je .Lra_identity_bad
    xor eax,eax
    ret
.Lra_identity_bad:
    mov rax,-22
    ret

# state, extent, admitted root HIA, complete initial request, request extent,
# optional observer pair. There is no kernel or directory effect here.
.global ssh_root_async_start
.type ssh_root_async_start,@function
ssh_root_async_start:
    RA_SAVE
    mov rbp,rdi
    test rbp,rbp
    jz ra_bad
    cmp rsi,RA_BYTES
    jne ra_bad
    test rdx,rdx
    jz ra_bad
    test rcx,rcx
    jz ra_bad
    cmp r8,128
    jb ra_bad
    cmp r8,4224
    ja ra_bad
    mov rax,0x31303051524d5348
    cmp [rcx],rax
    jne ra_bad
    cmp qword ptr [rcx+8],0
    jne ra_bad
    mov r12,rdx
    mov r13,rcx
    mov r14,r8
    mov r15,r9
    xor ecx,ecx
.Lra_start_zero:
    cmp qword ptr [rbp+rcx],0
    jne ra_bad
    add ecx,8
    cmp ecx,RA_BYTES
    jb .Lra_start_zero
    xor eax,eax
    mov edx,1
    lock cmpxchg [rbp+RA_LOCK],rdx
    jne ra_busy
    mov rax,RA_MAGIC
    mov [rbp],rax
    mov [rbp+RA_SELF],rbp
    mov [rbp+RA_CODE],r12
    test r15,r15
    jz .Lra_start_copy
    mov rax,[r15]
    mov [rbp+RA_OBSERVER],rax
    mov rax,[r15+8]
    mov [rbp+RA_OPAQUE],rax
.Lra_start_copy:
    lea rdi,[rbp+RA_INPUT]
    mov rsi,r13
    mov rcx,r14
    cld
    rep movsb
    lea rdi,[rbp+RA_INPUT]
    mov rsi,r14
    call ra_invoke
    jmp ra_accept

.global ssh_root_async_advance
.type ssh_root_async_advance,@function
ssh_root_async_advance:
    RA_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    call ra_identity
    test rax,rax
    jnz ra_return
    test r12,r12
    jz ra_bad
    cmp r13,128
    jne ra_bad
    mov rax,0x31303051524d5348
    cmp [r12],rax
    jne ra_bad
    cmp qword ptr [r12+8],1
    jne ra_bad
    xor eax,eax
    mov edx,1
    lock cmpxchg [rbp+RA_LOCK],rdx
    jne ra_busy
    cmp qword ptr [rbp+RA_STATUS],0
    jne ra_busy_locked
    mov qword ptr [rbp+RA_CALL_KIND],1
    lea rdi,[rbp+RA_INPUT]
    mov rsi,r12
    mov rcx,r13
    cld
    rep movsb
    lea rdi,[rbp+RA_INPUT]
    mov rsi,r13
    call ra_invoke
    jmp ra_accept

.global ssh_root_async_step
.type ssh_root_async_step,@function
ssh_root_async_step:
    RA_SAVE
    mov rbp,rdi
    call ra_identity
    test rax,rax
    jnz ra_return
    xor eax,eax
    mov edx,1
    lock cmpxchg [rbp+RA_LOCK],rdx
    jne ra_busy
    cmp qword ptr [rbp+RA_STATUS],0
    je .Lra_step_complete
    cmp qword ptr [rbp+RA_STATUS],2
    jne ra_protocol
    mov qword ptr [rbp+RA_CALL_KIND],2
    jmp ra_native_dispatch
.Lra_step_complete:
    xor eax,eax
    jmp ra_unlock_return

ra_accept:
    cmp eax,0xffffffdf
    je .Lra_accept_effect
    cmp eax,0xffffffff
    je .Lra_refused
    cmp eax,0xfffffffe
    je .Lra_refused
    cmp rax,128
    jb ra_protocol
    cmp rax,4224
    ja ra_protocol
    mov rdx,0x31303052524d5348
    cmp [rbp+RA_OUTPUT],rdx
    jne ra_protocol
    mov rdx,[rbp+RA_OUTPUT+88]
    add rdx,[rbp+RA_OUTPUT+96]
    jc ra_protocol
    add rdx,128
    cmp rax,rdx
    jne ra_protocol
    mov [rbp+RA_RESULT],rax
    mov qword ptr [rbp+RA_STATUS],0
    xor eax,eax
    jmp ra_unlock_return
.Lra_accept_effect:
    mov rdx,0x31303045524d5348
    cmp [rbp+RA_OUTPUT],rdx
    jne ra_protocol
    mov [rbp+RA_RESULT],rax
    mov rax,[rbp+RA_OUTPUT+16]
    mov [rbp+RA_SEQUENCE],rax
    mov qword ptr [rbp+RA_STATUS],2
    mov eax,2
    jmp ra_unlock_return
.Lra_refused:
    cmp qword ptr [rbp+RA_CALL_KIND],2
    je ra_protocol
    # A rejected explicit request may not change the original owned state.
    mov rax,[rbp+RA_INPUT_LEN]
    lea rsi,[rbp+RA_RECORD+128]
    add rsi,rax
    lea rdi,[rbp+RA_WORK]
    mov ecx,8192+4224
    cld
    repe cmpsb
    jne ra_protocol
    cmp qword ptr [rbp+RA_CALL_KIND],0
    jne ra_bad_locked
    cmp qword ptr [rbp+RA_SYSCALLS],0
    jne ra_protocol
    lea rdi,[rbp+RA_WORK]
    mov ecx,(8192+4224)/8
    xor eax,eax
    repe scasq
    jne ra_protocol
    mov rdi,rbp
    mov ecx,RA_BYTES/8
    xor eax,eax
    rep stosq
    mov rax,-22
    jmp ra_return

# Call the selected HIA with complete before/after bytes. The record is not
# a receipt from the kernel; only the physical original dispatch supplies one.
ra_invoke:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov [rbp+RA_INPUT_PTR],rdi
    mov [rbp+RA_INPUT_LEN],rsi
    lea rbx,[rbp+RA_RECORD]
    lea rax,[rsi+8192+4224]
    lea r15,[rax+rax+128]
    mov rdi,rbx
    xor eax,eax
    mov ecx,16
    cld
    rep stosq
    mov rax,0x313030304a415248
    mov [rbx],rax
    mov [rbx+8],r15
    inc qword ptr [rbp+RA_SERIAL]
    mov rax,[rbp+RA_SERIAL]
    mov [rbx+16],rax
    mov rax,[rbp+RA_INPUT_LEN]
    mov [rbx+32],rax
    mov qword ptr [rbx+40],8192
    mov qword ptr [rbx+48],4224
    mov [rbx+64],rbp
    mov rax,[rbp+RA_SYSCALLS]
    mov [rbx+72],rax
    mov rax,[rbp+RA_CALL_KIND]
    mov [rbx+80],rax
    lea rdi,[rbx+128]
    mov rsi,[rbp+RA_INPUT_PTR]
    mov rcx,[rbp+RA_INPUT_LEN]
    rep movsb
    lea rsi,[rbp+RA_WORK]
    mov ecx,8192+4224
    rep movsb
    mov r12,rdi
    mov rdi,[rbp+RA_INPUT_PTR]
    mov rsi,[rbp+RA_INPUT_LEN]
    lea rdx,[rbp+RA_OUTPUT]
    mov ecx,4224
    lea r8,[rbp+RA_WORK]
    mov r9d,8192
    call qword ptr [rbp+RA_CODE]
    mov r14,rax
    mov [rbx+24],rax
    mov rdi,r12
    mov rsi,[rbp+RA_INPUT_PTR]
    mov rcx,[rbp+RA_INPUT_LEN]
    cld
    rep movsb
    lea rsi,[rbp+RA_WORK]
    mov ecx,8192+4224
    rep movsb
    cmp qword ptr [rbp+RA_OBSERVER],0
    je .Lra_invoke_return
    mov rdi,[rbp+RA_OPAQUE]
    mov rsi,rbx
    mov rdx,r15
    call qword ptr [rbp+RA_OBSERVER]
.Lra_invoke_return:
    mov rax,r14
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.global ssh_root_async_view
.type ssh_root_async_view,@function
ssh_root_async_view:
    RA_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    call ra_identity
    test rax,rax
    jnz ra_return
    test r12,r12
    jz ra_bad
    cmp r13,4288
    jne ra_bad
    xor eax,eax
    mov edx,1
    lock cmpxchg [rbp+RA_LOCK],rdx
    jne ra_busy
    mov rax,0x3130305056415248
    mov [r12],rax
    mov [r12+8],rbp
    mov rax,[rbp+RA_STATUS]
    mov [r12+16],rax
    mov rax,[rbp+RA_RESULT]
    mov [r12+24],rax
    mov rax,[rbp+RA_ERROR]
    mov [r12+32],rax
    mov rax,[rbp+RA_SERIAL]
    mov [r12+40],rax
    mov rax,[rbp+RA_SYSCALLS]
    mov [r12+48],rax
    mov rax,[rbp+RA_SEQUENCE]
    mov [r12+56],rax
    lea rdi,[r12+64]
    lea rsi,[rbp+RA_OUTPUT]
    mov ecx,4224
    cld
    rep movsb
    mov rax,[rbp+RA_STATUS]
    jmp ra_unlock_return

.global ssh_root_async_retire
.type ssh_root_async_retire,@function
ssh_root_async_retire:
    RA_SAVE
    mov rbp,rdi
    call ra_identity
    test rax,rax
    jnz ra_return
    xor eax,eax
    mov edx,1
    lock cmpxchg [rbp+RA_LOCK],rdx
    jne ra_busy
    cmp qword ptr [rbp+RA_STATUS],0
    jne ra_busy_locked
    mov rax,0x31303052524d5348
    cmp [rbp+RA_OUTPUT],rax
    jne ra_protocol
    cmp qword ptr [rbp+RA_WORK+64],-1
    jne ra_busy_locked
    mov rax,[rbp+RA_OUTPUT+64]
    test rax,rax
    je .Lra_retire_clean
    cmp rax,3
    jne ra_busy_locked
.Lra_retire_clean:
    mov rax,0x3130544552415248
    mov [rbp],rax
    xor eax,eax
    jmp ra_unlock_return
.section .note.GNU-stack,"",@progbits
