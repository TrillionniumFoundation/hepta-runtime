# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Copy the original actual wait return and entire child object before its
# existing confirmed-wait cleanup clears identity. Never perform an effect.
.section .text
.equ ME_POSTFORK_WAIT_WITNESS,1048032
.type me_postfork_wait_capture,@function
me_postfork_wait_capture:
    push rax
    push rcx
    push rsi
    push rdi
    cmp rax,[rbp+ME_MO_CHILD]
    jne .Lpfw_return
    test rax,rax
    jle .Lpfw_return
    cmp qword ptr [rbp+ME_MO_CHILD+24],1
    jne .Lpfw_return
    cmp qword ptr [rbp+ME_MO_CHILD+32],0
    jne .Lpfw_return
    cmp rax,[rbp+ME_MO_CHILD+40]
    jne .Lpfw_return
    cmp qword ptr [rbp+ME_MO_CHILD+64],32512
    jne .Lpfw_return
    cmp qword ptr [rbp+ME_EFFECT],3
    jne .Lpfw_return
    mov rcx,[rbp+ME_ACTIVE_TICKET]
    test rcx,rcx
    jz .Lpfw_return
    cmp rcx,[rbp+376]
    jne .Lpfw_return
    lea rdi,[rbp+ME_POSTFORK_WAIT_WITNESS]
    xor ecx,ecx
.Lpfw_zero:
    cmp qword ptr [rdi+rcx],0
    jne .Lpfw_return
    add ecx,8
    cmp ecx,160
    jb .Lpfw_zero
    mov qword ptr [rdi+8],1
    mov [rdi+16],rax
    mov qword ptr [rdi+24],96
    mov rax,[rbp+ME_ACTIVE_TICKET]
    mov [rdi+32],rax
    mov rax,[rbp+ME_PARENT]
    mov [rdi+40],rax
    mov rax,[rbp+ME_WORKER]
    mov [rdi+48],rax
    mov [rdi+56],rbp
    add rdi,64
    lea rsi,[rbp+ME_MO_CHILD]
    mov ecx,96/8
    cld
    rep movsq
    # Publish after the complete original record has been captured.
    mov rax,0x3130305746505348
    mov [rbp+ME_POSTFORK_WAIT_WITNESS],rax
.Lpfw_return:
    pop rdi
    pop rsi
    pop rcx
    pop rax
    ret
.section .note.GNU-stack,"",@progbits
