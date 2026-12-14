# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Freeze the complete actual HIA acknowledgement only after that invocation
# returned WAIT. The original parent work/output/input remain untouched.
# The original effect delivery retains its locks and accepted worker ticket.
.section .text
.equ ME_SPAWN_FAILURE_WITNESS,1048192
.type pa_spawn_failure_capture,@function
pa_spawn_failure_capture:
    cmp r13d,0xffffffdf
    jne .Lpsf_return
    cmp qword ptr [rbp+PA_KIND],2
    jne .Lpsf_return
    cmp qword ptr [rbp+PA_EFFECT],3
    jne .Lpsf_return
    cmp qword ptr [rbp+PA_INPUT_LENGTH],192
    jne .Lpsf_return
    cmp qword ptr [rbp+PA_STATUS],2
    jne .Lpsf_return
    cmp qword ptr [rbp+PA_LOCK],1
    jne .Lpsf_return
    mov rsi,[rbp+PA_INPTR]
    lea rax,[rbp+PA_ACK]
    cmp rsi,rax
    jne .Lpsf_return
    mov rax,0x31303053504d5348
    cmp [rsi+128],rax
    jne .Lpsf_return
    cmp qword ptr [rsi+136],1
    jne .Lpsf_return
    mov r10,[rbp+PA_WORKER]
    test r10,r10
    jz .Lpsf_return
    cmp qword ptr [r10+224],1048576
    jne .Lpsf_return
    mov r11,[r10+216]
    test r11,r11
    jz .Lpsf_return
    mov rax,0x3130303046454d48
    cmp [r11],rax
    jne .Lpsf_return
    cmp [r11+8],r11
    jne .Lpsf_return
    cmp [r11+16],r10
    jne .Lpsf_return
    cmp [r11+24],rbp
    jne .Lpsf_return
    cmp qword ptr [r11+56],1
    jne .Lpsf_return
    cmp qword ptr [r11+64],3
    jne .Lpsf_return
    cmp qword ptr [r11+72],3
    jne .Lpsf_return
    cmp qword ptr [r11+256],0
    jne .Lpsf_return
    cmp qword ptr [r11+264],2
    jne .Lpsf_return
    cmp qword ptr [r11+272],2
    jne .Lpsf_return
    cmp qword ptr [r11+280],1
    jne .Lpsf_return
    cmp qword ptr [r11+360],1
    jne .Lpsf_return
    mov rax,[r11+376]
    test rax,rax
    jz .Lpsf_return
    cmp rax,[r11+352]
    jne .Lpsf_return
    lea rdi,[r11+ME_SPAWN_FAILURE_WITNESS]
    xor ecx,ecx
.Lpsf_zero:
    cmp qword ptr [rdi+rcx],0
    jne .Lpsf_return
    add ecx,8
    cmp ecx,384
    jb .Lpsf_zero
    mov qword ptr [rdi+8],1
    mov [rdi+16],rbp
    mov [rdi+24],r10
    mov [rdi+32],r11
    mov rax,[r11+376]
    mov [rdi+40],rax
    mov rax,[rbp+PA_SEQUENCE]
    mov [rdi+48],rax
    mov qword ptr [rdi+56],192
    mov [rdi+64],r13
    mov rax,[r11+360]
    inc rax
    mov [rdi+72],rax
    mov rax,[rbp+PA_WORK+8]
    mov [rdi+80],rax
    mov rax,[rbp+PA_WORK+40]
    mov [rdi+88],rax
    mov rax,[rbp+PA_WORK+48]
    mov [rdi+96],rax
    mov rax,[rbp+PA_WORK+56]
    mov [rdi+104],rax
    mov rax,[rbp+PA_WORK+64]
    mov [rdi+112],rax
    add rdi,128
    mov rsi,[rbp+PA_INPTR]
    mov ecx,192/8
    cld
    rep movsq
    lea rsi,[r11+512]
    mov ecx,64/8
    rep movsq
    # Publish the immutable witness after all original bytes are copied.
    mov rax,0x3130304146505348
    mov [r11+ME_SPAWN_FAILURE_WITNESS],rax
.Lpsf_return:
    ret
.section .note.GNU-stack,"",@progbits
