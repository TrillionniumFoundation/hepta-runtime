/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Mechanical preparation carrier for the unchanged HIA continuation owner.
 * No libc/TLS/static RW data. All release loans belong to the actual startup
 * cache. The enclosing transport keeps one absolute deadline across this
 * synchronous preparation and later I/O; no clock/deadline operation is here.
 */
.intel_syntax noprefix
.section .text
.global runtime_observation_prepare_text
.hidden runtime_observation_prepare_text
.type runtime_observation_prepare_text,@function

/* Frame: images0,cache8,input16,n24,result32,cap40,image48,trace56,
 * tracecap64,used72,code80,steps88,localcap96,small104,map112..143,
 * loans144..399,output400..131471,scratch131472..131599,
 * view131600..131631,effects131632,used131640,child131648,
 * frame131656,input-window131664,output-window131672,padding131680..7.
 */
runtime_observation_prepare_text:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,131688
    mov [rsp],rdi
    mov [rsp+8],rsi
    mov [rsp+16],rdx
    mov [rsp+24],rcx
    mov [rsp+32],r8
    mov [rsp+40],r9
    mov rax,[rsp+131744]
    mov [rsp+48],rax
    mov rax,[rsp+131752]
    mov [rsp+56],rax
    mov rax,[rsp+131760]
    mov [rsp+64],rax
    mov rax,[rsp+131768]
    mov [rsp+72],rax
    mov eax,0xffffffff
    mov [rsp+80],rax
    test rdi,rdi
    jz .Lprepare_text_return
    cmp qword ptr [rdi],0
    je .Lprepare_text_return
    cmp qword ptr [rdi+8],0
    je .Lprepare_text_return
    cmp qword ptr [rdi+16],0
    je .Lprepare_text_return
    test rsi,rsi
    jz .Lprepare_text_return
    test rdx,rdx
    jz .Lprepare_text_return
    test r8,r8
    jz .Lprepare_text_return
    cmp qword ptr [rsp+48],0
    je .Lprepare_text_return
    cmp qword ptr [rsp+72],0
    je .Lprepare_text_return
    mov rdi,[rsp+48]
    xor eax,eax
    mov ecx,4
    cld
    rep stosq
    mov rax,[rsp+72]
    mov qword ptr [rax],0
    mov qword ptr [rsp+88],0
    mov qword ptr [rsp+104],0
    lea rdi,[rsp+112]
    xor eax,eax
    mov ecx,36                /* zero map32 and all eight loan32 records */
    rep stosq
    mov rax,[rsp+40]
    mov edx,131072
    cmp rax,rdx
    cmova rax,rdx
    mov [rsp+96],rax
    mov rdi,[rsp+16]
    mov rsi,[rsp+24]
    lea rdx,[rsp+400]
    mov rcx,[rsp+96]
    lea r8,[rsp+104]
    mov r9d,8
    mov rax,[rsp]
    call qword ptr [rax]
    mov edx,0xffffffd0
    cmp rax,rdx
    je .Lprepare_text_grow
    mov edx,0xfffffffe
    cmp rax,rdx
    jne .Lprepare_text_invalid
    mov [rsp+80],rax
    jmp .Lprepare_text_return
.Lprepare_text_grow:
    cmp qword ptr [rsp+96],32
    jb .Lprepare_text_invalid
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rsp+400],rax
    jne .Lprepare_text_invalid
    cmp qword ptr [rsp+408],1
    jne .Lprepare_text_invalid
    cmp qword ptr [rsp+424],0
    jne .Lprepare_text_invalid
    mov rdi,[rsp+416]
    cmp rdi,8
    jbe .Lprepare_text_invalid
    lea rsi,[rsp+112]
    call runtime_controller_release_map_text
    test eax,eax
    jnz .Lprepare_text_invalid
.Lprepare_text_invoke:
    mov rdi,[rsp+16]
    mov rsi,[rsp+24]
    lea rdx,[rsp+400]
    mov rcx,[rsp+96]
    mov r8,[rsp+128]
    mov r9,[rsp+136]
    mov rax,[rsp]
    call qword ptr [rax]
    mov [rsp+80],rax
    mov edx,0xfffffff0
    cmp rax,rdx
    jne .Lprepare_text_done
    mov r12,[rsp+128]
    mov r13,[rsp+136]
    cmp r13,352
    jb .Lprepare_text_loop_invalid
    lea r14,[r12+256]
    mov [rsp+131656],r14
    mov rax,0x31303058504e4a50 /* PJNPX001 */
    cmp [r14],rax
    jne .Lprepare_text_loop_invalid
    mov rax,[rsp+88]
    add rax,1                 /* original uint64 continuation arithmetic */
    cmp [r14+8],rax
    jne .Lprepare_text_loop_invalid
    mov rax,[r14+56]
    or rax,[r14+64]
    or rax,[r14+72]
    or rax,[r14+80]
    or rax,[r14+88]
    jnz .Lprepare_text_loop_invalid
    mov rax,[r14+24]
    cmp rax,r13
    ja .Lprepare_text_loop_invalid
    mov rcx,r13
    sub rcx,rax
    cmp [r14+32],rcx
    ja .Lprepare_text_loop_invalid
    add rax,r12
    mov [rsp+131664],rax
    mov rax,[r14+40]
    cmp rax,r13
    ja .Lprepare_text_loop_invalid
    mov rcx,r13
    sub rcx,rax
    cmp [r14+48],rcx
    ja .Lprepare_text_loop_invalid
    add rax,r12
    mov [rsp+131672],rax
    lea rdi,[rsp+131472]
    xor eax,eax
    mov ecx,22                /* scratch128,view32,effects8,used8 */
    cld
    rep stosq
    mov rax,[r14+16]
    mov [rsp+131648],rax
    cmp rax,1
    je .Lprepare_text_admission
    cmp rax,3
    je .Lprepare_text_wire
    cmp rax,2
    jne .Lprepare_text_loop_invalid
    cmp qword ptr [r14+32],88
    jne .Lprepare_text_loop_invalid
    mov rbx,[rsp+131664]
    mov rax,0x31303051434e4a50 /* PJNCQ001 */
    cmp [rbx],rax
    jne .Lprepare_text_loop_invalid
    mov rdi,[rsp]
    add rdi,24
    mov rsi,[rsp+8]
    mov rdx,[rbx+8]
    mov rcx,[rbx+16]
    lea r8,[rbx+24]
    mov r9,[rsp+131672]
    mov rax,[r14+48]
    lea r10,[rsp+131600]
    lea r11,[rsp+131632]
    sub rsp,48
    mov [rsp],rax
    mov [rsp+8],r10
    mov qword ptr [rsp+16],0
    mov qword ptr [rsp+24],0
    mov [rsp+32],r11
    call runtime_controller_release_text
    add rsp,48
    mov eax,eax               /* release public API returns uint32_t */
    mov [rsp+131640],rax
    cmp qword ptr [rsp+131600],0
    je .Lprepare_text_ack
    mov rax,[rsp+131624]
    cmp rax,8
    jae .Lprepare_text_loop_invalid
    shl rax,5
    lea rdi,[rsp+rax+144]
    lea rsi,[rsp+131600]
    mov ecx,4
    cld
    rep movsq
    jmp .Lprepare_text_ack
.Lprepare_text_admission:
    mov rax,[rsp]
    mov r11,[rax+8]
    jmp .Lprepare_text_pure_child
.Lprepare_text_wire:
    mov rax,[rsp]
    mov r11,[rax+16]
.Lprepare_text_pure_child:
    mov rdi,[rsp+131664]
    mov rsi,[r14+32]
    mov rdx,[rsp+131672]
    mov rcx,[r14+48]
    lea r8,[rsp+131472]
    mov r9d,128
    call r11
    mov [rsp+131640],rax
.Lprepare_text_ack:
    mov r14,[rsp+131656]
    mov rax,[rsp+131640]
    mov [r14+64],rax
    xor edx,edx
    cmp rax,[r14+48]
    cmovbe rdx,rax
    mov [r14+72],rdx
    mov rax,[rsp+131608]
    mov [r14+80],rax
    mov rax,[rsp+131616]
    mov [r14+88],rax
    mov rax,0x31303041504e4a50 /* PJNPA001 */
    mov [r14],rax
    mov rdi,[rsp+56]
    test rdi,rdi
    jz .Lprepare_text_step
    mov rax,[rsp+88]
    cmp rax,[rsp+64]
    jae .Lprepare_text_step
    shl rax,5
    add rdi,rax
    mov rax,[r14+8]
    mov [rdi],rax
    mov rax,[rsp+131648]
    mov [rdi+8],rax
    mov rax,[rsp+131640]
    mov [rdi+16],rax
    mov rax,[rsp+131632]
    mov [rdi+24],rax
.Lprepare_text_step:
    inc qword ptr [rsp+88]
    jmp .Lprepare_text_invoke
.Lprepare_text_loop_invalid:
    mov eax,0xffffffff
    mov [rsp+80],rax
.Lprepare_text_done:
    mov rdi,[rsp+72]
    mov rax,[rsp+88]
    mov [rdi],rax
    mov rax,[rsp+80]
    cmp rax,[rsp+96]
    ja .Lprepare_text_unmap
    cmp rax,64
    jb .Lprepare_text_result_invalid
    mov rdx,0x31303052504e4a50 /* PJNPR001 */
    cmp [rsp+400],rdx
    jne .Lprepare_text_result_invalid
    cmp qword ptr [rsp+408],1
    ja .Lprepare_text_result_invalid
    je .Lprepare_text_result_copy
    mov rax,[rsp+456]
    cmp rax,8
    jae .Lprepare_text_result_invalid
    shl rax,5
    lea rsi,[rsp+rax+144]
    cmp qword ptr [rsi],0
    je .Lprepare_text_result_invalid
    mov rax,[rsi+8]
    cmp [rsp+440],rax
    jne .Lprepare_text_result_invalid
    mov rax,[rsi+16]
    cmp [rsp+448],rax
    jne .Lprepare_text_result_invalid
    mov rdi,[rsp+48]
    mov ecx,4
    cld
    rep movsq
.Lprepare_text_result_copy:
    mov rdi,[rsp+32]
    lea rsi,[rsp+400]
    mov rcx,[rsp+80]
    cld
    rep movsb
    jmp .Lprepare_text_unmap
.Lprepare_text_result_invalid:
    mov eax,0xffffffff
    mov [rsp+80],rax
.Lprepare_text_unmap:
    mov rdi,[rsp+112]
    mov rsi,[rsp+120]
    mov eax,11
    syscall
    jmp .Lprepare_text_return
.Lprepare_text_invalid:
    mov eax,0xffffffff
    mov [rsp+80],rax
.Lprepare_text_return:
    mov eax,dword ptr [rsp+80]
    add rsp,131688
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.size runtime_observation_prepare_text,.-runtime_observation_prepare_text
.section .note.GNU-stack,"",@progbits
