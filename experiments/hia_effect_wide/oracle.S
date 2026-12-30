# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Independent instruction-level oracle. Never linked into the benchmark.
.intel_syntax noprefix
.text
.global f0
f0:
    cmp rsi,65536
    {disp32} ja .Llimit
    mov r8d,79
    xor r9d,r9d
    mov eax,32
    vpbroadcastb zmm1,eax
    mov eax,34
    vpbroadcastb zmm2,eax
    mov eax,92
    vpbroadcastb zmm3,eax
.Lnext:
    mov r11,rsi
    sub r11,r9
    {disp32} jz .Lready
    cmp r8d,65152
    {disp32} ja .Lscalar
    cmp r11d,64
    {disp32} jb .Ltail
    mov r11d,64
    vmovdqu8 zmm0,[rdi+r9]
.Ltest:
    vpcmpub k1,zmm0,zmm1,1
    vpcmpeqb k2,zmm0,zmm2
    vpcmpeqb k3,zmm0,zmm3
    korq k2,k2,k3
    add r8d,r11d
    add r9d,r11d
    kortestq k1,k2
    {disp32} jz .Lnext
    korq k2,k1,k2
    kmovq rax,k2
    popcnt rax,rax
    add r8d,eax
    mov eax,250
    vpbroadcastb zmm4,eax
    vpandd zmm4,zmm4,zmm0
    mov eax,8
    vpbroadcastb zmm5,eax
    vpcmpeqb k3,zmm4,zmm5
    mov eax,10
    vpbroadcastb zmm5,eax
    vpcmpeqb k4,zmm0,zmm5
    korq k3,k3,k4
    kandnq k3,k3,k1
    kmovq rax,k3
    popcnt rax,rax
    lea r8d,[r8+rax*4]
    {disp32} jmp .Lnext
.Ltail:
    mov rax,-1
    bzhi rax,rax,r11
    kmovq k7,rax
    vmovdqa64 zmm0,zmm1
    vmovdqu8 zmm0{k7},[rdi+r9]
    {disp32} jmp .Ltest
.Lscalar:
    lea r10,[rip+.Lcodes]
.Lbyte:
    movzx eax,BYTE PTR [rdi+r9]
    inc r9d
    inc r8d
    cmp eax,32
    {disp32} jb .Lcontrol
    cmp eax,34
    {disp32} je .Lshort
    cmp eax,92
    {disp32} jne .Lcheck
.Lshort:
    inc r8d
    {disp32} jmp .Lcheck
.Lcontrol:
    cmp BYTE PTR [r10+rax],0
    {disp32} jne .Lshort
    add r8d,5
.Lcheck:
    cmp r8d,65536
    {disp32} ja .Llimit
    cmp r9d,esi
    {disp32} jb .Lbyte
.Lready:
    cmp rcx,r8
    {disp32} jb .Lsmall
    vmovdqu8 zmm4,[rip+.Lprefix]
    kmovq k5,[rip+.Lmask]
    vmovdqu8 [rdx]{k5},zmm4
    add rdx,59
    lea eax,[rsi+79]
    cmp r8d,eax
    {disp32} jne .Lwrite
#ifdef VECTOR
    xor eax,eax
    mov r11d,esi
    cmp r11d,64
    {disp32} jb .Lrest
.Lcopy:
    vmovdqu64 zmm0,[rdi+rax]
    vmovdqu64 [rdx+rax],zmm0
    add eax,64
    sub r11d,64
    cmp r11d,64
    {disp32} jae .Lcopy
.Lrest:
    add rdx,rax
    test r11d,r11d
    {disp32} jz .Lend
    mov r10,-1
    bzhi r10,r10,r11
    kmovq k6,r10
    vmovdqu8 zmm0{k6}{z},[rdi+rax]
    vmovdqu8 [rdx]{k6},zmm0
    add rdx,r11
#else
    mov rcx,rsi
    mov rsi,rdi
    mov rdi,rdx
    cld
    rep movsb
    mov rdx,rdi
#endif
.Lend:
    vmovdqu xmm0,[rip+.Lsuffix]
    vmovdqu [rdx],xmm0
    mov eax,DWORD PTR [rip+.Llast]
    mov DWORD PTR [rdx+16],eax
    mov eax,r8d
    vzeroupper
    ret
.Lwrite:
    lea r10,[rip+.Lcodes]
    xor r9d,r9d
.Lagain:
    movzx eax,BYTE PTR [rdi+r9]
    cmp eax,32
    {disp32} jb .Llow
    cmp eax,34
    {disp32} je .Ltwo
    cmp eax,92
    {disp32} je .Ltwo
    mov BYTE PTR [rdx],al
    inc rdx
.Ladvance:
    inc r9d
    cmp r9d,esi
    {disp32} jb .Lagain
    {disp32} jmp .Lend
.Llow:
    movzx ecx,BYTE PTR [r10+rax]
    test ecx,ecx
    {disp32} jz .Lsix
    mov eax,ecx
.Ltwo:
    mov BYTE PTR [rdx],92
    mov BYTE PTR [rdx+1],al
    add rdx,2
    {disp32} jmp .Ladvance
.Lsix:
    mov DWORD PTR [rdx],0x3030755c
    mov ecx,eax
    shr ecx,4
    add ecx,48
    mov BYTE PTR [rdx+4],cl
    and eax,15
    movzx eax,BYTE PTR [r10+rax+32]
    mov BYTE PTR [rdx+5],al
    add rdx,6
    {disp32} jmp .Ladvance
.Lsmall:
    mov eax,-2
    vzeroupper
    ret
.Llimit:
    mov eax,-3
    vzeroupper
    ret
.Lcodes:
    .quad 0
    .byte 98,116,110,0,102,114,0,0
    .quad 0,0
    .ascii "0123456789abcdef"
.Lmask:
    .quad 0x07ffffffffffffff
.Lprefix:
    .ascii "{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\""
.Lsuffix:
    .ascii "\"}],\"isError\":fa"
.Llast:
    .ascii "lse}"
.section .note.GNU-stack,"",@progbits
