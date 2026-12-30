# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# R10 is zero only when no byte expands to six and scalar was never used.
    test r10,r10
    {disp32} jne .Llong
    vmovdqu8 zmm7,[rip+.Lshortmap]
    mov eax,92
    vpbroadcastw zmm4,eax
.Lunit:
    cmp rsi,64
    {disp32} jb .Lunitlast
    vmovdqu8 zmm0,[rdi]
    add rdi,64
    sub rsi,64
    vpcmpub k1,zmm0,zmm1,1
    vpcmpeqb k2,zmm0,zmm2
    vpcmpeqb k3,zmm0,zmm3
    korq k2,k2,k3
    kortestq k1,k2
    {disp32} jnz .Lunitmix
    vmovdqu8 [rdx],zmm0
    add rdx,64
    {disp32} jmp .Lunit
.Lunitlast:
    test esi,esi
    {disp32} jz .Lend
    mov r11,-1
    bzhi r11,r11,rsi
    kmovq k7,r11
    vmovdqu8 zmm0{k7}{z},[rdi]
    xor esi,esi
    vpcmpub k1{k7},zmm0,zmm1,1
    vpcmpeqb k2,zmm0,zmm2
    vpcmpeqb k3,zmm0,zmm3
    korq k2,k2,k3
.Lunitmix:
    vpshufb zmm0{k1},zmm7,zmm0
    korq k2,k1,k2
    kshiftrq k3,k2,32
    vextracti64x4 ymm8,zmm0,1
    vpmovzxbw zmm5,ymm0
    vpmovzxbw zmm8,ymm8
    vpsllw zmm6,zmm5,8
    vpsllw zmm9,zmm8,8
    vporq zmm6,zmm6,zmm4
    vporq zmm9,zmm9,zmm4
    vmovdqu16 zmm5{k2},zmm6
    vmovdqu16 zmm8{k3},zmm9
    vptestmb k5,zmm5,zmm5
    vptestmb k6,zmm8,zmm8
    kmovq rax,k5
    kmovq rcx,k6
    popcnt rax,rax
    popcnt rcx,rcx
    vpcompressb [rdx]{k5},zmm5
    vpcompressb [rdx+rax]{k6},zmm8
    add rax,rcx
    add rdx,rax
    {disp32} jmp .Lunit
.Llong:
