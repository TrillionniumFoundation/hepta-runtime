# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Two independent masked gathers. Only the final store addresses are serial.
.Lpair:
    cmp rsi,16
    {disp32} jb .Lgroup
    vpmovzxbq zmm4,QWORD PTR [rdi]
    vpmovzxbq zmm6,QWORD PTR [rdi+8]
    kxnorw k1,k1,k1
    kxnorw k3,k3,k3
    add rdi,16
    sub rsi,16
    vpxord zmm5,zmm5,zmm5
    vpxord zmm7,zmm7,zmm7
    vpgatherqq zmm5{k1},[r9+zmm4*8]
    vpgatherqq zmm7{k3},[r9+zmm6*8]
    vptestmb k2,zmm5,zmm5
    vptestmb k4,zmm7,zmm7
    kmovq rax,k2
    kmovq rcx,k4
    popcnt rax,rax
    popcnt rcx,rcx
    vpcompressb [rdx]{k2},zmm5
    vpcompressb [rdx+rax]{k4},zmm7
    add rax,rcx
    add rdx,rax
    {disp32} jmp .Lpair
