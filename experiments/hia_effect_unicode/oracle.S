# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Independent GNU instruction oracle. Never linked into an executable.
.intel_syntax noprefix
.text
.global f0
f0:
    vmovq xmm15,r9
    cmp rsi,64
    {disp32} jb .Lfallback
    cmp rsi,134217728
    {disp32} ja .Lfallback
    movabs rax,3544422320499348040
    cmp [rdi],rax
    {disp32} jne .Lfallback
    cmp QWORD PTR [rdi+8],1
    {disp32} jne .Lfallback
    cmp QWORD PTR [rdi+16],1
    {disp32} ja .Lfallback
    cmp QWORD PTR [rdi+24],2
    {disp32} ja .Lfallback
    lea r11,[rsi-64]
    cmp [rdi+32],r11
    {disp32} jne .Lfallback
    mov rax,[rdi+40]
    or rax,[rdi+48]
    or rax,[rdi+56]
    {disp32} jne .Lfallback
    lea rax,[r11+16384]
    cmp r9,rax
    {disp32} jb .Lfallback
    cmp rcx,32
    {disp32} jb .Lfallback
    mov r10d,64
    mov eax,32
    vpbroadcastb zmm1,eax
    mov eax,34
    vpbroadcastb zmm2,eax
    mov eax,92
    vpbroadcastb zmm3,eax
    mov eax,250
    vpbroadcastb zmm10,eax
    mov eax,8
    vpbroadcastb zmm11,eax
    mov eax,10
    vpbroadcastb zmm12,eax
    kxorq k6,k6,k6
.Lcount:
    mov rax,rsi
    sub rax,r10
    {disp32} je .Lsize
    cmp rax,64
    {disp32} jb .Ltail
    vmovdqu8 zmm0,[rdi+r10]
    add r10,64
    {disp32} jmp .Ltest
.Ltail:
    mov r9,-1
    bzhi r9,r9,rax
    kmovq k7,r9
    vmovdqa64 zmm0,zmm1
    vmovdqu8 zmm0{k7},[rdi+r10]
    mov r10,rsi
.Ltest:
    vpmovb2m k4,zmm0
    korq k6,k6,k4
    vpcmpub k1,zmm0,zmm1,1
    vpcmpeqb k2,zmm0,zmm2
    vpcmpeqb k3,zmm0,zmm3
    korq k2,k2,k3
    kortestq k1,k2
    {disp32} jz .Lcount
    korq k2,k1,k2
    kmovq rax,k2
    popcnt rax,rax
    add r11,rax
    vpandd zmm9,zmm10,zmm0
    vpcmpeqb k3,zmm9,zmm11
    vpcmpeqb k4,zmm0,zmm12
    korq k3,k3,k4
    kandnq k3,k3,k1
    kmovq rax,k3
    popcnt rax,rax
    lea r11,[r11+rax*4]
    {disp32} jmp .Lcount
.Lsize:
    kortestq k6,k6
    {disp32} jz .LutfDone
    # Three available header padding bytes precede very short inputs.
    cmp BYTE PTR [rdi+rsi-1],192
    {disp32} jae .Lfallback
    cmp BYTE PTR [rdi+rsi-2],224
    {disp32} jae .Lfallback
    cmp BYTE PTR [rdi+rsi-3],240
    {disp32} jae .Lfallback
    mov eax,192
    vpbroadcastb zmm16,eax
    mov eax,194
    vpbroadcastb zmm17,eax
    mov eax,224
    vpbroadcastb zmm18,eax
    mov eax,237
    vpbroadcastb zmm19,eax
    mov eax,240
    vpbroadcastb zmm20,eax
    mov eax,244
    vpbroadcastb zmm21,eax
    mov eax,50
    vpbroadcastb zmm22,eax
    mov eax,160
    vpbroadcastb zmm23,eax
    mov eax,144
    vpbroadcastb zmm24,eax
    mov eax,64
.Lutf:
    mov r10,rsi
    sub r10,rax
    kxnorq k7,k7,k7
    cmp r10,64
    {disp32} jae .LutfRead
    mov r9,-1
    bzhi r9,r9,r10
    kmovq k7,r9
.LutfRead:
    vmovdqu8 zmm0{k7}{z},[rdi+rax]
    vmovdqu8 zmm5{k7}{z},[rdi+rax-1]
    vmovdqu8 zmm6{k7}{z},[rdi+rax-2]
    vmovdqu8 zmm7{k7}{z},[rdi+rax-3]
    vpcmpub k1,zmm5,zmm16,5
    vpcmpub k2,zmm6,zmm18,5
    vpcmpub k3,zmm7,zmm20,5
    korq k1,k1,k2
    korq k1,k1,k3
    vpmovb2m k4,zmm0
    vpcmpub k2,zmm0,zmm16,5
    kxorq k4,k4,k2
    kxorq k1,k1,k4
    vpsubb zmm8,zmm0,zmm17
    vpcmpub k3{k2},zmm8,zmm22,6
    korq k1,k1,k3
    vpcmpeqb k2,zmm5,zmm18
    vpcmpub k3{k2},zmm0,zmm23,1
    korq k1,k1,k3
    vpcmpeqb k2,zmm5,zmm19
    vpcmpub k3{k2},zmm0,zmm23,5
    korq k1,k1,k3
    vpcmpeqb k2,zmm5,zmm20
    vpcmpub k3{k2},zmm0,zmm24,1
    korq k1,k1,k3
    vpcmpeqb k2,zmm5,zmm21
    vpcmpub k3{k2},zmm0,zmm24,5
    kortestq k1,k3
    {disp32} jnz .Lfallback
    add rax,64
    cmp rax,rsi
    {disp32} jb .Lutf
.LutfDone:
    vmovq xmm13,r11
    mov r10d,59
    lea r9,[rip+.Lprefix]
    cmp QWORD PTR [rdi+24],1
    {disp32} jne .Lhave
    mov r10d,35
    lea r9,[rip+.Llegacy]
.Lhave:
    lea r11,[r11+r10+65]
    lea rax,[r11+19]
    sub rax,[rdi+16]
    cmp rcx,rax
    {disp32} jb .Lfallback
    sub rax,64
    mov QWORD PTR [r8+8232],1
    mov [r8+8248],r11
    mov QWORD PTR [rdx+8],0
    vpxord xmm0,xmm0,xmm0
    vmovdqu [rdx+48],xmm0
    mov [rdx+40],rax
    mov QWORD PTR [rdx+32],64
    movabs rax,3544424519522603592
    mov [rdx],rax
    vmovdqu xmm0,[rdi+16]
    vmovdqu [rdx+16],xmm0
    add rdx,64
    mov rax,-1
    bzhi rax,rax,r10
    kmovq k5,rax
    vmovdqu8 zmm0,[r9]
    vmovdqu8 [rdx]{k5},zmm0
    add rdx,r10
    mov r11,[rdi+32]
    mov r10,[rdi+16]
    cmp r11,64
    {disp32} ja .Lmore
    mov rax,-1
    bzhi rax,rax,r11
    kmovq k7,rax
    vmovdqu8 zmm0{k7}{z},[rdi+64]
    vmovdqu8 [r8+16384]{k7},zmm0
    add rdi,64
    mov rsi,r11
    mov r8,r10
    vmovq rax,xmm13
    cmp rax,rsi
    {disp32} jne .Lagain
    vmovdqu8 [rdx]{k7},zmm0
    add rdx,rsi
    {disp32} jmp .Lend
.Lmore:
#ifdef TWIN
    vmovq rax,xmm13
    cmp rax,r11
    {disp32} jne .LcopyMixed
    xor r9d,r9d
.Ltwin:
    vmovdqu8 zmm0,[rdi+r9+64]
    vmovdqu8 [r8+r9+16384],zmm0
    vmovdqu8 [rdx+r9],zmm0
    add r9,64
    sub r11,64
    cmp r11,64
    {disp32} jae .Ltwin
    mov rax,-1
    bzhi rax,rax,r11
    kmovq k7,rax
    vmovdqu8 zmm0{k7}{z},[rdi+r9+64]
    vmovdqu8 [r8+r9+16384]{k7},zmm0
    vmovdqu8 [rdx+r9]{k7},zmm0
    lea rdx,[rdx+rsi-64]
    mov r8,r10
    {disp32} jmp .Lend
.LcopyMixed:
#endif
    lea rax,[rdi+64]
    lea rdi,[r8+16384]
    mov rsi,rax
    mov rcx,r11
    cld
    rep movsb
    lea rdi,[r8+16384]
    mov rsi,r11
    mov r8,r10
.Lagain:
    lea r9,[rip+.Ltokens]
#if MODE != 0
    vmovdqu8 zmm7,[rip+.Lmap]
    mov eax,92
    vpbroadcastw zmm4,eax
.Lblock:
    cmp rsi,64
    {disp32} jb .Lpartial
    mov r10d,64
    vmovdqu8 zmm0,[rdi]
    vpcmpub k1,zmm0,zmm1,1
    vpcmpeqb k2,zmm0,zmm2
    vpcmpeqb k3,zmm0,zmm3
    korq k2,k2,k3
    kortestq k1,k2
    {disp32} jnz .Lmixed
    vmovdqu8 [rdx],zmm0
    add rdi,64
    sub rsi,64
    add rdx,64
    {disp32} jmp .Lblock
.Lpartial:
    test rsi,rsi
    {disp32} jz .Lend
    mov r10,rsi
    mov r11,-1
    bzhi r11,r11,rsi
    kmovq k7,r11
    vmovdqu8 zmm0{k7}{z},[rdi]
    vpcmpub k1{k7},zmm0,zmm1,1
    vpcmpeqb k2,zmm0,zmm2
    vpcmpeqb k3,zmm0,zmm3
    korq k2,k2,k3
.Lmixed:
    vpandd zmm9,zmm10,zmm0
    vpcmpeqb k3,zmm9,zmm11
    vpcmpeqb k4,zmm0,zmm12
    korq k3,k3,k4
    kandnq k3,k3,k1
    kortestq k3,k3
    {disp32} jnz .Llong
    add rdi,r10
    sub rsi,r10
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
    {disp32} jmp .Lblock
.Llong:
#if MODE == 2
    add rdi,r10
    sub rsi,r10
    mov r11,-1
    bzhi r11,r11,r10
    korq k2,k1,k2
    kmovq r10,k2
.Llane:
    blsi rax,r10
    kmovq k5,rax
    vpcompressb zmm4{k5}{z},zmm0
    lea rcx,[rax-1]
    and rcx,r11
    or rax,rcx
    xor r11,rax
    kmovq k4,rcx
    vpcompressb [rdx]{k4},zmm0
    popcnt rcx,rcx
    vmovd eax,xmm4
    mov rax,[r9+rax*8]
    add rdx,rcx
    mov rcx,rax
    vpbroadcastq zmm4,rax
    shr rcx,48
    shr rax,56
    kmovb k6,ecx
    vmovdqu8 [rdx]{k6},zmm4
    add rdx,rax
    blsr r10,r10
    {disp32} jnz .Llane
    kmovq k4,r11
    vpcompressb [rdx]{k4},zmm0
    popcnt r11,r11
    add rdx,r11
    mov eax,92
    vpbroadcastw zmm4,eax
    {disp32} jmp .Lblock

#else
    mov r11,rsi
    sub r11,r10
    mov rsi,r10
#endif
#endif
#if MODE != 2
.Lgroup:
    cmp rsi,8
    {disp32} jb .Llastgroup
    vpmovzxbq zmm4,QWORD PTR [rdi]
    kxnorw k1,k1,k1
    add rdi,8
    sub rsi,8
.Lgather:
    vpxord zmm5,zmm5,zmm5
    vpgatherqq zmm5{k1},[r9+zmm4*8]
    vptestmb k2,zmm5,zmm5
    kmovq rax,k2
    popcnt rax,rax
    vpcompressb [rdx]{k2},zmm5
    add rdx,rax
    {disp32} jmp .Lgroup
.Llastgroup:
    test rsi,rsi
    {disp32} jz .Lfinish
    mov eax,255
    bzhi eax,eax,esi
    kmovw k1,eax
    vpmovzxbq zmm4{k1}{z},QWORD PTR [rdi]
    xor esi,esi
    {disp32} jmp .Lgather
.Lfinish:

#if MODE == 1
    mov rsi,r11
    mov eax,92
    vpbroadcastw zmm4,eax
    {disp32} jmp .Lblock
#endif
#endif
.Lend:
    mov eax,0xfffff
    lea r9,[rip+.Lsuccess]
    test r8,r8
    {disp32} jz .Lsuffix
    mov eax,0x7ffff
    lea r9,[rip+.Lerror]
.Lsuffix:
    kmovq k3,rax
    vmovdqu8 zmm0{k3}{z},[r9]
    vmovdqu8 [rdx]{k3},zmm0
    mov eax,64
    vzeroupper
    ret
.Lfallback:
    vmovq r9,xmm15
    vzeroupper
    {disp32} jmp .Loriginal
.Ltokens:
#if MODE == 2
    .incbin "tokens.bin"
#else
    .incbin "bytes.bin"
#endif
.Lmap:
    .rept 4
    .byte 0,0,0,0,0,0,0,0,98,116,110,0,102,114,0,0
    .endr
.Lprefix:
    .ascii "{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\""
.Llegacy:
    .ascii "{\"content\":[{\"type\":\"text\",\"text\":\""
.Lsuccess:
    .ascii "\"}],\"isError\":false}"
.Lerror:
    .ascii "\"}],\"isError\":true}"
.Loriginal:
    .incbin "ordinary.flat"
.section .note.GNU-stack,"",@progbits
