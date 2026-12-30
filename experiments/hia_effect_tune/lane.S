.Llane_begin:
    cmp rsi,64
    {disp32} jb .Ltailout
    vmovdqu8 zmm0,[rdi]
    add rdi,64
    sub rsi,64
    vpcmpub k1,zmm0,zmm1,1
    vpcmpeqb k2,zmm0,zmm2
    vpcmpeqb k3,zmm0,zmm3
    korq k2,k2,k3
    kortestq k1,k2
    {disp32} jnz .Lfullmix
    vmovdqu8 [rdx],zmm0
    add rdx,64
    {disp32} jmp .Llane_begin
.Ltailout:
    test esi,esi
    {disp32} jz .Lend
    mov r11,-1
    bzhi r11,r11,rsi
    kmovq k7,r11
    vmovdqa64 zmm0,zmm1
    vmovdqu8 zmm0{k7},[rdi]
    xor esi,esi
    vpcmpub k1,zmm0,zmm1,1
    vpcmpeqb k2,zmm0,zmm2
    vpcmpeqb k3,zmm0,zmm3
    korq k2,k2,k3
    kortestq k1,k2
    {disp32} jnz .Lmixed
    vmovdqu8 [rdx]{k7},zmm0
    popcnt r11,r11
    add rdx,r11
    {disp32} jmp .Lend
.Lfullmix:
    mov r11,-1
.Lmixed:
    korq k2,k1,k2
    kmovq r10,k2
    lea r9,[rip+.Ltokens]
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
    {disp32} jmp .Llane_begin
