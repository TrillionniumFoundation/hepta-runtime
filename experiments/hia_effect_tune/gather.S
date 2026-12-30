    lea r9,[rip+.Ltokens]
#ifdef PAIR
#include "duet.S"
#endif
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
#ifdef PRIVATE
    test rcx,rcx
    {disp32} jz .Lmeasure
    vpcompressb [rdx+r8]{k2},zmm5
.Lmeasure:
    add r8,rax
#else
    vpcompressb [rdx]{k2},zmm5
    add rdx,rax
#endif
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
