/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Borrow the original installed pair from the configuration registry.
 * HIA supplies nonzero opaque tokens. Only the original private host list
 * contains raw Linux descriptors. No open, dup, close or flock occurs here.
 *
 * rdi = original configuration control (engine+24)
 * rsi = canonical owner token, rdx = canonical legacy token
 * rax = 0 and rdx/rcx = corresponding raw descriptors, or rax = -22.
 * All returned descriptors remain borrowed until original owner teardown.
 */
.intel_syntax noprefix
.section .text
.global runtime_configuration_borrow_pair
runtime_configuration_borrow_pair:
    test rdi,rdi
    jz rcb_invalid
    test rsi,rsi
    jz rcb_invalid
    test rdx,rdx
    jz rcb_invalid
    cmp rsi,rdx
    je rcb_invalid
    mov rax,[rdi+1024]
    test rax,rax
    jz rcb_invalid
    cmp qword ptr [rdi+1032],64
    jb rcb_invalid
    mov rcx,0x31304f4746435248 /* HRCFGO01 */
    cmp [rax],rcx
    jne rcb_invalid
    cmp qword ptr [rax+24],1
    jne rcb_invalid
    cmp [rax+48],rsi
    jne rcb_invalid
    cmp [rax+56],rdx
    jne rcb_invalid
    mov r10,rdx
    mov r11,[rdi+8]
    cmp rsi,r11
    ja rcb_invalid
    cmp r10,r11
    ja rcb_invalid
    mov rax,[rdi]
    mov r8,-1
    mov r9,-1
rcb_next:
    test rax,rax
    jz rcb_complete
    mov rcx,[rax+8]
    test rcx,rcx
    jz rcb_invalid
    cmp rcx,r11
    ja rcb_invalid
    lea r11,[rcx-1]
    cmp rcx,rsi
    jne rcb_legacy
    mov r8,[rax+16]
rcb_legacy:
    cmp rcx,r10
    jne rcb_advance
    mov r9,[rax+16]
rcb_advance:
    mov rax,[rax]
    jmp rcb_next
rcb_complete:
    mov eax,2147483647
    cmp r8,rax
    ja rcb_invalid
    cmp r9,rax
    ja rcb_invalid
    cmp r8,r9
    je rcb_invalid
    mov rdx,r8
    mov rcx,r9
    xor eax,eax
    ret
rcb_invalid:
    mov rax,-22
    ret
