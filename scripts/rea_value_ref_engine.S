/* Copyright 2026 TrillionniumFoundation. SPDX-License-Identifier: Apache-2.0
 * Retained immutable actual Value references. No JSON policy is implemented.
 * Every caller owns a real count. All image entries outlive all references.
 * The same one count may not be used concurrently for retain and release.
 */
.intel_syntax noprefix
.section .text
.equ REF_MAGIC,0x3130465256415248
.equ VALUE_MAGIC,0x3130485641455248
.equ BORROW_MAGIC,0x3130524256455248
.equ STATE_MAGIC,0x3130535256415248
.equ REF_SIZE,4096
.equ R_VALUE,32
.equ R_DESTROY,40
.equ R_COUNT,48
.equ R_STATE,56
.equ R_ERROR,64
.equ R_VIEW,128
.macro REF_SAVE
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 sub rsp,24
.endm
.macro REF_EXIT
 add rsp,24
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
 ret
.endm
.global rea_value_ref_create
.global rea_value_ref_retain
.global rea_value_ref_borrow
.global rea_value_ref_release
.global rea_value_ref_state

/* create(actual ready Value, actual immutable destroy entry). */
rea_value_ref_create:
 REF_SAVE
 mov r12,rdi
 mov r13,rsi
 test r13,r13
 jz .Linvalid
 call .Lvalue_check
 test rax,rax
 jnz .Lreturn
 xor edi,edi
 mov esi,REF_SIZE
 mov edx,3
 mov r10d,0x22
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 cmp rax,-4095
 jae .Lreturn
 mov rbx,rax
 mov rdx,REF_MAGIC
 mov [rbx],rdx
 mov [rbx+16],rbx
 mov qword ptr [rbx+24],REF_SIZE
 mov [rbx+R_VALUE],r12
 mov [rbx+R_DESTROY],r13
 mov qword ptr [rbx+R_COUNT],1
 mov eax,39
 syscall
 mov [rbx+8],rax
 mov rax,BORROW_MAGIC
 mov [rbx+R_VIEW],rax
 mov qword ptr [rbx+R_VIEW+8],1
 mov rax,[r12+40]
 mov [rbx+R_VIEW+16],rax
 mov rax,[r12+48]
 mov [rbx+R_VIEW+24],rax
 mov rax,[r12+80]
 mov [rbx+R_VIEW+32],rax
 mov rax,[r12+88]
 mov [rbx+R_VIEW+40],rax
 mov rax,[r12+56]
 mov [rbx+R_VIEW+48],rax
 mov rax,[r12+32]
 mov [rbx+R_VIEW+56],rax
 mov rax,rbx
 jmp .Lreturn

rea_value_ref_retain:
 REF_SAVE
 mov rbx,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+R_STATE],0
 jne .Lbusy
.Lretain_again:
 mov rax,[rbx+R_COUNT]
 test rax,rax
 jz .Lbusy
 cmp rax,-1
 je .Loverflow
 lea rdx,[rax+1]
 lock cmpxchg [rbx+R_COUNT],rdx
 jne .Lretain_again
 xor eax,eax
 jmp .Lreturn

/* Borrow is readonly. The caller retains its count for the entire use. */
rea_value_ref_borrow:
 REF_SAVE
 mov rbx,rdi
 mov r13,rsi
 mov r14,rdx
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+R_STATE],0
 jne .Lbusy
 cmp qword ptr [rbx+R_COUNT],0
 je .Lbusy
 mov r12,[rbx+R_VALUE]
 call .Lvalue_check
 test rax,rax
 jnz .Lreturn
 mov rax,[r12+40]
 cmp [rbx+R_VIEW+16],rax
 jne .Lprotocol
 mov rax,[r12+48]
 cmp [rbx+R_VIEW+24],rax
 jne .Lprotocol
 mov rax,[r12+80]
 cmp [rbx+R_VIEW+32],rax
 jne .Lprotocol
 mov rax,[r12+88]
 cmp [rbx+R_VIEW+40],rax
 jne .Lprotocol
 mov rax,[r12+56]
 cmp [rbx+R_VIEW+48],rax
 jne .Lprotocol
 mov rax,[r12+32]
 cmp [rbx+R_VIEW+56],rax
 jne .Lprotocol
 call .Loutput
 test rax,rax
 jnz .Lreturn
 mov rdi,r13
 lea rsi,[rbx+R_VIEW]
 mov ecx,8
 cld
 rep movsq
 mov eax,64
 jmp .Lreturn

/* Exactly the one-to-zero transition calls the real destroy function. */
rea_value_ref_release:
 REF_SAVE
 mov rbx,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+R_STATE],2
 je .Lstored_error
 cmp qword ptr [rbx+R_STATE],0
 jne .Lbusy
.Lrelease_again:
 mov rax,[rbx+R_COUNT]
 test rax,rax
 jz .Lbusy
 lea rdx,[rax-1]
 lock cmpxchg [rbx+R_COUNT],rdx
 jne .Lrelease_again
 cmp rax,1
 je .Llast_release
 xor eax,eax
 jmp .Lreturn
.Llast_release:
 mov qword ptr [rbx+R_STATE],1
 mov rdi,[rbx+R_VALUE]
 test rdi,rdi
 jz .Lcleanup_protocol
 call [rbx+R_DESTROY]
 test rax,rax
 jnz .Lcleanup_error
 mov qword ptr [rbx+R_VALUE],0
 mov qword ptr [rbx+R_VIEW+16],0
 mov qword ptr [rbx+R_VIEW+24],0
 mov rdi,rbx
 mov esi,REF_SIZE
 mov eax,11
 syscall
 test rax,rax
 js .Lcleanup_error
 xor eax,eax
 jmp .Lreturn
.Lcleanup_protocol:
 mov rax,-71
.Lcleanup_error:
 mov [rbx+R_ERROR],rax
 mov qword ptr [rbx+R_STATE],2
 jmp .Lreturn

rea_value_ref_state:
 REF_SAVE
 mov rbx,rdi
 mov r13,rsi
 mov r14,rdx
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 call .Loutput
 test rax,rax
 jnz .Lreturn
 mov rax,STATE_MAGIC
 mov [r13],rax
 mov qword ptr [r13+8],1
 mov rax,[rbx+R_COUNT]
 mov [r13+16],rax
 mov rax,[rbx+R_STATE]
 mov [r13+24],rax
 mov rax,[rbx+R_ERROR]
 mov [r13+32],rax
 xor eax,eax
 cmp qword ptr [rbx+R_VALUE],0
 setne al
 mov [r13+40],rax
 mov rax,[rbx+R_VIEW+32]
 mov [r13+48],rax
 mov rax,[rbx+R_VIEW+40]
 mov [r13+56],rax
 mov eax,64
 jmp .Lreturn

.Lidentity:
 test rbx,rbx
 jz .Lcheck_invalid
 mov rax,rbx
 add rax,REF_SIZE
 jc .Lcheck_invalid
 mov rax,REF_MAGIC
 cmp [rbx],rax
 jne .Lcheck_invalid
 cmp [rbx+16],rbx
 jne .Lcheck_invalid
 cmp qword ptr [rbx+24],REF_SIZE
 jne .Lcheck_invalid
 mov eax,39
 syscall
 cmp [rbx+8],rax
 jne .Lcheck_invalid
 xor eax,eax
 ret

/* Valid private handle memory is supplied by the actual owned capability. */
.Lvalue_check:
 test r12,r12
 jz .Lcheck_invalid
 mov rax,r12
 add rax,65536
 jc .Lcheck_invalid
 mov rax,VALUE_MAGIC
 cmp [r12],rax
 jne .Lcheck_invalid
 cmp [r12+16],r12
 jne .Lcheck_invalid
 cmp qword ptr [r12+24],65536
 jne .Lcheck_invalid
 cmp qword ptr [r12+32],0
 je .Lcheck_invalid
 cmp qword ptr [r12+56],0
 je .Lcheck_invalid
 cmp qword ptr [r12+64],0
 jne .Lcheck_busy
 cmp qword ptr [r12+72],1
 jne .Lcheck_busy
 cmp qword ptr [r12+96],0
 jne .Lcheck_busy
 mov rdx,[r12+40]
 test rdx,rdx
 jz .Lcheck_invalid
 mov rcx,[r12+48]
 cmp rcx,77920
 jb .Lcheck_invalid
 test rcx,rcx
 js .Lcheck_invalid
 add rdx,rcx
 jc .Lcheck_invalid
 mov rdx,[r12+88]
 cmp rdx,rcx
 ja .Lcheck_invalid
 cmp rdx,77920
 jb .Lcheck_invalid
 mov rcx,[r12+80]
 cmp rcx,77824
 jb .Lcheck_invalid
 test cl,7
 jnz .Lcheck_invalid
 cmp rcx,rdx
 ja .Lcheck_invalid
 sub rdx,rcx
 cmp rdx,96
 jb .Lcheck_invalid
 mov eax,39
 syscall
 cmp [r12+8],rax
 jne .Lcheck_invalid
 xor eax,eax
 ret

.Loutput:
 test r13,r13
 jz .Lcheck_invalid
 cmp r14,64
 jb .Lcheck_short
 mov rax,r13
 add rax,64
 jc .Lcheck_invalid
 lea rdx,[rbx+REF_SIZE]
 cmp r13,rdx
 jae .Lout_value
 cmp rax,rbx
 ja .Lcheck_invalid
.Lout_value:
 mov rcx,[rbx+R_VALUE]
 test rcx,rcx
 jz .Lout_ok
 lea rdx,[rcx+65536]
 cmp r13,rdx
 jae .Lout_arena
 cmp rax,rcx
 ja .Lcheck_invalid
.Lout_arena:
 mov rdx,[rcx+48]
 mov rcx,[rcx+40]
 add rdx,rcx
 jc .Lcheck_invalid
 cmp r13,rdx
 jae .Lout_ok
 cmp rax,rcx
 ja .Lcheck_invalid
.Lout_ok:
 xor eax,eax
 ret
.Lcheck_short:
 mov rax,-28
 ret
.Lcheck_invalid:
 mov rax,-22
 ret
.Lcheck_busy:
 mov rax,-16
 ret
.Linvalid:
 mov rax,-22
 jmp .Lreturn
.Lbusy:
 mov rax,-16
 jmp .Lreturn
.Loverflow:
 mov rax,-75
 jmp .Lreturn
.Lprotocol:
 mov rax,-71
 jmp .Lreturn
.Lstored_error:
 mov rax,[rbx+R_ERROR]
 test rax,rax
 jnz .Lreturn
 mov rax,-5
.Lreturn:
 REF_EXIT
.section .note.GNU-stack,"",@progbits
