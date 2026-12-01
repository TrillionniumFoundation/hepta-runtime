/* Copyright 2026 TrillionniumFoundation. SPDX-License-Identifier: Apache-2.0
 * Exclusive mechanical transport for the actual native HIA evidence owners.
 * The HIA file actor, UniqueJson, numeric parser, finalizer, verifier and flow
 * make every application decision. This image owns bytes, real descriptors,
 * mappings, a private Value and one joinable kernel thread only.
 * This assembly is an encoding reference. The product is emitted by HIA.
 */
.intel_syntax noprefix
.section .text
.equ VBC_MAGIC,0x3130304342565248
.equ VBT_MAGIC,0x3130305442565248
.equ VALUE_MAGIC,0x3130485641455248
.equ CTX_SIZE,143360
.equ T,512
.equ FT,768
.equ WIRE,4096
.equ TEMP,73728
.equ RAW_MAX,8388608
.equ FILE_CAP,8388737
.equ STACK_SIZE,8392704
.macro BODY_SAVE
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 sub rsp,40
.endm
.macro BODY_RET
 add rsp,40
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
 ret
.endm
.global rea_verify_body_create
.global rea_verify_body_step
.global rea_verify_body_result
.global rea_verify_body_state
.global rea_verify_body_destroy
.global rea_verify_body_start
.global rea_verify_body_poll
.global rea_verify_body_cancel
.global rea_verify_body_edit_begin
.global rea_verify_body_edit_commit
.global rea_verify_body_value_destroy

/* create(immutable HREAFPL1 request, exact length, immutable table176).
 * Table: HRVBT001, version1, file16, fd-create24/step32/destroy40,
 * UniqueJson48, numeric56, finish64, flow-create72/step80/result88/
 * read-text96/destroy104, error112, zero120, HIA-flow128/verify136/
 * canonical144/SHA152/JS160/numeric168. All addresses are private.
 */
rea_verify_body_create:
 BODY_SAVE
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 test r12,r12
 jz .Linvalid
 test r14,r14
 jz .Linvalid
 cmp r13,32
 jb .Linvalid
 mov rax,r12
 add rax,r13
 jc .Linvalid
 mov rax,VBT_MAGIC
 cmp [r14],rax
 jne .Linvalid
 cmp qword ptr [r14+8],1
 jne .Linvalid
 cmp qword ptr [r14+120],0
 jne .Linvalid
 mov ecx,16
.Lcreate_table_check:
 cmp ecx,120
 je .Lcreate_table_next
 cmp qword ptr [r14+rcx],0
 je .Linvalid
.Lcreate_table_next:
 add ecx,8
 cmp ecx,176
 jb .Lcreate_table_check
 mov rax,r13
 add rax,4224
 jc .Loverflow
 test rax,rax
 js .Loverflow
 mov edi,CTX_SIZE
 call .Lalloc
 cmp rax,-4095
 jae .Lreturn
 mov rbx,rax
 mov rdx,VBC_MAGIC
 mov [rbx],rdx
 mov [rbx+16],rbx
 mov qword ptr [rbx+24],CTX_SIZE
 mov qword ptr [rbx+48],1
 mov qword ptr [rbx+352],-1
 mov eax,39
 syscall
 mov [rbx+8],rax
 lea rdi,[rbx+T]
 mov rsi,r14
 mov ecx,22
 cld
 rep movsq
 mov ebp,64
 mov r14,r13
 call .Lresize
 cmp rax,-4095
 jae .Lcreate_failure
 mov rdi,rax
 mov rsi,r12
 mov rcx,r13
 rep movsb
 mov ebp,80
 mov r14d,FILE_CAP
 call .Lresize
 cmp rax,-4095
 jae .Lcreate_failure
 mov ebp,96
 lea r14,[r13+4224]
 mov eax,69632
 cmp r14,rax
 cmovb r14,rax
 call .Lresize
 cmp rax,-4095
 jae .Lcreate_failure
 mov qword ptr [rax+144],1
 mov qword ptr [rax+152],RAW_MAX
 mov rdi,rax
 mov rsi,[rbx+104]
 call [rbx+T+24]
 cmp rax,-4095
 jae .Lcreate_failure
 mov [rbx+112],rax
 mov rax,rbx
 jmp .Lreturn
.Lcreate_failure:
 mov [rsp+24],rax
 mov rdi,rbx
 call rea_verify_body_destroy
 test rax,rax
 jnz .Lreturn
 mov rax,[rsp+24]
 jmp .Lreturn

/* One native continuation. A request owner can observe cancellation between
 * every HIA call or actual file effect. An async context may be stepped only
 * by its own kernel thread while that thread is alive.
 */
rea_verify_body_step:
 BODY_SAVE
 mov rbx,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+336],0
 je .Lstep_owner_ready
 mov eax,186
 syscall
 cmp eax,[rbx+304]
 jne .Lbusy
.Lstep_owner_ready:
 mov rax,[rbx+32]
 test rax,rax
 jnz .Lreturn
 inc qword ptr [rbx+56]
 jz .Lprotocol
 mov rax,[rbx+48]
 cmp eax,1
 je .Lfile_step
 cmp eax,2
 je .Ldecode_step
 cmp eax,3
 je .Lnumber_step
 cmp eax,4
 je .Lfinish_step
 cmp eax,5
 je .Lflow_step
 cmp eax,6
 je .Lerror_step
 jmp .Lprotocol
.Lfile_step:
 mov rdi,[rbx+64]
 mov rsi,[rbx+72]
 mov rdx,[rbx+80]
 mov rcx,[rbx+88]
 mov r8,[rbx+96]
 mov r9,[rbx+104]
 call [rbx+T+16]
 mov eax,eax
 cmp eax,0xfffffff0
 je .Lfile_effect
 cmp eax,128
 jb .Lprotocol
 cmp rax,[rbx+88]
 ja .Lprotocol
 mov r12,[rbx+80]
 mov rdx,0x3130535244465248
 cmp [r12],rdx
 jne .Lprotocol
 cmp qword ptr [r12+8],1
 ja .Lprotocol
 cmp qword ptr [r12+8],1
 je .Lfile_error
 cmp qword ptr [r12+16],0
 jne .Lprotocol
 cmp qword ptr [r12+24],0
 jne .Lprotocol
 mov r13,[r12+120]
 cmp r13,RAW_MAX
 ja .Lprotocol
 lea rdx,[r13+128]
 cmp rdx,rax
 jne .Lprotocol
 mov [rbx+120],r13
 mov rdi,[rbx+112]
 call [rbx+T+40]
 test rax,rax
 jnz .Lfailed
 mov qword ptr [rbx+112],0
 mov ebp,136
 mov r14d,262144
 call .Lresize
 cmp rax,-4095
 jae .Lfailed
 lea rdi,[rbx+WIRE]
 xor eax,eax
 mov ecx,8
 cld
 rep stosq
 mov rax,0x3130514455415248
 mov [rbx+WIRE],rax
 mov qword ptr [rbx+WIRE+8],1
 mov qword ptr [rbx+WIRE+16],1
 mov qword ptr [rbx+WIRE+32],RAW_MAX
 mov qword ptr [rbx+152],64
 mov qword ptr [rbx+48],2
 jmp .Lcontinue
.Lfile_effect:
 mov rdi,[rbx+112]
 call [rbx+T+32]
 test rax,rax
 jnz .Lfailed
 jmp .Lcontinue
.Lfile_error:
 cmp eax,128
 jne .Lprotocol
 mov r13,[r12+16]
 mov r15,[r12+24]
 xor r12d,r12d
 cmp r13,11
 jne .Lerror_request
 mov rax,[rbx+96]
 mov r12,[rax+80]
 mov rsi,[rax+128]
 cmp rsi,[rbx+104]
 jne .Lprotocol
 cmp rsi,4144
 jb .Lprotocol
 sub rsi,4144
 cmp r12,rsi
 ja .Lprotocol
.Lerror_request:
 mov ebp,248
 mov r14,r12
 add r14,40
 jc .Lprotocol
 call .Lresize
 cmp rax,-4095
 jae .Lfailed
 mov rdi,rax
 mov rax,0x3130305145565248
 mov [rdi],rax
 mov qword ptr [rdi+8],1
 mov [rdi+16],r13
 mov [rdi+24],r15
 mov [rdi+32],r12
 test r12,r12
 jz .Lerror_prepare
 add rdi,40
 mov rsi,[rbx+96]
 add rsi,4144
 mov rcx,r12
 cld
 rep movsb
.Lerror_prepare:
 mov ebp,264
 mov r14d,6432
 call .Lresize
 cmp rax,-4095
 jae .Lfailed
 mov ebp,280
 mov r14d,256
 call .Lresize
 cmp rax,-4095
 jae .Lfailed
 mov qword ptr [rbx+48],6
 jmp .Lcontinue

.Ldecode_step:
 lea rdi,[rbx+WIRE]
 mov rsi,[rbx+152]
 lea rdx,[rbx+TEMP]
 mov ecx,128
 mov r8,[rbx+136]
 mov r9,[rbx+144]
 call [rbx+T+48]
 cmp eax,128
 jne .Lprotocol
 lea r12,[rbx+TEMP]
 mov rax,0x3130524455415248
 cmp [r12],rax
 jne .Lprotocol
 cmp qword ptr [r12+120],1
 jne .Lprotocol
 mov rax,[r12+80]
 cmp rax,[rbx+144]
 ja .Lprotocol
 cmp qword ptr [r12+8],5
 je .Ldecode_grow
 mov rax,[rbx+WIRE+16]
 cmp [r12+112],rax
 jne .Lprotocol
 mov rax,[r12+96]
 cmp rax,[rbx+120]
 ja .Lprotocol
 mov [rbx+128],rax
 mov rax,[r12+8]
 cmp eax,0
 je .Ldecode_feed
 cmp eax,1
 je .Ldecode_ready
 cmp eax,2
 je .Ldecode_invalid
 cmp eax,3
 je .Ldecode_number
 cmp eax,4
 je .Ldecode_continue
 jmp .Lprotocol
.Ldecode_grow:
 mov rax,[rbx+WIRE+16]
 dec rax
 cmp [r12+112],rax
 jne .Lprotocol
 mov rax,[rbx+128]
 cmp [r12+96],rax
 jne .Lprotocol
 mov r14,[r12+64]
 cmp r14,[rbx+144]
 jbe .Lprotocol
 mov ebp,136
 call .Lresize
 cmp rax,-4095
 jae .Lfailed
 jmp .Lcontinue
.Ldecode_feed:
 mov rax,[rbx+120]
 sub rax,[rbx+128]
 jc .Lprotocol
 jz .Ldecode_eof
 mov edx,65536
 cmp rax,rdx
 cmova rax,rdx
 mov r13,rax
 mov edx,2
 call .Ldecode_header
 mov [rbx+WIRE+32],r13
 mov rsi,[rbx+80]
 add rsi,128
 add rsi,[rbx+128]
 lea rdi,[rbx+WIRE+64]
 mov rcx,r13
 cld
 rep movsb
 add r13,64
 mov [rbx+152],r13
 jmp .Lcontinue
.Ldecode_eof:
 cmp qword ptr [rbx+WIRE+8],3
 je .Lprotocol
 mov edx,3
 call .Ldecode_header
 jmp .Lcontinue
.Ldecode_continue:
 mov edx,5
 call .Ldecode_header
 jmp .Lcontinue
.Ldecode_invalid:
 mov ebp,248
 mov r14d,40
 call .Lresize
 cmp rax,-4095
 jae .Lfailed
 mov rdi,rax
 mov ecx,5
 xor eax,eax
 cld
 rep stosq
 mov rdi,[rbx+248]
 mov rax,0x3130305145565248
 mov [rdi],rax
 mov qword ptr [rdi+8],2
 jmp .Lerror_prepare
.Ldecode_number:
 cmp qword ptr [r12+40],1
 jne .Lprotocol
 mov r13,[r12+48]
 mov r15,[r12+56]
 test r15,r15
 jz .Lprotocol
 cmp r13,77824
 jb .Lprotocol
 mov rax,r13
 add rax,r15
 jc .Lprotocol
 cmp rax,[r12+80]
 ja .Lprotocol
 mov ebp,232
 mov r14,r15
 add r14,24
 jc .Lprotocol
 call .Lresize
 cmp rax,-4095
 jae .Lfailed
 mov rdi,rax
 mov rax,0x3230305356534a48
 mov [rdi],rax
 mov qword ptr [rdi+8],1
 mov [rdi+16],r15
 add rdi,24
 mov rsi,[rbx+136]
 add rsi,r13
 mov rcx,r15
 cld
 rep movsb
 mov ebp,160
 mov r14d,65536
 call .Lresize
 cmp rax,-4095
 jae .Lfailed
 mov rdi,rax
 mov rcx,[rbx+168]
 xor eax,eax
 cld
 rep stosb
 mov ebp,176
 mov r14d,65536
 call .Lresize
 cmp rax,-4095
 jae .Lfailed
 mov qword ptr [rbx+48],3
 jmp .Lcontinue
.Lnumber_step:
 mov rdi,[rbx+232]
 mov rsi,[rdi+16]
 add rsi,24
 jc .Lprotocol
 cmp rsi,[rbx+240]
 ja .Lprotocol
 mov rdx,[rbx+176]
 mov rcx,[rbx+184]
 mov r8,[rbx+160]
 mov r9,[rbx+168]
 call [rbx+T+56]
 cmp eax,32
 jne .Lprotocol
 mov r12,[rbx+176]
 mov rax,0x3230305256534a48
 cmp [r12],rax
 jne .Lprotocol
 mov rax,[r12+8]
 cmp eax,2
 je .Lnumber_work
 cmp eax,3
 je .Lnumber_out
 cmp eax,1
 je .Lnumber_invalid
 test rax,rax
 jnz .Lprotocol
 cmp qword ptr [r12+24],0
 jne .Lprotocol
 mov r13,[r12+16]
 test r13,r13
 jz .Lprotocol
 cmp r13,32
 ja .Lprotocol
 mov edx,4
 call .Ldecode_header
 mov qword ptr [rbx+WIRE+32],1
 mov [rbx+WIRE+40],r13
 lea rdi,[rbx+WIRE+64]
 lea rsi,[r12+32]
 mov rcx,r13
 cld
 rep movsb
 add r13,64
 mov [rbx+152],r13
 mov qword ptr [rbx+48],2
 jmp .Lcontinue
.Lnumber_invalid:
 mov edx,4
 call .Ldecode_header
 mov qword ptr [rbx+WIRE+40],13
 mov qword ptr [rbx+48],2
 jmp .Lcontinue
.Lnumber_work:
 mov ebp,160
 jmp .Lnumber_grow
.Lnumber_out:
 mov ebp,176
.Lnumber_grow:
 mov r14,[r12+24]
 cmp r14,[rbx+rbp+8]
 jbe .Lprotocol
 call .Lresize
 cmp rax,-4095
 jae .Lfailed
 jmp .Lcontinue
.Ldecode_ready:
 mov rax,[rbx+128]
 cmp rax,[rbx+120]
 jne .Lprotocol
 cmp qword ptr [r12+88],0
 jne .Lprotocol
 /* The actual decoder can finish after a numeric ACK or continuation
  * once EOF is admitted; its READY status owns that semantic decision. */
 mov qword ptr [rbx+192],0
 mov qword ptr [rbx+48],4
 jmp .Lcontinue

.Lfinish_step:
 lea rdi,[rbx+WIRE]
 mov rax,0x3130514656415248
 mov [rdi],rax
 mov eax,2
 xor ecx,ecx
 cmp qword ptr [rbx+192],0
 jne .Lfinish_existing
 mov eax,1
 jmp .Lfinish_request
.Lfinish_existing:
 mov ecx,65536
.Lfinish_request:
 mov [rdi+8],rax
 mov [rdi+24],rcx
 inc qword ptr [rbx+192]
 jz .Lprotocol
 mov rax,[rbx+192]
 mov [rdi+16],rax
 mov esi,32
 lea rdx,[rbx+TEMP]
 mov ecx,64
 mov r8,[rbx+136]
 mov r9,[rbx+144]
 call [rbx+T+64]
 cmp eax,64
 jne .Lprotocol
 lea r12,[rbx+TEMP]
 mov rax,0x3130524656415248
 cmp [r12],rax
 jne .Lprotocol
 cmp qword ptr [r12+16],0
 jne .Lprotocol
 mov rax,[rbx+192]
 cmp [r12+24],rax
 jne .Lprotocol
 cmp qword ptr [r12+32],0
 jne .Lprotocol
 cmp qword ptr [r12+56],1
 jne .Lprotocol
 mov rdx,[rbx+136]
 mov rax,[rdx+336]
 cmp [r12+40],rax
 jne .Lprotocol
 mov rax,[rdx+312]
 cmp [r12+48],rax
 jne .Lprotocol
 cmp rax,[rbx+144]
 ja .Lprotocol
 cmp qword ptr [r12+8],1
 je .Lcontinue
 cmp qword ptr [r12+8],2
 jne .Lprotocol
 mov edi,65536
 call .Lalloc
 cmp rax,-4095
 jae .Lfailed
 mov r13,rax
 mov [rbx+208],rax
 mov rdx,VALUE_MAGIC
 mov [rax],rdx
 mov rdx,[rbx+8]
 mov [rax+8],rdx
 mov [rax+16],rax
 mov qword ptr [rax+24],65536
 mov rdx,[rbx+T+64]
 mov [rax+32],rdx
 mov rdx,[rbx+136]
 mov [rax+40],rdx
 mov rdx,[rbx+144]
 mov [rax+48],rdx
 mov rdx,[rbx+192]
 mov [rax+56],rdx
 mov qword ptr [rax+72],1
 mov rdx,[r12+40]
 mov [rax+80],rdx
 mov rdx,[r12+48]
 mov [rax+88],rdx
 mov qword ptr [rbx+136],0
 mov qword ptr [rbx+144],0
 lea rdi,[rbx+FT]
 mov rax,0x3130544556475248
 mov [rdi],rax
 mov qword ptr [rdi+8],1
 mov rax,[rbx+T+128]
 mov [rdi+16],rax
 mov rax,[rbx+T+136]
 mov [rdi+24],rax
 mov rax,[rbx+T+144]
 mov [rdi+32],rax
 mov rax,[rbx+T+152]
 mov [rdi+40],rax
 mov rax,[rbx+T+160]
 mov [rdi+48],rax
 mov rax,[rbx+T+168]
 mov [rdi+56],rax
 lea rax,[rip+rea_verify_body_edit_begin]
 mov [rdi+64],rax
 lea rax,[rip+rea_verify_body_edit_commit]
 mov [rdi+72],rax
 lea rax,[rip+rea_verify_body_value_destroy]
 mov [rdi+80],rax
 mov qword ptr [rdi+88],0
 mov rsi,rdi
 mov rdi,r13
 call [rbx+T+72]
 cmp rax,-4095
 jae .Lfailed
 mov [rbx+200],rax
 mov qword ptr [rbx+208],0
 mov qword ptr [rbx+48],5
 jmp .Lcontinue

.Lflow_step:
 mov rdi,[rbx+200]
 call [rbx+T+80]
 test rax,rax
 jz .Lcontinue
 cmp rax,2
 ja .Lprotocol
 mov r13,rax
 mov rdi,[rbx+200]
 lea rsi,[rbx+TEMP]
 mov edx,128
 call [rbx+T+88]
 cmp rax,128
 jne .Lprotocol
 lea r12,[rbx+TEMP]
 mov rax,0x3130524656475248
 cmp [r12],rax
 jne .Lprotocol
 cmp qword ptr [r12+8],1
 jne .Lprotocol
 mov rax,[r12+16]
 cmp r13,1
 jne .Lflow_error
 test rax,rax
 jnz .Lprotocol
 mov qword ptr [rbx+224],0
 jmp .Lflow_terminal
.Lflow_error:
 cmp rax,2
 jne .Lprotocol
 mov qword ptr [rbx+224],1
.Lflow_terminal:
 mov rax,[r12+112]
 test rax,rax
 jz .Lprotocol
 mov [rbx+216],rax
 mov [rbx+32],r13
 mov rax,r13
 jmp .Lreturn

.Lerror_step:
 mov rdi,[rbx+248]
 mov rsi,[rdi+32]
 add rsi,40
 jc .Lprotocol
 cmp rsi,[rbx+256]
 ja .Lprotocol
 mov rdx,[rbx+280]
 mov rcx,[rbx+288]
 mov r8,[rbx+264]
 mov r9,[rbx+272]
 call [rbx+T+112]
 mov eax,eax
 cmp eax,0xffff0000
 jae .Lerror_grow
 cmp eax,32
 jb .Lprotocol
 cmp rax,[rbx+288]
 ja .Lprotocol
 mov r13,rax
 mov r12,[rbx+280]
 mov rax,0x3130305242565248
 cmp [r12],rax
 jne .Lprotocol
 cmp qword ptr [r12+8],1
 jne .Lprotocol
 cmp qword ptr [r12+16],0
 jne .Lprotocol
 mov rax,[r12+24]
 mov rdx,r13
 sub rdx,32
 cmp rax,rdx
 jne .Lprotocol
 mov [rbx+216],rax
 mov qword ptr [rbx+224],1
 mov qword ptr [rbx+32],2
 mov eax,2
 jmp .Lreturn
.Lerror_grow:
 cmp eax,0xffffffd0
 jne .Lprotocol
 mov r12,[rbx+280]
 mov rax,0x3230305357524748
 cmp [r12],rax
 jne .Lprotocol
 cmp qword ptr [r12+24],0
 jne .Lprotocol
 mov ebp,264
 cmp qword ptr [r12+8],1
 je .Lerror_growth
 mov ebp,280
 cmp qword ptr [r12+8],2
 jne .Lprotocol
.Lerror_growth:
 mov r14,[r12+16]
 cmp r14,[rbx+rbp+8]
 jbe .Lprotocol
 call .Lresize
 cmp rax,-4095
 jae .Lfailed
 jmp .Lcontinue

/* Prepare the next exact decoder request; growth replays its existing bytes. */
.Ldecode_header:
 mov qword ptr [rbx+152],64
 mov [rbx+WIRE+8],rdx
 inc qword ptr [rbx+WIRE+16]
 jz .Lheader_overflow
 mov rax,[rbx+128]
 mov [rbx+WIRE+24],rax
 mov qword ptr [rbx+WIRE+32],0
 mov qword ptr [rbx+WIRE+40],0
 mov qword ptr [rbx+WIRE+48],0
 mov qword ptr [rbx+WIRE+56],0
 ret
.Lheader_overflow:
 mov qword ptr [rbx+32],3
 mov qword ptr [rbx+40],-75
 ret

/* result(ctx, disjoint output, capacity). Insufficient capacity is atomic. */
rea_verify_body_result:
 BODY_SAVE
 mov rbx,rdi
 mov r13,rsi
 mov r14,rdx
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+336],0
 je .Lresult_joined
 cmp dword ptr [rbx+304],0
 jne .Lbusy
 cmp qword ptr [rbx+344],1
 jne .Lbusy
.Lresult_joined:
 mov rax,[rbx+32]
 test rax,rax
 jz .Lagain
 cmp rax,2
 ja .Lstored_error
 mov rbp,[rbx+216]
 add rbp,32
 jc .Loverflow
 call .Loutput_view
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+200],0
 je .Lresult_error_text
 mov rdi,[rbx+200]
 xor esi,esi
 lea rdx,[r13+32]
 mov rcx,[rbx+216]
 call [rbx+T+96]
 cmp rax,[rbx+216]
 jne .Lprotocol_return
 jmp .Lresult_header
.Lresult_error_text:
 mov rsi,[rbx+280]
 test rsi,rsi
 jz .Lprotocol_return
 add rsi,32
 lea rdi,[r13+32]
 mov rcx,[rbx+216]
 cld
 rep movsb
.Lresult_header:
 mov rax,0x3130305242565248
 mov [r13],rax
 mov rax,[rbx+224]
 mov [r13+8],rax
 mov qword ptr [r13+16],0
 mov rax,[rbx+216]
 mov [r13+24],rax
 mov rax,rbp
 jmp .Lreturn

rea_verify_body_state:
 BODY_SAVE
 mov rbx,rdi
 mov r13,rsi
 mov r14,rdx
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov ebp,64
 call .Loutput_view
 test rax,rax
 jnz .Lreturn
 mov rax,0x3130545342565248
 mov [r13],rax
 mov rax,[rbx+32]
 mov [r13+8],rax
 mov rax,[rbx+40]
 mov [r13+16],rax
 mov rax,[rbx+48]
 mov [r13+24],rax
 mov rax,[rbx+56]
 mov [r13+32],rax
 mov rax,[rbx+216]
 mov [r13+40],rax
 mov rax,[rbx+336]
 mov [r13+48],rax
 mov eax,[rbx+304]
 mov [r13+56],rax
 mov eax,64
 jmp .Lreturn

/* Exclusive release. A live kernel thread retains every mapping and FD.
 * Any real release failure remains recorded and never counts as completion. */
rea_verify_body_destroy:
 BODY_SAVE
 mov rbx,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp dword ptr [rbx+304],0
 jne .Lbusy
 cmp qword ptr [rbx+32],4
 je .Lstored_error
 mov qword ptr [rbx+32],4
 mov rdi,[rbx+112]
 test rdi,rdi
 jz .Ldestroy_flow
 call [rbx+T+40]
 test rax,rax
 jnz .Ldestroy_error
 mov qword ptr [rbx+112],0
.Ldestroy_flow:
 mov rdi,[rbx+200]
 test rdi,rdi
 jz .Ldestroy_value
 call [rbx+T+104]
 test rax,rax
 jnz .Ldestroy_error
 mov qword ptr [rbx+200],0
.Ldestroy_value:
 mov rdi,[rbx+208]
 test rdi,rdi
 jz .Ldestroy_wake
 call rea_verify_body_value_destroy
 test rax,rax
 jnz .Ldestroy_error
 mov qword ptr [rbx+208],0
.Ldestroy_wake:
 mov rdi,[rbx+352]
 test rdi,rdi
 js .Ldestroy_maps
 mov qword ptr [rbx+352],-1
 mov eax,3
 syscall
 test rax,rax
 js .Ldestroy_error
.Ldestroy_maps:
 lea r12,[rip+.Lmap_offsets]
 mov r13d,11
.Ldestroy_map:
 movzx ebp,word ptr [r12]
 mov rdi,[rbx+rbp]
 test rdi,rdi
 jz .Ldestroy_next
 mov rsi,[rbx+rbp+8]
 mov eax,11
 syscall
 test rax,rax
 js .Ldestroy_error
 mov qword ptr [rbx+rbp],0
 mov qword ptr [rbx+rbp+8],0
.Ldestroy_next:
 add r12,2
 dec r13d
 jnz .Ldestroy_map
 mov rdi,rbx
 mov esi,CTX_SIZE
 mov eax,11
 syscall
 test rax,rax
 js .Ldestroy_error
 xor eax,eax
 jmp .Lreturn
.Ldestroy_error:
 mov [rbx+40],rax
 jmp .Lreturn


/* start(ctx, owned eventfd): duplicate the FD and launch one actual kernel
 * thread. The stack has a guard page; CHILD_CLEARTID is the join condition.
 */
rea_verify_body_start:
 BODY_SAVE
 mov rbx,rdi
 mov r13,rsi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+336],0
 jne .Lbusy
 cmp qword ptr [rbx+32],0
 jne .Lbusy
 cmp r13,0x7fffffff
 ja .Linvalid
 mov rdi,r13
 mov esi,1030
 mov edx,3
 mov eax,72
 syscall
 cmp rax,-4095
 jae .Lreturn
 mov [rbx+352],rax
 mov ebp,312
 mov r14d,STACK_SIZE
 call .Lresize
 cmp rax,-4095
 jae .Lstart_failure
 mov rdi,rax
 mov esi,4096
 xor edx,edx
 mov eax,10
 syscall
 test rax,rax
 js .Lstart_failure
 mov rsi,[rbx+312]
 add rsi,[rbx+320]
 sub rsi,16
 mov [rsi],rbx
 mov qword ptr [rsi+8],0
 mov qword ptr [rbx+336],1
 mov edi,0x350f00
 lea rdx,[rbx+304]
 mov r10,rdx
 xor r8d,r8d
 mov eax,56
 syscall
 test rax,rax
 jz .Lthread
 cmp rax,-4095
 jae .Lstart_clone_failure
 xor eax,eax
 jmp .Lreturn
.Lstart_clone_failure:
 mov qword ptr [rbx+336],0
.Lstart_failure:
 mov [rsp+24],rax
 mov rdi,[rbx+312]
 test rdi,rdi
 jz .Lstart_close
 mov rsi,[rbx+320]
 mov eax,11
 syscall
 test rax,rax
 js .Lfailed
 mov qword ptr [rbx+312],0
 mov qword ptr [rbx+320],0
.Lstart_close:
 mov rdi,[rbx+352]
 mov qword ptr [rbx+352],-1
 mov eax,3
 syscall
 mov rax,[rsp+24]
 jmp .Lreturn
.Lthread:
 mov rdi,[rsp]
 add rsp,16
 call .Lthread_main
 xor edi,edi
 mov eax,60
 syscall
 ud2
.Lthread_main:
 BODY_SAVE
 mov rbx,rdi
.Lthread_loop:
 cmp qword ptr [rbx+328],0
 jne .Lthread_done
 mov rdi,rbx
 call rea_verify_body_step
 test rax,rax
 jz .Lthread_loop
.Lthread_done:
 mov qword ptr [rbx+344],1
 mov qword ptr [rsp],1
 mov rdi,[rbx+352]
 mov rsi,rsp
 mov edx,8
 mov eax,1
 syscall
 cmp rax,8
 je .Lthread_return
 mov [rbx+360],rax
.Lthread_return:
 BODY_RET

/* poll: 0 running, 1 completed, 2 cancelled. It never guesses a join from
 * a semantic status; only the real kernel clear-TID plus ready flag suffices. */
rea_verify_body_poll:
 BODY_SAVE
 mov rbx,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+336],1
 jne .Linvalid
 xor eax,eax
 cmp dword ptr [rbx+304],0
 jne .Lreturn
 cmp qword ptr [rbx+344],1
 jne .Lprotocol_return
 mov eax,1
 cmp qword ptr [rbx+328],0
 je .Lreturn
 mov eax,2
 jmp .Lreturn

rea_verify_body_cancel:
 BODY_SAVE
 mov rbx,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+336],1
 jne .Linvalid
 mov qword ptr [rbx+328],1
 xor eax,eax
 jmp .Lreturn

/* Actual Value edit ABI used exclusively by the retained HIA verify flow. */
rea_verify_body_edit_begin:
 BODY_SAVE
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 call .Lvalue_identity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [r12+72],1
 jne .Lbusy
 cmp qword ptr [r12+64],0
 jne .Lbusy
 cmp qword ptr [r12+96],0
 jne .Lbusy
 mov ebp,64
 call .Lvalue_output
 test rax,rax
 jnz .Lreturn
 mov rax,0x3130524256455248
 mov [r13],rax
 mov qword ptr [r13+8],1
 mov rax,[r12+40]
 mov [r13+16],rax
 mov rax,[r12+48]
 mov [r13+24],rax
 mov rax,[r12+80]
 mov [r13+32],rax
 mov rax,[r12+88]
 mov [r13+40],rax
 mov rax,[r12+56]
 mov [r13+48],rax
 mov rax,[r12+32]
 mov [r13+56],rax
 mov qword ptr [r12+96],1
 mov eax,64
 jmp .Lreturn

rea_verify_body_edit_commit:
 BODY_SAVE
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 call .Lvalue_identity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [r12+72],1
 jne .Lbusy
 cmp qword ptr [r12+96],1
 jne .Lbusy
 cmp r14,64
 jne .Linvalid
 mov ebp,64
 call .Lvalue_output
 test rax,rax
 jnz .Lreturn
 mov rax,0x3130524656415248
 cmp [r13],rax
 jne .Lprotocol_return
 cmp qword ptr [r13+8],2
 jne .Lprotocol_return
 cmp qword ptr [r13+16],0
 jne .Lprotocol_return
 cmp qword ptr [r13+32],0
 jne .Lprotocol_return
 cmp qword ptr [r13+56],1
 jne .Lprotocol_return
 mov rdx,[r12+40]
 cmp qword ptr [rdx+1040],2
 jne .Lprotocol_return
 mov rax,[rdx+1032]
 cmp [r13+24],rax
 jne .Lprotocol_return
 test rax,rax
 jz .Lprotocol_return
 mov rcx,[rdx+336]
 cmp [r13+40],rcx
 jne .Lprotocol_return
 cmp [r12+80],rcx
 jne .Lprotocol_return
 mov rcx,[rdx+312]
 cmp [r13+48],rcx
 jne .Lprotocol_return
 cmp [r12+88],rcx
 jne .Lprotocol_return
 mov [r12+56],rax
 mov qword ptr [r12+96],0
 xor eax,eax
 jmp .Lreturn

rea_verify_body_value_destroy:
 BODY_SAVE
 mov r12,rdi
 call .Lvalue_identity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [r12+72],4
 je .Lvalue_cleanup_error
 mov qword ptr [r12+72],4
 mov rdi,[r12+40]
 test rdi,rdi
 jz .Lvalue_release_handle
 mov rsi,[r12+48]
 mov eax,11
 syscall
 test rax,rax
 js .Lvalue_record_error
 mov qword ptr [r12+40],0
 mov qword ptr [r12+48],0
.Lvalue_release_handle:
 mov rdi,r12
 mov esi,65536
 mov eax,11
 syscall
 test rax,rax
 js .Lvalue_record_error
 xor eax,eax
 jmp .Lreturn
.Lvalue_record_error:
 mov [r12+112],rax
 jmp .Lreturn
.Lvalue_cleanup_error:
 mov rax,[r12+112]
 test rax,rax
 jnz .Lreturn
 mov rax,-5
 jmp .Lreturn

.Lvalue_identity:
 test r12,r12
 jz .Lcheck_invalid
 mov rax,VALUE_MAGIC
 cmp [r12],rax
 jne .Lcheck_invalid
 cmp [r12+16],r12
 jne .Lcheck_invalid
 cmp qword ptr [r12+24],65536
 jne .Lcheck_invalid
 mov eax,39
 syscall
 cmp [r12+8],rax
 jne .Lcheck_invalid
 cmp qword ptr [r12+72],4
 je .Lvalue_identity_done
 mov rdx,[r12+40]
 test rdx,rdx
 jz .Lcheck_invalid
 mov rcx,[r12+48]
 cmp rcx,77920
 jb .Lcheck_invalid
 test rcx,rcx
 js .Lcheck_invalid
 add rcx,rdx
 jc .Lcheck_invalid
 cmp qword ptr [r12+32],0
 je .Lcheck_invalid
 cmp qword ptr [r12+56],0
 je .Lcheck_invalid
.Lvalue_identity_done:
 xor eax,eax
 ret
.Lvalue_output:
 test r13,r13
 jz .Lcheck_invalid
 cmp r14,rbp
 jb .Lcheck_short
 mov rax,r13
 add rax,rbp
 jc .Lcheck_invalid
 lea rdx,[r12+65536]
 cmp r13,rdx
 jae .Lvalue_output_arena
 cmp rax,r12
 ja .Lcheck_invalid
.Lvalue_output_arena:
 mov rcx,[r12+40]
 mov rdx,[r12+48]
 add rdx,rcx
 jc .Lcheck_invalid
 cmp r13,rdx
 jae .Lvalue_output_ok
 cmp rax,rcx
 ja .Lcheck_invalid
.Lvalue_output_ok:
 xor eax,eax
 ret

/* rbx context, rbp pointer/capacity pair, r14 required extent.
 * Successful growth preserves the entire old prefix and zeroes the extension.
 */
.Lresize:
 test r14,r14
 jz .Lresize_invalid
 js .Lresize_overflow
 cmp r14,[rbx+rbp+8]
 ja .Lresize_do
 mov rax,[rbx+rbp]
 ret
.Lresize_do:
 mov rsi,[rbx+rbp+8]
 mov [rsp-16],rsi
 mov rdi,[rbx+rbp]
 test rdi,rdi
 jz .Lresize_alloc
 mov rdx,r14
 mov r10d,1
 xor r8d,r8d
 mov eax,25
 syscall
 jmp .Lresize_result
.Lresize_alloc:
 xor edi,edi
 mov rsi,r14
 mov edx,3
 mov r10d,0x22
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
.Lresize_result:
 cmp rax,-4095
 jae .Lresize_done
 mov [rbx+rbp],rax
 mov [rbx+rbp+8],r14
 mov rdi,rax
 add rdi,[rsp-16]
 mov rcx,r14
 sub rcx,[rsp-16]
 xor eax,eax
 cld
 rep stosb
 mov rax,[rbx+rbp]
.Lresize_done:
 ret
.Lresize_invalid:
 mov rax,-22
 ret
.Lresize_overflow:
 mov rax,-75
 ret
.Lalloc:
 mov rsi,rdi
 xor edi,edi
 mov edx,3
 mov r10d,0x22
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 ret
.Lidentity:
 test rbx,rbx
 jz .Lcheck_invalid
 mov rax,VBC_MAGIC
 cmp [rbx],rax
 jne .Lcheck_invalid
 cmp [rbx+16],rbx
 jne .Lcheck_invalid
 cmp qword ptr [rbx+24],CTX_SIZE
 jne .Lcheck_invalid
 mov eax,39
 syscall
 cmp [rbx+8],rax
 jne .Lcheck_invalid
 xor eax,eax
 ret
.Loutput_view:
 test r13,r13
 jz .Lcheck_invalid
 cmp r14,rbp
 jb .Lcheck_short
 mov rax,r13
 add rax,rbp
 jc .Lcheck_invalid
 lea rdx,[rbx+CTX_SIZE]
 cmp r13,rdx
 jae .Loutput_maps
 cmp rax,rbx
 ja .Lcheck_invalid
.Loutput_maps:
 lea rsi,[rip+.Lmap_offsets]
 mov edi,11
.Loutput_map:
 movzx ecx,word ptr [rsi]
 mov rcx,[rbx+rcx]
 test rcx,rcx
 jz .Loutput_next
 movzx edx,word ptr [rsi]
 mov rdx,[rbx+rdx+8]
 add rdx,rcx
 jc .Lcheck_invalid
 cmp r13,rdx
 jae .Loutput_next
 cmp rax,rcx
 ja .Lcheck_invalid
.Loutput_next:
 add rsi,2
 dec edi
 jnz .Loutput_map
 xor eax,eax
 ret
.Lcheck_short:
 mov rax,-105
 ret
.Lcheck_invalid:
 mov rax,-22
 ret
.Lcontinue:
 xor eax,eax
 jmp .Lreturn
.Lfailed:
 mov [rbx+40],rax
 mov qword ptr [rbx+32],3
 mov eax,3
 jmp .Lreturn
.Lprotocol:
 mov rax,-71
 jmp .Lfailed
.Lstored_error:
 mov rax,[rbx+40]
 test rax,rax
 jnz .Lreturn
 mov rax,-5
 jmp .Lreturn
.Lprotocol_return:
 mov rax,-71
 jmp .Lreturn
.Linvalid:
 mov rax,-22
 jmp .Lreturn
.Loverflow:
 mov rax,-75
 jmp .Lreturn
.Lbusy:
 mov rax,-16
 jmp .Lreturn
.Lagain:
 mov rax,-11
.Lreturn:
 BODY_RET
.p2align 1
.Lmap_offsets:
 .short 64,80,96,136,160,176,232,248,264,280,312
.section .note.GNU-stack,"",@progbits
