/* Copyright 2026 TrillionniumFoundation. SPDX-License-Identifier: Apache-2.0
 * Private fixed fresh-Evidence relay. The actual HIA flow owns every semantic
 * branch and next callee. This code owns only a real Value, bounded buffers,
 * the closed verified entry table, actual edit calls, and exact acknowledgments.
 * One native owner calls exclusively. Immutable images outlive the context.
 * No public JSON may provide any pointer or construct this private table.
 */
.intel_syntax noprefix
.section .text
.equ CTX_MAGIC, 0x3130434546455248
.equ TABLE_MAGIC, 0x3130544546455248
.equ VALUE_MAGIC, 0x3130485641455248
.equ BORROW_MAGIC, 0x3130524256455248
.equ REQUEST_MAGIC, 0x3130514c46455248
.equ RESPONSE_MAGIC, 0x3130524c46455248
.equ STATUS_MAGIC, 0x31304f4546455248
.equ CTX_SIZE,303104
.equ IO_CAP,66048
.equ C_HANDLE,32
.equ C_STATUS,40
.equ C_ERROR,48
.equ C_FRAME_LEN,56
.equ C_REQUEST_LEN,64
.equ C_CALLEE,72
.equ C_INPUT_LEN,80
.equ C_ENTRY,88
.equ C_OUT_CAP,96
.equ C_COMMITTED,104
.equ C_STEPS,112
.equ C_RETURN,120
.equ C_PAYLOAD,128
.equ C_TABLE,256
.equ C_BORROW,512
.equ C_FLOW_WORK,4096
.equ C_SHA_WORK,6144
.equ C_JS_WORK,8192
.equ C_NUMBER_WORK,9216
.equ C_REQUEST,20480
.equ C_ACTION,90112
.equ C_INPUT,159744
.equ C_OUTPUT,229376
.macro REF_SAVE
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 sub rsp,40
.endm
.macro REF_EXIT
 add rsp,40
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
 ret
.endm
.global rea_evidence_flow_create
.global rea_evidence_flow_step
.global rea_evidence_flow_state
.global rea_evidence_flow_result
.global rea_evidence_flow_take_value
.global rea_evidence_flow_destroy

/* create(real ready Value, immutable table112, init payload, exact160).
 * Ownership moves only when a nonnegative context is returned. */
rea_evidence_flow_create:
 REF_SAVE
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 cmp rcx,160
 jne .Linvalid
 test r12,r12
 jz .Linvalid
 test r13,r13
 jz .Linvalid
 test r14,r14
 jz .Linvalid
 mov rax,r14
 add rax,160
 jc .Linvalid
 mov rax,r13
 add rax,112
 jc .Linvalid
 mov rax,VALUE_MAGIC
 cmp [r12],rax
 jne .Linvalid
 cmp [r12+16],r12
 jne .Linvalid
 cmp qword ptr [r12+24],65536
 jne .Linvalid
 cmp qword ptr [r12+32],0
 je .Linvalid
 cmp qword ptr [r12+40],0
 je .Linvalid
 cmp qword ptr [r12+48],77824
 jb .Linvalid
 cmp qword ptr [r12+72],1
 jne .Lbusy
 cmp qword ptr [r12+64],0
 jne .Lbusy
 cmp qword ptr [r12+96],0
 jne .Lbusy
 mov eax,39
 syscall
 cmp [r12+8],rax
 jne .Linvalid
 mov rax,TABLE_MAGIC
 cmp [r13],rax
 jne .Linvalid
 cmp qword ptr [r13+8],1
 jne .Linvalid
 cmp qword ptr [r13+104],0
 jne .Linvalid
 mov ecx,16
.Lcreate_table:
 cmp qword ptr [r13+rcx],0
 je .Linvalid
 add ecx,8
 cmp ecx,104
 jb .Lcreate_table
 xor edi,edi
 mov esi,CTX_SIZE
 mov edx,3
 mov r10d,0x22
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 cmp rax,-4095
 jae .Lreturn
 mov rbx,rax
 mov rdx,CTX_MAGIC
 mov [rbx],rdx
 mov [rbx+16],rbx
 mov qword ptr [rbx+24],CTX_SIZE
 mov [rbx+C_HANDLE],r12
 mov eax,39
 syscall
 mov [rbx+8],rax
 lea rdi,[rbx+C_TABLE]
 mov rsi,r13
 mov ecx,14
 cld
 rep movsq
 lea rdi,[rbx+C_REQUEST+64]
 mov rsi,r14
 mov ecx,160
 rep movsb
 mov rax,REQUEST_MAGIC
 mov [rbx+C_REQUEST],rax
 mov qword ptr [rbx+C_REQUEST+8],1
 mov qword ptr [rbx+C_REQUEST+16],1
 mov qword ptr [rbx+C_REQUEST+24],1
 mov qword ptr [rbx+C_REQUEST+48],160
 mov qword ptr [rbx+C_REQUEST_LEN],224
 mov rax,rbx
 jmp .Lreturn

/* One HIA flow invocation followed by at most its one selected actual callee.
 * 0 continues; 1 committed; 2 semantic failure; 3 private failure; 4 cleanup
 * failure. It never performs cancellation or changes the original deadline. */
rea_evidence_flow_step:
 REF_SAVE
 mov rbx,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov rax,[rbx+C_STATUS]
 test rax,rax
 jnz .Lreturn
 inc qword ptr [rbx+C_STEPS]
 jz .Lprotocol
 lea rdi,[rbx+C_REQUEST]
 mov rsi,[rbx+C_REQUEST_LEN]
 lea rdx,[rbx+C_ACTION]
 mov ecx,IO_CAP
 lea r8,[rbx+C_FLOW_WORK]
 mov r9d,2048
 call [rbx+C_TABLE+16]
 mov eax,eax
 mov [rbx+C_RETURN],rax
 cmp rax,128
 jb .Lprotocol
 cmp rax,IO_CAP
 ja .Lprotocol
 mov [rbx+C_FRAME_LEN],rax
 lea r12,[rbx+C_ACTION]
 mov rdx,RESPONSE_MAGIC
 cmp [r12],rdx
 jne .Lprotocol
 cmp qword ptr [r12+8],1
 jne .Lprotocol
 cmp qword ptr [r12+120],0
 jne .Lprotocol
 mov rdx,[r12+24]
 cmp [rbx+C_REQUEST+24],rdx
 jne .Lprotocol
 mov rdx,[r12+40]
 add rdx,128
 jc .Lprotocol
 cmp rdx,rax
 jne .Lprotocol
 mov rax,[r12+16]
 cmp rax,1
 je .Laction
 cmp rax,3
 ja .Lprotocol
 cmp qword ptr [r12+32],0
 jne .Lprotocol
 test rax,rax
 jnz .Lterminal
 cmp qword ptr [rbx+C_COMMITTED],1
 jne .Lprotocol
 mov eax,1
.Lterminal:
 mov [rbx+C_STATUS],rax
 jmp .Lreturn
.Laction:
 mov rax,[r12+32]
 cmp rax,1
 jb .Lprotocol
 cmp rax,10
 ja .Lprotocol
 mov [rbx+C_CALLEE],rax
 mov rdx,[r12+40]
 mov rcx,[r12+56]
 mov rbp,rdx
 add rbp,rcx
 jc .Lprotocol
 cmp rbp,IO_CAP
 ja .Lprotocol
 mov [rbx+C_INPUT_LEN],rbp
 lea rdi,[rbx+C_INPUT]
 lea rsi,[r12+128]
 mov rcx,rdx
 cld
 rep movsb
 mov rcx,[r12+56]
 test rcx,rcx
 jz .Linput_ready
 mov rsi,[rbx+C_BORROW+16]
 mov rdx,[rbx+C_BORROW+24]
 test rsi,rsi
 jz .Lprotocol
 mov rax,[rbx+C_HANDLE]
 cmp [rax+40],rsi
 jne .Lprotocol
 cmp [rax+48],rdx
 jne .Lprotocol
 mov rax,[r12+48]
 cmp rax,rdx
 ja .Lprotocol
 sub rdx,rax
 cmp rcx,rdx
 ja .Lprotocol
 add rsi,rax
 jc .Lprotocol
 rep movsb
.Linput_ready:
 mov rax,[rbx+C_CALLEE]
 cmp rax,3
 ja .Lnative
 cmp qword ptr [r12+64],0
 jne .Lprotocol
 cmp qword ptr [r12+72],0
 jne .Lprotocol
 cmp qword ptr [r12+80],0
 jne .Lprotocol
 cmp qword ptr [r12+48],0
 jne .Lprotocol
 cmp qword ptr [r12+56],0
 jne .Lprotocol
 cmp rax,3
 je .Lcommit
 cmp qword ptr [r12+40],0
 jne .Lprotocol
 cmp qword ptr [r12+88],64
 jne .Lprotocol
 mov qword ptr [rbx+C_OUT_CAP],64
 mov rdi,[rbx+C_HANDLE]
 cmp rax,2
 je .Lreserve
 lea rsi,[rbx+C_OUTPUT]
 mov edx,64
 call [rbx+C_TABLE+72]
 jmp .Ledit_return
.Lreserve:
 /* End every previous borrow before actual mremap. The real handle remains
  * owned even when reserve fails. Only its new full receipt revives a view. */
 mov qword ptr [rbx+C_BORROW+16],0
 mov qword ptr [rbx+C_BORROW+24],0
 mov rsi,[r12+96]
 lea rdx,[rbx+C_OUTPUT]
 mov ecx,64
 call [rbx+C_TABLE+80]
.Ledit_return:
 mov [rbx+C_RETURN],rax
 cmp rax,64
 jne .Lack
 call .Lrefresh_borrow
 test rax,rax
 jnz .Lprotocol
 jmp .Lack
.Lcommit:
 cmp qword ptr [r12+40],64
 jne .Lprotocol
 cmp qword ptr [r12+88],0
 jne .Lprotocol
 mov qword ptr [rbx+C_OUT_CAP],0
 mov rdi,[rbx+C_HANDLE]
 lea rsi,[rbx+C_INPUT]
 mov edx,64
 call [rbx+C_TABLE+88]
 mov [rbx+C_RETURN],rax
 test rax,rax
 jnz .Lack
 mov qword ptr [rbx+C_COMMITTED],1
 jmp .Lack
.Lnative:
 sub rax,4
 shl rax,5
 lea rbp,[rip+.Ldescriptors]
 add rbp,rax
 mov rax,[rbp+24]
 cmp [r12+88],rax
 jne .Lprotocol
 mov [rbx+C_OUT_CAP],rax
 mov rax,[rbp+8]
 cmp [r12+64],rax
 jne .Lprotocol
 cmp qword ptr [r12+72],1
 ja .Lprotocol
 cmp rax,1
 je .Lwork_arena
 cmp rax,2
 je .Lwork_sha
 cmp rax,3
 je .Lwork_js
 lea r8,[rbx+C_NUMBER_WORK]
 jmp .Lwork_fixed
.Lwork_sha:
 lea r8,[rbx+C_SHA_WORK]
 jmp .Lwork_fixed
.Lwork_js:
 lea r8,[rbx+C_JS_WORK]
.Lwork_fixed:
 mov r9,[rbp+16]
 cmp [r12+80],r9
 jne .Lprotocol
 cmp qword ptr [r12+72],0
 je .Lwork_ready
 mov [rsp],r8
 mov [rsp+8],r9
 mov rdi,r8
 mov rcx,r9
 shr rcx,3
 xor eax,eax
 cld
 rep stosq
 mov r8,[rsp]
 mov r9,[rsp+8]
 jmp .Lwork_ready
.Lwork_arena:
 cmp qword ptr [r12+72],0
 jne .Lprotocol
 mov r8,[rbx+C_BORROW+16]
 mov r9,[rbx+C_BORROW+24]
 test r8,r8
 jz .Lprotocol
 cmp [r12+80],r9
 jne .Lprotocol
 mov rax,[rbx+C_HANDLE]
 cmp [rax+40],r8
 jne .Lprotocol
 cmp [rax+48],r9
 jne .Lprotocol
.Lwork_ready:
 mov rax,[rbp]
 test rax,rax
 jz .Lretained_finish
 mov rax,[rbx+rax+C_TABLE]
 jmp .Lentry_ready
.Lretained_finish:
 mov rax,[rbx+C_BORROW+56]
 mov rdx,[rbx+C_HANDLE]
 cmp [rdx+32],rax
 jne .Lprotocol
.Lentry_ready:
 test rax,rax
 jz .Lprotocol
 mov [rbx+C_ENTRY],rax
 lea rdi,[rbx+C_INPUT]
 mov rsi,[rbx+C_INPUT_LEN]
 lea rdx,[rbx+C_OUTPUT]
 mov rcx,[rbx+C_OUT_CAP]
 call [rbx+C_ENTRY]
 mov eax,eax
 mov [rbx+C_RETURN],rax
.Lack:
 mov rax,[rbx+C_RETURN]
 xor r15d,r15d
 cmp rax,[rbx+C_OUT_CAP]
 ja .Lack_payload
 mov r15,rax
.Lack_payload:
 mov [rbx+C_PAYLOAD],r15
 lea rdi,[rbx+C_REQUEST+64]
 lea rsi,[rbx+C_OUTPUT]
 mov rcx,r15
 cld
 rep movsb
 mov rax,REQUEST_MAGIC
 mov [rbx+C_REQUEST],rax
 mov qword ptr [rbx+C_REQUEST+8],1
 mov qword ptr [rbx+C_REQUEST+16],2
 mov rax,[rbx+C_ACTION+24]
 inc rax
 jz .Lprotocol
 mov [rbx+C_REQUEST+24],rax
 mov rax,[rbx+C_CALLEE]
 mov [rbx+C_REQUEST+32],rax
 mov rax,[rbx+C_RETURN]
 mov [rbx+C_REQUEST+40],rax
 mov [rbx+C_REQUEST+48],r15
 mov qword ptr [rbx+C_REQUEST+56],0
 add r15,64
 mov [rbx+C_REQUEST_LEN],r15
 xor eax,eax
 jmp .Lreturn

/* Fixed native descriptors: private table offset, work kind, fixed work
 * extent (zero means current real arena), exact output capacity. */
.p2align 3
.Ldescriptors:
 .quad 24,1,0,128
 .quad 32,1,0,128
 .quad 40,1,0,65600
 .quad 48,2,1184,128
 .quad 56,3,512,128
 .quad 64,4,8192,32
 .quad 0,1,0,64

.Lrefresh_borrow:
 lea rsi,[rbx+C_OUTPUT]
 mov rax,BORROW_MAGIC
 cmp [rsi],rax
 jne .Lcheck_protocol
 cmp qword ptr [rsi+8],1
 jne .Lcheck_protocol
 mov rdx,[rbx+C_HANDLE]
 mov ecx,16
.Lrefresh_pointer:
 mov rax,[rsi+rcx]
 cmp [rdx+rcx+24],rax
 jne .Lcheck_protocol
 add ecx,8
 cmp ecx,32
 jb .Lrefresh_pointer
 mov rax,[rsi+32]
 cmp [rdx+80],rax
 jne .Lcheck_protocol
 mov rax,[rsi+40]
 cmp [rdx+88],rax
 jne .Lcheck_protocol
 mov rax,[rsi+48]
 cmp [rdx+56],rax
 jne .Lcheck_protocol
 mov rax,[rsi+56]
 cmp [rdx+32],rax
 jne .Lcheck_protocol
 lea rdi,[rbx+C_BORROW]
 mov ecx,8
 cld
 rep movsq
 xor eax,eax
 ret

/* state(ctx, distinct output, capacity>=64): the exact private mechanical
 * status, last call return, and custody counters. No synthetic HIA outcome. */
rea_evidence_flow_state:
 REF_SAVE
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
 mov rax,STATUS_MAGIC
 mov [r13],rax
 mov rax,[rbx+C_STATUS]
 mov [r13+8],rax
 mov rax,[rbx+C_ERROR]
 mov [r13+16],rax
 mov rax,[rbx+C_RETURN]
 mov [r13+24],rax
 mov rax,[rbx+C_FRAME_LEN]
 mov [r13+32],rax
 mov rax,[rbx+C_COMMITTED]
 mov [r13+40],rax
 xor eax,eax
 cmp qword ptr [rbx+C_HANDLE],0
 setne al
 mov [r13+48],rax
 mov rax,[rbx+C_STEPS]
 mov [r13+56],rax
 mov eax,64
 jmp .Lreturn

/* Copy only a complete terminal frame returned by the actual HIA flow. */
rea_evidence_flow_result:
 REF_SAVE
 mov rbx,rdi
 mov r13,rsi
 mov r14,rdx
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+C_STATUS],0
 je .Lagain
 cmp qword ptr [rbx+C_STATUS],4
 je .Lstored_error
 mov rbp,[rbx+C_FRAME_LEN]
 test rbp,rbp
 jz .Lstored_error
 call .Loutput_view
 test rax,rax
 jnz .Lreturn
 mov rdi,r13
 lea rsi,[rbx+C_ACTION]
 mov rcx,rbp
 cld
 rep movsb
 mov rax,rbp
 jmp .Lreturn

/* Move a committed actual ready Value exactly once. */
rea_evidence_flow_take_value:
 REF_SAVE
 mov rbx,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+C_STATUS],1
 jne .Lbusy
 cmp qword ptr [rbx+C_COMMITTED],1
 jne .Lprotocol_return
 mov rax,[rbx+C_HANDLE]
 test rax,rax
 jz .Lalready
 cmp qword ptr [rax+72],1
 jne .Lprotocol_return
 cmp qword ptr [rax+64],0
 jne .Lprotocol_return
 cmp qword ptr [rax+96],0
 jne .Lprotocol_return
 mov rdx,[rbx+C_ACTION+96]
 cmp [rax+80],rdx
 jne .Lprotocol_return
 mov rdx,[rbx+C_ACTION+104]
 cmp [rax+88],rdx
 jne .Lprotocol_return
 mov qword ptr [rbx+C_HANDLE],0
 mov qword ptr [rbx+C_BORROW+16],0
 mov qword ptr [rbx+C_BORROW+24],0
 jmp .Lreturn

/* Exclusive destruction is valid between synchronous steps, including an
 * abandoned actual edit. A failed real value_destroy or munmap is sticky. */
rea_evidence_flow_destroy:
 REF_SAVE
 mov rbx,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [rbx+C_STATUS],4
 je .Lstored_error
 mov qword ptr [rbx+C_STATUS],4
 mov rdi,[rbx+C_HANDLE]
 test rdi,rdi
 jz .Ldestroy_context
 call [rbx+C_TABLE+96]
 test rax,rax
 jnz .Ldestroy_error
 mov qword ptr [rbx+C_HANDLE],0
 mov qword ptr [rbx+C_BORROW+16],0
 mov qword ptr [rbx+C_BORROW+24],0
.Ldestroy_context:
 mov rdi,rbx
 mov esi,CTX_SIZE
 mov eax,11
 syscall
 test rax,rax
 js .Ldestroy_error
 xor eax,eax
 jmp .Lreturn
.Ldestroy_error:
 mov [rbx+C_ERROR],rax
 jmp .Lreturn

.Lidentity:
 test rbx,rbx
 jz .Lcheck_invalid
 mov rax,CTX_MAGIC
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

/* Output memory is privately admitted and must not overlap the owner or
 * current Value allocations. No span is dereferenced before these checks. */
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
 jae .Lview_handle
 cmp rax,rbx
 ja .Lcheck_invalid
.Lview_handle:
 mov rcx,[rbx+C_HANDLE]
 test rcx,rcx
 jz .Lview_ok
 lea rdx,[rcx+65536]
 cmp r13,rdx
 jae .Lview_arena
 cmp rax,rcx
 ja .Lcheck_invalid
.Lview_arena:
 mov rcx,[rcx+40]
 mov rdx,[rbx+C_HANDLE]
 mov rdx,[rdx+48]
 add rdx,rcx
 jc .Lcheck_invalid
 cmp r13,rdx
 jae .Lview_ok
 cmp rax,rcx
 ja .Lcheck_invalid
.Lview_ok:
 xor eax,eax
 ret
.Lcheck_short:
 mov rax,-28
 ret
.Lcheck_invalid:
 mov rax,-22
 ret
.Lcheck_protocol:
 mov rax,-71
 ret
.Lprotocol:
 mov qword ptr [rbx+C_STATUS],3
 mov qword ptr [rbx+C_ERROR],-71
 mov qword ptr [rbx+C_FRAME_LEN],0
 mov eax,3
 jmp .Lreturn
.Lstored_error:
 mov rax,[rbx+C_ERROR]
 test rax,rax
 jnz .Lreturn
 mov rax,-5
 jmp .Lreturn
.Linvalid:
 mov rax,-22
 jmp .Lreturn
.Lbusy:
 mov rax,-16
 jmp .Lreturn
.Lagain:
 mov rax,-11
 jmp .Lreturn
.Lalready:
 mov rax,-114
 jmp .Lreturn
.Lprotocol_return:
 mov rax,-71
.Lreturn:
 REF_EXIT
.section .note.GNU-stack,"",@progbits
