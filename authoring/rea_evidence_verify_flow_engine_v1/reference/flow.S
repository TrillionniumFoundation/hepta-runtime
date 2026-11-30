/* Copyright 2026 TrillionniumFoundation. SPDX-License-Identifier: Apache-2.0
 * Private fixed general-verification relay. The actual HIA flow owns every semantic
 * branch and next callee. This code owns only a real Value, bounded buffers,
 * the closed verified entry table, actual edit calls, and exact acknowledgments.
 * One native owner calls exclusively. Immutable images outlive the context.
 * No public JSON may provide any pointer or construct this private table.
 */
.intel_syntax noprefix
.section .text
.equ CTX_MAGIC, 0x3130434556475248
.equ TABLE_MAGIC, 0x3130544556475248
.equ VALUE_MAGIC, 0x3130485641455248
.equ BORROW_MAGIC, 0x3130524256455248
.equ REQUEST_MAGIC, 0x3130514656475248
.equ RESPONSE_MAGIC, 0x3130524656475248
.equ STATUS_MAGIC, 0x31304f4556475248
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
.equ C_TEXT_PTR,136
.equ C_TEXT_CAP,144
.equ C_TEXT_USED,152
.equ C_TABLE,256
.equ C_BORROW,512
.equ C_FLOW_WORK,4096
.equ C_SHA_WORK,6144
.equ C_JS_WORK,8192
.equ C_NUMBER_WORK,9216
.equ C_VERIFY_WORK,18432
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
.global rea_evidence_verify_flow_create
.global rea_evidence_verify_flow_step
.global rea_evidence_verify_flow_state
.global rea_evidence_verify_flow_result
.global rea_evidence_verify_flow_read_text
.global rea_evidence_verify_flow_take_value
.global rea_evidence_verify_flow_destroy

/* create(real ready Value, immutable table96).
 * Ownership moves only when a nonnegative context is returned. */
rea_evidence_verify_flow_create:
 REF_SAVE
 mov r12,rdi
 mov r13,rsi
 test r12,r12
 jz .Linvalid
 test r13,r13
 jz .Linvalid
 mov rax,r13
 add rax,96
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
 cmp qword ptr [r13+88],0
 jne .Linvalid
 mov ecx,16
.Lcreate_table:
 cmp qword ptr [r13+rcx],0
 je .Linvalid
 add ecx,8
 cmp ecx,88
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
 mov ecx,12
 cld
 rep movsq
 mov rax,REQUEST_MAGIC
 mov [rbx+C_REQUEST],rax
 mov qword ptr [rbx+C_REQUEST+8],1
 mov qword ptr [rbx+C_REQUEST+16],1
 mov qword ptr [rbx+C_REQUEST+24],1
 mov qword ptr [rbx+C_REQUEST+48],0
 mov qword ptr [rbx+C_REQUEST_LEN],64
 mov rax,rbx
 jmp .Lreturn

/* One HIA flow invocation followed by at most its one selected actual callee.
 * 0 continues; 1 committed; 2 semantic failure; 3 private failure; 4 cleanup
 * failure. It never performs cancellation or changes the original deadline. */
rea_evidence_verify_flow_step:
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
 cmp rax,3
 je .Lterminal
 cmp qword ptr [rbx+C_TEXT_PTR],0
 je .Lprotocol
 mov rdx,[rbx+C_TEXT_USED]
 cmp [rbx+C_TEXT_CAP],rdx
 jne .Lprotocol
 cmp [r12+112],rdx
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
 cmp rax,9
 je .Lstore_text
 cmp rax,10
 je .Lcopy_arena
 cmp rax,2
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
 cmp rax,2
 je .Lcommit
 cmp qword ptr [r12+40],0
 jne .Lprotocol
 cmp qword ptr [r12+88],64
 jne .Lprotocol
 mov qword ptr [rbx+C_OUT_CAP],64
 mov rdi,[rbx+C_HANDLE]
 lea rsi,[rbx+C_OUTPUT]
 mov edx,64
 call [rbx+C_TABLE+64]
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
 call [rbx+C_TABLE+72]
 mov [rbx+C_RETURN],rax
 test rax,rax
 jnz .Lack
 mov qword ptr [rbx+C_COMMITTED],1
 jmp .Lack

/* The HIA continuation chooses this exact arena span. This operation copies
 * bytes only; it never interprets a node or invents a numeric acknowledgment. */
.Lcopy_arena:
 cmp qword ptr [r12+40],0
 jne .Lprotocol
 cmp qword ptr [r12+56],96
 jne .Lprotocol
 cmp qword ptr [r12+64],0
 jne .Lprotocol
 cmp qword ptr [r12+72],0
 jne .Lprotocol
 cmp qword ptr [r12+80],0
 jne .Lprotocol
 cmp qword ptr [r12+88],96
 jne .Lprotocol
 mov qword ptr [rbx+C_OUT_CAP],96
 lea rdi,[rbx+C_OUTPUT]
 lea rsi,[rbx+C_INPUT]
 mov ecx,12
 cld
 rep movsq
 mov qword ptr [rbx+C_RETURN],96
 jmp .Lack

/* Exact whole-result allocation with offset-checked appends. The bytes,
 * total and last-chunk decision all originate in actual HIA replies. */
.Lstore_text:
 cmp qword ptr [r12+48],0
 jne .Lprotocol
 cmp qword ptr [r12+56],0
 jne .Lprotocol
 cmp qword ptr [r12+64],0
 jne .Lprotocol
 cmp qword ptr [r12+72],0
 jne .Lprotocol
 cmp qword ptr [r12+80],0
 jne .Lprotocol
 cmp qword ptr [r12+88],0
 jne .Lprotocol
 mov r15,[r12+40]
 test r15,r15
 jz .Lprotocol
 cmp r15,65536
 ja .Lprotocol
 mov r14,[r12+96]
 test r14,r14
 jle .Lprotocol
 mov r13,[r12+104]
 cmp [rbx+C_TEXT_USED],r13
 jne .Lprotocol
 cmp r13,r14
 ja .Lprotocol
 mov rax,r14
 sub rax,r13
 cmp r15,rax
 ja .Lprotocol
 xor ecx,ecx
 cmp r15,rax
 sete cl
 cmp [r12+112],rcx
 jne .Lprotocol
 mov qword ptr [rbx+C_OUT_CAP],0
 mov rax,[rbx+C_TEXT_PTR]
 test rax,rax
 jnz .Ltext_existing
 test r13,r13
 jnz .Lprotocol
 cmp qword ptr [rbx+C_TEXT_CAP],0
 jne .Lprotocol
 xor edi,edi
 mov rsi,r14
 mov edx,3
 mov r10d,0x22
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 cmp rax,-4095
 jae .Ltext_return
 mov [rbx+C_TEXT_PTR],rax
 mov [rbx+C_TEXT_CAP],r14
 jmp .Ltext_copy
.Ltext_existing:
 cmp [rbx+C_TEXT_CAP],r14
 jne .Lprotocol
.Ltext_copy:
 mov rdi,rax
 add rdi,r13
 jc .Lprotocol
 lea rsi,[rbx+C_INPUT]
 mov rcx,r15
 cld
 rep movsb
 add r13,r15
 mov [rbx+C_TEXT_USED],r13
 mov rax,r15
.Ltext_return:
 mov [rbx+C_RETURN],rax
 jmp .Lack
.Lnative:
 sub rax,3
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
 cmp rax,5
 je .Lwork_verify
 lea r8,[rbx+C_NUMBER_WORK]
 jmp .Lwork_fixed
.Lwork_verify:
 lea r8,[rbx+C_VERIFY_WORK]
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
 cmp qword ptr [rbx+C_CALLEE],3
 je .Lverify_input
 lea rdi,[rbx+C_INPUT]
 mov rsi,[rbx+C_INPUT_LEN]
 jmp .Lcall_buffers_ready
.Lverify_input:
 cmp qword ptr [r12+48],0
 jne .Lprotocol
 cmp qword ptr [r12+56],0
 jne .Lprotocol
 mov rcx,[rbx+C_INPUT_LEN]
 cmp rcx,80
 jb .Lprotocol
 cmp rcx,256
 ja .Lprotocol
 mov rdi,r8
 lea rsi,[rbx+C_INPUT]
 cld
 rep movsb
 mov rdi,[rbx+C_BORROW+16]
 mov rsi,[rbx+C_BORROW+24]
 test rdi,rdi
 jz .Lprotocol
 mov rax,[rbx+C_HANDLE]
 cmp [rax+40],rdi
 jne .Lprotocol
 cmp [rax+48],rsi
 jne .Lprotocol
.Lcall_buffers_ready:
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
 .quad 24,5,2048,65664
 .quad 32,1,0,65600
 .quad 40,2,1184,128
 .quad 48,3,512,128
 .quad 56,4,8192,32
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
rea_evidence_verify_flow_state:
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
rea_evidence_verify_flow_result:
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

/* read_text(ctx, offset, distinct output, capacity): exact original HIA
 * text bytes, available only after a complete successful or semantic result. */
rea_evidence_verify_flow_read_text:
 REF_SAVE
 mov rbx,rdi
 mov r15,rsi
 mov r13,rdx
 mov r14,rcx
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov rax,[rbx+C_STATUS]
 test rax,rax
 jz .Lagain
 cmp rax,2
 ja .Lstored_error
 cmp qword ptr [rbx+C_TEXT_PTR],0
 je .Lprotocol_return
 mov rbp,[rbx+C_TEXT_USED]
 cmp [rbx+C_TEXT_CAP],rbp
 jne .Lprotocol_return
 cmp r15,rbp
 ja .Linvalid
 sub rbp,r15
 cmp rbp,r14
 cmova rbp,r14
 call .Loutput_view
 test rax,rax
 jnz .Lreturn
 mov rdi,r13
 mov rsi,[rbx+C_TEXT_PTR]
 add rsi,r15
 jc .Linvalid
 mov rcx,rbp
 cld
 rep movsb
 mov rax,rbp
 jmp .Lreturn

/* Move a committed actual ready Value exactly once. */
rea_evidence_verify_flow_take_value:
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
rea_evidence_verify_flow_destroy:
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
 jz .Ldestroy_text
 call [rbx+C_TABLE+80]
 test rax,rax
 jnz .Ldestroy_error
 mov qword ptr [rbx+C_HANDLE],0
 mov qword ptr [rbx+C_BORROW+16],0
 mov qword ptr [rbx+C_BORROW+24],0
.Ldestroy_text:
 mov rdi,[rbx+C_TEXT_PTR]
 test rdi,rdi
 jz .Ldestroy_context
 mov rsi,[rbx+C_TEXT_CAP]
 mov eax,11
 syscall
 test rax,rax
 js .Ldestroy_error
 mov qword ptr [rbx+C_TEXT_PTR],0
 mov qword ptr [rbx+C_TEXT_CAP],0
 mov qword ptr [rbx+C_TEXT_USED],0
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
 jz .Lview_text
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
 jae .Lview_text
 cmp rax,rcx
 ja .Lcheck_invalid
.Lview_text:
 mov rcx,[rbx+C_TEXT_PTR]
 test rcx,rcx
 jz .Lview_ok
 mov rdx,[rbx+C_TEXT_CAP]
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
