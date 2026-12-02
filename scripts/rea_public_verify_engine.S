/* Copyright 2026 TrillionniumFoundation. SPDX-License-Identifier: Apache-2.0
 * Closed read-only REA owner. HIA chooses all file, parse, numeric, canonical,
 * digest and error decisions. This relay owns descriptor custody and private
 * mappings and acknowledges actual native calls. The public request supplies
 * bytes only; the closed image table and pointers are never public fields.
 * Each step performs one flow call plus at most one callee, or one pending
 * descriptor action. A completed call is never replayed after a suspension.
 */
.intel_syntax noprefix
.section .text
.equ CTX_MAGIC, 0x3130434556525248
.equ TABLE_MAGIC, 0x3130425456525248
.equ BORROW_MAGIC, 0x3130524241525248
.equ REQUEST_MAGIC, 0x3130514656525248
.equ RESPONSE_MAGIC, 0x3130524656525248
.equ STATUS_MAGIC, 0x31304f4556525248
.equ ALLOCATION_MAGIC, 0x3130524141525248
.equ CTX_SIZE,303104
.equ IO_CAP,66048
.equ C_ARENA_PTR,32
.equ C_STATUS,40
.equ C_ERROR,48
.equ C_FRAME_LEN,56
.equ C_REQUEST_LEN,64
.equ C_CALLEE,72
.equ C_INPUT_LEN,80
.equ C_ENTRY,88
.equ C_OUT_CAP,96
.equ C_OWNER_SEALED,104
.equ C_STEPS,112
.equ C_RETURN,120
.equ C_PAYLOAD,128
.equ C_TEXT_PTR,136
.equ C_TEXT_CAP,144
.equ C_TEXT_USED,152
.equ C_ARENA_CAP,160
.equ C_RAW_PTR,168
.equ C_RAW_CAP,176
.equ C_RAW_LEN,184
.equ C_FILE_WORK,192
.equ C_FILE_CAP,200
.equ C_FD_CONTEXT,208
.equ C_MANIFEST_PTR,216
.equ C_MANIFEST_LEN,224
.equ C_INPUT_PTR,232
.equ C_INPUT_CAP,240
.equ C_PARSE_NUMBER_PTR,248
.equ C_PARSE_NUMBER_CAP,256
.equ C_PARSE_OUTPUT_PTR,264
.equ C_PARSE_OUTPUT_CAP,272
.equ C_FILE_STARTED,296
.equ C_PENDING_FILE,304
.equ C_DESCRIPTOR_PENDING,312
.equ C_PUBLIC_WORKER,320
.equ C_PUBLIC_ENGINE,328
.equ C_TABLE,512
.equ C_BORROW,768
.equ C_FLOW_WORK,4096
.equ C_SHA_WORK,6144
.equ C_JS_WORK,8192
.equ C_NUMBER_WORK,9216
.equ C_VERIFY_WORK,18432
.equ C_ERROR_WORK,20480
.equ C_REQUEST,24576
.equ C_ACTION,94208
.equ C_INPUT,163840
.equ C_OUTPUT,233472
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
.global rea_public_verify_create
.global rea_public_verify_step
.global rea_public_verify_state
.global rea_public_verify_result
.global rea_public_verify_read_text
.global rea_public_verify_destroy

/* create(immutable file-policy manifest, bytes, immutable table136).
 * Initial input, raw capture, file actor and parser-number storage are carved
 * from one private zero-filled mapping. Later arena growth is separately owned.
 */
rea_public_verify_create:
 REF_SAVE
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 test r12,r12
 jz .Linvalid
 cmp r13,32
 jb .Linvalid
 mov eax,0xffffffff
 cmp r13,rax
 jae .Linvalid
 mov rax,r12
 add rax,r13
 jc .Linvalid
 test r14,r14
 jz .Linvalid
 mov rax,r14
 add rax,136
 jc .Linvalid
 mov rax,TABLE_MAGIC
 cmp [r14],rax
 jne .Linvalid
 cmp qword ptr [r14+8],1
 jne .Linvalid
 cmp qword ptr [r14+128],0
 jne .Linvalid
 mov ecx,16
.Lcreate_table:
 cmp qword ptr [r14+rcx],0
 je .Linvalid
 add ecx,8
 cmp ecx,128
 jb .Lcreate_table
 lea rbp,[r13+4224]
 mov eax,69632
 cmp rbp,rax
 cmovb rbp,rax
 add rbp,7
 and rbp,-8
 lea r15,[r13+4096]
 mov eax,8388737
 cmp r15,rax
 cmovb r15,rax
 add r15,7
 and r15,-8
 lea rsi,[r13+7]
 and rsi,-8
 add rsi,CTX_SIZE+65536+256
 add rsi,rbp
 jc .Linvalid
 add rsi,r15
 jc .Linvalid
 mov [rsp],rsi
 xor edi,edi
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
 mov rdx,[rsp]
 mov [rbx+24],rdx
 mov eax,39
 syscall
 mov [rbx+8],rax
 lea rdi,[rbx+C_TABLE]
 mov rsi,r14
 mov ecx,17
 cld
 rep movsq
 lea rdi,[rbx+CTX_SIZE]
 mov [rbx+C_MANIFEST_PTR],rdi
 mov [rbx+C_MANIFEST_LEN],r13
 mov rsi,r12
 mov rcx,r13
 rep movsb
 lea rdx,[r13+7]
 and rdx,-8
 lea rdi,[rbx+rdx+CTX_SIZE]
 mov [rbx+C_FILE_WORK],rdi
 mov [rbx+C_FILE_CAP],rbp
 mov qword ptr [rdi+144],1
 mov qword ptr [rdi+152],8388608
 add rdi,rbp
 mov [rbx+C_RAW_PTR],rdi
 mov [rbx+C_RAW_CAP],r15
 add rdi,r15
 mov [rbx+C_PARSE_NUMBER_PTR],rdi
 mov qword ptr [rbx+C_PARSE_NUMBER_CAP],65536
 add rdi,65536
 mov [rbx+C_PARSE_OUTPUT_PTR],rdi
 mov qword ptr [rbx+C_PARSE_OUTPUT_CAP],256
 lea rax,[rbx+C_INPUT]
 mov [rbx+C_INPUT_PTR],rax
 mov qword ptr [rbx+C_INPUT_CAP],IO_CAP
 mov rdi,[rbx+C_FILE_WORK]
 mov rsi,[rbx+C_FILE_CAP]
 call [rbx+C_TABLE+104]
 cmp rax,-4095
 jae .Lcreate_failed
 test rax,rax
 jz .Lcreate_failed_protocol
 mov [rbx+C_FD_CONTEXT],rax
 mov rax,REQUEST_MAGIC
 mov [rbx+C_REQUEST],rax
 mov qword ptr [rbx+C_REQUEST+8],1
 mov qword ptr [rbx+C_REQUEST+16],1
 mov qword ptr [rbx+C_REQUEST+24],1
 mov qword ptr [rbx+C_REQUEST_LEN],64
 mov rax,rbx
 jmp .Lreturn
.Lcreate_failed_protocol:
 mov rax,-71
.Lcreate_failed:
 mov r12,rax
 mov rdi,rbx
 mov rsi,[rbx+24]
 mov eax,11
 syscall
 test rax,rax
 cmovz rax,r12
 jmp .Lreturn

rea_public_verify_step:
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
 cmp qword ptr [rbx+C_DESCRIPTOR_PENDING],0
 jne .Ldescriptor_resume
 cmp qword ptr [rbx+C_PENDING_FILE],0
 jne .Lfile_resume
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
 mov rdx,[r12+32]
 or rdx,[r12+120]
 jnz .Lprotocol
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
 cmp qword ptr [rbx+C_OWNER_SEALED],1
 jne .Lprotocol
 mov eax,1
.Lterminal:
 mov [rbx+C_STATUS],rax
 jmp .Lreturn
.Laction:
 mov rax,[r12+32]
 cmp rax,1
 jb .Lprotocol
 cmp rax,15
 ja .Lprotocol
 cmp rax,2
 je .Lprotocol
 mov [rbx+C_CALLEE],rax
 cmp qword ptr [r12+120],2
 ja .Lprotocol
 mov rdx,[r12+40]
 mov rbp,rdx
 add rbp,[r12+56]
 jc .Lprotocol
 test rbp,rbp
 js .Lprotocol
 mov [rbx+C_INPUT_LEN],rbp
 cmp rbp,[rbx+C_INPUT_CAP]
 jbe .Linput_capacity
 mov rdi,[rbx+C_INPUT_PTR]
 mov rsi,[rbx+C_INPUT_CAP]
 mov rdx,rbp
 call .Lgrow_mapping
 cmp rax,-4095
 jae .Lmechanical_failure
 mov [rbx+C_INPUT_PTR],rax
 mov [rbx+C_INPUT_CAP],rbp
.Linput_capacity:
 mov rdi,[rbx+C_INPUT_PTR]
 lea rsi,[r12+128]
 mov rcx,[r12+40]
 cld
 rep movsb
 mov rcx,[r12+56]
 test rcx,rcx
 jz .Linput_ready
 mov rsi,[rbx+C_ARENA_PTR]
 mov rdx,[rbx+C_ARENA_CAP]
 cmp qword ptr [r12+120],1
 je .Lspan_raw
 cmp qword ptr [r12+120],2
 je .Lspan_file
 jmp .Lspan_selected
.Lspan_raw:
 mov rsi,[rbx+C_RAW_PTR]
 add rsi,128
 mov rdx,[rbx+C_RAW_LEN]
 jmp .Lspan_selected
.Lspan_file:
 mov rsi,[rbx+C_FILE_WORK]
 mov rdx,[rbx+C_FILE_CAP]
.Lspan_selected:
 test rsi,rsi
 jz .Lprotocol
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
 je .Lcopy_span
 cmp rax,11
 je .Lfile_begin
 cmp rax,14
 je .Lallocate
 cmp rax,1
 jne .Lnative
 /* This record describes this real exclusively-owned parsed arena, not an
  * edit lease. It cannot be supplied by caller JSON or taken into another owner. */
 cmp qword ptr [rbx+C_OWNER_SEALED],0
 jne .Lprotocol
 mov rax,[r12+40]
 or rax,[r12+48]
 or rax,[r12+56]
 or rax,[r12+64]
 or rax,[r12+72]
 or rax,[r12+80]
 or rax,[r12+120]
 jnz .Lprotocol
 cmp qword ptr [r12+88],64
 jne .Lprotocol
 mov rdx,[rbx+C_ARENA_PTR]
 test rdx,rdx
 jz .Lprotocol
 /* Exact state constant from the admitted decoder and finish contract. */
 mov rax,3544428857757094472
 cmp [rdx],rax
 jne .Lprotocol
 cmp qword ptr [rdx+40],4
 jne .Lprotocol
 cmp qword ptr [rdx+416],0
 jne .Lprotocol
 mov rax,3544428866347029064
 cmp [rdx+1024],rax
 jne .Lprotocol
 cmp qword ptr [rdx+1040],2
 jne .Lprotocol
 mov r8,[rdx+336]
 mov r9,[rdx+312]
 cmp r8,77824
 jb .Lprotocol
 test r8,7
 jnz .Lprotocol
 cmp r9,[rbx+C_ARENA_CAP]
 ja .Lprotocol
 cmp r8,r9
 ja .Lprotocol
 mov rax,r9
 sub rax,r8
 cmp rax,96
 jb .Lprotocol
 cmp qword ptr [rdx+1032],0
 je .Lprotocol
 lea rdi,[rbx+C_OUTPUT]
 mov rax,BORROW_MAGIC
 mov [rdi],rax
 mov qword ptr [rdi+8],1
 mov [rdi+16],rdx
 mov rax,[rbx+C_ARENA_CAP]
 mov [rdi+24],rax
 mov [rdi+32],r8
 mov [rdi+40],r9
 mov rax,[rdx+1032]
 mov [rdi+48],rax
 mov rax,[rbx+C_TABLE+64]
 mov [rdi+56],rax
 mov rsi,rdi
 lea rdi,[rbx+C_BORROW]
 mov ecx,8
 rep movsq
 mov qword ptr [rbx+C_OWNER_SEALED],1
 mov qword ptr [rbx+C_OUT_CAP],64
 mov qword ptr [rbx+C_RETURN],64
 jmp .Lack

.Lcopy_span:
 cmp qword ptr [r12+40],0
 jne .Lprotocol
 mov rax,[r12+56]
 test rax,rax
 jz .Lprotocol
 cmp rax,65536
 ja .Lprotocol
 cmp [r12+88],rax
 jne .Lprotocol
 mov rcx,[r12+64]
 or rcx,[r12+72]
 or rcx,[r12+80]
 jnz .Lprotocol
 mov [rbx+C_OUT_CAP],rax
 mov [rbx+C_RETURN],rax
 lea rdi,[rbx+C_OUTPUT]
 mov rsi,[rbx+C_INPUT_PTR]
 mov rcx,rax
 rep movsb
 jmp .Lack

.Lfile_begin:
 cmp qword ptr [rbx+C_FILE_STARTED],0
 jne .Lprotocol
 mov rax,[r12+40]
 or rax,[r12+48]
 or rax,[r12+56]
 or rax,[r12+64]
 or rax,[r12+72]
 or rax,[r12+80]
 or rax,[r12+120]
 jnz .Lprotocol
 cmp qword ptr [r12+88],160
 jne .Lprotocol
 mov qword ptr [rbx+C_FILE_STARTED],1
 mov qword ptr [rbx+C_PENDING_FILE],1
.Lfile_resume:
 cmp qword ptr [rbx+C_PENDING_FILE],1
 jne .Lprotocol
 cmp qword ptr [rbx+C_FD_CONTEXT],0
 je .Lprotocol
 mov rdi,[rbx+C_MANIFEST_PTR]
 mov rsi,[rbx+C_MANIFEST_LEN]
 mov rdx,[rbx+C_RAW_PTR]
 mov rcx,[rbx+C_RAW_CAP]
 mov r8,[rbx+C_FILE_WORK]
 mov r9,[rbx+C_FILE_CAP]
 call [rbx+C_TABLE+96]
 mov eax,eax
 cmp eax,0xfffffff0
 je .Lfile_action
 mov [rbx+C_RETURN],rax
 cmp eax,0xfffffffc
 jae .Lfile_terminal_error
 cmp rax,128
 jb .Lprotocol
 cmp rax,[rbx+C_RAW_CAP]
 ja .Lprotocol
 mov rdi,[rbx+C_FD_CONTEXT]
 call [rbx+C_TABLE+120]
 test rax,rax
 jnz .Lmechanical_failure
 mov qword ptr [rbx+C_FD_CONTEXT],0
 mov qword ptr [rbx+C_PENDING_FILE],0
 mov qword ptr [rbx+C_OUT_CAP],160
 lea rdi,[rbx+C_OUTPUT]
 mov rsi,[rbx+C_RAW_PTR]
 mov ecx,16
 rep movsq
 mov rdx,[rbx+C_FILE_WORK]
 xor eax,eax
 cmp qword ptr [rdx+80],0
 je .Lfile_root_absent
 mov eax,4144
.Lfile_root_absent:
 mov [rbx+C_OUTPUT+128],rax
 mov rax,[rdx+80]
 mov [rbx+C_OUTPUT+136],rax
 mov rax,[rbx+C_FILE_CAP]
 mov [rbx+C_OUTPUT+144],rax
 mov qword ptr [rbx+C_OUTPUT+152],0
 mov rax,[rbx+C_OUTPUT+120]
 mov [rbx+C_RAW_LEN],rax
 jmp .Lack
.Lfile_action:
 mov qword ptr [rbx+C_DESCRIPTOR_PENDING],1
.Ldescriptor_resume:
 cmp qword ptr [rbx+C_DESCRIPTOR_PENDING],1
 jne .Lprotocol
 cmp qword ptr [rbx+C_PENDING_FILE],1
 jne .Lprotocol
 mov rdi,[rbx+C_FD_CONTEXT]
 mov rsi,rbx
 call [rbx+C_TABLE+112]
 cmp rax,-11
 je .Ldescriptor_wait
 test rax,rax
 jnz .Lmechanical_failure
 mov qword ptr [rbx+C_DESCRIPTOR_PENDING],0
.Ldescriptor_wait:
 xor eax,eax
 jmp .Lreturn
.Lfile_terminal_error:
 mov qword ptr [rbx+C_PENDING_FILE],0
 mov qword ptr [rbx+C_OUT_CAP],160
 jmp .Lack

.Lallocate:
 cmp qword ptr [r12+40],16
 jne .Lprotocol
 mov rax,[r12+48]
 or rax,[r12+56]
 or rax,[r12+64]
 or rax,[r12+72]
 or rax,[r12+80]
 or rax,[r12+120]
 jnz .Lprotocol
 cmp qword ptr [r12+88],32
 jne .Lprotocol
 mov rsi,[rbx+C_INPUT_PTR]
 mov r13,[rsi]
 mov rbp,[rsi+8]
 test rbp,rbp
 jle .Lprotocol
 cmp r13,1
 jb .Lprotocol
 cmp r13,3
 ja .Lprotocol
 cmp r13,1
 jne .Lallocate_number
 cmp qword ptr [rbx+C_OWNER_SEALED],0
 jne .Lprotocol
 lea r14,[rbx+C_ARENA_PTR]
 lea r15,[rbx+C_ARENA_CAP]
 jmp .Lallocate_selected
.Lallocate_number:
 lea r14,[rbx+C_PARSE_NUMBER_PTR]
 lea r15,[rbx+C_PARSE_NUMBER_CAP]
 cmp r13,2
 je .Lallocate_selected
 lea r14,[rbx+C_PARSE_OUTPUT_PTR]
 lea r15,[rbx+C_PARSE_OUTPUT_CAP]
.Lallocate_selected:
 mov rdi,[r14]
 mov rsi,[r15]
 cmp rbp,rsi
 jbe .Lprotocol
 mov rdx,rbp
 call .Lgrow_mapping
 mov qword ptr [rbx+C_OUT_CAP],32
 cmp rax,-4095
 jae .Lallocation_error
 mov [r14],rax
 mov [r15],rbp
 mov rax,ALLOCATION_MAGIC
 mov [rbx+C_OUTPUT],rax
 mov [rbx+C_OUTPUT+8],r13
 mov [rbx+C_OUTPUT+16],rbp
 mov qword ptr [rbx+C_OUTPUT+24],0
 mov eax,32
.Lallocation_error:
 mov [rbx+C_RETURN],rax
 jmp .Lack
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
 mov rsi,[rbx+C_INPUT_PTR]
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
 cmp rax,3
 jb .Lprotocol
 cmp rax,8
 jbe .Lnative_general
 cmp rax,12
 je .Lnative_unique
 cmp rax,13
 je .Lnative_span_number
 cmp rax,15
 je .Lnative_error
 jmp .Lprotocol
.Lnative_general:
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
 mov rdx,[rbp]
 mov rdx,[rbx+C_TABLE+rdx]
 mov [rbx+C_ENTRY],rdx
 cmp rax,1
 je .Lwork_arena
 lea r8,[rbx+C_NUMBER_WORK]
 cmp rax,2
 je .Lwork_sha
 cmp rax,3
 je .Lwork_js
 cmp rax,5
 je .Lwork_verify
 jmp .Lwork_fixed
.Lnative_unique:
 cmp qword ptr [rbx+C_OWNER_SEALED],0
 jne .Lprotocol
 cmp qword ptr [r12+64],1
 jne .Lprotocol
 cmp qword ptr [r12+88],128
 jne .Lprotocol
 mov qword ptr [rbx+C_OUT_CAP],128
 mov rax,[rbx+C_TABLE+72]
 mov [rbx+C_ENTRY],rax
 jmp .Lwork_arena
.Lnative_span_number:
 cmp qword ptr [rbx+C_OWNER_SEALED],0
 jne .Lprotocol
 cmp qword ptr [r12+64],6
 jne .Lprotocol
 mov rax,[rbx+C_PARSE_OUTPUT_CAP]
 cmp [r12+88],rax
 jne .Lprotocol
 mov [rbx+C_OUT_CAP],rax
 mov rax,[rbx+C_TABLE+80]
 mov [rbx+C_ENTRY],rax
 mov r8,[rbx+C_PARSE_NUMBER_PTR]
 mov r9,[rbx+C_PARSE_NUMBER_CAP]
 jmp .Lwork_fixed_ready
.Lnative_error:
 cmp qword ptr [r12+64],7
 jne .Lprotocol
 cmp qword ptr [r12+88],512
 jne .Lprotocol
 mov qword ptr [rbx+C_OUT_CAP],512
 mov rax,[rbx+C_TABLE+88]
 mov [rbx+C_ENTRY],rax
 lea r8,[rbx+C_ERROR_WORK]
 mov r9d,4096
 jmp .Lwork_fixed_ready
.Lwork_verify:
 cmp qword ptr [rbx+C_OWNER_SEALED],1
 jne .Lprotocol
 lea r8,[rbx+C_VERIFY_WORK]
 jmp .Lwork_fixed
.Lwork_sha:
 lea r8,[rbx+C_SHA_WORK]
 jmp .Lwork_fixed
.Lwork_js:
 lea r8,[rbx+C_JS_WORK]
.Lwork_fixed:
 mov r9,[rbp+16]
.Lwork_fixed_ready:
 cmp [r12+80],r9
 jne .Lprotocol
 cmp qword ptr [r12+72],1
 ja .Lprotocol
 cmp qword ptr [r12+72],0
 je .Lwork_ready
 mov [rsp],r8
 mov [rsp+8],r9
 mov rdi,r8
 mov rcx,r9
 xor eax,eax
 cld
 rep stosb
 mov r8,[rsp]
 mov r9,[rsp+8]
 jmp .Lwork_ready
.Lwork_arena:
 cmp qword ptr [r12+72],0
 jne .Lprotocol
 mov r8,[rbx+C_ARENA_PTR]
 mov r9,[rbx+C_ARENA_CAP]
 test r8,r8
 jz .Lprotocol
 cmp [r12+80],r9
 jne .Lprotocol
.Lwork_ready:
 cmp qword ptr [rbx+C_CALLEE],3
 je .Lverify_input
 mov rdi,[rbx+C_INPUT_PTR]
 mov rsi,[rbx+C_INPUT_LEN]
 jmp .Lcall_buffers_ready
.Lverify_input:
 mov rax,[r12+48]
 or rax,[r12+56]
 or rax,[r12+120]
 jnz .Lprotocol
 mov rcx,[rbx+C_INPUT_LEN]
 cmp rcx,80
 jb .Lprotocol
 cmp rcx,256
 ja .Lprotocol
 mov rdi,r8
 mov rsi,[rbx+C_INPUT_PTR]
 rep movsb
 mov rdi,[rbx+C_ARENA_PTR]
 mov rsi,[rbx+C_ARENA_CAP]
.Lcall_buffers_ready:
 lea rdx,[rbx+C_OUTPUT]
 cmp qword ptr [rbx+C_CALLEE],13
 jne .Lcall_output_ready
 mov rdx,[rbx+C_PARSE_OUTPUT_PTR]
.Lcall_output_ready:
 mov rcx,[rbx+C_OUT_CAP]
 call [rbx+C_ENTRY]
 mov eax,eax
 mov [rbx+C_RETURN],rax
.Lack:
 mov rax,[rbx+C_RETURN]
 xor r15d,r15d
 lea rsi,[rbx+C_OUTPUT]
 cmp qword ptr [rbx+C_CALLEE],11
 je .Lack_file
 cmp qword ptr [rbx+C_CALLEE],13
 je .Lack_number
 cmp rax,[rbx+C_OUT_CAP]
 ja .Lack_payload
 mov r15,rax
 jmp .Lack_payload
.Lack_file:
 mov edx,0xfffffffc
 cmp rax,rdx
 jae .Lack_payload
 mov r15d,160
 jmp .Lack_payload
.Lack_number:
 mov rsi,[rbx+C_PARSE_OUTPUT_PTR]
 cmp rax,32
 jne .Lack_payload
 mov r15d,32
 cmp qword ptr [rsi+8],0
 jne .Lack_payload
 add r15,[rsi+16]
 jc .Lprotocol
 cmp r15,[rbx+C_OUT_CAP]
 ja .Lprotocol
.Lack_payload:
 cmp r15,IO_CAP-64
 ja .Lprotocol
 mov [rbx+C_PAYLOAD],r15
 lea rdi,[rbx+C_REQUEST+64]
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

.p2align 3
.Ldescriptors:
 .quad 24,5,2048,65664
 .quad 32,1,0,65600
 .quad 40,2,1184,128
 .quad 48,3,512,128
 .quad 56,4,8192,32
 .quad 64,1,0,64

/* grow_mapping(old, old logical extent, new extent). Existing separate
 * mappings use atomic mremap; initial carved buffers are copied to a new
 * actual mapping. No still-owned buffer is lost on a failed growth call. */
.Lgrow_mapping:
 push r12
 push r13
 push r14
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 test r14,r14
 jle .Lgrow_invalid
 cmp r14,r13
 jbe .Lgrow_invalid
 test r12,r12
 jz .Lgrow_new
 cmp r12,rbx
 jb .Lgrow_existing
 mov rax,rbx
 add rax,[rbx+24]
 jc .Lgrow_invalid
 cmp r12,rax
 jae .Lgrow_existing
 mov rdx,r12
 add rdx,r13
 jc .Lgrow_invalid
 cmp rdx,rax
 ja .Lgrow_invalid
 jmp .Lgrow_new
.Lgrow_existing:
 mov rdi,r12
 mov rsi,r13
 mov rdx,r14
 mov r10d,1
 xor r8d,r8d
 mov eax,25
 syscall
 jmp .Lgrow_return
.Lgrow_new:
 xor edi,edi
 mov rsi,r14
 mov edx,3
 mov r10d,0x22
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 cmp rax,-4095
 jae .Lgrow_return
 test r12,r12
 jz .Lgrow_return
 mov rdx,rax
 mov rdi,rax
 mov rsi,r12
 mov rcx,r13
 cld
 rep movsb
 mov rax,rdx
 jmp .Lgrow_return
.Lgrow_invalid:
 mov rax,-22
.Lgrow_return:
 pop r14
 pop r13
 pop r12
 ret
/* state(ctx, distinct output, capacity>=64): the exact private mechanical
 * status, last call return, and custody counters. No synthetic HIA outcome. */
rea_public_verify_state:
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
 mov rax,[rbx+C_OWNER_SEALED]
 mov [r13+40],rax
 xor eax,eax
 cmp qword ptr [rbx+C_ARENA_PTR],0
 setne al
 mov [r13+48],rax
 mov rax,[rbx+C_STEPS]
 mov [r13+56],rax
 mov eax,64
 jmp .Lreturn

/* Copy only a complete terminal frame returned by the actual HIA flow. */
rea_public_verify_result:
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
rea_public_verify_read_text:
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


/* Exclusive destruction works between any two synchronous steps, including
 * a pending descriptor admission. Sticky failed cleanup retains its pointer. */
rea_public_verify_destroy:
 REF_SAVE
 mov rbx,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov qword ptr [rbx+C_STATUS],4
 mov rdi,[rbx+C_FD_CONTEXT]
 test rdi,rdi
 jz .Ldestroy_mappings
 call [rbx+C_TABLE+120]
 test rax,rax
 jnz .Ldestroy_error
 mov qword ptr [rbx+C_FD_CONTEXT],0
.Ldestroy_mappings:
 lea r12,[rip+.Lowned_mappings]
 mov r13d,5
.Ldestroy_mapping:
 mov r14,[r12]
 mov r15,[r12+8]
 mov rdi,[rbx+r14]
 test rdi,rdi
 jz .Ldestroy_next
 cmp rdi,rbx
 jb .Ldestroy_separate
 mov rax,rbx
 add rax,[rbx+24]
 jc .Ldestroy_protocol
 cmp rdi,rax
 jb .Ldestroy_clear
.Ldestroy_separate:
 mov rsi,[rbx+r15]
 mov eax,11
 syscall
 test rax,rax
 js .Ldestroy_error
.Ldestroy_clear:
 mov qword ptr [rbx+r14],0
 mov qword ptr [rbx+r15],0
.Ldestroy_next:
 add r12,16
 dec r13
 jnz .Ldestroy_mapping
 mov rdi,rbx
 mov rsi,[rbx+24]
 mov eax,11
 syscall
 test rax,rax
 js .Ldestroy_error
 xor eax,eax
 jmp .Lreturn
.Ldestroy_protocol:
 mov rax,-71
.Ldestroy_error:
 mov [rbx+C_ERROR],rax
 jmp .Lreturn
.p2align 3
.Lowned_mappings:
 .quad C_ARENA_PTR,C_ARENA_CAP
 .quad C_TEXT_PTR,C_TEXT_CAP
 .quad C_INPUT_PTR,C_INPUT_CAP
 .quad C_PARSE_NUMBER_PTR,C_PARSE_NUMBER_CAP
 .quad C_PARSE_OUTPUT_PTR,C_PARSE_OUTPUT_CAP

.Lidentity:
 test rbx,rbx
 jz .Lcheck_invalid
 mov rax,CTX_MAGIC
 cmp [rbx],rax
 jne .Lcheck_invalid
 cmp [rbx+16],rbx
 jne .Lcheck_invalid
 cmp qword ptr [rbx+24],CTX_SIZE
 jb .Lcheck_invalid
 mov rax,rbx
 add rax,[rbx+24]
 jc .Lcheck_invalid
 mov eax,39
 syscall
 cmp [rbx+8],rax
 jne .Lcheck_invalid
 xor eax,eax
 ret

/* Exported output views must be disjoint from all real owned allocations. */
.Loutput_view:
 test r13,r13
 jz .Lcheck_invalid
 cmp r14,rbp
 jb .Lcheck_short
 mov rax,r13
 add rax,rbp
 jc .Lcheck_invalid
 mov rdx,rbx
 add rdx,[rbx+24]
 jc .Lcheck_invalid
 cmp r13,rdx
 jae .Lview_owned
 cmp rax,rbx
 ja .Lcheck_invalid
.Lview_owned:
 lea r8,[rip+.Lowned_mappings]
 mov r9d,5
.Lview_mapping:
 mov rdx,[r8]
 mov rcx,[rbx+rdx]
 test rcx,rcx
 jz .Lview_next
 mov rdx,[r8+8]
 mov rdx,[rbx+rdx]
 add rdx,rcx
 jc .Lcheck_invalid
 cmp r13,rdx
 jae .Lview_next
 cmp rax,rcx
 ja .Lcheck_invalid
.Lview_next:
 add r8,16
 dec r9
 jnz .Lview_mapping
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
.Lmechanical_failure:
 mov [rbx+C_ERROR],rax
 mov qword ptr [rbx+C_STATUS],3
 mov qword ptr [rbx+C_FRAME_LEN],0
 mov eax,3
 jmp .Lreturn
.Lprotocol:
 mov rax,-71
 jmp .Lmechanical_failure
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
.Lprotocol_return:
 mov rax,-71
.Lreturn:
 REF_EXIT
.section .note.GNU-stack,"",@progbits
