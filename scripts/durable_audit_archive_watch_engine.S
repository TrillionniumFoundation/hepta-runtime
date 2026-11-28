/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Closed mechanical relay for the HIA content-scope owner. The retained table
 * contains only verified immutable entries and one real process-wide counter.
 * Composite descriptor integers are borrowed from an owning immutable layout.
 * That owner outlives this context; destroy is exclusive after all invocations.
 * All construction, lost-watch and optional-token decisions remain in HIA.
 */
.intel_syntax noprefix
.section .text
.equ MAGIC, 0x31434d5741415248
.equ TABLE_MAGIC, 0x31544d5741415248
.equ REQUEST, 0x31514d5741415248
.equ RESPONSE, 0x31524d5741415248
.equ ACTION, 0x31414d5741415248
.equ TOTAL, 8192
.equ C_MODE, 24
.equ C_COUNT, 32
.equ C_LOCK, 40
.equ C_ERROR, 48
.equ C_WATCH, 56
.equ C_BORROW, 64
.equ C_SEQUENCE, 72
.equ C_CALLS, 80
.equ C_TABLE, 128
.equ C_INPUT, 256
.equ C_OUTPUT, 320
.equ C_CAPTURE, 448
.equ C_FDS, 512
.equ C_WORK, 4096
.macro SAVE
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 sub rsp,40
.endm
.macro RETURN
 add rsp,40
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
 ret
.endm
.global durable_audit_archive_watch_create
.global durable_audit_archive_watch_invoke
.global durable_audit_archive_watch_destroy

/* create(table96, mode 0=shared flat/1=composite, borrowed_fds, count).
 * The table is magic,size96,version1,zero; scope HIA,watch HIA,watch create,
 * invoke,destroy,counter_allocate,the actual shared counter context,zero.
 * Creating this mechanical context neither allocates a serial nor installs
 * a watch. The actual HIA owner performs those effects on first invocation.
 */
durable_audit_archive_watch_create:
 SAVE
 mov r13,rdi
 mov r14,rsi
 mov r15,rdx
 mov rbp,rcx
 test r13,r13
 jz .Linvalid
 cmp r14,1
 ja .Linvalid
 cmp rbp,258
 ja .Linvalid
 test r14,r14
 jnz .Lcreate_count
 test rbp,rbp
 jnz .Linvalid
.Lcreate_count:
 test rbp,rbp
 jz .Lcreate_table
 test r15,r15
 jz .Linvalid
 mov rax,rbp
 shl rax,3
 add rax,r15
 jc .Linvalid
 xor ebx,ebx
.Lcreate_fds:
 mov rax,[r15+rbx*8]
 test rax,rax
 js .Linvalid
 cmp rax,2147483647
 ja .Linvalid
 inc rbx
 cmp rbx,rbp
 jb .Lcreate_fds
.Lcreate_table:
 mov rax,TABLE_MAGIC
 cmp [r13],rax
 jne .Linvalid
 cmp qword ptr [r13+8],96
 jne .Linvalid
 cmp qword ptr [r13+16],1
 jne .Linvalid
 mov rax,[r13+24]
 or rax,[r13+88]
 jnz .Linvalid
 mov ecx,32
.Lcreate_entries:
 cmp qword ptr [r13+rcx],0
 je .Linvalid
 add ecx,8
 cmp ecx,88
 jb .Lcreate_entries
 xor edi,edi
 mov esi,TOTAL
 mov edx,3
 mov r10d,0x22
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 cmp rax,-4095
 jae .Lreturn
 mov r12,rax
 mov rdx,MAGIC
 mov [r12],rdx
 mov [r12+16],r12
 mov eax,39
 syscall
 mov [r12+8],rax
 mov [r12+C_MODE],r14
 mov [r12+C_COUNT],rbp
 lea rdi,[r12+C_TABLE]
 mov rsi,r13
 mov ecx,96
 cld
 rep movsb
 lea rdi,[r12+C_FDS]
 mov rsi,r15
 mov rcx,rbp
 rep movsq
 mov rax,r12
 jmp .Lreturn

/* invoke(ctx, operation 1=construct/2=version, borrowed_flat_fd, out, cap).
 * Concurrent valid calls serialize through the actual native futex mutex.
 * The external owner keeps every caller/context and borrowed flat FD alive.
 */
durable_audit_archive_watch_invoke:
 SAVE
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 mov r15,rcx
 mov [rsp],r8
 cmp r13,1
 jb .Linvalid
 cmp r13,2
 ja .Linvalid
 test r15,r15
 jz .Linvalid
 cmp r8,64
 jb .Linvalid
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov rdi,r15
 mov rsi,[rsp]
 call .Lexternal
 test eax,eax
 jnz .Linvalid
 lea rdi,[r12+C_LOCK]
 call .Llock
 test rax,rax
 jnz .Lreturn
 mov rax,[r12+C_ERROR]
 test rax,rax
 jnz .Linvoke_unlock
 mov rdi,r12
 mov rsi,r13
 mov rdx,r14
 call .Lrun
 mov [rsp+8],rax
 cmp rax,64
 jne .Linvoke_saved
 mov rdi,r15
 lea rsi,[r12+C_OUTPUT]
 mov ecx,64
 cld
 rep movsb
.Linvoke_saved:
 mov rax,[rsp+8]
.Linvoke_unlock:
 mov [rsp+8],rax
 lea rdi,[r12+C_LOCK]
 call .Lunlock
 mov rax,[rsp+8]
 jmp .Lreturn

/* run is entered with the context mutex held. Every effect is fixed and
 * acknowledges the actual return from its original captured child entry.
 */
.Lrun:
 SAVE
 mov r12,rdi
 mov [r12+C_BORROW],rdx
 lea rbx,[r12+C_WORK]
 mov rax,REQUEST
 mov [r12+C_INPUT],rax
 mov [r12+C_INPUT+8],rsi
 mov rax,[r12+C_MODE]
 mov [r12+C_INPUT+16],rax
 mov rax,[r12+C_COUNT]
 mov [r12+C_INPUT+24],rax
.Lrun_call:
 lea rdi,[r12+C_INPUT]
 mov esi,32
 lea rdx,[r12+C_OUTPUT]
 mov ecx,64
 mov r8,rbx
 mov r9d,4096
 inc qword ptr [r12+C_CALLS]
 call [r12+C_TABLE+32]
 cmp rax,64
 je .Lrun_complete
 mov edx,0xffffffe0
 cmp rax,rdx
 jne .Lparent_status
 mov rax,ACTION
 cmp [rbx+256],rax
 jne .Lprotocol
 mov rax,[r12+C_SEQUENCE]
 add rax,1
 jc .Lprotocol
 cmp [rbx+264],rax
 jne .Lprotocol
 cmp qword ptr [rbx+288],512
 jne .Lprotocol
 cmp qword ptr [rbx+304],640
 jne .Lprotocol
 mov rdx,[rbx+320]
 or rdx,[rbx+328]
 or rdx,[rbx+336]
 or rdx,[rbx+344]
 jnz .Lprotocol
 mov [r12+C_SEQUENCE],rax
 lea rdi,[r12+C_CAPTURE]
 lea rsi,[rbx+256]
 mov ecx,64
 cld
 rep movsb
 mov r13,[rbx+272]
 cmp r13,1
 je .Lcounter
 cmp r13,2
 je .Lnew_watch
 cmp r13,3
 je .Linvoke_watch
 cmp r13,4
 je .Ldrop_watch
 jmp .Lprotocol

.Lcounter:
 cmp qword ptr [rbx+280],0
 jne .Lprotocol
 cmp qword ptr [rbx+296],32
 jne .Lprotocol
 cmp qword ptr [rbx+312],32
 jne .Lprotocol
 mov rax,0x3151535741415248
 cmp [rbx+512],rax
 jne .Lprotocol
 cmp qword ptr [rbx+520],1
 jne .Lprotocol
 cmp qword ptr [rbx+536],0
 jne .Lprotocol
 mov rsi,[rbx+528]
 cmp rsi,[r12+C_COUNT]
 jne .Lprotocol
 mov rdi,[r12+C_TABLE+80]
 lea rdx,[rbx+640]
 mov ecx,32
 call [r12+C_TABLE+72]
 jmp .Leffect_result

.Lnew_watch:
 cmp qword ptr [rbx+280],0
 jne .Lprotocol
 mov rax,[rbx+296]
 or rax,[rbx+312]
 or rax,[r12+C_WATCH]
 jnz .Lprotocol
 mov rdi,[r12+C_TABLE+40]
 call [r12+C_TABLE+48]
 test rax,rax
 js .Leffect_result
 jz .Lprotocol
 mov [r12+C_WATCH],rax
 xor eax,eax
 jmp .Leffect_result

.Linvoke_watch:
 cmp qword ptr [rbx+296],64
 jne .Lprotocol
 cmp qword ptr [rbx+312],112
 jne .Lprotocol
 cmp qword ptr [r12+C_WATCH],0
 je .Lprotocol
 mov rax,[rbx+280]
 mov r9,-1
 test rax,rax
 jnz .Lcomposite_directory
 cmp qword ptr [r12+C_MODE],0
 jne .Lwatch_arguments
 mov r9,[r12+C_BORROW]
 jmp .Lwatch_arguments
.Lcomposite_directory:
 cmp qword ptr [r12+C_MODE],1
 jne .Lprotocol
 cmp rax,[r12+C_COUNT]
 ja .Lprotocol
 dec rax
 mov r9,[r12+rax*8+C_FDS]
.Lwatch_arguments:
 mov rdi,[r12+C_WATCH]
 lea rsi,[rbx+512]
 mov edx,64
 lea rcx,[rbx+640]
 mov r8d,112
 call [r12+C_TABLE+56]
 jmp .Leffect_result

.Ldrop_watch:
 cmp qword ptr [rbx+280],0
 jne .Lprotocol
 mov rax,[rbx+296]
 or rax,[rbx+312]
 jnz .Lprotocol
 mov rdi,[r12+C_WATCH]
 test rdi,rdi
 jz .Lprotocol
 call [r12+C_TABLE+64]
 test rax,rax
 jnz .Ldrop_failed
 mov qword ptr [r12+C_WATCH],0
 jmp .Leffect_result
.Ldrop_failed:
 mov [r12+C_ERROR],rax
 jmp .Leffect_result

.Leffect_result:
 mov r14,rax
 xor r15d,r15d
 test rax,rax
 js .Leffect_errno
 cmp rax,[rbx+312]
 jbe .Lack_capture
 /* Preserve exact non-length HIA results; no empty successful ACK is made. */
 mov [r12+C_ERROR],rax
 jmp .Lrun_return
.Leffect_errno:
 neg rax
 cmp rax,4095
 ja .Lprotocol
 mov r15,rax
 xor r14d,r14d
.Lack_capture:
 xor ecx,ecx
.Lack_compare:
 mov rax,[r12+rcx+C_CAPTURE]
 cmp [rbx+rcx+256],rax
 jne .Lprotocol
 add ecx,8
 cmp ecx,64
 jb .Lack_compare
 mov rax,[rbx+320]
 or rax,[rbx+328]
 or rax,[rbx+336]
 or rax,[rbx+344]
 jnz .Lprotocol
 mov rax,[r12+C_SEQUENCE]
 mov [rbx+320],rax
 mov [rbx+328],r14
 mov [rbx+336],r15
 jmp .Lrun_call
.Lrun_complete:
 mov rax,RESPONSE
 cmp [r12+C_OUTPUT],rax
 jne .Lprotocol
 mov rax,[r12+C_INPUT+8]
 cmp [r12+C_OUTPUT+24],rax
 jne .Lprotocol
 mov rax,[r12+C_MODE]
 cmp [r12+C_OUTPUT+32],rax
 jne .Lprotocol
 cmp qword ptr [r12+C_OUTPUT+8],2
 ja .Lprotocol
 mov rax,[r12+C_ERROR]
 test rax,rax
 jnz .Lrun_return
 mov eax,64
 jmp .Lrun_return
.Lprotocol:
 mov rax,-71
 mov [r12+C_ERROR],rax
.Lparent_status:
 mov [r12+C_ERROR],rax
.Lrun_return:
 RETURN

/* destroy requires unique outside ownership and all callers already joined.
 * A failed or unknown child destroy retains this context and its sticky error.
 * Composite directory handles are borrowed and are never closed here.
 */
durable_audit_archive_watch_destroy:
 SAVE
 mov r12,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 lea rdi,[r12+C_LOCK]
 call .Llock
 test rax,rax
 jnz .Lreturn
 mov rax,[r12+C_ERROR]
 test rax,rax
 jnz .Ldestroy_unlock
 mov rdi,r12
 mov esi,3
 mov rdx,-1
 call .Lrun
 cmp rax,64
 jne .Ldestroy_unlock
 cmp qword ptr [r12+C_WATCH],0
 jne .Ldestroy_protocol
 cmp qword ptr [r12+C_WORK+176],1
 jne .Ldestroy_protocol
 cmp qword ptr [r12+C_OUTPUT+8],1
 jne .Ldestroy_protocol
 mov qword ptr [r12],0
 mov qword ptr [r12+16],0
 mov rdi,r12
 mov esi,TOTAL
 mov eax,11
 syscall
 test rax,rax
 jz .Lreturn
 mov rdx,MAGIC
 mov [r12],rdx
 mov [r12+16],r12
 mov [r12+C_ERROR],rax
 jmp .Ldestroy_unlock
.Ldestroy_protocol:
 mov rax,-71
 mov [r12+C_ERROR],rax
.Ldestroy_unlock:
 mov [rsp],rax
 lea rdi,[r12+C_LOCK]
 call .Lunlock
 mov rax,[rsp]
 jmp .Lreturn

.Llock:
 mov r9,rdi
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [r9],edx
 je .Llock_success
.Llock_contended:
 mov eax,2
 xchg dword ptr [r9],eax
 test eax,eax
 jz .Llock_success
 mov rdi,r9
 mov esi,128
 mov edx,2
 xor r10d,r10d
 xor r8d,r8d
 mov eax,202
 syscall
 test rax,rax
 jz .Llock_contended
 cmp rax,-4
 je .Llock_contended
 cmp rax,-11
 je .Llock_contended
 ret
.Llock_success:
 xor eax,eax
 ret
.Lunlock:
 xor eax,eax
 xchg dword ptr [rdi],eax
 cmp eax,2
 jne .Lunlock_done
 mov esi,129
 mov edx,1
 xor r10d,r10d
 xor r8d,r8d
 mov eax,202
 syscall
.Lunlock_done:
 ret

.Lidentity:
 test r12,r12
 jz .Lidentity_bad
 mov rax,MAGIC
 cmp [r12],rax
 jne .Lidentity_bad
 cmp [r12+16],r12
 jne .Lidentity_bad
 mov eax,39
 syscall
 cmp [r12+8],rax
 jne .Lidentity_bad
 xor eax,eax
 ret
.Lidentity_bad:
 mov rax,-22
 ret
.Lexternal:
 mov rdx,rdi
 add rdx,rsi
 jc .Lexternal_bad
 lea rax,[r12+TOTAL]
 cmp rdi,rax
 jae .Lexternal_ok
 cmp rdx,r12
 ja .Lexternal_bad
.Lexternal_ok:
 xor eax,eax
 ret
.Lexternal_bad:
 mov eax,1
 ret
.Linvalid:
 mov rax,-22
.Lreturn:
 RETURN
.section .note.GNU-stack,"",@progbits
