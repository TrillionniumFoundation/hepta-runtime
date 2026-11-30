/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Closed synchronous component relay for the actual Archive owners.
 * Filesystem and content-watch policy stays in the retained HIA images. This adapter
 * calls only the fixed metadata/anchor/publication/record edges admitted by
 * the corresponding existing descriptor engine. No public pointers or FDs.
 * The verified image table outlives this context. Calls and destruction
 * require an exclusive outer owner; no foreign callbacks or async children.
 */
.intel_syntax noprefix
.section .text
.equ MAGIC, 0x3230474f41415248
.equ TABLE_MAGIC, 0x3230544f41415248
.equ TOTAL, 4493312
.equ L_WORK, 4096
.equ A_WORK, 1052672
.equ M_WORK, 1069056
.equ P_WORK, 2117632
.equ R_WORK, 3166208
.equ R_OUT, 4214784
.equ L_OUT, 4477056
.equ A_OUT, 4481536
.equ M_OUT, 4481728
.equ P_OUT, 4486112
.equ C_TABLE, 256
.equ C_INPUT, 1024
.equ C_SCOPE, 96
.equ W_OUT, 1152
.equ W_FDS, 1536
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
.global durable_audit_archive_watched_owner_create
.global durable_audit_archive_watched_owner_invoke
.global durable_audit_archive_watched_owner_destroy

/* create(verified_384_byte_table, borrowed_root_fd, borrowed_legacy_fd).
 * Allocation success returns a retained context, including an initialization
 * error context, so cleanup custody is never lost. invoke reports that error.
 */
durable_audit_archive_watched_owner_create:
 SAVE
 mov r13,rdi
 mov r14,rsi
 mov r15,rdx
 test r13,r13
 jz .Linvalid
 test r14,r14
 js .Linvalid
 test r15,r15
 js .Linvalid
 mov rax,TABLE_MAGIC
 cmp [r13],rax
 jne .Linvalid
 cmp qword ptr [r13+8],384
 jne .Linvalid
 cmp qword ptr [r13+16],2
 jne .Linvalid
 cmp qword ptr [r13+24],0
 jne .Linvalid
 mov ecx,32
.Ltable_entries:
 cmp qword ptr [r13+rcx],0
 je .Linvalid
 add ecx,8
 cmp ecx,256
 jb .Ltable_entries
 mov rax,0x31544d5741415248
 cmp [r13+256],rax
 jne .Linvalid
 cmp qword ptr [r13+264],96
 jne .Linvalid
 cmp qword ptr [r13+272],1
 jne .Linvalid
 mov rax,[r13+280]
 or rax,[r13+344]
 or rax,[r13+368]
 or rax,[r13+376]
 jnz .Linvalid
 mov ecx,288
.Ltable_watch_entries:
 cmp qword ptr [r13+rcx],0
 je .Linvalid
 add ecx,8
 cmp ecx,344
 jb .Ltable_watch_entries
 cmp qword ptr [r13+352],0
 je .Linvalid
 cmp qword ptr [r13+360],0
 je .Linvalid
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
 mov qword ptr [r12+64],-1
 mov qword ptr [r12+72],-1
 mov eax,39
 syscall
 mov [r12+8],rax
 lea rdi,[r12+C_TABLE]
 mov rsi,r13
 mov ecx,384
 cld
 rep movsb
 mov rdi,r14
 mov esi,1030
 xor edx,edx
 mov eax,72
 syscall
 cmp rax,-4095
 jae .Lcreate_error
 mov [r12+64],rax
 mov rdi,r15
 mov esi,1030
 xor edx,edx
 mov eax,72
 syscall
 cmp rax,-4095
 jae .Lcreate_error
 mov [r12+72],rax
 xor edi,edi
 lea rsi,[r12+L_WORK]
 mov edx,1048576
 mov rcx,[r12+64]
 mov r8,[r12+72]
 call [r12+C_TABLE+72]
 test rax,rax
 jle .Lcreate_error
 mov [r12+32],rax
 xor edi,edi
 lea rsi,[r12+A_WORK]
 mov edx,16384
 mov rcx,[r12+64]
 call [r12+C_TABLE+112]
 test rax,rax
 jle .Lcreate_error
 mov [r12+40],rax
 mov rax,r12
 jmp .Lreturn
.Lcreate_error:
 test rax,rax
 jnz .Lcreate_record_error
 mov rax,-71
.Lcreate_record_error:
 mov [r12+24],rax
 mov rax,r12
 jmp .Lreturn

/* invoke(ctx, role 0=layout/1=retained anchor, request, 32, output, capacity).
 * Complete input is captured before any effect. The output may overlap that
 * caller input, but neither buffer may overlap this owner's mutable storage.
 */
durable_audit_archive_watched_owner_invoke:
 SAVE
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 mov r15,r8
 mov [rsp],r9
 cmp r13,1
 ja .Linvalid
 cmp rcx,32
 jne .Linvalid
 test r14,r14
 jz .Linvalid
 test r15,r15
 jz .Linvalid
 mov ebx,4480
 test r13,r13
 jz .Linvoke_capacity
 mov ebx,192
.Linvoke_capacity:
 cmp r9,rbx
 jb .Linvalid
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov rdi,r14
 mov esi,32
 call .Lexternal
 test eax,eax
 jnz .Linvalid
 mov rdi,r15
 mov rsi,[rsp]
 call .Lexternal
 test eax,eax
 jnz .Linvalid
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [r12+16],edx
 jne .Lbusy
 mov rax,[r12+24]
 test rax,rax
 jnz .Linvoke_unlock
 lea rdi,[r12+C_INPUT]
 mov rsi,r14
 mov ecx,32
 cld
 rep movsb
 mov rdi,r12
 mov rsi,r13
 lea rdx,[r12+C_INPUT]
 mov ecx,32
 call .Lrun
 mov rbp,rax
 test rax,rax
 js .Linvoke_result
 cmp rax,rbx
 ja .Linvoke_result
 mov rdi,r15
 lea rsi,[r12+L_OUT]
 test r13,r13
 jz .Linvoke_copy
 lea rsi,[r12+A_OUT]
.Linvoke_copy:
 mov rcx,rax
 cld
 rep movsb
.Linvoke_result:
 mov rax,rbp
.Linvoke_unlock:
 mov dword ptr [r12+16],0
 jmp .Lreturn

/* run(ctx, fixed role 0..3, exact input, size).
 * Nested edges are synchronous and fixed:
 * layout -> metadata / retained anchor / publication / retained scope watcher,
 * publication -> metadata, metadata or anchor -> records.
 */
.Lrun:
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 sub rsp,72
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 mov r15,rcx
 cmp r13,3
 ja .Lrun_invalid
 lea rbx,[r12+L_WORK]
 lea rbp,[r12+L_OUT]
 mov qword ptr [rsp],1048576
 mov qword ptr [rsp+8],4480
 cmp r13,0
 je .Lrun_located
 lea rbx,[r12+A_WORK]
 lea rbp,[r12+A_OUT]
 mov qword ptr [rsp],16384
 mov qword ptr [rsp+8],192
 cmp r13,1
 je .Lrun_located
 lea rbx,[r12+M_WORK]
 lea rbp,[r12+M_OUT]
 mov qword ptr [rsp],1048576
 mov qword ptr [rsp+8],4384
 cmp r13,2
 je .Lrun_located
 lea rbx,[r12+P_WORK]
 lea rbp,[r12+P_OUT]
 mov qword ptr [rsp+8],128
.Lrun_located:
 imul rax,r13,40
 lea rax,[r12+rax+C_TABLE+72]
 mov [rsp+24],rax
 cmp r13,2
 jb .Lrun_existing
 cmp qword ptr [r12+r13*8+32],0
 jne .Lrun_busy
 mov rdi,rbx
 mov rcx,[rsp]
 xor eax,eax
 cld
 rep stosb
 xor edi,edi
 mov rsi,rbx
 mov rdx,[rsp]
 mov rcx,[r12+64]
 mov rax,[rsp+24]
 call [rax]
 test rax,rax
 jle .Lrun_create_failure
 mov [r12+r13*8+32],rax
.Lrun_existing:
 mov rax,[r12+r13*8+32]
 test rax,rax
 jle .Lrun_broken
 mov [rsp+16],rax
.Lrun_call:
 mov rdi,r14
 mov rsi,r15
 mov rdx,rbp
 mov rcx,[rsp+8]
 mov r8,rbx
 mov r9,[rsp]
 inc qword ptr [r12+80]
 call [r12+r13*8+C_TABLE+32]
 mov edx,0xffffffe0
 cmp rax,rdx
 jne .Lrun_terminal
 mov rdi,[rsp+16]
 mov rax,[rsp+24]
 call [rax+8]
 test rax,rax
 jz .Lrun_call
 cmp rax,1
 jne .Lrun_terminal
 mov rax,[rbx+272]
 mov [rsp+40],rax
 test r13,r13
 jnz .Lchild_nonlayout
 cmp rax,100
 je .Lchild_metadata
 cmp rax,101
 je .Lchild_anchor
 cmp rax,102
 je .Lchild_publication
 cmp rax,103
 je .Lchild_watch_construct
 cmp rax,104
 je .Lchild_watch_drop
 cmp rax,105
 je .Lchild_watch_query
 cmp rax,106
 je .Lchild_watch_flat
 jmp .Lchild_bad

/* The layout's descriptor engine has already admitted and captured this
 * exact watch edge. No borrowed FD originates in a caller request.
 */
.Lchild_watch_construct:
 cmp qword ptr [r12+C_SCOPE],0
 jne .Lchild_bad
 mov rdi,[r12+32]
 lea rsi,[r12+W_FDS]
 mov edx,2064
 call [r12+C_TABLE+360]
 cmp rax,258
 jne .Lwatch_child_failure
 lea rdi,[r12+C_TABLE+256]
 mov esi,1
 lea rdx,[r12+W_FDS]
 mov ecx,258
 call [r12+C_TABLE+232]
 test rax,rax
 jle .Lwatch_child_failure
 mov [r12+C_SCOPE],rax
 mov rdi,rax
 mov esi,1
 mov rdx,-1
 lea rcx,[r12+W_OUT]
 mov r8d,64
 inc qword ptr [r12+88]
 call [r12+C_TABLE+240]
 cmp rax,64
 jne .Lwatch_child_failure
 mov rdx,0x31524d5741415248
 cmp [r12+W_OUT],rdx
 jne .Lchild_bad
 cmp qword ptr [r12+W_OUT+24],1
 jne .Lchild_bad
 cmp qword ptr [r12+W_OUT+32],1
 jne .Lchild_bad
 cmp qword ptr [r12+W_OUT+56],1
 jne .Lchild_bad
 cmp qword ptr [r12+W_OUT+8],1
 ja .Lchild_bad
 jne .Lwatch_child_result
 /* HIA has returned unavailable. Dispose only this empty construction
  * context; the exact HIA response in W_OUT remains the parent's input.
  */
 mov rdi,[r12+C_SCOPE]
 call [r12+C_TABLE+248]
 test rax,rax
 jnz .Lwatch_cleanup_failure
 mov qword ptr [r12+C_SCOPE],0
 mov eax,64
 jmp .Lwatch_child_result
.Lchild_watch_drop:
 mov rdi,[r12+C_SCOPE]
 test rdi,rdi
 jz .Lchild_bad
 inc qword ptr [r12+88]
 call [r12+C_TABLE+248]
 test rax,rax
 jnz .Lwatch_cleanup_failure
 mov qword ptr [r12+C_SCOPE],0
 jmp .Lwatch_child_result
.Lchild_watch_query:
 mov rdi,[r12+C_SCOPE]
 test rdi,rdi
 jz .Lchild_bad
 mov rdx,-1
 jmp .Lwatch_query_call
.Lchild_watch_flat:
 mov rdi,[r12+C_TABLE+352]
 test rdi,rdi
 jz .Lchild_bad
 mov rdx,[r12+72]
.Lwatch_query_call:
 mov esi,2
 lea rcx,[r12+W_OUT]
 mov r8d,64
 inc qword ptr [r12+88]
 call [r12+C_TABLE+240]
.Lwatch_child_result:
 lea rsi,[r12+W_OUT]
 jmp .Lchild_result
.Lwatch_child_failure:
 test rax,rax
 js .Lchild_errno
 jmp .Lchild_bad
.Lwatch_cleanup_failure:
 mov [r12+24],rax
 jmp .Lwatch_child_failure

.Lchild_nonlayout:
 cmp rax,100
 jne .Lchild_bad
 cmp r13,3
 je .Lchild_metadata
 jmp .Lchild_records
.Lchild_metadata:
 mov esi,2
 mov qword ptr [rsp+48],M_OUT
 jmp .Lchild_run
.Lchild_anchor:
 mov esi,1
 mov qword ptr [rsp+48],A_OUT
 jmp .Lchild_run
.Lchild_publication:
 mov esi,3
 mov qword ptr [rsp+48],P_OUT
.Lchild_run:
 mov rdi,r12
 mov rdx,[rbx+288]
 add rdx,rbx
 mov rcx,[rbx+296]
 inc qword ptr [r12+88]
 call .Lrun
 mov rsi,[rsp+48]
 add rsi,r12
 jmp .Lchild_result
.Lchild_records:
 mov rdx,[rbx+288]
 add rdx,rbx
 mov [rsp+48],rdx
 mov rax,8704
 mov ecx,128
 cmp r13,1
 je .Lrecords_capacity
 cmp qword ptr [rbx+296],24
 jb .Lchild_bad
 mov rax,[rdx+16]
 cmp rax,65536
 ja .Lchild_bad
 shl rax,2
 add rax,512
 mov ecx,262272
.Lrecords_capacity:
 mov [rsp+56],rax
 mov [rsp+64],rcx
 lea rdi,[r12+R_WORK]
 mov rcx,rax
 xor eax,eax
 cld
 rep stosb
 mov rdi,[rsp+48]
 mov rsi,[rbx+296]
 lea rdx,[r12+R_OUT]
 mov rcx,[rsp+64]
 lea r8,[r12+R_WORK]
 mov r9,[rsp+56]
 inc qword ptr [r12+88]
 inc qword ptr [r12+80]
 call [r12+C_TABLE+64]
 lea rsi,[r12+R_OUT]
.Lchild_result:
 test rax,rax
 js .Lchild_errno
 cmp rax,[rbx+312]
 ja .Lchild_bad
 mov [rsp+32],rax
 mov rdi,[rbx+304]
 add rdi,rbx
 mov rcx,rax
 cld
 rep movsb
 mov rdi,[rsp+16]
 mov rsi,[rsp+32]
 xor edx,edx
 mov rax,[rsp+24]
 call [rax+16]
 test rax,rax
 jz .Lrun_call
 jmp .Lrun_terminal
.Lchild_errno:
 neg rax
 cmp rax,4095
 ja .Lchild_bad
 mov rdx,rax
 jmp .Lchild_ack_error
.Lchild_bad:
 mov edx,71
.Lchild_ack_error:
 mov rdi,[rsp+16]
 xor esi,esi
 mov rax,[rsp+24]
 call [rax+16]
 test rax,rax
 jz .Lrun_call
 jmp .Lrun_terminal
.Lrun_create_failure:
 test rax,rax
 jnz .Lrun_return
 mov rax,-71
 jmp .Lrun_return
.Lrun_invalid:
 mov rax,-22
 jmp .Lrun_return
.Lrun_busy:
 mov rax,-16
 jmp .Lrun_return
.Lrun_broken:
 mov rax,-71
.Lrun_terminal:
 mov [rsp+32],rax
 cmp r13,2
 jb .Lrun_saved
 mov rdi,[r12+r13*8+32]
 test rdi,rdi
 jz .Lrun_saved
 mov rax,[rsp+24]
 call [rax+32]
 test rax,rax
 jnz .Lrun_cleanup_failed
 mov qword ptr [r12+r13*8+32],0
.Lrun_saved:
 mov rax,[rsp+32]
 jmp .Lrun_return
.Lrun_cleanup_failed:
 mov [r12+24],rax
.Lrun_return:
 add rsp,72
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
 ret

/* destroy is private unique ownership after every caller has returned.
 * Failed/UNKNOWN cleanup preserves the entire context and remaining children.
 * No close syscall is retried through an integer FD after Linux consumed it.
 */
durable_audit_archive_watched_owner_destroy:
 SAVE
 mov r12,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [r12+16],edx
 jne .Lbusy
 /* Composite pins borrow the layout's exact descriptors. Retire their
  * actual watcher before any layout or retained-root child is released.
  */
 mov rdi,[r12+C_SCOPE]
 test rdi,rdi
 jz .Ldestroy_regular
 call [r12+C_TABLE+248]
 test rax,rax
 jnz .Ldestroy_error
 mov qword ptr [r12+C_SCOPE],0
.Ldestroy_regular:
 mov r13,3
.Ldestroy_children:
 mov rdi,[r12+r13*8+32]
 test rdi,rdi
 jz .Ldestroy_next
 imul rax,r13,40
 call [r12+rax+C_TABLE+104]
 test rax,rax
 jnz .Ldestroy_error
 mov qword ptr [r12+r13*8+32],0
.Ldestroy_next:
 dec r13
 jns .Ldestroy_children
 mov rdi,[r12+72]
 test rdi,rdi
 js .Ldestroy_root
 mov qword ptr [r12+72],-1
 mov eax,3
 syscall
 test rax,rax
 jnz .Ldestroy_error
.Ldestroy_root:
 mov rdi,[r12+64]
 test rdi,rdi
 js .Ldestroy_mapping
 mov qword ptr [r12+64],-1
 mov eax,3
 syscall
 test rax,rax
 jnz .Ldestroy_error
.Ldestroy_mapping:
 mov rdi,r12
 mov esi,TOTAL
 mov eax,11
 syscall
 test rax,rax
 jz .Lreturn
.Ldestroy_error:
 mov [r12+24],rax
 mov dword ptr [r12+16],0
 jmp .Lreturn

.Lidentity:
 test r12,r12
 jz .Lidentity_bad
 mov rax,MAGIC
 cmp [r12],rax
 jne .Lidentity_bad
 mov eax,39
 syscall
 cmp rax,[r12+8]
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
 jmp .Lreturn
.Lbusy:
 mov rax,-16
.Lreturn:
 RETURN
.section .note.GNU-stack,"",@progbits
