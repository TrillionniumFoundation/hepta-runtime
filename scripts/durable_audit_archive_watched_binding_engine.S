/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * One runtime's private Archive registry to physical-owner binding.
 * Actual HIA policies own identity, references, open reservation and filesystem
 * admission. This fixed adapter retains one actual owner for each live token.
 * All entries and borrowed FDs come from retained private capabilities.
 * The context/table lifetime is external; destroy requires every caller joined.
 */
.intel_syntax noprefix
.section .text
.equ MAGIC, 0x3230474241415248
.equ TABLE_MAGIC, 0x3230544241415248
.equ RESPONSE, 0x3130524241415248
.equ REG_REQUEST, 0x3130515241415248
.equ REG_RESPONSE, 0x3130525241415248
.equ C_LOCK, 16
.equ C_ERROR, 24
.equ C_HEAD, 32
.equ C_QUARANTINE, 40
.equ C_REGISTRY, 48
.equ C_COUNTER, 56
.equ C_FLAT_WATCH, 64
.equ C_TABLE, 256
.equ N_NEXT, 0
.equ N_TOKEN, 8
.equ N_OWNER, 16
.equ N_QUERY, 24
.equ N_LOCK, 32
.equ N_QUARANTINE, 40
.equ N_KEY, 64
.equ F_CAPACITY, 8
.equ F_ROOT, 16
.equ F_LEGACY, 24
.equ F_CANDIDATE, 32
.equ F_SELECTED, 40
.equ F_OWNER, 48
.equ F_SEQUENCE, 56
.equ F_KIND, 64
.equ F_LENGTH, 72
.equ F_RESULT, 80
.equ F_TOKEN, 88
.equ F_SUCCESS, 96
.equ F_WORK, 128
.equ F_IDENTITY, 192
.equ F_IDENTITY_REQUEST, 256
.equ F_STAT, 384
.equ F_REQUEST, 544
.equ F_REGISTRY, 640
.equ F_ANCHOR, 768
.equ F_LAYOUT, 1024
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
.macro FRAME
 SAVE
 sub rsp,6144
 mov rbp,rsp
.endm
.global durable_audit_archive_watched_binding_create
.global durable_audit_archive_watched_binding_open
.global durable_audit_archive_watched_binding_clone
.global durable_audit_archive_watched_binding_drop
.global durable_audit_archive_watched_binding_invoke
.global durable_audit_archive_watched_binding_inspect
.global durable_audit_archive_watched_binding_destroy
.global durable_audit_archive_watched_binding_content_version

/* create(verified 512-byte retained table) -> retained context.
 * A failed inner allocation remains an explicit error context, never an
 * untracked collection of mappings. No host callback can choose a policy.
 */
durable_audit_archive_watched_binding_create:
 SAVE
 mov r13,rdi
 test r13,r13
 jz .Linvalid
 mov rax,TABLE_MAGIC
 cmp [r13],rax
 jne .Linvalid
 cmp qword ptr [r13+8],512
 jne .Linvalid
 cmp qword ptr [r13+16],2
 jne .Linvalid
 cmp qword ptr [r13+24],0
 jne .Linvalid
 mov ecx,32
.Lcreate_entries:
 cmp qword ptr [r13+rcx],0
 je .Linvalid
 add ecx,8
 cmp ecx,128
 jb .Lcreate_entries
 mov rax,0x3230544f41415248
 cmp [r13+128],rax
 jne .Linvalid
 cmp qword ptr [r13+136],384
 jne .Linvalid
 cmp qword ptr [r13+144],2
 jne .Linvalid
 cmp qword ptr [r13+152],0
 jne .Linvalid
 mov ecx,160
.Lcreate_owner_entries:
 cmp qword ptr [r13+rcx],0
 je .Linvalid
 add ecx,8
 cmp ecx,384
 jb .Lcreate_owner_entries
 mov rax,0x31544d5741415248
 cmp [r13+384],rax
 jne .Linvalid
 cmp qword ptr [r13+392],96
 jne .Linvalid
 cmp qword ptr [r13+400],1
 jne .Linvalid
 mov rax,[r13+408]
 or rax,[r13+464]
 or rax,[r13+472]
 or rax,[r13+480]
 or rax,[r13+496]
 or rax,[r13+504]
 jnz .Linvalid
 mov ecx,416
.Lcreate_watch_entries:
 cmp qword ptr [r13+rcx],0
 je .Linvalid
 add ecx,8
 cmp ecx,464
 jb .Lcreate_watch_entries
 cmp qword ptr [r13+488],0
 je .Linvalid
 xor edi,edi
 mov esi,4096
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
 mov eax,39
 syscall
 mov [r12+8],rax
 lea rdi,[r12+C_TABLE]
 mov rsi,r13
 mov ecx,512
 cld
 rep movsb
 mov rdi,[r12+C_TABLE+32]
 mov esi,128
 call [r12+C_TABLE+48]
 test rax,rax
 jle .Lcreate_error
 mov [r12+C_REGISTRY],rax
 /* One real serial allocator and one lazy flat watcher belong to this
  * process-wide binding, not to a session, ticket or physical archive.
  */
 mov rdi,[r12+C_TABLE+424]
 call [r12+C_TABLE+112]
 test rax,rax
 jle .Lcreate_error
 mov [r12+C_COUNTER],rax
 mov [r12+C_TABLE+464],rax
 lea rdi,[r12+C_TABLE+384]
 xor esi,esi
 xor edx,edx
 xor ecx,ecx
 call [r12+C_TABLE+360]
 test rax,rax
 jle .Lcreate_error
 mov [r12+C_FLAT_WATCH],rax
 mov [r12+C_TABLE+480],rax
 mov rax,r12
 jmp .Lreturn
.Lcreate_error:
 test rax,rax
 jnz .Lcreate_record
 mov rax,-71
.Lcreate_record:
 mov [r12+C_ERROR],rax
 mov rax,r12
 jmp .Lreturn

/* open(ctx, borrowed_root, borrowed_legacy, output, >=4512).
 * PinnedAnchor is prepared before Archive::open's identity admission, just as
 * in the original caller. A successful open holds a real registry reservation
 * until the same retained owner has completed load/init/fence.
 * Result is HRAABR01/kind/token/total followed by the untouched HIA reply:
 * kind 0=accepted layout, 1=identity refusal, 2=anchor refusal,
 * 3=layout refusal, 4=registry refusal. Negative mechanical errors and exact
 * non-length HIA status values remain separate from these complete replies.
 */
durable_audit_archive_watched_binding_open:
 FRAME
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 mov r15,rcx
 mov rbx,r8
 lea rdi,[rbp]
 xor eax,eax
 mov ecx,6144
 cld
 rep stosb
 mov [rbp+F_CAPACITY],rbx
 mov [rbp+F_ROOT],r13
 mov [rbp+F_LEGACY],r14
 cmp rbx,4512
 jb .Lframe_invalid
 test r15,r15
 jz .Lframe_invalid
 test r13,r13
 js .Lframe_invalid
 cmp r13,2147483647
 ja .Lframe_invalid
 test r14,r14
 js .Lframe_invalid
 cmp r14,2147483647
 ja .Lframe_invalid
 call .Lidentity
 test rax,rax
 jnz .Lframe_return
 mov rdi,r15
 mov rsi,rbx
 call .Lexternal
 test eax,eax
 jnz .Lframe_invalid
 mov rax,[r12+C_ERROR]
 test rax,rax
 jnz .Lframe_return
 xor edi,edi
 mov esi,4096
 mov edx,3
 mov r10d,0x22
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 cmp rax,-4095
 jae .Lframe_return
 mov [rbp+F_CANDIDATE],rax
 lea rdi,[r12+C_TABLE+128]
 mov rsi,[rbp+F_ROOT]
 mov rdx,[rbp+F_LEGACY]
 call [r12+C_TABLE+88]
 test rax,rax
 jle .Lopen_record_error
 mov [rbp+F_OWNER],rax
 mov rdx,[rbp+F_CANDIDATE]
 mov [rdx+N_OWNER],rax
 lea rdi,[rbp+F_REQUEST]
 xor eax,eax
 mov ecx,32
 rep stosb
 mov rax,0x3130514e41415248
 mov [rbp+F_REQUEST],rax
 mov qword ptr [rbp+F_REQUEST+8],1
 mov rdi,[rbp+F_OWNER]
 mov esi,1
 lea rdx,[rbp+F_REQUEST]
 mov ecx,32
 lea r8,[rbp+F_ANCHOR]
 mov r9d,192
 call [r12+C_TABLE+96]
 cmp rax,192
 jne .Lopen_record_error
 mov rax,0x3130524e41415248
 cmp [rbp+F_ANCHOR],rax
 jne .Lopen_broken
 cmp qword ptr [rbp+F_ANCHOR+8],0
 jne .Lopen_anchor_refusal
 cmp qword ptr [rbp+F_ANCHOR+48],1
 jne .Lopen_broken
 call .Ladmit_pair
 test rax,rax
 jz .Lopen_admitted
 cmp rax,64
 jne .Lopen_record_error
 mov qword ptr [rbp+F_KIND],1
 mov qword ptr [rbp+F_LENGTH],64
 lea rsi,[rbp+F_IDENTITY]
 jmp .Lopen_reply
.Lopen_anchor_refusal:
 mov qword ptr [rbp+F_KIND],2
 mov qword ptr [rbp+F_LENGTH],192
 lea rsi,[rbp+F_ANCHOR]
 jmp .Lopen_reply
.Lopen_admitted:
 mov rdi,[rbp+F_CANDIDATE]
 add rdi,N_KEY
 lea rsi,[rbp+F_IDENTITY+32]
 mov ecx,32
 rep movsb
.Lopen_reserve:
 lea rdi,[r12+C_LOCK]
 call .Llock
 test rax,rax
 jnz .Lopen_record_error
 mov rax,[r12+C_ERROR]
 test rax,rax
 jnz .Lopen_unlock_error
 mov rdi,[r12+C_REGISTRY]
 call [r12+C_TABLE+64]
 test rax,rax
 js .Lopen_unlock_error
 mov [rbp+F_SEQUENCE],rax
 call .Lclear_request
 mov qword ptr [rbp+F_REQUEST+8],1
 mov rsi,[rbp+F_CANDIDATE]
 add rsi,N_KEY
 lea rdi,[rbp+F_REQUEST+16]
 mov ecx,32
 rep movsb
 call .Lregistry
 cmp rax,112
 jne .Lopen_unlock_error
 cmp qword ptr [rbp+F_REGISTRY+8],1
 je .Lopen_wait
 cmp qword ptr [rbp+F_REGISTRY+8],0
 jne .Lopen_registry_refusal
 mov rax,[rbp+F_REGISTRY+16]
 mov [rbp+F_TOKEN],rax
 cmp qword ptr [rbp+F_REGISTRY+32],1
 je .Lopen_new
 cmp qword ptr [rbp+F_REGISTRY+32],0
 jne .Lopen_unmapped
 mov rdi,rax
 call .Lfind
 test rax,rax
 jz .Lopen_unmapped
 mov [rbp+F_SELECTED],rax
 lea rdi,[rax+N_KEY]
 mov rsi,[rbp+F_CANDIDATE]
 add rsi,N_KEY
 mov ecx,32
 repe cmpsb
 jne .Lopen_unmapped
 jmp .Lopen_selected
.Lopen_new:
 mov rdx,[rbp+F_CANDIDATE]
 mov [rdx+N_TOKEN],rax
 mov rax,[r12+C_HEAD]
 mov [rdx+N_NEXT],rax
 mov [r12+C_HEAD],rdx
 mov [rbp+F_SELECTED],rdx
 mov qword ptr [rbp+F_CANDIDATE],0
.Lopen_selected:
 lea rdi,[r12+C_LOCK]
 call .Lunlock
 mov r13,[rbp+F_SELECTED]
 lea rdi,[r13+N_LOCK]
 call .Llock
 test rax,rax
 jnz .Lopen_invoke_failed
 inc qword ptr [r13+N_QUERY]
 jz .Lopen_query_exhausted
 mov rax,0x3130514c41415248
 mov [rbp+F_REQUEST],rax
 mov qword ptr [rbp+F_REQUEST+8],1
 mov rax,[r13+N_QUERY]
 mov [rbp+F_REQUEST+16],rax
 mov qword ptr [rbp+F_REQUEST+24],0
 mov rdi,[r13+N_OWNER]
 xor esi,esi
 lea rdx,[rbp+F_REQUEST]
 mov ecx,32
 lea r8,[rbp+F_LAYOUT]
 mov r9d,4480
 call [r12+C_TABLE+96]
 mov [rbp+F_LENGTH],rax
 mov [rbp+F_RESULT],rax
 cmp rax,256
 je .Lopen_layout_length
 cmp rax,4480
 jne .Lopen_owner_unlock
.Lopen_layout_length:
 mov rax,0x3130524c41415248
 cmp [rbp+F_LAYOUT],rax
 jne .Lopen_owner_broken
 mov rax,[rbp+F_LENGTH]
 cmp [rbp+F_LAYOUT+40],rax
 jne .Lopen_owner_broken
 mov qword ptr [rbp+F_RESULT],0
 mov qword ptr [rbp+F_KIND],3
 cmp qword ptr [rbp+F_LAYOUT+8],0
 jne .Lopen_owner_unlock
 mov qword ptr [rbp+F_SUCCESS],1
 mov qword ptr [rbp+F_KIND],0
 jmp .Lopen_owner_unlock
.Lopen_query_exhausted:
 mov eax,0xfffffffd
 call .Lsticky
 mov [rbp+F_RESULT],rax
 jmp .Lopen_owner_unlock
.Lopen_owner_broken:
 mov qword ptr [rbp+F_RESULT],-71
.Lopen_owner_unlock:
 lea rdi,[r13+N_LOCK]
 call .Lunlock
 jmp .Lopen_complete
.Lopen_invoke_failed:
 mov [rbp+F_RESULT],rax
.Lopen_complete:
 lea rdi,[r12+C_LOCK]
 call .Llock
 test rax,rax
 jnz .Lopen_pending_error
 call .Lclear_request
 mov qword ptr [rbp+F_REQUEST+8],2
 mov rax,[rbp+F_TOKEN]
 mov [rbp+F_REQUEST+48],rax
 mov rax,[rbp+F_SUCCESS]
 mov [rbp+F_REQUEST+56],rax
 call .Lregistry
 cmp rax,112
 jne .Lopen_unmapped
 cmp qword ptr [rbp+F_REGISTRY+8],0
 jne .Lopen_unmapped
 cmp qword ptr [rbp+F_REGISTRY+40],0
 je .Lopen_completed
 mov rdi,[rbp+F_TOKEN]
 call .Lfind
 test rax,rax
 jz .Lopen_unmapped
 cmp rax,[rbp+F_SELECTED]
 jne .Lopen_unmapped
 mov rcx,[rax+N_NEXT]
 mov [rdx],rcx
 mov qword ptr [rax+N_NEXT],0
 mov [rbp+F_SELECTED],rax
 lea rdi,[r12+C_LOCK]
 call .Lunlock
 mov r13,[rbp+F_SELECTED]
 call .Ldestroy_node
 test rax,rax
 jnz .Lopen_record_error
 jmp .Lopen_finished
.Lopen_completed:
 lea rdi,[r12+C_LOCK]
 call .Lunlock
.Lopen_finished:
 mov rax,[rbp+F_RESULT]
 test rax,rax
 jnz .Lopen_record_error
 lea rsi,[rbp+F_LAYOUT]
 jmp .Lopen_reply
.Lopen_pending_error:
 /* The reservation and its live node stay in the global registry. */
 call .Lsticky
 jmp .Lopen_record_error
.Lopen_unmapped:
 mov rax,-71
 call .Lsticky
 jmp .Lopen_unlock_error
.Lopen_wait:
 lea rdi,[r12+C_LOCK]
 call .Lunlock
 /* Infinite original mutex wait, woken only by actual completion/poison.
  * A spurious wake or signal repeats only admission, never filesystem work. */
 mov rdi,[r12+C_REGISTRY]
 add rdi,28
 mov esi,128
 mov edx,[rbp+F_SEQUENCE]
 xor r10d,r10d
 xor r8d,r8d
 xor r9d,r9d
 mov eax,202
 syscall
 test rax,rax
 jz .Lopen_reserve
 cmp rax,-4
 je .Lopen_reserve
 cmp rax,-11
 je .Lopen_reserve
 jmp .Lopen_record_error
.Lopen_registry_refusal:
 mov qword ptr [rbp+F_KIND],4
 mov qword ptr [rbp+F_LENGTH],112
 lea rdi,[r12+C_LOCK]
 call .Lunlock
 lea rsi,[rbp+F_REGISTRY]
 jmp .Lopen_reply
.Lopen_unlock_error:
 mov [rbp+F_RESULT],rax
 lea rdi,[r12+C_LOCK]
 call .Lunlock
 mov rax,[rbp+F_RESULT]
 jmp .Lopen_record_error
.Lopen_broken:
 mov rax,-71
.Lopen_record_error:
 test rax,rax
 jnz .Lopen_save_error
 mov rax,-71
.Lopen_save_error:
 mov [rbp+F_RESULT],rax
 jmp .Lopen_cleanup
.Lopen_reply:
 mov rax,RESPONSE
 mov [r15],rax
 mov rax,[rbp+F_KIND]
 mov [r15+8],rax
 xor eax,eax
 cmp qword ptr [rbp+F_KIND],0
 jne .Lopen_no_token
 mov rax,[rbp+F_TOKEN]
.Lopen_no_token:
 mov [r15+16],rax
 mov rcx,[rbp+F_LENGTH]
 lea rax,[rcx+32]
 mov [r15+24],rax
 mov [rbp+F_RESULT],rax
 lea rdi,[r15+32]
 cld
 rep movsb
.Lopen_cleanup:
 mov r13,[rbp+F_CANDIDATE]
 test r13,r13
 jz .Lopen_return
 call .Ldestroy_node
 test rax,rax
 jnz .Lframe_return
.Lopen_return:
 mov rax,[rbp+F_RESULT]
 jmp .Lframe_return

/* A complete two-phase HIA identity check using actual retained descriptor
 * metadata. F_STAT is Linux x86-64 kernel struct stat, never public bytes. */
.Ladmit_pair:
 push rbx
 mov ebx,1
.Ladmit_next:
 lea rdi,[rbp+F_IDENTITY_REQUEST]
 xor eax,eax
 mov ecx,120
 cld
 rep stosb
 lea rdi,[rbp+F_STAT]
 mov ecx,144
 rep stosb
 mov rax,0x3130514941415248
 mov [rbp+F_IDENTITY_REQUEST],rax
 mov [rbp+F_IDENTITY_REQUEST+8],rbx
 mov eax,107
 syscall
 mov [rbp+F_IDENTITY_REQUEST+16],rax
 mov rax,[rbp+F_OWNER]
 mov rdi,[rax+rbx*8+56]
 lea rsi,[rbp+F_STAT]
 mov eax,5
 syscall
 test rax,rax
 jz .Ladmit_stat
 neg rax
 mov [rbp+F_IDENTITY_REQUEST+24],rax
 jmp .Ladmit_call
.Ladmit_stat:
 mov rax,[rbp+F_STAT]
 mov [rbp+F_IDENTITY_REQUEST+32],rax
 mov rax,[rbp+F_STAT+8]
 mov [rbp+F_IDENTITY_REQUEST+40],rax
 mov eax,[rbp+F_STAT+24]
 mov [rbp+F_IDENTITY_REQUEST+48],rax
 mov eax,[rbp+F_STAT+28]
 mov [rbp+F_IDENTITY_REQUEST+56],rax
 mov rax,[rbp+F_STAT+16]
 mov [rbp+F_IDENTITY_REQUEST+64],rax
 mov rax,[rbp+F_STAT+48]
 mov [rbp+F_IDENTITY_REQUEST+72],rax
 mov rax,[rbp+F_STAT+88]
 mov [rbp+F_IDENTITY_REQUEST+80],rax
 mov rax,[rbp+F_STAT+96]
 mov [rbp+F_IDENTITY_REQUEST+88],rax
 mov rax,[rbp+F_STAT+104]
 mov [rbp+F_IDENTITY_REQUEST+96],rax
 mov rax,[rbp+F_STAT+112]
 mov [rbp+F_IDENTITY_REQUEST+104],rax
 mov eax,[rbp+F_STAT+32]
 mov [rbp+F_IDENTITY_REQUEST+112],rax
.Ladmit_call:
 lea rdi,[rbp+F_IDENTITY_REQUEST]
 mov esi,120
 lea rdx,[rbp+F_IDENTITY]
 mov ecx,64
 lea r8,[rbp+F_WORK]
 mov r9d,64
 call [r12+C_TABLE+40]
 cmp rax,64
 jne .Ladmit_done
 cmp qword ptr [rbp+F_IDENTITY+8],0
 jne .Ladmit_done
 inc ebx
 cmp ebx,2
 jbe .Ladmit_next
 xor eax,eax
.Ladmit_done:
 pop rbx
 ret

/* clone/drop/inspect(ctx, token, output, >=112) return the actual complete
 * HIA registry result. Live mapping removal follows only HIA's destroyed bit.
 */
durable_audit_archive_watched_binding_clone:
 mov eax,3
 jmp .Lreference
durable_audit_archive_watched_binding_drop:
 mov eax,4
 jmp .Lreference
durable_audit_archive_watched_binding_inspect:
 mov eax,5
.Lreference:
 FRAME
 mov r12,rdi
 mov r13,rsi
 mov r14,rax
 mov r15,rdx
 mov [rbp+F_CAPACITY],rcx
 mov qword ptr [rbp+F_SELECTED],0
 cmp rcx,112
 jb .Lframe_invalid
 test r15,r15
 jz .Lframe_invalid
 call .Lidentity
 test rax,rax
 jnz .Lframe_return
 mov rdi,r15
 mov rsi,[rbp+F_CAPACITY]
 call .Lexternal
 test eax,eax
 jnz .Lframe_invalid
 lea rdi,[r12+C_LOCK]
 call .Llock
 test rax,rax
 jnz .Lframe_return
 mov rax,[r12+C_ERROR]
 test rax,rax
 jnz .Lreference_unlock
 call .Lclear_request
 mov [rbp+F_REQUEST+8],r14
 mov [rbp+F_REQUEST+48],r13
 call .Lregistry
 cmp rax,112
 jne .Lreference_unlock
 mov [rbp+F_RESULT],rax
 mov rdi,r15
 lea rsi,[rbp+F_REGISTRY]
 mov ecx,112
 cld
 rep movsb
 cmp r14,4
 jne .Lreference_saved
 cmp qword ptr [rbp+F_REGISTRY+8],0
 jne .Lreference_saved
 cmp qword ptr [rbp+F_REGISTRY+40],1
 jne .Lreference_saved
 mov rdi,r13
 call .Lfind
 test rax,rax
 jz .Lreference_broken
 mov rcx,[rax+N_NEXT]
 mov [rdx],rcx
 mov qword ptr [rax+N_NEXT],0
 mov [rbp+F_SELECTED],rax
.Lreference_saved:
 mov rax,[rbp+F_RESULT]
 jmp .Lreference_unlock
.Lreference_broken:
 mov rax,-71
 call .Lsticky
.Lreference_unlock:
 mov [rbp+F_RESULT],rax
 lea rdi,[r12+C_LOCK]
 call .Lunlock
 mov r13,[rbp+F_SELECTED]
 test r13,r13
 jz .Lreference_return
 call .Ldestroy_node
 test rax,rax
 jnz .Lframe_return
.Lreference_return:
 mov rax,[rbp+F_RESULT]
 jmp .Lframe_return

/* invoke(ctx, held_token, operation, output, >=4480).
 * The caller retains its strong ticket until return. Different valid holders
 * serialize only this one owner's mutable HIA frame, not unrelated roots.
 */
durable_audit_archive_watched_binding_invoke:
 FRAME
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 mov r15,rcx
 mov [rbp+F_CAPACITY],r8
 cmp r8,4480
 jb .Lframe_invalid
 test r15,r15
 jz .Lframe_invalid
 cmp r14,1
 jb .Lframe_invalid
 cmp r14,6
 ja .Lframe_invalid
 call .Lidentity
 test rax,rax
 jnz .Lframe_return
 mov rdi,r15
 mov rsi,[rbp+F_CAPACITY]
 call .Lexternal
 test eax,eax
 jnz .Lframe_invalid
 lea rdi,[r12+C_LOCK]
 call .Llock
 test rax,rax
 jnz .Lframe_return
 mov rax,[r12+C_ERROR]
 test rax,rax
 jnz .Linvoke_global_error
 call .Lclear_request
 mov qword ptr [rbp+F_REQUEST+8],5
 mov [rbp+F_REQUEST+48],r13
 call .Lregistry
 cmp rax,112
 jne .Linvoke_global_error
 cmp qword ptr [rbp+F_REGISTRY+8],0
 jne .Linvoke_stale
 cmp qword ptr [rbp+F_REGISTRY+24],0
 je .Linvoke_stale
 mov rdi,r13
 call .Lfind
 test rax,rax
 jz .Linvoke_stale
 mov r13,rax
 lea rdi,[r12+C_LOCK]
 call .Lunlock
 lea rdi,[r13+N_LOCK]
 call .Llock
 test rax,rax
 jnz .Lframe_return
 inc qword ptr [r13+N_QUERY]
 jz .Linvoke_exhausted
 mov rax,0x3130514c41415248
 mov [rbp+F_REQUEST],rax
 mov [rbp+F_REQUEST+8],r14
 mov rax,[r13+N_QUERY]
 mov [rbp+F_REQUEST+16],rax
 mov qword ptr [rbp+F_REQUEST+24],0
 mov rdi,[r13+N_OWNER]
 xor esi,esi
 lea rdx,[rbp+F_REQUEST]
 mov ecx,32
 mov r8,r15
 mov r9,[rbp+F_CAPACITY]
 call [r12+C_TABLE+96]
 jmp .Linvoke_node_done
.Linvoke_exhausted:
 mov eax,0xfffffffd
 call .Lsticky
.Linvoke_node_done:
 mov [rbp+F_RESULT],rax
 lea rdi,[r13+N_LOCK]
 call .Lunlock
 mov rax,[rbp+F_RESULT]
 jmp .Lframe_return
.Linvoke_stale:
 mov rax,-116
.Linvoke_global_error:
 mov [rbp+F_RESULT],rax
 lea rdi,[r12+C_LOCK]
 call .Lunlock
 mov rax,[rbp+F_RESULT]
 jmp .Lframe_return

/* content_version(ctx, held_directory_fd, output, >=64).
 * Private sibling owners (including the Job registry) reuse this same real
 * process-wide CONTENT watcher. The FD is a retained capability, never JSON.
 * Every caller keeps the binding and descriptor alive until the call returns.
 */
durable_audit_archive_watched_binding_content_version:
 SAVE
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 mov r15,rcx
 test r13,r13
 js .Linvalid
 cmp r13,2147483647
 ja .Linvalid
 test r14,r14
 jz .Linvalid
 cmp r15,64
 jb .Linvalid
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov rdi,r14
 mov rsi,r15
 call .Lexternal
 test eax,eax
 jnz .Linvalid
 mov rax,[r12+C_ERROR]
 test rax,rax
 jnz .Lreturn
 mov rdi,[r12+C_FLAT_WATCH]
 test rdi,rdi
 jz .Linvalid
 mov esi,2
 mov rdx,r13
 mov rcx,r14
 mov r8d,64
 call [r12+C_TABLE+368]
 jmp .Lreturn

/* destroy(ctx): outside unique ownership and joined calls are mandatory.
 * No live/failed/UNKNOWN child custody is erased by a successful return.
 */
durable_audit_archive_watched_binding_destroy:
 SAVE
 mov r12,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [r12+C_LOCK],edx
 jne .Lbusy
 mov rax,[r12+C_ERROR]
 test rax,rax
 jnz .Ldestroy_release
 mov rax,[r12+C_HEAD]
 or rax,[r12+C_QUARANTINE]
 jnz .Ldestroy_busy
 mov rdi,[r12+C_REGISTRY]
 test rdi,rdi
 jz .Ldestroy_flat
 call [r12+C_TABLE+80]
 test rax,rax
 jnz .Ldestroy_release
 mov qword ptr [r12+C_REGISTRY],0
.Ldestroy_flat:
 mov rdi,[r12+C_FLAT_WATCH]
 test rdi,rdi
 jz .Ldestroy_counter
 call [r12+C_TABLE+376]
 test rax,rax
 jnz .Ldestroy_release
 mov qword ptr [r12+C_FLAT_WATCH],0
 mov qword ptr [r12+C_TABLE+480],0
.Ldestroy_counter:
 mov rdi,[r12+C_COUNTER]
 test rdi,rdi
 jz .Ldestroy_map
 call [r12+C_TABLE+120]
 test rax,rax
 jnz .Ldestroy_release
 mov qword ptr [r12+C_COUNTER],0
 mov qword ptr [r12+C_TABLE+464],0
.Ldestroy_map:
 mov rdi,r12
 mov esi,4096
 mov eax,11
 syscall
 test rax,rax
 jz .Lreturn
 call .Lsticky
 jmp .Ldestroy_release
.Ldestroy_busy:
 mov rax,-16
.Ldestroy_release:
 mov rbx,rax
 lea rdi,[r12+C_LOCK]
 call .Lunlock
 mov rax,rbx
 jmp .Lreturn

/* Node is no longer in the live list, or has not been published there.
 * The in-flight caller owns it until success or explicit quarantine. */
.Ldestroy_node:
 push rbx
 mov rdi,[r13+N_OWNER]
 test rdi,rdi
 jz .Ldestroy_node_map
 call [r12+C_TABLE+104]
 test rax,rax
 jnz .Lquarantine_node
 mov qword ptr [r13+N_OWNER],0
.Ldestroy_node_map:
 mov rdi,r13
 mov esi,4096
 mov eax,11
 syscall
 test rax,rax
 jz .Ldestroy_node_done
.Lquarantine_node:
 mov rbx,rax
 call .Lsticky
 mov rax,[r12+C_QUARANTINE]
.Lquarantine_cas:
 mov [r13+N_QUARANTINE],rax
 lock cmpxchg [r12+C_QUARANTINE],r13
 jne .Lquarantine_cas
 mov rax,rbx
.Ldestroy_node_done:
 pop rbx
 ret

.Lclear_request:
 lea rdi,[rbp+F_REQUEST]
 xor eax,eax
 mov ecx,96
 cld
 rep stosb
 mov rax,REG_REQUEST
 mov [rbp+F_REQUEST],rax
 ret
.Lregistry:
 sub rsp,8
 mov rdi,[r12+C_REGISTRY]
 lea rsi,[rbp+F_REQUEST]
 mov edx,96
 lea rcx,[rbp+F_REGISTRY]
 mov r8d,112
 call [r12+C_TABLE+56]
 cmp rax,112
 jne .Lregistry_return
 mov rdx,REG_RESPONSE
 cmp [rbp+F_REGISTRY],rdx
 je .Lregistry_return
 mov rax,-71
.Lregistry_return:
 add rsp,8
 ret
/* Exact current registry generation field is part of this captured engine
 * version; its waiter notification is only a mechanical admission wakeup. */
.Lfind:
 lea rdx,[r12+C_HEAD]
 mov rax,[rdx]
.Lfind_next:
 test rax,rax
 jz .Lfind_done
 cmp [rax+N_TOKEN],rdi
 je .Lfind_done
 lea rdx,[rax+N_NEXT]
 mov rax,[rdx]
 jmp .Lfind_next
.Lfind_done:
 ret
.Lsticky:
 mov rdx,rax
 xor eax,eax
 lock cmpxchg [r12+C_ERROR],rdx
 mov rax,rdx
 ret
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
 lea rax,[r12+4096]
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
.Llock:
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [rdi],edx
 jz .Llock_ok
.Llock_wait:
 mov eax,2
 xchg eax,dword ptr [rdi]
 test eax,eax
 jz .Llock_ok
 mov esi,128
 mov edx,2
 xor r10d,r10d
 xor r8d,r8d
 xor r9d,r9d
 mov eax,202
 syscall
 test rax,rax
 jz .Llock_wait
 cmp rax,-4
 je .Llock_wait
 cmp rax,-11
 je .Llock_wait
 ret
.Llock_ok:
 xor eax,eax
 ret
.Lunlock:
 xor eax,eax
 xchg eax,dword ptr [rdi]
 cmp eax,2
 jne .Lunlock_done
 mov esi,129
 mov edx,1
 xor r10d,r10d
 xor r8d,r8d
 xor r9d,r9d
 mov eax,202
 syscall
.Lunlock_done:
 ret
.Lframe_invalid:
 mov rax,-22
.Lframe_return:
 add rsp,6144
 RETURN
.Lbusy:
 mov rax,-16
 jmp .Lreturn
.Linvalid:
 mov rax,-22
.Lreturn:
 RETURN
.section .note.GNU-stack,"",@progbits
