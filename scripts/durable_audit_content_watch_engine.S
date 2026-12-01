/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Closed namespace-watch effects. All selection, generations, LRU, drain
 * budgets and composite-scope decisions are made by the retained HIA entry.
 * Public JSON cannot supply entries or descriptors. The unique caller owns
 * the context and serializes invoke/read_start/read_ack/destroy. A suspended
 * read borrows its directory and buffer until acknowledgement or destruction.
 * Composite pin slots borrow an actual retained directory-lease bundle; that
 * bundle outlives this context. Ordinary slots own F_DUPFD_CLOEXEC copies.
 */
.intel_syntax noprefix
.section .text
.equ MAGIC,0x3130455741415248
.equ COUNTER_MAGIC,0x3130475741415248
.equ EFFECT,0x3158465741415248
.equ TOTAL,73728
.equ C_ENTRY,16
.equ C_BUSY,24
.equ C_PENDING,32
.equ C_ERROR,40
.equ C_EVENT,48
.equ C_DIR,56
.equ C_PAUSE,64
.equ C_CALLS,72
.equ C_SEQUENCE,80
.equ C_REQUEST,128
.equ C_OUTPUT,192
.equ C_ACK,320
.equ C_PATH,512
.equ C_PINS,1024
.equ C_WORK,8192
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
.global durable_audit_watch_create
.global durable_audit_watch_invoke
.global durable_audit_watch_read_start
.global durable_audit_watch_read_ack
.global durable_audit_watch_destroy
.global durable_audit_watch_counter_create
.global durable_audit_watch_counter_allocate
.global durable_audit_watch_counter_destroy

/* create(actual verified HIA entry) allocates mechanical storage only.
 * Initialization is the first ordinary HRAAWQ01 request through invoke.
 */
durable_audit_watch_create:
 SAVE
 mov r13,rdi
 test r13,r13
 jz .Linvalid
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
 mov eax,39
 syscall
 mov [r12+8],rax
 mov [r12+C_ENTRY],r13
 mov qword ptr [r12+C_EVENT],-1
 mov qword ptr [r12+C_DIR],-1
 xor ecx,ecx
.Lcreate_pins:
 mov qword ptr [r12+rcx+C_PINS],-1
 add ecx,16
 cmp ecx,4160
 jb .Lcreate_pins
 mov rax,r12
 jmp .Lreturn

/* invoke(ctx, request, 64, reply, >=112, borrowed_directory).
 * read_start has the same signature, but returns the exact HIA yield before
 * each read. This private effect seam permits the original reader tests;
 * ordinary production uses invoke and performs the real kernel read here.
 */
durable_audit_watch_invoke:
 xor eax,eax
 jmp .Lbegin
durable_audit_watch_read_start:
 mov eax,1
.Lbegin:
 SAVE
 mov [rsp],rax
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 mov r15,rcx
 mov rbx,r8
 mov rbp,r9
 cmp r14,64
 jne .Linvalid
 test r13,r13
 jz .Linvalid
 test r15,r15
 jz .Linvalid
 cmp rbx,112
 jb .Linvalid
 cmp rbp,-1
 je .Lbegin_fd
 test rbp,rbp
 js .Linvalid
 cmp rbp,2147483647
 ja .Linvalid
.Lbegin_fd:
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov rdi,r13
 mov esi,64
 call .Lexternal
 test eax,eax
 jnz .Linvalid
 mov rdi,r15
 mov rsi,rbx
 call .Lexternal
 test eax,eax
 jnz .Linvalid
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [r12+C_BUSY],edx
 jne .Lbusy
 mov rax,[r12+C_ERROR]
 test rax,rax
 jnz .Lunlock_return
 cmp qword ptr [r12+C_PENDING],0
 jne .Llocked_busy
 mov rax,[rsp]
 mov [r12+C_PAUSE],rax
 mov [r12+C_DIR],rbp
 lea rdi,[r12+C_REQUEST]
 mov rsi,r13
 mov ecx,64
 cld
 rep movsb
 jmp .Ldrive

/* read_ack(ctx, reply, >=112, actual_result, actual_errno).
 * The caller may have written only the originally yielded event buffer.
 * The complete 64-byte request portion of that effect is compared before
 * consuming it, and acknowledgement is one-shot. No syscall is replayed.
 */
durable_audit_watch_read_ack:
 SAVE
 mov r12,rdi
 mov r15,rsi
 mov rbx,rdx
 mov r13,rcx
 mov r14,r8
 test r15,r15
 jz .Linvalid
 cmp rbx,112
 jb .Linvalid
 cmp r14,4095
 ja .Linvalid
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov rdi,r15
 mov rsi,rbx
 call .Lexternal
 test eax,eax
 jnz .Linvalid
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [r12+C_BUSY],edx
 jne .Lbusy
 mov rax,[r12+C_ERROR]
 test rax,rax
 jnz .Lunlock_return
 cmp qword ptr [r12+C_PENDING],1
 jne .Llocked_invalid
 lea rsi,[r12+C_WORK+256]
 lea rdi,[r12+C_ACK]
 mov ecx,64
 cld
 repe cmpsb
 jne .Lbroken
 mov rax,[r12+C_WORK+320]
 or rax,[r12+C_WORK+328]
 or rax,[r12+C_WORK+336]
 or rax,[r12+C_WORK+344]
 jnz .Lbroken
 mov qword ptr [r12+C_PENDING],0
 mov rax,[r12+C_SEQUENCE]
 mov [r12+C_WORK+320],rax
 mov [r12+C_WORK+328],r13
 mov [r12+C_WORK+336],r14
 jmp .Ldrive

.Ldrive:
 lea rdi,[r12+C_REQUEST]
 mov esi,64
 lea rdx,[r12+C_OUTPUT]
 mov ecx,112
 lea r8,[r12+C_WORK]
 mov r9d,65536
 inc qword ptr [r12+C_CALLS]
 call [r12+C_ENTRY]
 cmp rax,112
 je .Lreply
 mov edx,0xffffffe0
 cmp rax,rdx
 jne .Lnonlength
 lea rbp,[r12+C_WORK+256]
 mov rdx,EFFECT
 cmp [rbp],rdx
 jne .Lbroken
 mov rax,[r12+C_SEQUENCE]
 add rax,1
 jc .Lbroken
 cmp [rbp+8],rax
 jne .Lbroken
 mov rdx,[rbp+56]
 or rdx,[rbp+64]
 or rdx,[rbp+72]
 or rdx,[rbp+80]
 or rdx,[rbp+88]
 jnz .Lbroken
 mov [r12+C_SEQUENCE],rax
 lea rdi,[r12+C_ACK]
 mov rsi,rbp
 mov ecx,64
 cld
 rep movsb
 mov rax,[rbp+16]
 cmp rax,1
 je .Linit
 cmp rax,2
 je .Lread
 cmp rax,3
 je .Lremove
 cmp rax,4
 je .Lstat
 cmp rax,5
 je .Ladd
 cmp rax,6
 je .Lrelease
 cmp rax,7
 je .Lretain
 jmp .Lbroken
.Lzero_shape:
 mov rax,[rbp+24]
 or rax,[rbp+32]
 or rax,[rbp+40]
 ret
.Linit:
 call .Lzero_shape
 test rax,rax
 jnz .Lbroken
 cmp qword ptr [rbp+48],526336
 jne .Lbroken
 cmp qword ptr [r12+C_EVENT],-1
 jne .Lbroken
 mov edi,526336
 mov eax,294
 syscall
 test rax,rax
 js .Lack_kernel
 cmp rax,2147483647
 ja .Lbroken
 mov [r12+C_EVENT],rax
 jmp .Lack_kernel
.Lread:
 cmp qword ptr [rbp+24],0
 jne .Lbroken
 cmp qword ptr [rbp+32],2048
 jne .Lbroken
 cmp qword ptr [rbp+40],16384
 jne .Lbroken
 cmp qword ptr [rbp+48],0
 jne .Lbroken
 cmp qword ptr [r12+C_EVENT],0
 jl .Lbroken
 cmp qword ptr [r12+C_PAUSE],0
 jne .Lpause
 mov rdi,[r12+C_EVENT]
 lea rsi,[r12+C_WORK+2048]
 mov edx,16384
 xor eax,eax
 syscall
 jmp .Lack_kernel
.Lpause:
 mov qword ptr [r12+C_PENDING],1
 mov eax,0xffffffe0
 jmp .Lunlock_return
.Lremove:
 call .Lzero_shape
 test rax,rax
 jnz .Lbroken
 cmp qword ptr [rbp+48],2147483647
 ja .Lbroken
 mov rdi,[r12+C_EVENT]
 test rdi,rdi
 js .Lbroken
 mov rsi,[rbp+48]
 mov eax,255
 syscall
 jmp .Lack_kernel
.Lstat:
 cmp qword ptr [rbp+24],0
 jne .Lbroken
 cmp qword ptr [rbp+32],1024
 jne .Lbroken
 cmp qword ptr [rbp+40],144
 jne .Lbroken
 cmp qword ptr [rbp+48],0
 jne .Lbroken
 mov rdi,[r12+C_DIR]
 test rdi,rdi
 js .Lbroken
 lea rsi,[r12+C_WORK+1024]
 mov eax,5
 syscall
 jmp .Lack_kernel
.Lpin_slot:
 mov rax,[rbp+24]
 test rax,rax
 jz .Lpin_slot_bad
 cmp rax,259
 ja .Lpin_slot_bad
 cmp qword ptr [rbp+32],0
 jne .Lpin_slot_bad
 cmp qword ptr [rbp+40],0
 jne .Lpin_slot_bad
 shl rax,4
 lea r13,[r12+rax+C_PINS]
 xor eax,eax
 ret
.Lpin_slot_bad:
 mov eax,1
 ret
.Ladd:
 call .Lpin_slot
 test eax,eax
 jnz .Lbroken
 cmp qword ptr [r13],0
 jl .Lbroken
 mov rax,[r13+8]
 cmp rax,1
 je .Ladd_present
 cmp rax,2
 jne .Lbroken
.Ladd_present:
 mov rax,[rbp+48]
 cmp rax,16781248
 je .Ladd_mask
 cmp rax,16781262
 jne .Lbroken
.Ladd_mask:
 lea rdi,[r12+C_PATH]
 lea rsi,[rip+.Lproc_fd]
 mov ecx,14
 cld
 rep movsb
 mov rax,[r13]
 lea rdi,[r12+C_PATH+46]
 mov byte ptr [rdi],0
 mov ebx,10
.Ldigits:
 xor edx,edx
 div rbx
 add dl,48
 dec rdi
 mov [rdi],dl
 test rax,rax
 jnz .Ldigits
 mov rsi,rdi
 lea rcx,[r12+C_PATH+47]
 sub rcx,rsi
 lea rdi,[r12+C_PATH+14]
 rep movsb
 mov rdi,[r12+C_EVENT]
 test rdi,rdi
 js .Lbroken
 lea rsi,[r12+C_PATH]
 mov rdx,[rbp+48]
 mov eax,254
 syscall
 jmp .Lack_kernel
.Lrelease:
 call .Lpin_slot
 test eax,eax
 jnz .Lbroken
 cmp qword ptr [rbp+48],0
 jne .Lbroken
 mov rdi,[r13]
 test rdi,rdi
 js .Lbroken
 mov rax,[r13+8]
 cmp rax,1
 je .Lrelease_owned
 cmp rax,2
 jne .Lbroken
 mov qword ptr [r13],-1
 mov qword ptr [r13+8],0
 xor eax,eax
 jmp .Lack_kernel
.Lrelease_owned:
 mov qword ptr [r13],-1
 mov qword ptr [r13+8],0
 mov eax,3
 syscall
 jmp .Lack_kernel
.Lretain:
 call .Lpin_slot
 test eax,eax
 jnz .Lbroken
 cmp qword ptr [r13],-1
 jne .Lbroken
 cmp qword ptr [r13+8],0
 jne .Lbroken
 mov rax,[rbp+48]
 cmp rax,[r12+C_WORK+48]
 jne .Lbroken
 mov rdi,[r12+C_DIR]
 test rdi,rdi
 js .Lbroken
 test rax,rax
 jnz .Lretain_borrowed
 mov esi,1030
 xor edx,edx
 mov eax,72
 syscall
 test rax,rax
 js .Lack_kernel
 mov [r13],rax
 mov qword ptr [r13+8],1
 jmp .Lack_kernel
.Lretain_borrowed:
 mov [r13],rdi
 mov qword ptr [r13+8],2
 xor eax,eax
 jmp .Lack_kernel
.Lack_kernel:
 xor edx,edx
 test rax,rax
 jns .Lack_values
 cmp rax,-4095
 jb .Lbroken
 mov rdx,rax
 neg rdx
 xor eax,eax
.Lack_values:
 mov rcx,[r12+C_SEQUENCE]
 mov [r12+C_WORK+320],rcx
 mov [r12+C_WORK+328],rax
 mov [r12+C_WORK+336],rdx
 jmp .Ldrive
.Lreply:
 mov rdx,0x3130525741415248
 cmp [r12+C_OUTPUT],rdx
 jne .Lbroken
 mov qword ptr [r12+C_PENDING],0
 mov qword ptr [r12+C_DIR],-1
 mov rdi,r15
 lea rsi,[r12+C_OUTPUT]
 mov ecx,112
 cld
 rep movsb
 mov eax,112
 jmp .Lunlock_return
.Lnonlength:
 test rax,rax
 jnz .Lnonlength_store
 mov rax,-71
.Lnonlength_store:
 mov [r12+C_ERROR],rax
 jmp .Lunlock_return
.Lbroken:
 mov rax,-71
 mov [r12+C_ERROR],rax
 jmp .Lunlock_return
.Llocked_busy:
 mov rax,-16
 jmp .Lunlock_return
.Llocked_invalid:
 mov rax,-22
.Lunlock_return:
 mov dword ptr [r12+C_BUSY],0
 jmp .Lreturn

/* Destruction is unique ownership after all callers/reader borrows returned.
 * Pending read is a suspended, never-issued effect and may be discarded.
 * Borrowed composite pins stay owned by the outer physical lease bundle.
 */
durable_audit_watch_destroy:
 SAVE
 mov r12,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [r12+C_BUSY],edx
 jne .Lbusy
 xor ebx,ebx
 mov r13d,1
.Ldestroy_pins:
 mov rax,r13
 shl rax,4
 lea rbp,[r12+rax+C_PINS]
 mov rdi,[rbp]
 mov r14,[rbp+8]
 test rdi,rdi
 js .Ldestroy_empty_pin
 cmp r14,2
 je .Ldestroy_borrowed_pin
 cmp r14,1
 jne .Ldestroy_bad_pin
 mov qword ptr [rbp],-1
 mov qword ptr [rbp+8],0
 mov eax,3
 syscall
 test rax,rax
 jz .Ldestroy_next
 test rbx,rbx
 cmovz rbx,rax
 jmp .Ldestroy_next
.Ldestroy_borrowed_pin:
 mov qword ptr [rbp],-1
 mov qword ptr [rbp+8],0
 jmp .Ldestroy_next
.Ldestroy_empty_pin:
 cmp rdi,-1
 jne .Ldestroy_bad_pin
 test r14,r14
 jz .Ldestroy_next
.Ldestroy_bad_pin:
 test rbx,rbx
 jnz .Ldestroy_next
 mov rbx,-71
.Ldestroy_next:
 inc r13d
 cmp r13d,260
 jb .Ldestroy_pins
 mov rdi,[r12+C_EVENT]
 mov qword ptr [r12+C_EVENT],-1
 test rdi,rdi
 js .Ldestroy_final
 mov eax,3
 syscall
 test rax,rax
 jz .Ldestroy_final
 test rbx,rbx
 cmovz rbx,rax
.Ldestroy_final:
 test rbx,rbx
 jnz .Ldestroy_error
 mov rdi,r12
 mov esi,TOTAL
 mov eax,11
 syscall
 test rax,rax
 jz .Lreturn
 mov rbx,rax
.Ldestroy_error:
 mov [r12+C_ERROR],rbx
 mov dword ptr [r12+C_BUSY],0
 mov rax,rbx
 jmp .Lreturn

/* A runtime owns one counter context, independent of ordinary watcher IDs.
 * Allocate uses the HIA count/overflow policy while holding an actual futex
 * mutex. No test/public request can choose a replacement counter per scope.
 */
durable_audit_watch_counter_create:
 SAVE
 mov r13,rdi
 test r13,r13
 jz .Linvalid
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
 mov rdx,COUNTER_MAGIC
 mov [r12],rdx
 mov eax,39
 syscall
 mov [r12+8],rax
 mov [r12+16],r13
 mov rax,0x31304e5741415248
 mov [r12+192],rax
 lea rdi,[r12+192]
 mov esi,16
 lea rdx,[r12+224]
 mov ecx,32
 lea r8,[r12+128]
 mov r9d,32
 call [r12+16]
 cmp rax,32
 je .Lcounter_created
 test rax,rax
 jnz .Lcounter_create_error
 mov rax,-71
.Lcounter_create_error:
 mov [r12+32],rax
.Lcounter_created:
 mov rax,r12
 jmp .Lreturn

/* counter_allocate(counter, directory_count, output, >=32). */
durable_audit_watch_counter_allocate:
 SAVE
 mov r12,rdi
 mov r13,rsi
 mov r15,rdx
 mov r14,rcx
 test r15,r15
 jz .Linvalid
 cmp r14,32
 jb .Linvalid
 call .Lcounter_identity
 test rax,rax
 jnz .Lreturn
 mov rdi,r15
 mov rsi,r14
 call .Lcounter_external
 test eax,eax
 jnz .Linvalid
 lea rdi,[r12+24]
 call .Llock
 test rax,rax
 jnz .Lreturn
 mov rax,[r12+32]
 test rax,rax
 jnz .Lcounter_unlock
 mov rax,0x3151535741415248
 mov [r12+192],rax
 mov qword ptr [r12+200],1
 mov [r12+208],r13
 mov qword ptr [r12+216],0
 lea rdi,[r12+192]
 mov esi,32
 lea rdx,[r12+224]
 mov ecx,32
 lea r8,[r12+128]
 mov r9d,32
 call [r12+16]
 cmp rax,32
 jne .Lcounter_error
 mov rdx,0x32304e5741415248
 cmp [r12+224],rdx
 jne .Lcounter_broken
 mov rdi,r15
 lea rsi,[r12+224]
 mov ecx,32
 cld
 rep movsb
 mov eax,32
 jmp .Lcounter_unlock
.Lcounter_broken:
 mov rax,-71
.Lcounter_error:
 test rax,rax
 jnz .Lcounter_error_store
 mov rax,-71
.Lcounter_error_store:
 mov [r12+32],rax
.Lcounter_unlock:
 mov r13,rax
 lea rdi,[r12+24]
 call .Lunlock
 mov rax,r13
 jmp .Lreturn
durable_audit_watch_counter_destroy:
 SAVE
 mov r12,rdi
 call .Lcounter_identity
 test rax,rax
 jnz .Lreturn
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [r12+24],edx
 jne .Lbusy
 mov rdi,r12
 mov esi,4096
 mov eax,11
 syscall
 test rax,rax
 jz .Lreturn
 mov dword ptr [r12+24],0
 jmp .Lreturn
.Lcounter_identity:
 test r12,r12
 jz .Lidentity_bad
 mov rax,COUNTER_MAGIC
 cmp [r12],rax
 jne .Lidentity_bad
 jmp .Lcheck_pid
.Lidentity:
 test r12,r12
 jz .Lidentity_bad
 mov rax,MAGIC
 cmp [r12],rax
 jne .Lidentity_bad
.Lcheck_pid:
 mov eax,39
 syscall
 cmp rax,[r12+8]
 jne .Lidentity_bad
 xor eax,eax
 ret
.Lidentity_bad:
 mov rax,-22
 ret
.Lcounter_external:
 mov rdx,rdi
 add rdx,rsi
 jc .Lexternal_bad
 lea rax,[r12+4096]
 jmp .Lexternal_end
.Lexternal:
 mov rdx,rdi
 add rdx,rsi
 jc .Lexternal_bad
 lea rax,[r12+TOTAL]
.Lexternal_end:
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
.Lbusy:
 mov rax,-16
 jmp .Lreturn
.Linvalid:
 mov rax,-22
.Lreturn:
 RETURN
.Lproc_fd:
 .ascii "/proc/self/fd/"
.section .note.GNU-stack,"",@progbits
