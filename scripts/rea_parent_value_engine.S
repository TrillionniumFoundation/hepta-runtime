/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Private REA process/descriptor/thread capability. All supervision ordering is
 * selected by the pinned HIA policy. The caller owns the verified image table;
 * it remains alive until every context has completed and been destroyed.
 * create adopts DUPLICATES of three real child pipes; ownership of the actual
 * child is transferred only on successful creation. Public JSON has no access.
 */
.intel_syntax noprefix
.section .text
.equ RP_MAGIC, 0x3130435041455248
.equ CFG_MAGIC, 0x3430474341455248
.equ CTX_BYTES, 4096
.equ C_SELF, 16
.equ C_POLICY, 24
.equ C_VALUE, 32
.equ C_GENERATION, 40
.equ C_ID, 48
.equ C_PID, 56
.equ C_PIDFD, 64
.equ C_STDIN, 72
.equ C_STDOUT, 80
.equ C_STDERR, 88
.equ C_WAKE, 96
.equ C_PACKET, 104
.equ C_PACKET_LEN, 112
.equ C_WRITE_POS, 120
.equ C_REPLY_LIMIT, 128
.equ C_DEADLINE_MS, 136
.equ C_DEADLINE_NS, 144
.equ C_NOW, 152
.equ C_CANCEL, 160
.equ C_READER_CANCEL, 168
.equ C_OWNER_TID, 176
.equ C_OUT_TID, 184
.equ C_ERR_TID, 192
.equ C_OWNER_STACK, 200
.equ C_OWNER_STACK_SIZE, 208
.equ C_OUT_STACK, 216
.equ C_OUT_STACK_SIZE, 224
.equ C_ERR_STACK, 232
.equ C_ERR_STACK_SIZE, 240
.equ C_STDIN_STATE, 248
.equ C_STDOUT_STATE, 256
.equ C_STDERR_STATE, 264
.equ C_WAIT_STATE, 272
.equ C_WAIT_STATUS, 280
.equ C_STDIN_ERROR, 288
.equ C_STDOUT_ERROR, 296
.equ C_STDERR_ERROR, 304
.equ C_WAIT_ERROR, 312
.equ C_OUT_STARTED, 320
.equ C_ERR_STARTED, 328
.equ C_OUT_JOINED, 336
.equ C_ERR_JOINED, 344
.equ C_KILL_ATTEMPTED, 352
.equ C_RELEASED, 360
.equ C_START_ERROR, 368
.equ C_STATUS, 376
.equ C_FATAL, 384
.equ C_RAW, 392
.equ C_RAW_SIZE, 400
.equ C_RAW_CAP, 408
.equ C_JSON, 416
.equ C_JSON_SIZE, 424
.equ C_JSON_CAP, 432
.equ C_VALUE_WORK, 440
.equ C_VALUE_WORK_CAP, 448
.equ C_ERR_BYTES, 456
.equ C_ERR_SIZE, 464
.equ C_ERR_TOTAL, 472
.equ C_CALLS, 480
.equ C_POLICY_OP, 488
.equ C_REQUEST, 1024
.equ C_RESPONSE, 1280
.equ C_WORK, 2048
.equ CLONE_FLAGS, 0x350f00
.macro RP_SAVE
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 sub rsp,72
.endm
.macro RP_RETURN
 add rsp,72
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
 ret
.endm
.global rea_parent_create
.global rea_parent_start
.global rea_parent_cancel
.global rea_parent_poll
.global rea_parent_release
.global rea_parent_destroy
.global rea_parent_take_value
.global rea_value_step
.global rea_value_destroy

/* config 160 bytes:
 * magic/version/policy/value/pid/stdin/stdout/stderr/headerptr/headerlen/
 * bytesptr/byteslen/replylimit/deadline_ms/generation/requestid/decoder/finish/2 zeros.
 * All four code pointers are private verified captures, never request values.
 */
rea_parent_create:
 RP_SAVE
 mov r13,rdi
 cmp rsi,160
 jne .Linvalid
 test r13,r13
 jz .Linvalid
 mov rax,CFG_MAGIC
 cmp [r13],rax
 jne .Linvalid
 cmp qword ptr [r13+8],4
 jne .Linvalid
 cmp qword ptr [r13+16],0
 je .Linvalid
 cmp qword ptr [r13+24],0
 je .Linvalid
 mov rax,[r13+32]
 test rax,rax
 jle .Linvalid
 cmp rax,2147483647
 ja .Linvalid
 mov ecx,40
.Lcreate_fd_check:
 cmp qword ptr [r13+rcx],0
 jl .Linvalid
 add ecx,8
 cmp ecx,64
 jb .Lcreate_fd_check
 mov rax,[r13+72]
 test rax,rax
 jz .Linvalid
 cmp rax,65536
 ja .Linvalid
 cmp qword ptr [r13+64],0
 je .Linvalid
 mov rdx,[r13+64]
 add rdx,rax
 jc .Linvalid
 mov rcx,[r13+88]
 cmp rcx,536870912
 ja .Linvalid
 test rcx,rcx
 jz .Lcreate_bytes_ok
 cmp qword ptr [r13+80],0
 je .Linvalid
 mov rdx,[r13+80]
 add rdx,rcx
 jc .Linvalid
.Lcreate_bytes_ok:
 mov rdx,[r13+96]
 test rdx,rdx
 jz .Linvalid
 mov r8,3288334336
 cmp rdx,r8
 ja .Linvalid
 cmp qword ptr [r13+104],30000
 ja .Linvalid
 cmp qword ptr [r13+112],0
 je .Linvalid
 cmp qword ptr [r13+120],0
 je .Linvalid
 cmp qword ptr [r13+128],0
 je .Linvalid
 cmp qword ptr [r13+136],0
 je .Linvalid
 mov rdx,[r13+144]
 or rdx,[r13+152]
 jnz .Linvalid
 mov edi,CTX_BYTES
 call .Lalloc
 cmp rax,-4095
 jae .Lreturn
 mov r12,rax
 mov rdx,RP_MAGIC
 mov [r12],rdx
 mov [r12+C_SELF],r12
 mov eax,39
 syscall
 mov [r12+8],rax
 mov qword ptr [r12+C_PIDFD],-1
 mov qword ptr [r12+C_STDIN],-1
 mov qword ptr [r12+C_STDOUT],-1
 mov qword ptr [r12+C_STDERR],-1
 mov qword ptr [r12+C_WAKE],-1
 mov rax,[r13+16]
 mov [r12+C_POLICY],rax
 mov rax,[r13+24]
 mov [r12+C_VALUE],rax
 mov rax,[r13+128]
 mov [r12+C_SCANNER],rax
 mov rax,[r13+136]
 mov [r12+C_FINISH],rax
 mov rax,[r13+112]
 mov [r12+C_GENERATION],rax
 mov rax,[r13+120]
 mov [r12+C_ID],rax
 mov rax,[r13+32]
 mov [r12+C_PID],rax
 mov rax,[r13+96]
 mov [r12+C_REPLY_LIMIT],rax
 mov rax,[r13+104]
 mov [r12+C_DEADLINE_MS],rax
 mov rdi,[r13+72]
 add rdi,[r13+88]
 add rdi,4
 mov [r12+C_PACKET_LEN],rdi
 call .Lalloc
 cmp rax,-4095
 jae .Lcreate_fail
 mov [r12+C_PACKET],rax
 mov rdi,rax
 mov eax,[r13+72]
 mov [rdi],eax
 add rdi,4
 mov rsi,[r13+64]
 mov rcx,[r13+72]
 cld
 rep movsb
 mov rsi,[r13+80]
 mov rcx,[r13+88]
 rep movsb
 mov ebx,40
 mov ebp,C_STDIN
.Lcreate_dup:
 mov rdi,[r13+rbx]
 mov esi,1030
 xor edx,edx
 mov eax,72
 syscall
 cmp rax,-4095
 jae .Lcreate_fail
 mov [r12+rbp],rax
 add ebx,8
 add ebp,8
 cmp ebx,64
 jb .Lcreate_dup
 mov rdi,[r12+C_PID]
 xor esi,esi
 mov eax,434
 syscall
 cmp rax,-4095
 jae .Lcreate_fail
 mov [r12+C_PIDFD],rax
 xor edi,edi
 mov esi,0x80800
 mov eax,290
 syscall
 cmp rax,-4095
 jae .Lcreate_fail
 mov [r12+C_WAKE],rax
 mov rdi,[r12+C_STDIN]
 mov esi,3
 mov eax,72
 syscall
 test rax,rax
 js .Lcreate_fail
 or eax,0x800
 mov rdx,rax
 mov esi,4
 mov eax,72
 syscall
 test rax,rax
 js .Lcreate_fail
 mov rdi,[r12+C_STDOUT]
 mov esi,3
 mov eax,72
 syscall
 test rax,rax
 js .Lcreate_fail
 and eax,-2049
 mov rdx,rax
 mov esi,4
 mov eax,72
 syscall
 test rax,rax
 js .Lcreate_fail
 mov rdi,[r12+C_STDERR]
 mov esi,3
 mov eax,72
 syscall
 test rax,rax
 js .Lcreate_fail
 or eax,0x800
 mov rdx,rax
 mov esi,4
 mov eax,72
 syscall
 test rax,rax
 js .Lcreate_fail
 mov edi,65537
 call .Lalloc
 cmp rax,-4095
 jae .Lcreate_fail
 mov [r12+C_ERR_BYTES],rax
 mov edi,131072
 call .Lalloc
 cmp rax,-4095
 jae .Lcreate_fail
 mov [r12+C_OWNER_STACK],rax
 mov qword ptr [r12+C_OWNER_STACK_SIZE],131072
 mov edi,2097152
 call .Lalloc
 cmp rax,-4095
 jae .Lcreate_fail
 mov [r12+C_OUT_STACK],rax
 mov qword ptr [r12+C_OUT_STACK_SIZE],2097152
 mov edi,131072
 call .Lalloc
 cmp rax,-4095
 jae .Lcreate_fail
 mov [r12+C_ERR_STACK],rax
 mov qword ptr [r12+C_ERR_STACK_SIZE],131072
 mov rax,r12
 jmp .Lreturn
.Lcreate_fail:
 mov [r12+C_FATAL],rax
 /* This error context owns only its duplicated descriptors/allocations.
  * No child or thread was transferred; destroy may reclaim it immediately. */
 mov qword ptr [r12+C_STATUS],4
 mov rax,r12
 jmp .Lreturn

.Lidentity:
 test r12,r12
 jz .Lidentity_bad
 mov rax,RP_MAGIC
 cmp [r12],rax
 jne .Lidentity_bad
 cmp [r12+C_SELF],r12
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

.Lnotify:
 sub rsp,24
 mov qword ptr [rsp],1
 mov rdi,[r12+C_WAKE]
 mov rsi,rsp
 mov edx,8
 mov eax,1
 syscall
 add rsp,24
 ret

.Lclock:
 sub rsp,24
 mov edi,1
 mov rsi,rsp
 mov eax,228
 syscall
 test rax,rax
 js .Lclock_done
 mov rax,[rsp]
 mov rdx,1000000000
 mul rdx
 test rdx,rdx
 jnz .Lclock_overflow
 add rax,[rsp+8]
 jc .Lclock_overflow
.Lclock_done:
 add rsp,24
 ret
.Lclock_overflow:
 mov rax,-75
 jmp .Lclock_done

.Linvalid:
 mov rax,-22
 jmp .Lreturn
.Lbusy:
 mov rax,-16
.Lreturn:
 RP_RETURN

.equ C_JOIN_TID, 496
.equ C_JOIN_STACK, 504
.equ C_JOIN_STACK_SIZE, 512
.equ C_READY, 520
.equ C_START_LOCK, 528
.equ C_INLINE_OWNER, 536
.equ C_SCANNER, 544
.equ C_SCAN_WORK, 552
.equ C_SCAN_BUFFER, 560
.equ C_SCAN_SEQ, 568
.equ C_SCAN_TOTAL, 576
.equ C_SEM_INPUT, 584
.equ C_SEM_CAP, 592
.equ C_PARSE_INPUT, 600
.equ C_PARSE_LENGTH, 608
.equ C_FINISH, 616
.equ C_SCAN_OUTPUT, 640
.equ C_SCAN_WORK_CAP, 768
.equ C_FINISH_SEQ, 776
.equ C_INPUT_EOF, 784
.equ C_VALUE_READY, 792
.equ C_VALUE_TAKEN, 800
.equ RV_MAGIC, 0x3130485641455248

rea_parent_start:
 RP_SAVE
 mov r12,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [r12+C_STATUS],4
 je .Lstart_ctor_error
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [r12+C_START_LOCK],edx
 jne .Lbusy
 mov edi,131072
 call .Lalloc
 cmp rax,-4095
 jae .Lstart_alloc_error
 mov [r12+C_JOIN_STACK],rax
 mov qword ptr [r12+C_JOIN_STACK_SIZE],131072
 lea rdi,[rip+.Lstdout_main]
 mov rsi,[r12+C_OUT_STACK]
 add rsi,[r12+C_OUT_STACK_SIZE]
 lea rdx,[r12+C_OUT_TID]
 mov rcx,r12
 call .Llaunch
 test rax,rax
 js .Lstart_reader_error
 mov qword ptr [r12+C_OUT_STARTED],1
 lea rdi,[rip+.Lstderr_main]
 mov rsi,[r12+C_ERR_STACK]
 add rsi,[r12+C_ERR_STACK_SIZE]
 lea rdx,[r12+C_ERR_TID]
 mov rcx,r12
 call .Llaunch
 test rax,rax
 js .Lstart_reader_error
 mov qword ptr [r12+C_ERR_STARTED],1
 jmp .Lstart_owner
.Lstart_reader_error:
 neg rax
 mov [r12+C_START_ERROR],rax
.Lstart_owner:
 lea rdi,[rip+.Lowner_main]
 mov rsi,[r12+C_OWNER_STACK]
 add rsi,[r12+C_OWNER_STACK_SIZE]
 lea rdx,[r12+C_OWNER_TID]
 mov rcx,r12
 call .Llaunch
 test rax,rax
 js .Lstart_owner_error
 lea rdi,[rip+.Ljoin_main]
 mov rsi,[r12+C_JOIN_STACK]
 add rsi,[r12+C_JOIN_STACK_SIZE]
 lea rdx,[r12+C_JOIN_TID]
 mov rcx,r12
 call .Llaunch
 test rax,rax
 js .Lstart_join_error
 xor eax,eax
 jmp .Lreturn
.Lstart_owner_error:
 neg rax
 mov [r12+C_START_ERROR],rax
 mov qword ptr [r12+C_CANCEL],1
 mov qword ptr [r12+C_INLINE_OWNER],1
 mov rdi,r12
 call .Lowner_main
 mov qword ptr [r12+C_READY],1
 call .Lnotify
 xor eax,eax
 jmp .Lreturn
.Lstart_join_error:
 /* Ownership is already transferred. Complete the same join in this caller;
  * cancellation prevents this exceptional preparation path from running work. */
 mov qword ptr [r12+C_CANCEL],1
 call .Lnotify
 mov rdi,r12
 call .Ljoin_main
 xor eax,eax
 jmp .Lreturn
.Lstart_alloc_error:
 /* Successful create already owns the child. No reader was started, but an
  * allocation failure must still run HIA's actual kill/wait/release policy. */
 neg rax
 mov [r12+C_START_ERROR],rax
 mov qword ptr [r12+C_INLINE_OWNER],1
 mov rdi,r12
 call .Lowner_main
 mov qword ptr [r12+C_READY],1
 call .Lnotify
 xor eax,eax
 jmp .Lreturn
.Lstart_ctor_error:
 mov rax,[r12+C_FATAL]
 jmp .Lreturn

.Llaunch:
 and rsi,-16
 sub rsi,16
 mov [rsi],rdi
 mov [rsi+8],rcx
 mov r10,rdx
 xor r8d,r8d
 mov edi,CLONE_FLAGS
 mov eax,56
 syscall
 test rax,rax
 jz .Lthread_begin
 ret
.Lthread_begin:
 mov rax,[rsp]
 mov rdi,[rsp+8]
 add rsp,16
 call rax
 xor edi,edi
 mov eax,60
 syscall
 ud2

rea_parent_cancel:
 RP_SAVE
 mov r12,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov qword ptr [r12+C_CANCEL],1
 call .Lnotify
 xor eax,eax
 jmp .Lreturn

.Lfacts:
 lea rbx,[r12+C_REQUEST]
 mov rax,0x3130305150415248
 mov [rbx],rax
 mov rax,[r12+C_POLICY_OP]
 mov [rbx+8],rax
 mov qword ptr [rbx+16],1
 mov rax,[r12+C_GENERATION]
 mov [rbx+24],rax
 mov rax,[r12+C_ID]
 mov [rbx+32],rax
 mov rax,[r12+C_PID]
 mov [rbx+40],rax
 mov rax,[r12+C_REPLY_LIMIT]
 mov [rbx+48],rax
 mov rax,[r12+C_DEADLINE_NS]
 mov [rbx+56],rax
 mov rax,[r12+C_NOW]
 mov [rbx+64],rax
 mov rax,[r12+C_CANCEL]
 mov [rbx+72],rax
 mov rax,[r12+C_STDIN_STATE]
 mov [rbx+80],rax
 mov rax,[r12+C_STDOUT_STATE]
 mov [rbx+88],rax
 mov rax,[r12+C_STDERR_STATE]
 mov [rbx+96],rax
 mov rax,[r12+C_WAIT_STATE]
 mov [rbx+104],rax
 mov rax,[r12+C_WAIT_STATUS]
 mov [rbx+112],rax
 mov eax,[r12+C_OUT_TID]
 mov [rbx+120],rax
 mov eax,[r12+C_ERR_TID]
 mov [rbx+128],rax
 mov rax,[r12+C_OUT_STARTED]
 mov [rbx+136],rax
 mov rax,[r12+C_ERR_STARTED]
 mov [rbx+144],rax
 mov rax,[r12+C_OUT_JOINED]
 mov [rbx+152],rax
 mov rax,[r12+C_ERR_JOINED]
 mov [rbx+160],rax
 mov rax,[r12+C_KILL_ATTEMPTED]
 mov [rbx+168],rax
 mov rax,[r12+C_READER_CANCEL]
 mov [rbx+176],rax
 mov rax,[r12+C_RELEASED]
 mov [rbx+184],rax
 mov rax,[r12+C_START_ERROR]
 mov [rbx+192],rax
 mov rax,[r12+C_STDIN_ERROR]
 mov [rbx+200],rax
 mov rax,[r12+C_STDOUT_ERROR]
 mov [rbx+208],rax
 mov rax,[r12+C_STDERR_ERROR]
 mov [rbx+216],rax
 mov rax,[r12+C_WAIT_ERROR]
 mov [rbx+224],rax
 mov qword ptr [rbx+232],0
 mov qword ptr [rbx+240],0
 mov qword ptr [rbx+248],0
 mov rdi,rbx
 mov esi,256
 lea rdx,[r12+C_RESPONSE]
 mov ecx,96
 lea r8,[r12+C_WORK]
 mov r9d,1024
 inc qword ptr [r12+C_CALLS]
 call [r12+C_POLICY]
 cmp rax,96
 jne .Lfacts_bad
 mov rax,0x3130535250415248
 cmp [r12+C_RESPONSE],rax
 jne .Lfacts_bad
 xor eax,eax
 ret
.Lfacts_bad:
 mov rax,-71
 ret

.Lowner_main:
 RP_SAVE
 mov r12,rdi
 mov qword ptr [rsp+16],0
 mov qword ptr [rsp],0x1000
 xor edi,edi
 mov rsi,rsp
 lea rdx,[rsp+8]
 mov r10d,8
 mov eax,14
 syscall
 test rax,rax
 js .Lowner_fatal
 mov qword ptr [rsp+16],1
 call .Lclock
 test rax,rax
 js .Lowner_fatal
 mov [r12+C_NOW],rax
 mov rcx,[r12+C_DEADLINE_MS]
 imul rcx,rcx,1000000
 add rcx,rax
 jc .Lowner_overflow
 mov [r12+C_DEADLINE_NS],rcx
 mov qword ptr [r12+C_POLICY_OP],1
 call .Lfacts
 test rax,rax
 jnz .Lowner_fatal
 mov qword ptr [r12+C_POLICY_OP],2
 jmp .Lowner_decision
.Lowner_loop:
 call .Lclock
 test rax,rax
 js .Lowner_fatal
 mov [r12+C_NOW],rax
 call .Lfacts
 test rax,rax
 jnz .Lowner_fatal
.Lowner_decision:
 mov rax,[r12+C_RESPONSE+8]
 cmp rax,3
 je .Lowner_unknown
 mov rax,[r12+C_RESPONSE+16]
 cmp rax,6
 je .Lowner_releasable
 cmp rax,1
 je .Lowner_kill
 cmp rax,2
 je .Lowner_wait
 cmp rax,3
 je .Lowner_cancel_readers
 cmp rax,4
 je .Lowner_join_out
 cmp rax,5
 je .Lowner_join_err
 test rax,rax
 jnz .Lowner_protocol
 call .Lwrite_step
 mov r13,rax
 call .Lwait_nonblocking
 or r13,rax
 test r13,r13
 jnz .Lowner_loop
 call .Lsleep
 jmp .Lowner_loop
.Lowner_kill:
 mov rdi,[r12+C_STDIN]
 test rdi,rdi
 js .Lowner_signal
 mov qword ptr [r12+C_STDIN],-1
 mov eax,3
 syscall
 cmp qword ptr [r12+C_STDIN_STATE],0
 jne .Lowner_signal
 mov qword ptr [r12+C_STDIN_ERROR],125
 mov qword ptr [r12+C_STDIN_STATE],2
.Lowner_signal:
 cmp qword ptr [r12+C_WAIT_STATE],1
 je .Lowner_kill_record
 mov rdi,[r12+C_PIDFD]
 mov esi,9
 xor edx,edx
 xor r10d,r10d
 mov eax,424
 syscall
 /* As in the retained parent, kill's return does not establish reaping. */
.Lowner_kill_record:
 mov qword ptr [r12+C_KILL_ATTEMPTED],1
 jmp .Lowner_loop
.Lowner_wait:
 call .Lwait_blocking
 jmp .Lowner_loop
.Lowner_cancel_readers:
 mov qword ptr [r12+C_READER_CANCEL],1
 jmp .Lowner_loop
.Lowner_join_out:
 lea rdi,[r12+C_OUT_TID]
 call .Lwait_tid
 test rax,rax
 jnz .Lowner_out_join_error
 mov qword ptr [r12+C_OUT_JOINED],1
 jmp .Lowner_loop
.Lowner_out_join_error:
 mov qword ptr [r12+C_OUT_JOINED],2
 jmp .Lowner_loop
.Lowner_join_err:
 lea rdi,[r12+C_ERR_TID]
 call .Lwait_tid
 test rax,rax
 jnz .Lowner_err_join_error
 mov qword ptr [r12+C_ERR_JOINED],1
 jmp .Lowner_loop
.Lowner_err_join_error:
 mov qword ptr [r12+C_ERR_JOINED],2
 jmp .Lowner_loop
.Lowner_releasable:
 mov qword ptr [r12+C_STATUS],1
 jmp .Lowner_exit
.Lowner_unknown:
 mov qword ptr [r12+C_STATUS],2
 jmp .Lowner_exit
.Lowner_protocol:
 mov rax,-71
 jmp .Lowner_fatal
.Lowner_overflow:
 mov rax,-75
.Lowner_fatal:
 mov [r12+C_FATAL],rax
 mov qword ptr [r12+C_STATUS],2
 /* Invalid policy or clock is UNKNOWN: the private owner remains retained.
  * No readiness or admission release is fabricated on this path. */
.Lowner_exit:
 cmp qword ptr [r12+C_INLINE_OWNER],0
 je .Lowner_mask_done
 cmp qword ptr [rsp+16],0
 je .Lowner_mask_done
 /* Inline execution is exclusively failed-start cleanup and never writes
  * stdin. Restore its caller's signal mask; independent owner threads exit
  * with SIGPIPE blocked so a pending EPIPE signal cannot kill the process. */
 mov edi,2
 lea rsi,[rsp+8]
 xor edx,edx
 mov r10d,8
 mov eax,14
 syscall
 test rax,rax
 jns .Lowner_mask_done
 mov [r12+C_FATAL],rax
 mov qword ptr [r12+C_STATUS],2
.Lowner_mask_done:
 RP_RETURN

.Ljoin_main:
 RP_SAVE
 mov r12,rdi
 lea rdi,[r12+C_OWNER_TID]
 call .Lwait_tid
 test rax,rax
 jz .Ljoin_publish
 mov [r12+C_FATAL],rax
 mov qword ptr [r12+C_STATUS],2
.Ljoin_publish:
 mov qword ptr [r12+C_READY],1
 call .Lnotify
 RP_RETURN

.Lwait_tid:
 mov r9,rdi
.Lwait_tid_again:
 mov eax,[r9]
 test eax,eax
 jz .Lwait_tid_done
 mov edx,eax
 mov rdi,r9
 xor esi,esi
 xor r10d,r10d
 xor r8d,r8d
 mov eax,202
 syscall
 test rax,rax
 jz .Lwait_tid_again
 cmp rax,-11
 je .Lwait_tid_again
 cmp rax,-4
 je .Lwait_tid_again
 ret
.Lwait_tid_done:
 xor eax,eax
 ret

.Lwrite_step:
 cmp qword ptr [r12+C_STDIN_STATE],0
 jne .Lwrite_none
 mov rdi,[r12+C_STDIN]
 test rdi,rdi
 js .Lwrite_broken
 mov rax,[r12+C_WRITE_POS]
 mov rdx,[r12+C_PACKET_LEN]
 sub rdx,rax
 jz .Lwrite_complete
 mov rsi,[r12+C_PACKET]
 add rsi,rax
 cmp rdx,65536
 jbe .Lwrite_count
 mov edx,65536
.Lwrite_count:
 mov eax,1
 syscall
 test rax,rax
 jg .Lwrite_progress
 cmp rax,-11
 je .Lwrite_none
 cmp rax,-4
 je .Lwrite_none
 test rax,rax
 jnz .Lwrite_error
 mov rax,-5
.Lwrite_error:
 neg rax
 mov [r12+C_STDIN_ERROR],rax
 mov qword ptr [r12+C_STDIN_STATE],2
 mov rdi,[r12+C_STDIN]
 mov qword ptr [r12+C_STDIN],-1
 mov eax,3
 syscall
 mov eax,1
 ret
.Lwrite_broken:
 mov rax,-9
 jmp .Lwrite_error
.Lwrite_progress:
 add [r12+C_WRITE_POS],rax
 mov eax,1
 ret
.Lwrite_complete:
 mov qword ptr [r12+C_STDIN],-1
 mov eax,3
 syscall
 mov qword ptr [r12+C_STDIN_STATE],1
 mov eax,1
 ret
.Lwrite_none:
 xor eax,eax
 ret

.Lwait_nonblocking:
 cmp qword ptr [r12+C_WAIT_STATE],0
 jne .Lwait_none
 mov edx,1
 jmp .Lwait_syscall
.Lwait_blocking:
 cmp qword ptr [r12+C_WAIT_STATE],0
 jne .Lwait_none
 xor edx,edx
.Lwait_syscall:
 sub rsp,24
 mov qword ptr [rsp+8],rdx
.Lwait_again:
 mov rdi,[r12+C_PID]
 mov rsi,rsp
 mov edx,[rsp+8]
 xor r10d,r10d
 mov eax,61
 syscall
 cmp rax,-4
 je .Lwait_again
 test rax,rax
 jz .Lwait_no_result
 js .Lwait_failed
 cmp rax,[r12+C_PID]
 jne .Lwait_bad_result
 mov eax,[rsp]
 mov [r12+C_WAIT_STATUS],rax
 mov qword ptr [r12+C_WAIT_STATE],1
 mov eax,1
 add rsp,24
 ret
.Lwait_bad_result:
 mov rax,-71
.Lwait_failed:
 neg rax
 mov [r12+C_WAIT_ERROR],rax
 mov qword ptr [r12+C_WAIT_STATE],2
 mov eax,1
 add rsp,24
 ret
.Lwait_no_result:
 add rsp,24
.Lwait_none:
 xor eax,eax
 ret

.Lsleep:
 sub rsp,40
 mov eax,-1
 cmp qword ptr [r12+C_STDIN_STATE],0
 jne .Lsleep_stdin
 mov eax,[r12+C_STDIN]
.Lsleep_stdin:
 mov [rsp],eax
 mov dword ptr [rsp+4],4
 mov eax,[r12+C_WAKE]
 mov [rsp+8],eax
 mov dword ptr [rsp+12],1
 mov rdi,rsp
 mov esi,2
 mov edx,50
 mov eax,7
 syscall
 test word ptr [rsp+14],1
 jz .Lsleep_done
 mov rdi,[r12+C_WAKE]
 lea rsi,[rsp+24]
 mov edx,8
 mov eax,0
 syscall
.Lsleep_done:
 add rsp,40
 ret

/* The sole stdout reader builds a complete owned Value as pipe chunks arrive.
 * The decoder retains strings, numeric tokens and RawValue contexts in its own
 * arena. No pointer into the discarded input chunk survives its continuation.
 * Only the verified HIA modules decide JSON grammar, sorting and serialization.
 */
.Lstdout_main:
 RP_SAVE
 mov r12,rdi
 mov edi,65536
 call .Lalloc
 cmp rax,-4095
 jae .Lstdout_alloc_error
 mov [r12+C_RAW],rax
 mov qword ptr [r12+C_RAW_CAP],65536
 mov edi,262144
 call .Lalloc
 cmp rax,-4095
 jae .Lstdout_alloc_error
 mov [r12+C_SCAN_WORK],rax
 mov qword ptr [r12+C_SCAN_WORK_CAP],262144
 mov edi,65600
 call .Lalloc
 cmp rax,-4095
 jae .Lstdout_alloc_error
 mov [r12+C_SCAN_BUFFER],rax
 mov edi,1
 mov rsi,[r12+C_REPLY_LIMIT]
 xor edx,edx
 xor ecx,ecx
 call .Lscan_call
 test rax,rax
 jnz .Lstdout_failure
.Lstdout_poll:
 cmp qword ptr [r12+C_READER_CANCEL],0
 jne .Lstdout_cancelled
 mov eax,[r12+C_STDOUT]
 mov [rsp],eax
 mov dword ptr [rsp+4],1
 mov rdi,rsp
 mov esi,1
 mov edx,50
 mov eax,7
 syscall
 cmp rax,-4
 je .Lstdout_poll
 test rax,rax
 js .Lstdout_io_error
 jz .Lstdout_poll
 test word ptr [rsp+6],32
 jnz .Lstdout_invalid_fd
 mov rdx,[r12+C_REPLY_LIMIT]
 sub rdx,[r12+C_RAW_SIZE]
 jz .Lstdout_probe
 cmp rdx,65536
 jbe .Lstdout_count
 mov edx,65536
.Lstdout_count:
 mov rsi,[r12+C_RAW]
 mov rdi,[r12+C_STDOUT]
 xor eax,eax
 syscall
 cmp rax,-4
 je .Lstdout_poll
 test rax,rax
 js .Lstdout_io_error
 jz .Lstdout_eof
 mov rsi,rax
 add [r12+C_RAW_SIZE],rax
 jc .Lstdout_overflow
 mov rcx,[r12+C_RAW]
 mov edi,2
 xor edx,edx
 call .Lscan_call
 test rax,rax
 jnz .Lstdout_failure
 jmp .Lstdout_poll
.Lstdout_probe:
 mov rdi,[r12+C_STDOUT]
 lea rsi,[rsp+16]
 mov edx,1
 xor eax,eax
 syscall
 cmp rax,-4
 je .Lstdout_poll
 test rax,rax
 js .Lstdout_io_error
 jz .Lstdout_eof
 inc qword ptr [r12+C_RAW_SIZE]
 mov rax,2
 jmp .Lstdout_failure
.Lstdout_eof:
 mov rdi,[r12+C_STDOUT]
 mov qword ptr [r12+C_STDOUT],-1
 mov eax,3
 syscall
 mov qword ptr [r12+C_INPUT_EOF],1
 mov edi,3
 xor esi,esi
 xor edx,edx
 xor ecx,ecx
 call .Lscan_call
 test rax,rax
 jnz .Lstdout_failure
 call .Lfinish_value
 test rax,rax
 jnz .Lstdout_failure
 mov qword ptr [r12+C_STDOUT_STATE],1
 call .Lnotify
 RP_RETURN

/* Private decoder continuation:
 * rdi=op, rsi=count, rdx=argument, rcx=payload pointer.
 * Every accepted request advances exactly once. A workspace growth response
 * replays the identical owned frame and preserves the prior sequence/extent.
 * A numeric ACK is derived only from the actual retained HJSVS002 child.
 */
.Lscan_call:
 RP_SAVE
 mov rbx,rdi
 mov rbp,rsi
 mov r13,rcx
 mov [rsp+56],rdx
.Lscan_request:
 cmp qword ptr [r12+C_READER_CANCEL],0
 jne .Lscan_cancelled
 mov r14,[r12+C_SCAN_BUFFER]
 mov rax,0x3130514456415248
 mov [r14],rax
 mov [r14+8],rbx
 inc qword ptr [r12+C_SCAN_SEQ]
 jz .Lscan_protocol
 mov rax,[r12+C_SCAN_SEQ]
 mov [r14+16],rax
 mov r15,[r12+C_SCAN_TOTAL]
 mov [r14+24],r15
 mov [r14+32],rbp
 mov rax,[rsp+56]
 mov [r14+40],rax
 mov qword ptr [r14+48],0
 mov qword ptr [r14+56],0
 mov qword ptr [rsp+40],64
 cmp ebx,2
 je .Lscan_feed
 cmp ebx,4
 jne .Lscan_invoke
 cmp rbp,1
 ja .Lscan_protocol
 test rbp,rbp
 jz .Lscan_invoke
 mov rcx,[rsp+56]
 test rcx,rcx
 jz .Lscan_protocol
 cmp rcx,32
 ja .Lscan_protocol
 jmp .Lscan_copy_payload
.Lscan_feed:
 test rbp,rbp
 jz .Lscan_protocol
 cmp rbp,65536
 ja .Lscan_protocol
 add r15,rbp
 jc .Lscan_overflow
 mov rcx,rbp
.Lscan_copy_payload:
 test r13,r13
 jz .Lscan_protocol
 add [rsp+40],rcx
 lea rdi,[r14+64]
 mov rsi,r13
 cld
 rep movsb
.Lscan_invoke:
 cmp qword ptr [r12+C_READER_CANCEL],0
 jne .Lscan_cancelled
 mov rdi,[r12+C_SCAN_BUFFER]
 mov rsi,[rsp+40]
 lea rdx,[r12+C_SCAN_OUTPUT]
 mov ecx,128
 mov r8,[r12+C_SCAN_WORK]
 mov r9,[r12+C_SCAN_WORK_CAP]
 call [r12+C_SCANNER]
 cmp rax,128
 jne .Lscan_protocol
 lea r14,[r12+C_SCAN_OUTPUT]
 mov rax,0x3130524456415248
 cmp [r14],rax
 jne .Lscan_protocol
 cmp qword ptr [r14+120],1
 jne .Lscan_protocol
 mov rax,[r14+80]
 cmp rax,[r12+C_SCAN_WORK_CAP]
 ja .Lscan_protocol
 cmp qword ptr [r14+8],5
 je .Lscan_growth
 mov rax,[r14+112]
 cmp rax,[r12+C_SCAN_SEQ]
 jne .Lscan_protocol
 cmp [r14+96],r15
 jne .Lscan_protocol
 mov [r12+C_SCAN_TOTAL],r15
 mov rax,[r14+8]
 cmp rax,2
 je .Lscan_invalid
 cmp rax,3
 je .Lscan_semantic
 cmp rax,4
 je .Lscan_continue
 cmp rax,1
 je .Lscan_complete
 test rax,rax
 jnz .Lscan_protocol
 cmp qword ptr [r12+C_INPUT_EOF],0
 jne .Lscan_protocol
 xor eax,eax
 RP_RETURN
.Lscan_complete:
 cmp qword ptr [r12+C_INPUT_EOF],1
 jne .Lscan_protocol
 mov rax,[r12+C_SCAN_TOTAL]
 cmp rax,[r12+C_RAW_SIZE]
 jne .Lscan_protocol
 cmp qword ptr [r14+88],0
 jne .Lscan_protocol
 xor eax,eax
 RP_RETURN
.Lscan_continue:
 mov ebx,5
 xor ebp,ebp
 xor r13d,r13d
 mov qword ptr [rsp+56],0
 jmp .Lscan_request
.Lscan_growth:
 mov rax,[r12+C_SCAN_SEQ]
 dec rax
 cmp [r14+112],rax
 jne .Lscan_protocol
 mov rax,[r12+C_SCAN_TOTAL]
 cmp [r14+96],rax
 jne .Lscan_protocol
 mov rdx,[r14+64]
 mov rsi,[r12+C_SCAN_WORK_CAP]
 cmp rdx,rsi
 jbe .Lscan_protocol
 mov [rsp+64],rsi
 mov rax,rsi
 add rax,rax
 jc .Lscan_overflow
 cmp rdx,rax
 cmovb rdx,rax
 test rdx,rdx
 js .Lscan_overflow
 mov [rsp+48],rdx
 mov rdi,[r12+C_SCAN_WORK]
 mov r10d,1
 xor r8d,r8d
 mov eax,25
 syscall
 cmp rax,-4095
 jae .Lscan_allocation
 mov [r12+C_SCAN_WORK],rax
 mov rdx,[rsp+48]
 mov [r12+C_SCAN_WORK_CAP],rdx
 mov rdi,rax
 add rdi,[rsp+64]
 mov rcx,rdx
 sub rcx,[rsp+64]
 xor eax,eax
 cld
 rep stosb
 jmp .Lscan_invoke
.Lscan_semantic:
 cmp qword ptr [r14+40],1
 jne .Lscan_protocol
 mov r13,[r14+48]
 mov rbp,[r14+56]
 test rbp,rbp
 jz .Lscan_protocol
 cmp r13,77824
 jb .Lscan_protocol
 mov rax,r13
 add rax,rbp
 jc .Lscan_protocol
 cmp rax,[r14+80]
 ja .Lscan_protocol
 mov r15,rbp
 add r15,24
 jc .Lscan_overflow
 test r15,r15
 js .Lscan_overflow
 cmp r15,[r12+C_SEM_CAP]
 jbe .Lscan_have_semantic
 mov rdi,[r12+C_SEM_INPUT]
 test rdi,rdi
 jnz .Lscan_resize_semantic
 mov rdi,r15
 call .Lalloc
 jmp .Lscan_allocated
.Lscan_resize_semantic:
 mov rsi,[r12+C_SEM_CAP]
 mov rdx,r15
 mov r10d,1
 xor r8d,r8d
 mov eax,25
 syscall
.Lscan_allocated:
 cmp rax,-4095
 jae .Lscan_allocation
 mov [r12+C_SEM_INPUT],rax
 mov [r12+C_SEM_CAP],r15
.Lscan_have_semantic:
 mov rdi,[r12+C_SEM_INPUT]
 mov rax,0x3230305356534a48
 mov [rdi],rax
 mov qword ptr [rdi+8],1
 mov [rdi+16],rbp
 add rdi,24
 mov rsi,[r12+C_SCAN_WORK]
 add rsi,r13
 mov rcx,rbp
 cld
 rep movsb
 mov rax,[r12+C_SEM_INPUT]
 mov [r12+C_PARSE_INPUT],rax
 mov [r12+C_PARSE_LENGTH],r15
 mov rdi,r12
 call .Lvalue_entry
 cmp rax,1
 ja .Lscan_return
 test rax,rax
 jnz .Lscan_number_invalid
 mov rbp,[r12+C_JSON_SIZE]
 test rbp,rbp
 jz .Lscan_protocol
 cmp rbp,32
 ja .Lscan_protocol
 mov [rsp+56],rbp
 mov ebp,1
 mov r13,[r12+C_JSON]
 add r13,32
 jmp .Lscan_ack
.Lscan_number_invalid:
 xor ebp,ebp
 xor r13d,r13d
 mov qword ptr [rsp+56],13
.Lscan_ack:
 mov ebx,4
 jmp .Lscan_request
.Lscan_invalid:
 mov eax,1
 RP_RETURN
.Lscan_cancelled:
 mov eax,3
 RP_RETURN
.Lscan_protocol:
 mov eax,5
 RP_RETURN
.Lscan_overflow:
 mov eax,6
 RP_RETURN
.Lscan_allocation:
 neg rax
 shl rax,32
 or rax,8
.Lscan_return:
 RP_RETURN

/* Complete the same owned Value as from_reader<Value>: key ordering and
 * duplicate selection finish before reader publication. Serialization belongs
 * to a later response continuation, outside the worker's original deadline.
 */
.Lfinish_value:
 RP_SAVE
 mov qword ptr [r12+C_JSON_SIZE],0
 mov qword ptr [r12+C_FINISH_SEQ],0
 mov r13d,1
.Lfinish_request:
 cmp qword ptr [r12+C_READER_CANCEL],0
 jne .Lfinish_cancelled
 mov rax,0x3130514656415248
 mov [rsp],rax
 mov [rsp+8],r13
 inc qword ptr [r12+C_FINISH_SEQ]
 jz .Lfinish_protocol
 mov rbp,[r12+C_FINISH_SEQ]
 mov [rsp+16],rbp
 xor eax,eax
 cmp r13d,1
 je .Lfinish_budget
 mov eax,65536
.Lfinish_budget:
 mov [rsp+24],rax
 mov rdi,rsp
 mov esi,32
 mov rdx,[r12+C_SCAN_BUFFER]
 mov ecx,64
 mov r8,[r12+C_SCAN_WORK]
 mov r9,[r12+C_SCAN_WORK_CAP]
 call [r12+C_FINISH]
 cmp rax,64
 jne .Lfinish_protocol
 mov r14,[r12+C_SCAN_BUFFER]
 mov rax,0x3130524656415248
 cmp [r14],rax
 jne .Lfinish_protocol
 cmp qword ptr [r14+16],0
 jne .Lfinish_protocol
 cmp [r14+24],rbp
 jne .Lfinish_protocol
 cmp qword ptr [r14+32],0
 jne .Lfinish_protocol
 cmp qword ptr [r14+56],1
 jne .Lfinish_protocol
 mov rdx,[r12+C_SCAN_WORK]
 mov rax,[rdx+336]
 cmp [r14+40],rax
 jne .Lfinish_protocol
 mov rax,[rdx+312]
 cmp [r14+48],rax
 jne .Lfinish_protocol
 cmp rax,[r12+C_SCAN_WORK_CAP]
 ja .Lfinish_protocol
 mov rbx,[r14+8]
 cmp r13d,1
 jne .Lfinish_after_init
 cmp rbx,1
 jne .Lfinish_protocol
 jmp .Lfinish_next
.Lfinish_after_init:
 cmp rbx,2
 je .Lfinish_done
 cmp rbx,1
 jne .Lfinish_protocol
.Lfinish_next:
 mov r13d,2
 jmp .Lfinish_request
.Lfinish_done:
 mov qword ptr [r12+C_VALUE_READY],1
 xor eax,eax
 RP_RETURN
.Lfinish_cancelled:
 mov eax,3
 RP_RETURN
.Lfinish_protocol:
 mov eax,5
 RP_RETURN

/* Execute the existing captured Value image for one complete typed child.
 * Output/work growth is only the image's explicit exact request. Cancellation
 * is observed between calls. This entry is now used only for a retained numeric
 * token. A single very large numeric token remains a separate scheduling scope.
 */
.Lvalue_entry:
 RP_SAVE
 mov r12,rdi
 cmp qword ptr [r12+C_JSON],0
 jne .Lvalue_work
 mov edi,65536
 call .Lalloc
 cmp rax,-4095
 jae .Lvalue_allocation
 mov [r12+C_JSON],rax
 mov qword ptr [r12+C_JSON_CAP],65536
.Lvalue_work:
 cmp qword ptr [r12+C_VALUE_WORK],0
 jne .Lvalue_parse
 mov edi,65536
 call .Lalloc
 cmp rax,-4095
 jae .Lvalue_allocation
 mov [r12+C_VALUE_WORK],rax
 mov qword ptr [r12+C_VALUE_WORK_CAP],65536
.Lvalue_parse:
 cmp qword ptr [r12+C_READER_CANCEL],0
 jne .Lvalue_cancelled
 mov rdi,[r12+C_PARSE_INPUT]
 mov rsi,[r12+C_PARSE_LENGTH]
 mov rdx,[r12+C_JSON]
 mov rcx,[r12+C_JSON_CAP]
 mov r8,[r12+C_VALUE_WORK]
 mov r9,[r12+C_VALUE_WORK_CAP]
 call [r12+C_VALUE]
 cmp rax,32
 jne .Lvalue_protocol
 mov rbx,[r12+C_JSON]
 mov rax,0x3230305256534a48
 cmp [rbx],rax
 jne .Lvalue_protocol
 mov rax,[rbx+8]
 test rax,rax
 jz .Lvalue_parsed
 cmp rax,2
 je .Lvalue_work_growth
 cmp rax,3
 je .Lvalue_output_growth
 cmp rax,1
 je .Lvalue_invalid
 cmp rax,4
 je .Lvalue_overflow
 jmp .Lvalue_protocol
.Lvalue_work_growth:
 mov rbp,C_VALUE_WORK
 mov r13,C_VALUE_WORK_CAP
 jmp .Lvalue_grow
.Lvalue_output_growth:
 mov rbp,C_JSON
 mov r13,C_JSON_CAP
.Lvalue_grow:
 mov rdx,[rbx+24]
 mov rsi,[r12+r13]
 cmp rdx,rsi
 jbe .Lvalue_protocol
 mov rax,rsi
 add rax,rax
 jc .Lvalue_overflow
 cmp rdx,rax
 cmovb rdx,rax
 test rdx,rdx
 js .Lvalue_overflow
 mov [rsp+48],rdx
 mov rdi,[r12+rbp]
 mov r10d,1
 xor r8d,r8d
 mov eax,25
 syscall
 cmp rax,-4095
 jae .Lvalue_allocation
 mov [r12+rbp],rax
 mov rdx,[rsp+48]
 mov [r12+r13],rdx
 jmp .Lvalue_parse
.Lvalue_parsed:
 cmp qword ptr [rbx+24],0
 jne .Lvalue_protocol
 mov rax,[rbx+16]
 mov rdx,[r12+C_JSON_CAP]
 sub rdx,32
 cmp rax,rdx
 ja .Lvalue_protocol
 mov [r12+C_JSON_SIZE],rax
 xor eax,eax
 RP_RETURN
.Lvalue_invalid:
 mov eax,1
 RP_RETURN
.Lvalue_cancelled:
 mov eax,3
 RP_RETURN
.Lvalue_protocol:
 mov eax,5
 RP_RETURN
.Lvalue_overflow:
 mov eax,6
 RP_RETURN
.Lvalue_allocation:
 neg rax
 shl rax,32
 or rax,8
 RP_RETURN

.Lstdout_invalid_json:
 mov eax,1
 jmp .Lstdout_failure
.Lstdout_cancelled:
 mov eax,3
 jmp .Lstdout_failure
.Lstdout_invalid_fd:
 mov eax,4
 jmp .Lstdout_failure
.Lstdout_bad_value_protocol:
 mov eax,5
 jmp .Lstdout_failure
.Lstdout_overflow:
 mov eax,6
 jmp .Lstdout_failure
.Lstdout_io_error:
 neg rax
 shl rax,32
 or rax,7
 jmp .Lstdout_failure
.Lstdout_alloc_error:
 neg rax
 shl rax,32
 or rax,8
.Lstdout_failure:
 mov [r12+C_STDOUT_ERROR],rax
 mov qword ptr [r12+C_STDOUT_STATE],2
 mov rdi,[r12+C_STDOUT]
 test rdi,rdi
 js .Lstdout_failed_closed
 mov qword ptr [r12+C_STDOUT],-1
 mov eax,3
 syscall
.Lstdout_failed_closed:
 call .Lnotify
 RP_RETURN

/* A diagnostic read gets the first chance even after cancellation, exactly as
 * the retained biased read/cancel selection. Only one overflow byte is read. */
.Lstderr_main:
 RP_SAVE
 mov r12,rdi
.Lstderr_read:
 mov rax,[r12+C_ERR_TOTAL]
 mov edx,65537
 sub rdx,rax
 cmp rdx,4096
 jbe .Lstderr_count
 mov edx,4096
.Lstderr_count:
 mov rsi,[r12+C_ERR_BYTES]
 add rsi,rax
 mov rdi,[r12+C_STDERR]
 xor eax,eax
 syscall
 test rax,rax
 jg .Lstderr_progress
 jz .Lstderr_eof
 cmp rax,-4
 je .Lstderr_read
 cmp rax,-11
 jne .Lstderr_io_error
 cmp qword ptr [r12+C_READER_CANCEL],0
 jne .Lstderr_cancelled
 mov eax,[r12+C_STDERR]
 mov [rsp],eax
 mov dword ptr [rsp+4],1
 mov rdi,rsp
 mov esi,1
 mov edx,50
 mov eax,7
 syscall
 cmp rax,-4
 je .Lstderr_read
 test rax,rax
 js .Lstderr_io_error
 test word ptr [rsp+6],32
 jnz .Lstderr_invalid_fd
 jmp .Lstderr_read
.Lstderr_progress:
 add [r12+C_ERR_TOTAL],rax
 mov rax,[r12+C_ERR_TOTAL]
 mov edx,65536
 cmp rax,rdx
 ja .Lstderr_exceeded
 mov [r12+C_ERR_SIZE],rax
 jmp .Lstderr_read
.Lstderr_exceeded:
 mov qword ptr [r12+C_ERR_SIZE],65536
 mov eax,1
 jmp .Lstderr_failure
.Lstderr_cancelled:
 mov eax,2
 jmp .Lstderr_failure
.Lstderr_invalid_fd:
 mov eax,3
 jmp .Lstderr_failure
.Lstderr_io_error:
 neg rax
 shl rax,32
 or rax,4
.Lstderr_failure:
 mov [r12+C_STDERR_ERROR],rax
 mov qword ptr [r12+C_STDERR_STATE],2
 jmp .Lstderr_close
.Lstderr_eof:
 mov qword ptr [r12+C_STDERR_STATE],1
.Lstderr_close:
 mov rdi,[r12+C_STDERR]
 test rdi,rdi
 js .Lstderr_closed
 mov qword ptr [r12+C_STDERR],-1
 mov eax,3
 syscall
.Lstderr_closed:
 call .Lnotify
 RP_RETURN

/* Outer event-loop API is exclusive for poll/release/destroy. cancel may be
 * called only while the outer owner retains this context; destruction requires
 * that no caller can subsequently enter the API. A waiter is never that owner. */
rea_parent_poll:
 RP_SAVE
 mov r12,rdi
 mov r13,rsi
 cmp rdx,224
 jb .Linvalid
 test r13,r13
 jz .Linvalid
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov rdi,r13
 xor eax,eax
 mov ecx,28
 cld
 rep stosq
 mov rax,0x3230304f50415248
 mov [r13],rax
 mov rax,[r12+C_STATUS]
 cmp rax,4
 je .Lpoll_stage
 cmp rax,5
 je .Lpoll_stage
 cmp qword ptr [r12+C_READY],0
 je .Lpoll_running
 cmp dword ptr [r12+C_OWNER_TID],0
 jne .Lpoll_running
 cmp rax,2
 jne .Lpoll_not_unknown
 mov eax,3
 jmp .Lpoll_stage
.Lpoll_not_unknown:
 cmp rax,3
 jne .Lpoll_stage
 mov eax,2
 jmp .Lpoll_stage
.Lpoll_running:
 xor eax,eax
.Lpoll_stage:
 mov [r13+8],rax
 mov rax,[r12+C_RESPONSE+8]
 mov [r13+16],rax
 mov rax,[r12+C_RESPONSE+32]
 mov [r13+24],rax
 mov rax,[r12+C_RESPONSE+40]
 mov [r13+32],rax
 mov rax,[r12+C_WAIT_STATUS]
 mov [r13+40],rax
 cmp qword ptr [r12+C_READY],0
 je .Lpoll_no_buffers
 cmp dword ptr [r12+C_OUT_TID],0
 jne .Lpoll_no_buffers
 cmp dword ptr [r12+C_ERR_TID],0
 jne .Lpoll_no_buffers
 /* HRAPO002 leaves the old canonical pointer/length cells zero. The actual
  * completed tree transfers only through the private take_value entry. */
.Lpoll_stderr_buffer:
 mov rax,[r12+C_ERR_BYTES]
 mov [r13+64],rax
 mov rax,[r12+C_ERR_SIZE]
 mov [r13+72],rax
.Lpoll_no_buffers:
 mov rax,[r12+C_RAW_SIZE]
 mov [r13+80],rax
 mov rax,[r12+C_WAIT_STATE]
 mov [r13+88],rax
 mov eax,[r12+C_OWNER_TID]
 mov [r13+96],rax
 mov eax,[r12+C_OUT_TID]
 mov [r13+104],rax
 mov eax,[r12+C_ERR_TID]
 mov [r13+112],rax
 mov eax,[r12+C_JOIN_TID]
 mov [r13+120],rax
 mov rax,[r12+C_FATAL]
 mov [r13+128],rax
 mov rax,[r12+C_STDIN_ERROR]
 mov [r13+136],rax
 mov rax,[r12+C_STDOUT_ERROR]
 mov [r13+144],rax
 mov rax,[r12+C_STDERR_ERROR]
 mov [r13+152],rax
 mov rax,[r12+C_WAIT_ERROR]
 mov [r13+160],rax
 mov rax,[r12+C_CALLS]
 mov [r13+168],rax
 mov rax,[r12+C_READY]
 mov [r13+176],rax
 mov rax,[r12+C_GENERATION]
 mov [r13+184],rax
 mov rax,[r12+C_ID]
 mov [r13+192],rax
 mov rax,[r12+C_PID]
 mov [r13+200],rax
 mov rax,[r12+C_RELEASED]
 mov [r13+208],rax
 mov rax,[r12+C_WAKE]
 mov [r13+216],rax
 mov eax,224
 jmp .Lreturn

rea_parent_release:
 RP_SAVE
 mov r12,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [r12+C_STATUS],1
 jne .Lbusy
 cmp qword ptr [r12+C_READY],1
 jne .Lbusy
 cmp qword ptr [r12+C_RESPONSE+16],6
 jne .Lbusy
 cmp dword ptr [r12+C_OWNER_TID],0
 jne .Lbusy
 cmp dword ptr [r12+C_OUT_TID],0
 jne .Lbusy
 cmp dword ptr [r12+C_ERR_TID],0
 jne .Lbusy
 lea rdi,[r12+C_JOIN_TID]
 call .Lwait_tid
 test rax,rax
 jnz .Lrelease_failed
 call .Lclock
 test rax,rax
 js .Lrelease_failed
 mov [r12+C_NOW],rax
 mov qword ptr [r12+C_RELEASED],1
 call .Lfacts
 test rax,rax
 jnz .Lrelease_failed
 cmp qword ptr [r12+C_RESPONSE+24],8
 jne .Lrelease_protocol
 mov rax,[r12+C_RESPONSE+8]
 cmp rax,1
 je .Lrelease_terminal
 cmp rax,2
 jne .Lrelease_protocol
.Lrelease_terminal:
 mov qword ptr [r12+C_STATUS],3
 xor eax,eax
 jmp .Lreturn
.Lrelease_protocol:
 mov rax,-71
.Lrelease_failed:
 mov [r12+C_FATAL],rax
 mov qword ptr [r12+C_STATUS],2
 jmp .Lreturn

rea_parent_destroy:
 RP_SAVE
 mov r12,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 mov rax,[r12+C_STATUS]
 cmp rax,3
 je .Ldestroy_quiet
 cmp rax,4
 je .Ldestroy_quiet
 /* A successful unstarted context already owns a live child. It must be
  * started (possibly already cancelled) and actually reaped before destroy. */
 jmp .Lbusy
.Ldestroy_quiet:
 mov eax,[r12+C_OWNER_TID]
 or eax,[r12+C_OUT_TID]
 or eax,[r12+C_ERR_TID]
 or eax,[r12+C_JOIN_TID]
 jnz .Lbusy
 mov qword ptr [r12+C_STATUS],5
 mov ebx,C_PIDFD
.Ldestroy_fds:
 mov rdi,[r12+rbx]
 test rdi,rdi
 js .Ldestroy_next_fd
 mov qword ptr [r12+rbx],-1
 mov eax,3
 syscall
 test rax,rax
 js .Ldestroy_failed
.Ldestroy_next_fd:
 add ebx,8
 cmp ebx,C_WAKE
 jbe .Ldestroy_fds
 mov rdi,[r12+C_PACKET]
 mov rsi,[r12+C_PACKET_LEN]
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_PACKET],0
 mov rdi,[r12+C_ERR_BYTES]
 mov esi,65537
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_ERR_BYTES],0
 mov rdi,[r12+C_RAW]
 mov rsi,[r12+C_RAW_CAP]
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_RAW],0
 mov rdi,[r12+C_JSON]
 mov rsi,[r12+C_JSON_CAP]
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_JSON],0
 mov rdi,[r12+C_VALUE_WORK]
 mov rsi,[r12+C_VALUE_WORK_CAP]
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_VALUE_WORK],0
 mov rdi,[r12+C_SCAN_WORK]
 mov rsi,[r12+C_SCAN_WORK_CAP]
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_SCAN_WORK],0
 mov rdi,[r12+C_SCAN_BUFFER]
 mov esi,65600
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_SCAN_BUFFER],0
 mov rdi,[r12+C_SEM_INPUT]
 mov rsi,[r12+C_SEM_CAP]
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_SEM_INPUT],0
 mov rdi,[r12+C_OWNER_STACK]
 mov rsi,[r12+C_OWNER_STACK_SIZE]
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_OWNER_STACK],0
 mov rdi,[r12+C_OUT_STACK]
 mov rsi,[r12+C_OUT_STACK_SIZE]
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_OUT_STACK],0
 mov rdi,[r12+C_ERR_STACK]
 mov rsi,[r12+C_ERR_STACK_SIZE]
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_ERR_STACK],0
 mov rdi,[r12+C_JOIN_STACK]
 mov rsi,[r12+C_JOIN_STACK_SIZE]
 call .Ldestroy_mapping
 test rax,rax
 jnz .Ldestroy_failed
 mov qword ptr [r12+C_JOIN_STACK],0
 mov qword ptr [r12],0
 mov qword ptr [r12+C_SELF],0
 mov rdi,r12
 mov esi,CTX_BYTES
 mov eax,11
 syscall
 test rax,rax
 jns .Lreturn
 mov rdx,RP_MAGIC
 mov [r12],rdx
 mov [r12+C_SELF],r12
.Ldestroy_failed:
 mov [r12+C_FATAL],rax
 jmp .Lreturn

.Ldestroy_mapping:
 test rdi,rdi
 jz .Ldestroy_mapping_empty
 mov eax,11
 syscall
 ret
.Ldestroy_mapping_empty:
 xor eax,eax
 ret


/* Move the completed Value after actual supervision, join and admission release.
 * The already-owned 64 KiB input scratch becomes its private handle. No new
 * allocation or public pointer authority is introduced. The outer runtime keeps
 * the verified finish image alive until this handle is destroyed.
 *
 * handle: magic,pid,self,extent,finish,workspace,workspace_extent,sequence,
 *         emitted_bytes,state,root,arena_used, then reserved zero cells.
 * state 1=renderable,2=complete,3=protocol error,4=destroy failure.
 * All handle operations require exclusive caller ownership; no call may race
 * destruction, and no callback or implicit producer retains the old context.
 */
rea_parent_take_value:
 RP_SAVE
 mov r12,rdi
 call .Lidentity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [r12+C_VALUE_TAKEN],0
 jne .Lvalue_already
 cmp qword ptr [r12+C_STATUS],3
 jne .Lbusy
 cmp qword ptr [r12+C_RESPONSE+8],1
 jne .Lbusy
 cmp qword ptr [r12+C_RELEASED],1
 jne .Lbusy
 cmp qword ptr [r12+C_STDOUT_STATE],1
 jne .Lbusy
 cmp qword ptr [r12+C_VALUE_READY],1
 jne .Lbusy
 mov eax,[r12+C_OWNER_TID]
 or eax,[r12+C_OUT_TID]
 or eax,[r12+C_ERR_TID]
 or eax,[r12+C_JOIN_TID]
 jnz .Lbusy
 mov r13,[r12+C_RAW]
 test r13,r13
 jz .Linvalid
 cmp qword ptr [r12+C_RAW_CAP],65536
 jne .Linvalid
 mov r14,[r12+C_SCAN_WORK]
 test r14,r14
 jz .Linvalid
 cmp qword ptr [r14+40],4
 jne .Linvalid
 cmp qword ptr [r14+416],0
 jne .Linvalid
 cmp qword ptr [r14+1040],2
 jne .Linvalid
 mov rax,[r14+1032]
 cmp rax,[r12+C_FINISH_SEQ]
 jne .Linvalid
 mov rax,[r14+312]
 cmp rax,[r12+C_SCAN_WORK_CAP]
 ja .Linvalid
 mov rdi,r13
 xor eax,eax
 mov ecx,32
 cld
 rep stosq
 mov rax,RV_MAGIC
 mov [r13],rax
 mov rax,[r12+8]
 mov [r13+8],rax
 mov [r13+16],r13
 mov qword ptr [r13+24],65536
 mov rax,[r12+C_FINISH]
 mov [r13+32],rax
 mov [r13+40],r14
 mov rax,[r12+C_SCAN_WORK_CAP]
 mov [r13+48],rax
 mov rax,[r12+C_FINISH_SEQ]
 mov [r13+56],rax
 mov qword ptr [r13+72],1
 mov rax,[r14+336]
 mov [r13+80],rax
 mov rax,[r14+312]
 mov [r13+88],rax
 mov qword ptr [r12+C_RAW],0
 mov qword ptr [r12+C_RAW_CAP],0
 mov qword ptr [r12+C_SCAN_WORK],0
 mov qword ptr [r12+C_SCAN_WORK_CAP],0
 mov qword ptr [r12+C_VALUE_READY],0
 mov qword ptr [r12+C_VALUE_TAKEN],1
 mov rax,r13
 jmp .Lreturn
.Lvalue_already:
 mov rax,-114
 jmp .Lreturn

/* One bounded canonical serialization continuation, after the original worker
 * timeout has ended. rdi=owned Value, rsi=output, rdx=capacity. The returned
 * HRAVFR01 header/payload is the exact HIA output; no mechanical JSON decisions.
 * Its count is in 64..65600. A completed Value cannot be serialized twice.
 */
rea_value_step:
 RP_SAVE
 mov r12,rdi
 mov r13,rsi
 mov r14,rdx
 test r13,r13
 jz .Linvalid
 cmp r14,72
 jb .Linvalid
 call .Lvalue_identity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [r12+72],2
 je .Lvalue_already
 cmp qword ptr [r12+72],1
 jne .Lvalue_handle_error
 mov rax,[r12+56]
 inc rax
 jz .Lvalue_handle_protocol
 mov rbp,rax
 mov rax,0x3130514656415248
 mov [rsp],rax
 mov qword ptr [rsp+8],3
 mov [rsp+16],rbp
 sub r14,64
 cmp r14,65536
 jbe .Lvalue_step_budget
 mov r14d,65536
.Lvalue_step_budget:
 mov [rsp+24],r14
 mov rdi,rsp
 mov esi,32
 mov rdx,r13
 lea rcx,[r14+64]
 mov r8,[r12+40]
 mov r9,[r12+48]
 call [r12+32]
 cmp rax,64
 jb .Lvalue_handle_protocol
 lea rdx,[r14+64]
 cmp rax,rdx
 ja .Lvalue_handle_protocol
 mov r15,rax
 sub rax,64
 cmp [r13+16],rax
 jne .Lvalue_handle_protocol
 add rax,[r12+64]
 jc .Lvalue_handle_protocol
 cmp [r13+32],rax
 jne .Lvalue_handle_protocol
 mov rbx,rax
 mov rax,0x3130524656415248
 cmp [r13],rax
 jne .Lvalue_handle_protocol
 cmp [r13+24],rbp
 jne .Lvalue_handle_protocol
 cmp qword ptr [r13+56],1
 jne .Lvalue_handle_protocol
 mov rax,[r12+80]
 cmp [r13+40],rax
 jne .Lvalue_handle_protocol
 mov rax,[r12+88]
 cmp [r13+48],rax
 jne .Lvalue_handle_protocol
 cmp qword ptr [r13+8],2
 je .Lvalue_step_accepted
 cmp qword ptr [r13+8],3
 jne .Lvalue_handle_protocol
 mov qword ptr [r12+72],2
.Lvalue_step_accepted:
 mov [r12+56],rbp
 mov [r12+64],rbx
 mov rax,r15
 jmp .Lreturn
.Lvalue_handle_protocol:
 mov qword ptr [r12+72],3
 mov rax,-71
 jmp .Lreturn
.Lvalue_handle_error:
 mov rax,-5
 jmp .Lreturn

rea_value_destroy:
 RP_SAVE
 mov r12,rdi
 call .Lvalue_identity
 test rax,rax
 jnz .Lreturn
 cmp qword ptr [r12+72],1
 jb .Linvalid
 cmp qword ptr [r12+72],3
 ja .Lvalue_handle_error
 mov qword ptr [r12+72],4
 mov rdi,[r12+40]
 mov rsi,[r12+48]
 test rdi,rdi
 jz .Lvalue_destroy_handle
 mov eax,11
 syscall
 test rax,rax
 js .Lreturn
 mov qword ptr [r12+40],0
 mov qword ptr [r12+48],0
.Lvalue_destroy_handle:
 mov qword ptr [r12],0
 mov qword ptr [r12+16],0
 mov rdi,r12
 mov rsi,[r12+24]
 mov eax,11
 syscall
 test rax,rax
 jns .Lreturn
 mov rdx,RV_MAGIC
 mov [r12],rdx
 mov [r12+16],r12
 jmp .Lreturn

.Lvalue_identity:
 test r12,r12
 jz .Lvalue_identity_bad
 mov rax,RV_MAGIC
 cmp [r12],rax
 jne .Lvalue_identity_bad
 cmp [r12+16],r12
 jne .Lvalue_identity_bad
 cmp qword ptr [r12+24],65536
 jne .Lvalue_identity_bad
 mov eax,39
 syscall
 cmp [r12+8],rax
 jne .Lvalue_identity_bad
 xor eax,eax
 ret
.Lvalue_identity_bad:
 mov rax,-22
 ret
