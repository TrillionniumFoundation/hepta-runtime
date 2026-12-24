/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Physical owned transport for one fixed embedded native HIA service image.
 * HIA supplies the complete wire and owns JSON, tools, identity and results.
 * One service lifetime belongs to the entire public session. Queued callers
 * share its original controller locks and audit owner. A failed service is
 * never silently replaced or replayed inside that session.
 * This file is a candidate until its real process/cancellation controls pass. */
.intel_syntax noprefix
.section .text
.equ HIP_CAPTURE_CAP,8396928
.equ HIP_CAPTURE_MAP,8400896
.equ HIP_STDOUT_CAP,8388608
.equ HIP_STDERR_CAP,8192
.equ HIP_CONFIG_FD,198
.equ HIP_OWNER_LOCK_FD,196
.equ HIP_LEGACY_LOCK_FD,197
.equ HIP_HUB_PID,216
.equ HIP_HUB_IN,224
.equ HIP_HUB_OUT,232
.equ HIP_HUB_ERR,240
.equ HIP_HUB_LAUNCHED,248
.equ HIP_HUB_BROKEN,256
.equ HIP_HUB_CLOSING,264
.equ HIP_HUB_CLOSE_TIME,272
.equ HIP_HUB_OWNER_FD,448
.equ HIP_HUB_LEGACY_FD,456
.equ HIP_REQUEST_BYTES,640
.equ HIP_CANCEL_BYTES,648
.equ HIP_CANCEL_SENT,656
.equ HIP_CANCEL_SEEN,664
.equ HIP_SERVICE_BYTES,10709754
.equ CG_HIA_FD,1160
.equ CG_HIA_RAW,1168
.equ CG_HIA_LENGTH,1176
.equ CG_HIA_SHA,1184
.equ CG_HIA_CONTROLLER,1256
.equ CG_HIA_CONTROLLER_SHA,1264
.equ CG_HIA_READY,1272

.macro HIP_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
.endm
.macro HIP_RETURN
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm

/* envp, administrator control arena -> private hub, or actual -errno. */
.global runtime_hia_hub_create
runtime_hia_hub_create:
    HIP_SAVE
    mov r12,rdi
    mov r13,rsi
    xor edi,edi
    mov esi,4096
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae hip_hub_return
    mov rbx,rax
    mov [rbx+16],r12
    mov qword ptr [rbx+24],-1
    mov qword ptr [rbx+96],-1
    mov qword ptr [rbx+HIP_HUB_IN],-1
    mov qword ptr [rbx+HIP_HUB_OUT],-1
    mov qword ptr [rbx+HIP_HUB_ERR],-1
    test r13,r13
    jz hip_hub_unconfigured
    cmp qword ptr [r13+CG_HIA_READY],1
    jne hip_hub_unconfigured
    mov rax,[r13+CG_HIA_FD]
    cmp rax,3
    jb hip_hub_unconfigured
    mov [rbx+24],rax
    cmp qword ptr [r13+CG_HIA_LOCK_COUNT],2
    jne hip_hub_unconfigured
    mov rax,[r13+CG_HIA_OWNER_FD]
    cmp rax,3
    jb hip_hub_unconfigured
    mov [rbx+HIP_HUB_OWNER_FD],rax
    mov rax,[r13+CG_HIA_LEGACY_FD]
    cmp rax,3
    jb hip_hub_unconfigured
    cmp rax,[rbx+HIP_HUB_OWNER_FD]
    je hip_hub_unconfigured
    mov [rbx+HIP_HUB_LEGACY_FD],rax
    lea rsi,[r13+CG_HIA_SHA]
    lea rdi,[rbx+128]
    mov ecx,65
    rep movsb
    mov rax,[r13+CG_HIA_CONTROLLER]
    mov [rbx+64],rax
    mov rax,[r13+CG_HIA_CONTROLLER_SHA]
    mov [rbx+72],rax
    lea rdi,[rip+hip_service_name]
    mov esi,3
    mov eax,319
    syscall
    cmp rax,-4095
    jae hip_hub_failed
    mov [rbx+96],rax
    lea r12,[rip + hia_service_image_call_displacement]
    movsxd rax,dword ptr [r12]
    lea r12,[r12+rax+4]
    xor r14d,r14d
hip_hub_write:
    mov rdi,[rbx+96]
    lea rsi,[r12+r14]
    mov edx,HIP_SERVICE_BYTES
    sub rdx,r14
    mov eax,1
    syscall
    cmp rax,-4
    je hip_hub_write
    cmp rax,-4095
    jae hip_hub_failed
    test rax,rax
    jz hip_hub_short
    add r14,rax
    cmp r14,HIP_SERVICE_BYTES
    jb hip_hub_write
    jne hip_hub_short
    mov rdi,[rbx+96]
    mov esi,320 /* 0500, no mutable or shared executable path. */
    mov eax,91
    syscall
    test rax,rax
    jnz hip_hub_failed
    mov rdi,[rbx+96]
    mov esi,1033
    mov edx,15
    mov eax,72
    syscall
    test rax,rax
    jnz hip_hub_failed
    /* Keep the ELF outside fixed inherited configuration fd198 even when
     * the parent begins with a dense set of administrator-owned fds. */
    mov rdi,[rbx+96]
    mov esi,1030
    mov edx,199
    mov eax,72
    syscall
    cmp rax,-4095
    jae hip_hub_failed
    mov r14,rax
    mov rdi,[rbx+96]
    mov eax,3
    syscall
    mov [rbx+96],r14
    mov rax,rbx
    jmp hip_hub_return
hip_hub_short:
    mov rax,-5
hip_hub_failed:
    mov [rbx+112],rax
    mov rdi,[rbx+96]
    test rdi,rdi
    js hip_hub_unconfigured
    mov eax,3
    syscall
    mov qword ptr [rbx+96],-1
hip_hub_unconfigured:
    mov qword ptr [rbx+104],1
    mov rax,rbx
hip_hub_return:
    HIP_RETURN

.global runtime_hia_hub_shutdown
runtime_hia_hub_shutdown:
    /* EOF belongs to the public session, after its exact requests retire. */
    cmp qword ptr [rdi+8],0
    jne hip_hub_busy
    HIP_SAVE
    mov rbx,rdi
    cmp qword ptr [rbx+HIP_HUB_LAUNCHED],0
    je hip_hub_shutdown_pipes
    cmp qword ptr [rbx+HIP_HUB_BROKEN],0
    jne hip_hub_shutdown_pipes
    cmp qword ptr [rbx+HIP_HUB_CLOSING],0
    jne hip_hub_shutdown_wait
    mov rdi,[rbx+HIP_HUB_IN]
    test rdi,rdi
    js hip_hub_shutdown_started
    mov eax,3
    syscall
    mov qword ptr [rbx+HIP_HUB_IN],-1
hip_hub_shutdown_started:
    mov qword ptr [rbx+HIP_HUB_CLOSING],1
    mov edi,1
    lea rsi,[rbx+HIP_HUB_CLOSE_TIME]
    mov eax,228
    syscall
    test rax,rax
    jnz hip_hub_shutdown_kill
hip_hub_shutdown_wait:
    /* Keep the leader unreaped while its PID still names the owned group.
     * A service may close normally while one of its descendants is alive. */
    lea rdi,[rbx+320]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov edi,1 /* P_PID */
    mov rsi,[rbx+HIP_HUB_PID]
    lea rdx,[rbx+320]
    mov r10d,16777221 /* WEXITED|WNOHANG|WNOWAIT */
    xor r8d,r8d
    mov eax,247
    syscall
    cmp rax,-4
    je hip_hub_shutdown_pending
    test rax,rax
    jnz hip_hub_shutdown_return
    mov eax,dword ptr [rbx+336]
    test eax,eax
    jz hip_hub_shutdown_clock
    cmp rax,[rbx+HIP_HUB_PID]
    jne hip_hub_shutdown_identity
    mov rdi,[rbx+HIP_HUB_PID]
    neg rdi
    mov esi,9
    mov eax,62
    syscall
hip_hub_shutdown_reap:
    mov rdi,[rbx+HIP_HUB_PID]
    lea rsi,[rbx+288]
    xor edx,edx
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je hip_hub_shutdown_reap
    cmp rax,[rbx+HIP_HUB_PID]
    jne hip_hub_shutdown_return
    jmp hip_hub_shutdown_pipes
hip_hub_shutdown_identity:
    mov rax,-10
    jmp hip_hub_shutdown_return
hip_hub_shutdown_clock:
    mov edi,1
    lea rsi,[rbx+304]
    mov eax,228
    syscall
    test rax,rax
    jnz hip_hub_shutdown_kill
    mov rax,[rbx+304]
    sub rax,[rbx+HIP_HUB_CLOSE_TIME]
    cmp rax,5
    jb hip_hub_shutdown_pending
hip_hub_shutdown_kill:
    mov rdi,[rbx+HIP_HUB_PID]
    neg rdi
    mov esi,9
    mov eax,62
    syscall
    mov rdi,[rbx+HIP_HUB_PID]
    mov esi,9
    mov eax,62
    syscall
hip_hub_shutdown_pending:
    mov eax,1
    jmp hip_hub_shutdown_return
hip_hub_shutdown_pipes:
    xor r12d,r12d
hip_hub_shutdown_pipe:
    mov rdi,[rbx+r12*8+HIP_HUB_IN]
    test rdi,rdi
    js hip_hub_shutdown_next
    mov eax,3
    syscall
hip_hub_shutdown_next:
    inc r12
    cmp r12,3
    jb hip_hub_shutdown_pipe
    mov rdi,[rbx+96]
    test rdi,rdi
    js hip_hub_shutdown_map
    mov eax,3
    syscall
hip_hub_shutdown_map:
    mov rdi,rbx
    mov esi,4096
    mov eax,11
    syscall
hip_hub_shutdown_return:
    HIP_RETURN
hip_hub_busy:
    mov eax,1
    ret

/* context,hub,input,input_extent,start_seconds,start_nanos. */
.global runtime_hia_request_start
runtime_hia_request_start:
    HIP_SAVE
    mov rbx,rdi
    mov r12,rsi
    mov r13,rdx
    mov r14,rcx
    cmp r14,64
    jb hip_start_bad
    mov rax,0x3230305150494848 /* HHIPQ002 */
    cmp [r13],rax
    jne hip_start_bad
    cmp qword ptr [r13+8],1
    jne hip_start_bad
    mov rax,r14
    sub rax,64
    cmp rax,HIP_STDOUT_CAP+256
    ja hip_start_bad
    cmp [r13+16],rax
    jne hip_start_bad
    mov rax,[r13+24]
    test rax,rax
    jz hip_start_bad
    cmp rax,[r13+16]
    jae hip_start_bad
    mov [rbx+176],rax
    mov rax,[r13+32] /* Original initialization plus exactly one tool call. */
    cmp rax,[r13+24]
    jbe hip_start_bad
    cmp rax,HIP_STDOUT_CAP
    ja hip_start_bad
    mov [rbx+HIP_REQUEST_BYTES],rax
    mov rdx,[r13+40] /* Complete cancellation frame authored by HIA. */
    test rdx,rdx
    jz hip_start_bad
    cmp rdx,256
    ja hip_start_bad
    mov [rbx+HIP_CANCEL_BYTES],rdx
    add rax,rdx
    jc hip_start_bad
    cmp rax,[r13+16]
    jne hip_start_bad
    mov rax,[r13+48]
    or rax,[r13+56]
    jnz hip_start_bad
    mov qword ptr [rbx+8],1
    mov [rbx+16],r12
    mov [rbx+48],r13
    mov [rbx+56],r14
    mov qword ptr [rbx+72],-1
    mov qword ptr [rbx+80],-1
    mov qword ptr [rbx+88],-1
    xor edi,edi
    mov esi,HIP_CAPTURE_MAP
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae hip_start_return
    mov [rbx+224],rax
    mov qword ptr [rbx+232],HIP_CAPTURE_CAP
    mov qword ptr [rbx+448],128
    mov qword ptr [rbx+184],2
    cmp qword ptr [r12+104],0
    je hip_start_queued
    mov qword ptr [rbx+144],1
    mov rax,[r12+112]
    mov [rbx+152],rax
    call hip_complete
hip_start_queued:
    xor eax,eax
    jmp hip_start_return
hip_start_bad:
    mov rax,-22
hip_start_return:
    HIP_RETURN

/* Nonblocking observation of the same child. No timer resubmits a request. */
.global runtime_hia_request_poll
runtime_hia_request_poll:
    HIP_SAVE
    mov rbx,rdi
    cmp qword ptr [rbx+8],2
    je hip_poll_done
    cmp qword ptr [rbx+8],1
    jne hip_poll_bad
    mov r12,[rbx+16]
    /* Deliver only this host request's real cancellation token. Before its
     * original wire is admitted to the service, cancellation creates no job. */
    mov rax,[rbx+432]
    test rax,rax
    jz hip_poll_token_ready
    cmp qword ptr [rax+PN_TOKEN_CANCELLED],0
    je hip_poll_token_ready
    cmp qword ptr [rax+PN_TOKEN_CANCELLED],1
    jne hip_poll_bad
    mov qword ptr [rbx+HIP_CANCEL_SEEN],1
    cmp qword ptr [rbx+24],0
    jne hip_poll_token_ready
    mov qword ptr [rbx+144],10
    mov qword ptr [rbx+152],0
    call hip_complete
    jmp hip_poll_done
hip_poll_token_ready:
    cmp qword ptr [rbx+24],0
    jne hip_poll_started
    mov rax,[r12+8]
    test rax,rax
    jnz hip_poll_pending
    mov [r12+8],rbx
    cmp qword ptr [r12+HIP_HUB_BROKEN],0
    jne hip_poll_session_failed
    cmp qword ptr [r12+HIP_HUB_LAUNCHED],0
    jne hip_poll_same_session
    call hip_spawn
    test rax,rax
    jz hip_poll_started
    mov qword ptr [rbx+144],2
    mov [rbx+152],rax
    call hip_terminate
    test rax,rax
    jnz hip_poll_return
    call hip_complete
    jmp hip_poll_done
hip_poll_same_session:
    mov rax,[r12+HIP_HUB_PID]
    mov [rbx+32],rax
    mov rax,[r12+HIP_HUB_IN]
    mov [rbx+72],rax
    mov rax,[r12+HIP_HUB_OUT]
    mov [rbx+80],rax
    mov rax,[r12+HIP_HUB_ERR]
    mov [rbx+88],rax
    mov qword ptr [rbx+24],1
    mov rax,[rbx+176]
    mov [rbx+64],rax /* HIA's explicit initialization prefix is sent once. */
    mov qword ptr [rbx+184],1
    mov edi,1
    lea rsi,[rbx+304]
    mov eax,228
    syscall
    test rax,rax
    jnz hip_poll_clock_error
    mov rax,[rbx+304]
    mov [rbx+40],rax
    jmp hip_poll_started
hip_poll_session_failed:
    mov qword ptr [rbx+144],7
    mov qword ptr [rbx+152],0
    call hip_complete
    jmp hip_poll_done
hip_poll_started:
    /* Fixed transport capacity deadline applies after this queued call owns
     * the service. The Worker deadline remains the original HIA config. */
    mov edi,1
    lea rsi,[rbx+304]
    mov eax,228
    syscall
    test rax,rax
    jnz hip_poll_clock_error
    mov rax,[rbx+304]
    sub rax,[rbx+40]
    cmp rax,180
    jb hip_poll_io
    mov qword ptr [rbx+144],3
    mov qword ptr [rbx+152],0
    call hip_terminate
    test rax,rax
    jnz hip_poll_return
    call hip_complete
    jmp hip_poll_done
hip_poll_clock_error:
    mov qword ptr [rbx+144],4
    mov [rbx+152],rax
    call hip_terminate
    test rax,rax
    jnz hip_poll_return
    call hip_complete
    jmp hip_poll_done
hip_poll_io:
    mov rdi,[rbx+72]
    test rdi,rdi
    js hip_poll_stdout
    mov rsi,[rbx+48]
    add rsi,64
    add rsi,[rbx+64]
    mov rdx,[rbx+HIP_REQUEST_BYTES]
    sub rdx,[rbx+64]
    jz hip_poll_cancel
    mov eax,1
    syscall
    cmp rax,-4
    je hip_poll_stdout
    cmp rax,-11
    je hip_poll_stdout
    cmp rax,-4095
    jae hip_poll_io_error
    test rax,rax
    jz hip_poll_short
    add [rbx+64],rax
    mov rax,[rbx+HIP_REQUEST_BYTES]
    cmp [rbx+64],rax
    jne hip_poll_stdout
hip_poll_cancel:
    cmp qword ptr [rbx+HIP_CANCEL_SEEN],0
    je hip_poll_stdout
    mov rdx,[rbx+HIP_CANCEL_BYTES]
    sub rdx,[rbx+HIP_CANCEL_SENT]
    jz hip_poll_stdout
    mov rdi,[rbx+72]
    mov rsi,[rbx+48]
    add rsi,64
    add rsi,[rbx+HIP_REQUEST_BYTES]
    add rsi,[rbx+HIP_CANCEL_SENT]
    mov eax,1
    syscall
    cmp rax,-4
    je hip_poll_stdout
    cmp rax,-11
    je hip_poll_stdout
    cmp rax,-4095
    jae hip_poll_io_error
    test rax,rax
    jz hip_poll_short
    add [rbx+HIP_CANCEL_SENT],rax
    mov rax,[rbx+HIP_CANCEL_BYTES]
    cmp [rbx+HIP_CANCEL_SENT],rax
    ja hip_poll_protocol
hip_poll_stdout:
    mov rdi,[rbx+80]
    test rdi,rdi
    js hip_poll_stderr
    mov rsi,[rbx+224]
    add rsi,128
    add rsi,[rbx+96]
    mov edx,HIP_STDOUT_CAP
    sub rdx,[rbx+96]
    jz hip_poll_stdout_probe
    cmp rdx,65536
    jbe hip_poll_stdout_read
    mov edx,65536
hip_poll_stdout_read:
    xor eax,eax
    syscall
    cmp rax,-4
    je hip_poll_stderr
    cmp rax,-11
    je hip_poll_stderr
    cmp rax,-4095
    jae hip_poll_io_error
    test rax,rax
    jz hip_poll_stdout_close
    mov rdx,[rbx+96]
    add [rbx+96],rax
    mov rsi,[rbx+224]
    add rsi,128
hip_poll_count_lines:
    cmp byte ptr [rsi+rdx],10
    jne hip_poll_count_next
    inc qword ptr [rbx+192]
    mov rax,[rbx+192]
    cmp rax,[rbx+184]
    ja hip_poll_protocol
hip_poll_count_next:
    inc rdx
    cmp rdx,[rbx+96]
    jb hip_poll_count_lines
    jmp hip_poll_stderr
hip_poll_stdout_probe:
    lea rsi,[rbx+320]
    mov edx,1
    xor eax,eax
    syscall
    cmp rax,-4
    je hip_poll_stderr
    cmp rax,-11
    je hip_poll_stderr
    test rax,rax
    jz hip_poll_stdout_close
    cmp rax,-4095
    jae hip_poll_io_error
    jmp hip_poll_capacity
hip_poll_stdout_close:
    jmp hip_poll_protocol /* This session has not received public EOF. */
hip_poll_stderr:
    mov rdi,[rbx+88]
    test rdi,rdi
    js hip_poll_wait
    mov rsi,[rbx+224]
    add rsi,128+HIP_STDOUT_CAP
    add rsi,[rbx+104]
    mov edx,HIP_STDERR_CAP
    sub rdx,[rbx+104]
    jz hip_poll_stderr_probe
    xor eax,eax
    syscall
    cmp rax,-4
    je hip_poll_wait
    cmp rax,-11
    je hip_poll_wait
    cmp rax,-4095
    jae hip_poll_io_error
    test rax,rax
    jz hip_poll_stderr_close
    add [rbx+104],rax
    jmp hip_poll_wait
hip_poll_stderr_probe:
    lea rsi,[rbx+320]
    mov edx,1
    xor eax,eax
    syscall
    cmp rax,-4
    je hip_poll_wait
    cmp rax,-11
    je hip_poll_wait
    test rax,rax
    jz hip_poll_stderr_close
    cmp rax,-4095
    jae hip_poll_io_error
    jmp hip_poll_capacity
hip_poll_stderr_close:
    jmp hip_poll_protocol
hip_poll_wait:
    mov rax,[rbx+192]
    cmp rax,[rbx+184]
    jne hip_poll_wait_child
    mov rax,[rbx+HIP_REQUEST_BYTES]
    cmp rax,[rbx+64]
    jne hip_poll_protocol
    cmp qword ptr [rbx+HIP_CANCEL_SEEN],0
    je hip_poll_response_ready
    mov rax,[rbx+HIP_CANCEL_BYTES]
    cmp rax,[rbx+HIP_CANCEL_SENT]
    jne hip_poll_pending
hip_poll_response_ready:
    mov rax,[rbx+224]
    add rax,[rbx+96]
    cmp byte ptr [rax+127],10
    jne hip_poll_protocol
    call hip_complete
    jmp hip_poll_done
hip_poll_wait_child:
    cmp qword ptr [rbx+120],0
    jne hip_poll_reaped
    mov edi,1 /* P_PID: WNOWAIT keeps the group leader's identity owned. */
    mov rsi,[rbx+32]
    lea rdx,[rbx+512]
    mov r10d,16777221 /* WEXITED | WNOHANG | WNOWAIT */
    xor r8d,r8d
    mov eax,247
    syscall
    cmp rax,-4
    je hip_poll_pending
    test rax,rax
    jnz hip_poll_io_error
    mov eax,dword ptr [rbx+528] /* si_pid */
    test eax,eax
    jz hip_poll_pending
    cmp rax,[rbx+32]
    jne hip_poll_short
    mov qword ptr [rbx+120],1
hip_poll_reaped:
    mov qword ptr [rbx+144],8 /* Service ended before a complete response. */
    call hip_terminate
    test rax,rax
    jnz hip_poll_return
    call hip_complete
hip_poll_done:
    xor eax,eax
    jmp hip_poll_return
hip_poll_short:
    mov rax,-5
hip_poll_io_error:
    mov qword ptr [rbx+144],5
    mov [rbx+152],rax
    call hip_terminate
    test rax,rax
    jnz hip_poll_return
    call hip_complete
    jmp hip_poll_done
hip_poll_capacity:
    mov qword ptr [rbx+144],6
    mov qword ptr [rbx+152],0
    call hip_terminate
    test rax,rax
    jnz hip_poll_return
    call hip_complete
    jmp hip_poll_done
hip_poll_protocol:
    mov qword ptr [rbx+144],9
    mov qword ptr [rbx+152],0
    call hip_terminate
    test rax,rax
    jnz hip_poll_return
    call hip_complete
    jmp hip_poll_done
hip_poll_bad:
    mov rax,-22
    jmp hip_poll_return
hip_poll_pending:
    mov eax,1
hip_poll_return:
    HIP_RETURN

/* Called with rbx=context/r12=hub. Three pipe arrays are private stack bytes.
 * All inherited descriptors except fixed stdin/out/err/config and ELF close
 * on exec; the service HIA bootstrap independently validates the sealed fd. */
hip_spawn:
    sub rsp,72
    mov qword ptr [rsp],-1
    mov qword ptr [rsp+8],-1
    mov qword ptr [rsp+16],-1
    xor r14d,r14d
hip_spawn_pipe:
    lea rdi,[rsp+r14*8]
    mov esi,526336 /* O_CLOEXEC | O_NONBLOCK */
    mov eax,293
    syscall
    test rax,rax
    jnz hip_spawn_failed
    inc r14
    cmp r14,3
    jb hip_spawn_pipe
    mov edi,1
    lea rsi,[rbx+304]
    mov eax,228
    syscall
    test rax,rax
    jnz hip_spawn_failed
    mov rax,[rbx+304]
    mov [rbx+40],rax
    mov eax,39
    syscall
    mov [rsp+24],rax
    mov eax,57
    syscall
    cmp rax,-4095
    jae hip_spawn_failed
    test rax,rax
    jz hip_spawn_child
    mov [rbx+32],rax
    mov rdi,rax
    mov rsi,rax
    mov eax,109 /* parent and child both establish the same owned group */
    syscall
    mov eax,dword ptr [rsp+4]
    mov [rbx+72],rax
    mov dword ptr [rsp+4],-1
    mov eax,dword ptr [rsp+8]
    mov [rbx+80],rax
    mov dword ptr [rsp+8],-1
    mov eax,dword ptr [rsp+16]
    mov [rbx+88],rax
    mov dword ptr [rsp+16],-1
    mov qword ptr [rbx+24],1
    mov qword ptr [r12+HIP_HUB_LAUNCHED],1
    mov rax,[rbx+32]
    mov [r12+HIP_HUB_PID],rax
    mov rax,[rbx+72]
    mov [r12+HIP_HUB_IN],rax
    mov rax,[rbx+80]
    mov [r12+HIP_HUB_OUT],rax
    mov rax,[rbx+88]
    mov [r12+HIP_HUB_ERR],rax
    xor r14d,r14d
    jmp hip_spawn_close
hip_spawn_failed:
    mov r14,rax
hip_spawn_close:
    xor r13d,r13d
hip_spawn_close_next:
    movsxd rdi,dword ptr [rsp+r13*4]
    test rdi,rdi
    js hip_spawn_close_advance
    mov eax,3
    syscall
hip_spawn_close_advance:
    inc r13
    cmp r13,6
    jb hip_spawn_close_next
    mov rax,r14
    add rsp,72
    ret
hip_spawn_child:
    mov edi,1
    mov esi,9
    xor edx,edx
    xor r10d,r10d
    xor r8d,r8d
    mov eax,157
    syscall
    test rax,rax
    jnz hip_child_fail
    mov eax,110
    syscall
    cmp rax,[rsp+24]
    jne hip_child_fail
    xor edi,edi
    xor esi,esi
    mov eax,109
    syscall
    test rax,rax
    jnz hip_child_fail
    /* Mark every inherited fd close-on-exec; preserve only explicit dup3s. */
    mov edi,3
    mov esi,-1
    mov edx,4
    mov eax,436
    syscall
    test rax,rax
    jnz hip_child_fail
    mov edi,dword ptr [rsp]
    xor esi,esi
    call hip_child_dup
    mov edi,dword ptr [rsp+12]
    mov esi,1
    call hip_child_dup
    mov edi,dword ptr [rsp+20]
    mov esi,2
    call hip_child_dup
    /* Stage all three capabilities above every fixed child ABI descriptor.
     * This also handles a dense parent whose original fds are 196/197/198;
     * direct sequential dup3s could otherwise overwrite a later source. */
    mov rdi,[r12+24]
    call hip_child_stage_capability
    mov r13,rax
    mov rdi,[r12+HIP_HUB_OWNER_FD]
    call hip_child_stage_capability
    mov r14,rax
    mov rdi,[r12+HIP_HUB_LEGACY_FD]
    call hip_child_stage_capability
    mov r15,rax
    mov rdi,r13
    mov esi,HIP_CONFIG_FD
    call hip_child_copy_capability
    mov rdi,r14
    mov esi,HIP_OWNER_LOCK_FD
    call hip_child_copy_capability
    mov rdi,r15
    mov esi,HIP_LEGACY_LOCK_FD
    call hip_child_copy_capability
hip_child_config_ready:
    lea rax,[rip+hip_service_name]
    mov [rsp+24],rax
    lea rax,[rip+hip_config_arg]
    mov [rsp+32],rax
    lea rax,[r12+128]
    mov [rsp+40],rax
    mov rax,[r12+64]
    mov [rsp+48],rax
    mov rax,[r12+72]
    mov [rsp+56],rax
    mov qword ptr [rsp+64],0
    mov rdi,[r12+96]
    lea rsi,[rip+hip_empty]
    lea rdx,[rsp+24]
    mov r10,[r12+16]
    mov r8d,4096
    mov eax,322
    syscall
hip_child_fail:
    mov edi,126
    mov eax,60
    syscall
    ud2
hip_child_stage_capability:
    mov esi,1030 /* F_DUPFD_CLOEXEC; preserves the original description. */
    mov edx,200
    mov eax,72
    syscall
    cmp rax,-4095
    jae hip_child_fail
    ret
hip_child_copy_capability:
    xor edx,edx /* Only the three explicit capabilities survive exec. */
    mov eax,292
    syscall
    test rax,rax
    js hip_child_fail
    ret
hip_child_dup:
    xor edx,edx
    mov eax,292
    syscall
    test rax,rax
    js hip_child_fail
    mov rdi,rax
    mov esi,4
    xor edx,edx /* child pipes block; parent ends remain nonblocking */
    mov eax,72
    syscall
    test rax,rax
    jnz hip_child_fail
    ret

/* Kill only the still-owned, unreaped process group; then reap its leader. */
hip_terminate:
    cmp qword ptr [rbx+32],0
    je hip_terminate_close
    cmp qword ptr [rbx+128],0
    jne hip_terminate_close
    mov rdi,[rbx+32]
    neg rdi
    mov esi,9
    mov eax,62
    syscall
    /* The group can be absent before child setpgid after a partial spawn. */
    mov rdi,[rbx+32]
    mov esi,9
    mov eax,62
    syscall
hip_terminate_wait:
    mov rdi,[rbx+32]
    lea rsi,[rbx+112]
    xor edx,edx
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je hip_terminate_wait
    cmp rax,[rbx+32]
    jne hip_terminate_refused
    mov qword ptr [rbx+120],1
    mov qword ptr [rbx+128],1
hip_terminate_close:
    cmp qword ptr [rbx+24],0
    je hip_terminate_no_hub
    mov rax,[rbx+16]
    mov qword ptr [rax+HIP_HUB_BROKEN],1
    mov qword ptr [rax+HIP_HUB_IN],-1
    mov qword ptr [rax+HIP_HUB_OUT],-1
    mov qword ptr [rax+HIP_HUB_ERR],-1
hip_terminate_no_hub:
    xor r13d,r13d
hip_close_next:
    mov rdi,[rbx+r13*8+72]
    test rdi,rdi
    js hip_close_advance
    mov eax,3
    syscall
    mov qword ptr [rbx+r13*8+72],-1
hip_close_advance:
    inc r13
    cmp r13,3
    jb hip_close_next
    xor eax,eax
    ret
hip_terminate_refused:
    mov rax,-10
    ret

hip_complete:
    mov rdi,[rbx+224]
    mov rax,0x3130305043494848 /* HHICP001 */
    mov [rdi],rax
    cmp qword ptr [rbx+144],0
    jne hip_complete_failure
    mov qword ptr [rdi+8],0
    mov qword ptr [rdi+16],0
    mov qword ptr [rdi+24],0
    mov eax,dword ptr [rbx+112]
    mov [rdi+32],rax
    mov rax,[rbx+96]
    mov [rdi+40],rax
    mov rax,[rbx+104]
    mov [rdi+48],rax
    mov rax,[rbx+184]
    mov [rdi+56],rax /* Real response frames on the continuing session. */
    lea rsi,[rdi+128+HIP_STDOUT_CAP]
    add rdi,128
    add rdi,[rbx+96]
    mov rcx,[rbx+104]
    rep movsb
    mov rax,[rbx+96]
    add rax,[rbx+104]
    add rax,128
    mov [rbx+448],rax
    jmp hip_complete_state
hip_complete_failure:
    mov qword ptr [rdi+8],1
    mov rax,[rbx+144]
    mov [rdi+16],rax
    mov rax,[rbx+152]
    mov [rdi+24],rax
    mov qword ptr [rdi+32],0
    mov qword ptr [rdi+40],0
    mov qword ptr [rdi+48],0
    mov rax,[rbx+184]
    mov [rdi+56],rax
    mov qword ptr [rbx+448],128
hip_complete_state:
    mov qword ptr [rbx+8],2
    mov rax,[rbx+16]
    cmp [rax+8],rbx
    jne hip_complete_done
    mov qword ptr [rax+8],0
hip_complete_done:
    ret

.global runtime_hia_request_drop
runtime_hia_request_drop:
    HIP_SAVE
    mov rbx,rdi
    cmp qword ptr [rbx+8],1
    jne hip_drop_bad
    call hip_terminate
    test rax,rax
    jnz hip_drop_return
    mov qword ptr [rbx+8],3
    mov rax,[rbx+16]
    cmp [rax+8],rbx
    jne hip_drop_done
    mov qword ptr [rax+8],0
hip_drop_done:
    xor eax,eax
    jmp hip_drop_return
hip_drop_bad:
    mov rax,-22
hip_drop_return:
    HIP_RETURN

.global runtime_hia_request_reset
runtime_hia_request_reset:
    HIP_SAVE
    mov rbx,rdi
    cmp qword ptr [rbx+8],1
    je hip_reset_bad
    mov rdi,[rbx+224]
    test rdi,rdi
    jz hip_reset_clear
    mov esi,HIP_CAPTURE_MAP
    mov eax,11
    syscall
    test rax,rax
    jnz hip_reset_return
hip_reset_clear:
    mov rdi,rbx
    xor eax,eax
    mov ecx,512
    rep stosq
    jmp hip_reset_return
hip_reset_bad:
    mov rax,-22
hip_reset_return:
    HIP_RETURN

hip_service_name: .asciz "hia-mcp-service-sealed-config-v1"
hip_config_arg: .asciz "fd:198"
hip_empty: .asciz ""
.balign 8
.global hia_service_image_call_displacement
/* Rel32 image binding only; control never executes this call site. */
    .byte 0xe8
hia_service_image_call_displacement:
    .long 0
