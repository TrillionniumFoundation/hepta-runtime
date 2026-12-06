/* Certificate public future: physical ownership around the unchanged private
 * caller/worker port. No typed, arithmetic or business decision lives here. */
.intel_syntax noprefix
.section .text
.equ CF_BYTES,32768
.equ CF_ENGINE,4096
.equ CF_TABLE,12288
.equ CF_FRAME,256
.equ CF_INPUT_MAX,134217696

.global certificate_hub_create
certificate_hub_create:
    BP_SAVE
    call cp_runtime_create
    mov edx,0xffffffff
    cmp rax,rdx
    je cf_hub_create_return
    mov edx,0xfffffffc
    cmp rax,rdx
    je cf_hub_create_return
    test rax,rax
    jz cp_fatal
    mov r12,rax
    mov edi,4096
    call cp_map
    cmp rax,-4095
    jae cf_hub_create_failed
    mov r13,rax
    mov [r13],r12
    mov eax,39
    syscall
    mov [r13+8],rax
    mov qword ptr [r13+24],1
    mov rax,r13
cf_hub_create_return:
    BP_RESTORE
cf_hub_create_failed:
    mov rdi,r12
    call cp_runtime_shutdown
    test rax,rax
    jnz cp_fatal
    mov rdi,r12
    call cp_runtime_destroy
    test rax,rax
    jnz cp_fatal
    mov rax,-12
    jmp cf_hub_create_return

/* rdi trusted singleton cell; returns 0 only in this owning process. */
cf_hub_validate:
    test rdi,rdi
    jz cf_bad
    cmp qword ptr [rdi],0
    je cf_bad
    mov rdx,rdi
    mov eax,39
    syscall
    cmp rax,[rdx+8]
    jne cf_bad
    xor eax,eax
    ret
cf_bad:
    mov rax,-22
    ret

.global certificate_hub_bind
certificate_hub_bind:
    BP_SAVE
    call cf_hub_validate
    test rax,rax
    jnz cf_hub_bound
    mov r12,[rbp-48]
    cmp qword ptr [r12+24],1
    jne cf_hub_bind_bad
    cmp qword ptr [r12+16],-1
    je cf_hub_bind_bad
    inc qword ptr [r12+16]
    xor eax,eax
    jmp cf_hub_bound
cf_hub_bind_bad:
    mov rax,-22
cf_hub_bound:
    BP_RESTORE

.global certificate_hub_unbind
certificate_hub_unbind:
    BP_SAVE
    call cf_hub_validate
    test rax,rax
    jnz cf_hub_unbound
    mov r12,[rbp-48]
    cmp qword ptr [r12+16],0
    je cf_hub_unbind_bad
    dec qword ptr [r12+16]
    xor eax,eax
    jmp cf_hub_unbound
cf_hub_unbind_bad:
    mov rax,-22
cf_hub_unbound:
    BP_RESTORE

.global certificate_hub_service
certificate_hub_service:
    BP_SAVE
    call cf_hub_validate
    test rax,rax
    jnz cf_hub_served
    mov r12,[rbp-48]
    mov rdi,[r12]
    call cp_runtime_service
    cmp rax,1
    ja cf_hub_served
    mov qword ptr [rbp-96],0
cf_hub_ready_loop:
    mov rdi,[r12]
    lea rsi,[rbp-160]
    mov edx,32
    call cp_runtime_ready_receive
    test rax,rax
    jz cf_hub_ready_done
    cmp rax,32
    jne cp_fatal
    mov rax,0x3130524250524248
    cmp [rbp-160],rax
    jne cp_fatal
    mov rdi,[r12]
    mov rsi,[rbp-136]
    call cp_runtime_ready_release
    test rax,rax
    jnz cp_fatal
    mov qword ptr [rbp-96],1
    jmp cf_hub_ready_loop
cf_hub_ready_done:
    mov rax,[rbp-96]
cf_hub_served:
    BP_RESTORE

.global certificate_hub_wake_fd
certificate_hub_wake_fd:
    BP_SAVE
    call cf_hub_validate
    test rax,rax
    jnz cf_hub_wake_return
    mov rdi,[rbp-48]
    mov rdi,[rdi]
    call cp_runtime_wake_fd
cf_hub_wake_return:
    BP_RESTORE

.global certificate_hub_close
certificate_hub_close:
    BP_SAVE
    call cf_hub_validate
    test rax,rax
    jnz cf_hub_close_return
    mov r12,[rbp-48]
    cmp qword ptr [r12+16],0
    jne cf_hub_close_busy
    mov rdi,[r12]
    call cp_runtime_shutdown
    test rax,rax
    jnz cf_hub_close_return
    mov qword ptr [r12+24],2
    jmp cf_hub_close_return
cf_hub_close_busy:
    mov eax,0xfffffff8
cf_hub_close_return:
    BP_RESTORE

.global certificate_hub_destroy
certificate_hub_destroy:
    BP_SAVE
    call cf_hub_validate
    test rax,rax
    jnz cf_hub_destroy_return
    mov r12,[rbp-48]
    cmp qword ptr [r12+16],0
    jne cf_hub_destroy_busy
    cmp qword ptr [r12+24],2
    jne cf_hub_destroy_busy
    mov rdi,r12
    call certificate_hub_service
    cmp rax,1
    ja cf_hub_destroy_return
    mov rdi,[r12]
    call cp_runtime_destroy
    test rax,rax
    jnz cf_hub_destroy_return
    mov rdi,r12
    mov esi,4096
    call cp_unmap
    xor eax,eax
    jmp cf_hub_destroy_return
cf_hub_destroy_busy:
    mov eax,0xfffffff8
cf_hub_destroy_return:
    BP_RESTORE

/* request state, singleton cell, immutable HCCFRQ01 pointer, extent, engine */
.global certificate_request_start
certificate_request_start:
    BP_SAVE
    mov r12,rdi
    mov r13,rsi
    test r12,r12
    jz cf_start_bad
    cmp qword ptr [r12],0
    jne cf_start_bad
    mov rdi,r13
    call cf_hub_validate
    test rax,rax
    jnz cf_start_return
    cmp qword ptr [r13+24],1
    jne cf_start_bad
    cmp qword ptr [r13+16],0
    je cf_start_bad
    mov rdx,[rbp-64]
    mov rcx,[rbp-72]
    cmp rcx,34
    jb cf_start_bad
    cmp rcx,CF_INPUT_MAX+32
    ja cf_start_resource
    mov rax,0x3130515246434348 /* HCCFRQ01 */
    cmp [rdx],rax
    jne cf_start_bad
    cmp qword ptr [rdx+8],1
    jne cf_start_bad
    cmp qword ptr [rdx+24],0
    jne cf_start_bad
    lea rax,[rcx-32]
    cmp [rdx+16],rax
    jne cf_start_bad
    mov rax,0x3130545346434348 /* HCCFST01 */
    mov [r12],rax
    mov [r12+16],r13
    mov rax,[rbp-80]
    test rax,rax
    jz cf_start_bad
    mov [r12+24],rax
    mov [r12+32],rdx
    mov [r12+40],rcx
    lea r15,[r12+CF_ENGINE]
    lea rax,[r12+CF_TABLE]
    mov [r15+8],rax
    mov rax,0x3230474e45475248
    mov [r15+40],rax
    mov rdi,[r13]
    mov rsi,r15
    call cp_runtime_attach
    test rax,rax
    jnz cf_start_bad
    mov qword ptr [r12+128],1
    lea rdi,[r12+CF_FRAME]
    xor eax,eax
    mov ecx,8
    cld
    rep stosq
    mov rax,0x31304741544c4248
    mov [r12+CF_FRAME],rax
    mov qword ptr [r12+CF_FRAME+8],1
    mov rdi,r15
    lea rsi,[r12+CF_FRAME]
    mov edx,64
    call cp_runtime_invoke
    cmp rax,32
    jne cf_start_detach
    mov rbx,[r15+8]
    add rbx,57*64
    mov rax,[rbx+32]
    mov rdx,0x31305247544c4248
    cmp [rax],rdx
    jne cp_fatal
    mov rax,[rax+8]
    test rax,rax
    jz cp_fatal
    mov [r12+48],rax
    mov rdi,[r12+40]
    add rdi,32
    call cp_map
    cmp rax,-4095
    jae cf_start_retire
    mov [r12+112],rax
    mov rdi,[r12+40]
    add rdi,32
    mov [r12+120],rdi
    mov rdi,rax
    xor eax,eax
    mov ecx,8
    rep stosq
    mov rdi,[r12+112]
    mov rax,0x3130514c434c4248
    mov [rdi],rax
    mov qword ptr [rdi+8],1
    mov rax,[r12+48]
    mov [rdi+16],rax
    mov rcx,[r12+40]
    sub rcx,32
    mov [rdi+24],rcx
    add rdi,64
    mov rsi,[r12+32]
    add rsi,32
    rep movsb
    mov rdi,r15
    mov rsi,[r12+112]
    mov rdx,[r12+120]
    call cp_runtime_invoke
    cmp rax,64
    jne cp_fatal
    mov rdi,[r12+112]
    mov rsi,[r12+120]
    call cp_unmap
    mov qword ptr [r12+112],0
    mov qword ptr [r12+120],0
    call cf_accept
    xor eax,eax
    jmp cf_start_return
cf_start_retire:
    call cf_retire
    mov qword ptr [r12+8],2
    jmp cf_start_resource
cf_start_detach:
    mov rdi,[r13]
    mov rsi,r15
    call cp_runtime_detach
    test rax,rax
    jnz cp_fatal
    mov qword ptr [r12+128],0
    mov qword ptr [r12+8],2
cf_start_resource:
    mov rax,-12
    jmp cf_start_return
cf_start_bad:
    mov rax,-22
cf_start_return:
    BP_RESTORE

/* r12 state, r15 private engine: accept the HIA caller's whole result. */
cf_accept:
    push rbp
    mov rbp,rsp
    push rbx
    sub rsp,24
    mov rbx,[r15+8]
    add rbx,57*64
    cmp qword ptr [rbx+48],64
    jne cp_fatal
    mov rax,[rbx+32]
    mov rdx,0x3130524c434c4248
    cmp [rax],rdx
    jne cp_fatal
    mov rdx,[r12+48]
    cmp [rax+16],rdx
    jne cp_fatal
    mov rdx,[rax+32]
    add rdx,64
    jc cp_fatal
    cmp rdx,[rbx+56]
    jne cp_fatal
    cmp rdx,[rbx+40]
    ja cp_fatal
    mov rcx,[rax+24]
    mov [r12+56],rcx
    cmp qword ptr [rax+8],3
    je cf_accept_pending
    cmp qword ptr [rax+8],0
    je cf_accept_terminal
    cmp qword ptr [rax+8],2
    jne cp_fatal
cf_accept_terminal:
    mov [rbp-16],rax
    mov [rbp-24],rdx
    mov rdi,rdx
    call cp_map
    cmp rax,-4095
    jae cp_fatal
    mov [r12+64],rax
    mov rdx,[rbp-24]
    mov [r12+72],rdx
    mov [r12+88],rdx
    mov qword ptr [r12+80],64
    mov rdi,rax
    mov rsi,[rbp-16]
    mov rcx,rdx
    cld
    rep movsb
    call cf_retire
    mov qword ptr [r12+8],2
    jmp cf_accept_return
cf_accept_pending:
    cmp qword ptr [rax+32],0
    jne cp_fatal
    mov qword ptr [r12+8],1
cf_accept_return:
    add rsp,24
    pop rbx
    pop rbp
    ret

cf_retire:
    push rbx
    lea rdi,[r12+CF_FRAME]
    xor eax,eax
    mov ecx,8
    cld
    rep stosq
    mov rax,0x31305445524c4248
    mov [r12+CF_FRAME],rax
    mov qword ptr [r12+CF_FRAME+8],1
    mov rax,[r12+48]
    mov [r12+CF_FRAME+16],rax
    mov rdi,r15
    lea rsi,[r12+CF_FRAME]
    mov edx,64
    call cp_runtime_invoke
    cmp rax,32
    jne cp_fatal
    mov qword ptr [r12+48],0
    mov rdi,[r12+16]
    mov rdi,[rdi]
    mov rsi,r15
    call cp_runtime_detach
    test rax,rax
    jnz cp_fatal
    mov qword ptr [r12+128],0
    pop rbx
    ret

.global certificate_request_poll
certificate_request_poll:
    BP_SAVE
    mov r12,rdi
    mov rax,0x3130545346434348
    cmp [r12],rax
    jne cf_poll_bad
    cmp qword ptr [r12+8],2
    je cf_poll_done
    cmp qword ptr [r12+8],1
    jne cf_poll_bad
    lea r15,[r12+CF_ENGINE]
    mov edx,2
    call cf_control
    call cf_accept
    xor eax,eax
    cmp qword ptr [r12+8],1
    sete al
    jmp cf_poll_return
cf_poll_done:
    xor eax,eax
    jmp cf_poll_return
cf_poll_bad:
    mov rax,-22
cf_poll_return:
    BP_RESTORE

/* r12 state, r15 engine, edx2 poll or3 cancel, one immutable64B turn. */
cf_control:
    push rbx
    mov ebx,edx
    lea rdi,[r12+CF_FRAME]
    xor eax,eax
    mov ecx,8
    cld
    rep stosq
    mov rax,0x3130514c434c4248
    mov [r12+CF_FRAME],rax
    mov [r12+CF_FRAME+8],rbx
    mov rax,[r12+48]
    mov [r12+CF_FRAME+16],rax
    mov rdi,r15
    lea rsi,[r12+CF_FRAME]
    mov edx,64
    call cp_runtime_invoke
    cmp rax,64
    jne cp_fatal
    pop rbx
    ret

.global certificate_request_drop
certificate_request_drop:
    BP_SAVE
    mov r12,rdi
    mov rax,0x3130545346434348
    cmp [r12],rax
    jne cf_drop_bad
    cmp qword ptr [r12+8],1
    jne cf_drop_bad
    lea r15,[r12+CF_ENGINE]
    mov edx,3
    call cf_control
    mov rbx,[r15+8]
    add rbx,57*64
    mov rax,[rbx+32]
    cmp qword ptr [rax+8],4
    jne cp_fatal
    cmp qword ptr [rax+32],0
    jne cp_fatal
    call cf_retire
    mov qword ptr [r12+8],2
    xor eax,eax
    jmp cf_drop_return
cf_drop_bad:
    mov rax,-22
cf_drop_return:
    BP_RESTORE

.global certificate_request_reset
certificate_request_reset:
    BP_SAVE
    mov r12,rdi
    cmp qword ptr [r12],0
    je cf_reset_clear
    mov rax,0x3130545346434348
    cmp [r12],rax
    jne cf_reset_bad
    cmp qword ptr [r12+8],1
    je cf_reset_bad
    cmp qword ptr [r12+128],0
    jne cf_reset_bad
    mov rdi,[r12+64]
    mov rsi,[r12+72]
    call cp_unmap
cf_reset_clear:
    mov rdi,r12
    xor eax,eax
    mov ecx,CF_BYTES/8
    cld
    rep stosq
    jmp cf_reset_return
cf_reset_bad:
    mov rax,-22
cf_reset_return:
    BP_RESTORE
