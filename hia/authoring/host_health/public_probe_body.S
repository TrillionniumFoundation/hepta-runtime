/* Fixed health request: HHPBQ001, target length, six zeros, target bytes.
 * r8/r9 are the actual monotonic start captured immediately after config.
 * The command and result policies execute their fixed HIA images. */
.global runtime_health_request_start
runtime_health_request_start:
    HSH_SAVE
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r15,64
    jb .Lhsh_start_invalid
    mov rax,0x3130305142504848 /* HHPBQ001 */
    cmp [r14],rax
    jne .Lhsh_start_invalid
    lea rax,[r15-64]
    cmp [r14+8],rax
    jne .Lhsh_start_invalid
    mov rax,[r14+16]
    or rax,[r14+24]
    or rax,[r14+32]
    or rax,[r14+40]
    or rax,[r14+48]
    or rax,[r14+56]
    jnz .Lhsh_start_invalid
    cmp qword ptr [r12],0
    jne .Lhsh_start_invalid
    cmp r9,1000000000
    jae .Lhsh_start_invalid
    mov [r12+576],r8
    mov [r12+584],r9
    mov rax,0x3130545348485248 /* HRHHST01 */
    mov [r12],rax
    mov [r12+16],r13
    mov [r12+48],r14
    mov [r12+56],r15
    mov qword ptr [r12+336],-1
    mov qword ptr [r12+344],-1
    mov rax,10000000000
    mov [r12+384],rax
    mov rax,r15
    add rax,[r13+112]
    jc .Lhsh_start_overflow
    mov [r12+80],rax
    lea rdi,[r12+64]
    mov rsi,rax
    call hsh_grow
    test rax,rax
    jnz .Lhsh_start_return
    mov rbx,[r12+64]
    mov rdi,rbx
    xor eax,eax
    mov ecx,8
    cld
    rep stosq
    mov rax,0x3130305143574848 /* HHWCQ001 */
    mov [rbx],rax
    mov rax,[r14+8]
    mov [rbx+8],rax
    mov rax,[r13+112]
    mov [rbx+16],rax
    mov rax,[r13+120]
    mov [rbx+24],rax
    lea rdi,[rbx+64]
    lea rsi,[r14+64]
    mov rcx,[r14+8]
    rep movsb
    mov rsi,[r13+96]
    mov rcx,[r13+112]
    rep movsb
    lea rdi,[r12+88]
    mov esi,4096
    call hsh_grow
    test rax,rax
    jnz .Lhsh_start_return
    lea rdi,[r12+104]
    mov esi,4096
    call hsh_grow
    test rax,rax
    jnz .Lhsh_start_return
.Lhsh_command_call:
    mov rdi,[r12+64]
    mov rsi,[r12+80]
    mov rdx,[r12+88]
    mov rcx,[r12+96]
    mov r8,[r12+104]
    mov r9,[r12+112]
    call qword ptr [r13+56]
    cmp eax,0xffffffd0
    je .Lhsh_command_grow
    cmp rax,64
    jne .Lhsh_start_invalid
    mov rbx,[r12+88]
    mov rax,0x3130305252575248 /* HRWRR001 */
    cmp [rbx],rax
    jne .Lhsh_start_invalid
    cmp qword ptr [rbx+8],1
    je .Lhsh_command_early_error
    cmp qword ptr [rbx+8],0
    jne .Lhsh_start_invalid
    mov rax,[rbx+24]
    or rax,[rbx+32]
    or rax,[rbx+40]
    or rax,[rbx+48]
    or rax,[rbx+56]
    jnz .Lhsh_start_invalid
    mov rdx,[rbx+16]
    mov rax,rdx
    add rax,64
    jc .Lhsh_start_invalid
    cmp rax,[r12+96]
    ja .Lhsh_start_invalid
    mov rdi,[r13+24]
    lea rsi,[rbx+64]
    xor ecx,ecx
    xor r8d,r8d
    lea r9,[r12+336]
    mov rax,[r13+8]
    add rax,HS_SUBMIT
    call rax
    test rax,rax
    js .Lhsh_start_return
    mov [r12+24],rax
    mov qword ptr [r12+8],1
    xor eax,eax
    jmp .Lhsh_start_return
.Lhsh_command_grow:
    mov rbx,[r12+88]
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rbx],rax
    jne .Lhsh_start_invalid
    mov rax,[rbx+8]
    lea rdi,[r12+104]
    cmp rax,1
    je .Lhsh_command_resize
    lea rdi,[r12+88]
    cmp rax,2
    jne .Lhsh_start_invalid
.Lhsh_command_resize:
    mov rsi,[rbx+16]
    cmp rsi,[rdi+8]
    jbe .Lhsh_start_invalid
    call hsh_grow
    test rax,rax
    jnz .Lhsh_start_return
    jmp .Lhsh_command_call
.Lhsh_command_early_error:
    mov rax,0x3130534552535348 /* HSSRES01 */
    mov [r12+240],rax
    mov qword ptr [r12+248],96
    mov qword ptr [r12+256],1
    mov rax,[rbx+16]
    mov [r12+264],rax
    mov rax,[rbx+24]
    mov [r12+272],rax
    mov qword ptr [r12+8],1
    mov qword ptr [r12+440],1
    xor eax,eax
    jmp .Lhsh_start_return
.Lhsh_start_overflow:
    mov rax,-75
    jmp .Lhsh_start_return
.Lhsh_start_invalid:
    mov rax,-22
.Lhsh_start_return:
    HSH_RETURN

/* A ready direct result includes the original health kill/wait cleanup.
 * The owned output copies bounded stdout and actual monotonic timestamps.
 * HIA alone classifies status and computes/render elapsed milliseconds. */
.global runtime_health_request_poll
runtime_health_request_poll:
    HSH_SAVE
    mov r12,rdi
    cmp qword ptr [r12+8],2
    je .Lhsh_poll_complete
    cmp qword ptr [r12+8],1
    jne .Lhsh_poll_invalid
    cmp qword ptr [r12+440],1
    je .Lhsh_poll_capture
    mov rdi,[r12+24]
    test rdi,rdi
    jz .Lhsh_poll_invalid
    lea rsi,[r12+240]
    mov rax,[r12+16]
    mov rax,[rax+8]
    add rax,HS_RESULT
    call rax
    test rax,rax
    jnz .Lhsh_poll_return
    mov qword ptr [r12+440],1
.Lhsh_poll_capture:
    mov edi,1
    lea rsi,[r12+592]
    mov eax,228
    syscall
    test rax,rax
    jnz .Lhsh_poll_return
    lea r13,[r12+240]
    mov rax,0x3130534552535348
    cmp [r13],rax
    jne .Lhsh_poll_invalid
    cmp qword ptr [r13+8],96
    jne .Lhsh_poll_invalid
    cmp qword ptr [r13+16],1
    ja .Lhsh_poll_invalid
    cmp qword ptr [r13+56],257
    ja .Lhsh_poll_invalid
    cmp qword ptr [r13+72],0
    jne .Lhsh_poll_invalid
    mov r14,[r13+56]
    add r14,128
    lea rdi,[r12+224]
    mov rsi,r14
    call hsh_grow
    test rax,rax
    jnz .Lhsh_poll_return
    mov rbx,[r12+224]
    mov rdi,rbx
    xor eax,eax
    mov ecx,16
    cld
    rep stosq
    mov rax,0x3130305043504848 /* HHPCP001 */
    mov [rbx],rax
    mov rax,[r13+16]
    mov [rbx+8],rax
    mov rax,[r13+24]
    mov [rbx+16],rax
    mov rax,[r13+32]
    mov [rbx+24],rax
    mov rax,[r13+40]
    mov [rbx+32],rax
    mov rax,[r13+56]
    mov [rbx+40],rax
    mov rax,[r13+80]
    mov [rbx+48],rax
    mov rax,[r12+576]
    mov [rbx+56],rax
    mov rax,[r12+584]
    mov [rbx+64],rax
    mov rax,[r12+592]
    mov [rbx+72],rax
    mov rax,[r12+600]
    mov [rbx+80],rax
    lea rdi,[rbx+128]
    mov rsi,[r13+48]
    mov rcx,[r13+56]
    rep movsb
    mov [r12+448],r14
    mov qword ptr [r12+8],2
    mov rdi,[r12+24]
    test rdi,rdi
    jz .Lhsh_poll_complete
    mov rax,[r12+16]
    mov rax,[rax+8]
    add rax,HS_RELEASE
    call rax
    mov qword ptr [r12+24],0
.Lhsh_poll_complete:
    xor eax,eax
    jmp .Lhsh_poll_return
.Lhsh_poll_invalid:
    mov rax,-22
.Lhsh_poll_return:
    HSH_RETURN
