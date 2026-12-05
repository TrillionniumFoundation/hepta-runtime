# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Mechanical custody for the native Process controller; business bytes come from HIA.
.intel_syntax noprefix
.section .text
.equ PH_H_BYTES,4096
.equ PH_H_PID,8
.equ PH_H_READY,16
.equ PH_H_ERROR,24
.equ PH_H_EXEC,32
.equ PH_H_LOADER,40
.equ PH_H_SOCKET,48
.equ PH_H_IMAGE_FD,56
.equ PH_H_CACHE,64
.equ PH_H_RECEIVED,72
.equ PH_H_WAITED,80
.equ PH_H_STATUS,88
.equ PH_H_ENV,96
.equ PH_H_ENV_BYTES,104
.equ PH_H_ENV_COUNT,112
.equ PH_H_ENV_CAP,120
.equ PH_H_ARGS,128
.equ PH_H_ARGS_CAP,136
.equ PH_H_FRAMES,144
.equ PH_H_ENVP,152
.equ PH_H_ENVP_CAP,160
.equ PH_H_HEAD,168
.equ PH_H_ACTIVE,176
.equ PH_H_CLOSING,184
.equ PH_H_LOCK,192
.equ PH_H_FINISHED,200
.equ PH_H_KILLED,208
.equ PH_H_FD_COUNT,216
.equ PH_H_ARGV,256
.equ PH_H_BANK,512
.equ PH_H_MSG,1536
.equ PH_H_IOV,1600
.equ PH_H_CMSG,1664
.equ PH_H_FDS,2048
.equ PH_H_PAIR,2304
.equ PH_H_CHILD_STATUS,2312
.equ PH_N_BYTES,4096
.equ PH_N_HUB,8
.equ PH_N_FUTURE,16
.equ PH_N_NEXT,24
.equ PH_N_DROP,32
.equ PH_N_PHASE,40
.equ PH_N_INPUT,48
.equ PH_N_LENGTH,56
.equ PH_N_INPUT_CAP,64
.equ PH_N_OWNER,72
.equ PH_N_LEGACY,80
.equ PH_N_REQUEST,88
.equ PH_N_FRAME_IN,96
.equ PH_N_FRAME_LEN,104
.equ PH_N_FRAME_IN_CAP,112
.equ PH_N_FRAME_OUT,120
.equ PH_N_FRAME_OUT_LEN,128
.equ PH_N_FRAME_OUT_CAP,136
.equ PH_N_OPTIONS,256
.equ PH_N_RESULT,384
.equ PH_F_STATE,8
.equ PH_F_HUB,16
.equ PH_F_PID,24
.equ PH_F_INPUT,48
.equ PH_F_LENGTH,56
.equ PH_F_OUTPUT,224
.equ PH_F_OUTPUT_CAP,232
.equ PH_F_NODE,432
.equ PH_F_EXTENT,448
.equ PH_F_ENGINE,456
.equ PH_F_RAW,464
.equ PH_F_ERROR,472
.equ PH_H_MAGIC,3544405840793587784
.equ PH_F_MAGIC,3544425631969333320
.equ PH_N_MAGIC,3544408014147702856
.equ PH_CONFIG_MAGIC,3544410161530687560
.equ PH_FRAME_MAGIC,3544422311959613512
.equ PH_FRAME_REPLY,3544423411471241288
.equ PH_GROW_MAGIC,3616443635283937096
.equ PH_BUSINESS_MAGIC,3544386036598722632

# Configuration: HPRHCF01, v1, bank ELF ptr/bytes, HIA frame entry, envp,
# administrator manifest ptr/bytes, SHA ptr/bytes, six reserved zero words.
# Every pointer is an explicit embedding-owner capability, never public JSON.
.global runtime_process_hub_create
runtime_process_hub_create:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,32
    mov r14,rdi
    xor r12d,r12d
    cmp rsi,128
    jne .Lph_create_invalid
    test r14,r14
    jz .Lph_create_invalid
    mov rax,PH_CONFIG_MAGIC
    cmp [r14],rax
    jne .Lph_create_invalid
    cmp QWORD PTR [r14+8],1
    jne .Lph_create_invalid
    cmp QWORD PTR [r14+16],0
    je .Lph_create_invalid
    cmp QWORD PTR [r14+24],0
    je .Lph_create_invalid
    cmp QWORD PTR [r14+32],0
    je .Lph_create_invalid
    cmp QWORD PTR [r14+48],0
    je .Lph_create_invalid
    cmp QWORD PTR [r14+56],0
    je .Lph_create_invalid
    cmp QWORD PTR [r14+64],0
    je .Lph_create_invalid
    cmp QWORD PTR [r14+72],64
    jne .Lph_create_invalid
    mov ecx,80
.Lph_create_reserved:
    cmp QWORD PTR [r14+rcx],0
    jne .Lph_create_invalid
    add rcx,8
    cmp rcx,128
    jb .Lph_create_reserved
    mov edi,PH_H_BYTES
    call process_exec_alloc
    test rax,rax
    js .Lph_create_done
    mov r12,rax
    mov rax,PH_H_MAGIC
    mov [r12],rax
    mov eax,39
    syscall
    mov [r12+PH_H_PID],rax
    mov QWORD PTR [r12+PH_H_SOCKET],-1
    mov QWORD PTR [r12+PH_H_IMAGE_FD],-1
    mov QWORD PTR [r12+PH_H_CACHE],-1
    mov QWORD PTR [r12+PH_H_WAITED],1
    mov rax,[r14+32]
    mov [r12+PH_H_FRAMES],rax
    # Capture the complete two argv strings, including their declared extents.
    mov rdi,[r14+56]
    add rdi,66
    jc .Lph_create_owned_invalid
    call process_exec_alloc
    test rax,rax
    js .Lph_create_owned_error
    mov [r12+PH_H_ARGS],rax
    mov [r12+PH_H_ARGS_CAP],rdx
    mov rdi,rax
    mov rsi,[r14+48]
    mov rdx,[r14+56]
    call process_hub_copy_cstring
    test rax,rax
    js .Lph_create_owned_error
    mov rdi,[r12+PH_H_ARGS]
    add rdi,[r14+56]
    inc rdi
    mov [rsp],rdi
    mov rsi,[r14+64]
    mov edx,64
    call process_hub_copy_cstring
    test rax,rax
    js .Lph_create_owned_error
    lea rax,[rip+process_hub_loader_name]
    mov [r12+PH_H_ARGV],rax
    mov rax,[r12+PH_H_ARGS]
    mov [r12+PH_H_ARGV+8],rax
    mov rax,[rsp]
    mov [r12+PH_H_ARGV+16],rax
    mov QWORD PTR [r12+PH_H_ARGV+24],0
    # Preserve raw environment order and bytes without Unicode conversion.
    mov r15,[r14+40]
    xor ebx,ebx
    xor r13d,r13d
    test r15,r15
    jz .Lph_env_allocate
.Lph_env_measure:
    mov rsi,[r15+rbx*8]
    test rsi,rsi
    jz .Lph_env_allocate
    xor ecx,ecx
.Lph_env_strlen:
    cmp BYTE PTR [rsi+rcx],0
    je .Lph_env_measured
    inc rcx
    jns .Lph_env_strlen
    jmp .Lph_create_owned_invalid
.Lph_env_measured:
    add r13,rcx
    jc .Lph_create_owned_invalid
    add r13,9
    jc .Lph_create_owned_invalid
    inc rbx
    jmp .Lph_env_measure
.Lph_env_allocate:
    mov [r12+PH_H_ENV_BYTES],r13
    mov [r12+PH_H_ENV_COUNT],rbx
    mov rdi,r13
    call process_exec_alloc
    test rax,rax
    js .Lph_create_owned_error
    mov [r12+PH_H_ENV],rax
    mov [r12+PH_H_ENV_CAP],rdx
    lea rdi,[rbx+1]
    shl rdi,3
    jc .Lph_create_owned_invalid
    call process_exec_alloc
    test rax,rax
    js .Lph_create_owned_error
    mov [r12+PH_H_ENVP],rax
    mov [r12+PH_H_ENVP_CAP],rdx
    xor ebx,ebx
    mov r13,[r12+PH_H_ENV]
.Lph_env_copy:
    cmp rbx,[r12+PH_H_ENV_COUNT]
    jae .Lph_env_copied
    mov rsi,[r15+rbx*8]
    xor ecx,ecx
.Lph_env_copy_strlen:
    cmp BYTE PTR [rsi+rcx],0
    je .Lph_env_copy_data
    inc rcx
    jmp .Lph_env_copy_strlen
.Lph_env_copy_data:
    mov [r13],rcx
    lea rdi,[r13+8]
    mov rax,[r12+PH_H_ENVP]
    mov [rax+rbx*8],rdi
    lea rdx,[rcx+1]
    add r13,rdx
    add r13,8
    call process_exec_copy
    inc rbx
    jmp .Lph_env_copy
.Lph_env_copied:
    mov rax,[r12+PH_H_ENVP]
    mov QWORD PTR [rax+rbx*8],0
    # The shared replay memfd keeps the complete original 8 MiB/seals7 domain.
    lea rdi,[rip+process_hub_cache_name]
    mov esi,3
    mov eax,319
    syscall
    test rax,rax
    js .Lph_create_owned_error
    mov [r12+PH_H_CACHE],rax
    mov rdi,rax
    call process_hub_promote_fd
    test rax,rax
    js .Lph_create_owned_error
    mov [r12+PH_H_CACHE],rax
    mov rdi,rax
    mov esi,384
    mov eax,91
    syscall
    test rax,rax
    js .Lph_create_owned_error
    mov rdi,[r12+PH_H_CACHE]
    mov esi,8388608
    mov eax,77
    syscall
    test rax,rax
    js .Lph_create_owned_error
    mov rdi,[r12+PH_H_CACHE]
    mov esi,1033
    mov edx,7
    mov eax,72
    syscall
    test rax,rax
    js .Lph_create_owned_error
    mov rdi,[r14+16]
    mov rsi,[r14+24]
    call process_hub_capture_image
    test rax,rax
    js .Lph_create_owned_error
    mov [r12+PH_H_IMAGE_FD],rax
    mov edi,1
    mov esi,526341
    xor edx,edx
    lea r10,[r12+PH_H_PAIR]
    mov eax,53
    syscall
    test rax,rax
    js .Lph_create_owned_error
    movsxd rax,DWORD PTR [r12+PH_H_PAIR]
    mov [r12+PH_H_SOCKET],rax
    mov eax,57
    syscall
    test rax,rax
    js .Lph_create_fork_failed
    jz .Lph_loader_child
    mov [r12+PH_H_LOADER],rax
    mov QWORD PTR [r12+PH_H_WAITED],0
    mov edi,DWORD PTR [r12+PH_H_PAIR+4]
    mov eax,3
    syscall
    mov rax,r12
    jmp .Lph_create_done
.Lph_create_fork_failed:
    mov [rsp+8],rax
    mov edi,DWORD PTR [r12+PH_H_PAIR+4]
    mov eax,3
    syscall
    mov rax,[rsp+8]
    jmp .Lph_create_owned_error
.Lph_loader_child:
    # Parent-death custody matches the original direct owner.
    mov edi,1
    mov esi,9
    xor edx,edx
    xor r10d,r10d
    xor r8d,r8d
    mov eax,157
    syscall
    test rax,rax
    js .Lph_loader_failed
    mov eax,110
    syscall
    cmp rax,[r12+PH_H_PID]
    jne .Lph_loader_failed
    mov edi,DWORD PTR [r12+PH_H_PAIR+4]
    cmp edi,1
    je .Lph_loader_stdout_ready
    mov esi,1
    xor edx,edx
    mov eax,292
    syscall
    test rax,rax
    js .Lph_loader_failed
    mov edi,DWORD PTR [r12+PH_H_PAIR+4]
    mov eax,3
    syscall
.Lph_loader_stdout_ready:
    mov rdi,[r12+PH_H_SOCKET]
    cmp rdi,1
    je .Lph_loader_exec
    mov eax,3
    syscall
.Lph_loader_exec:
    mov edi,1
    mov esi,2
    xor edx,edx
    mov eax,72
    syscall
    mov rdi,[r12+PH_H_IMAGE_FD]
    lea rsi,[rip+process_hub_empty]
    lea rdx,[r12+PH_H_ARGV]
    mov r10,[r12+PH_H_ENVP]
    mov r8d,4096
    mov eax,322
    syscall
.Lph_loader_failed:
    mov edi,65
    mov eax,60
    syscall
    ud2
.Lph_create_owned_invalid:
    mov rax,-22
.Lph_create_owned_error:
    mov [rsp+8],rax
    mov rdi,r12
    call process_hub_free_context
    mov rax,[rsp+8]
    jmp .Lph_create_done
.Lph_create_invalid:
    mov rax,-22
.Lph_create_done:
    add rsp,32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Copy one complete declared C string; embedded NUL cannot change argv identity.
process_hub_copy_cstring:
    xor ecx,ecx
.Lph_cstring_loop:
    cmp rcx,rdx
    jae .Lph_cstring_end
    mov al,[rsi+rcx]
    test al,al
    jz .Lph_cstring_invalid
    mov [rdi+rcx],al
    inc rcx
    jmp .Lph_cstring_loop
.Lph_cstring_end:
    mov BYTE PTR [rdi+rcx],0
    xor eax,eax
    ret
.Lph_cstring_invalid:
    mov rax,-22
    ret

# Capture the normal HIA-packed bank ELF as a sealed executable inode.
process_hub_capture_image:
    push rbx
    push r12
    push r13
    mov r12,rdi
    mov r13,rsi
    lea rdi,[rip+process_hub_loader_name]
    mov esi,3
    mov eax,319
    syscall
    test rax,rax
    js .Lph_capture_done
    mov rbx,rax
    mov rdi,rax
    call process_hub_promote_fd
    test rax,rax
    js .Lph_capture_error
    mov rbx,rax
.Lph_capture_write:
    test r13,r13
    jz .Lph_capture_seal
    mov rdi,rbx
    mov rsi,r12
    mov rdx,r13
    mov eax,1
    syscall
    cmp rax,-4
    je .Lph_capture_write
    test rax,rax
    jle .Lph_capture_error
    add r12,rax
    sub r13,rax
    jmp .Lph_capture_write
.Lph_capture_seal:
    mov rdi,rbx
    mov esi,1033
    mov edx,15
    mov eax,72
    syscall
    test rax,rax
    js .Lph_capture_error
    mov rax,rbx
    jmp .Lph_capture_done
.Lph_capture_error:
    test rax,rax
    jnz .Lph_capture_error_nonzero
    mov rax,-5
.Lph_capture_error_nonzero:
    push rax
    mov rdi,rbx
    mov eax,3
    syscall
    pop rax
.Lph_capture_done:
    pop r13
    pop r12
    pop rbx
    ret

process_hub_identity:
    test rdi,rdi
    jz .Lph_identity_invalid
    mov rax,PH_H_MAGIC
    cmp [rdi],rax
    jne .Lph_identity_invalid
    mov eax,39
    syscall
    cmp rax,[rdi+PH_H_PID]
    jne .Lph_identity_invalid
    xor eax,eax
    ret
.Lph_identity_invalid:
    mov rax,-22
    ret

# Only after bank child reaping / executor join. Never touches borrowed parent FDs.
process_hub_free_context:
    push r12
    mov r12,rdi
    xor ecx,ecx
.Lph_free_fds:
    cmp rcx,[r12+PH_H_FD_COUNT]
    jae .Lph_free_special
    push rcx
    mov rdi,[r12+PH_H_FDS+rcx*8]
    mov eax,3
    syscall
    pop rcx
    inc rcx
    jmp .Lph_free_fds
.Lph_free_special:
    mov rdi,[r12+PH_H_SOCKET]
    call process_hub_close_fd
    mov rdi,[r12+PH_H_IMAGE_FD]
    call process_hub_close_fd
    mov rdi,[r12+PH_H_CACHE]
    call process_hub_close_fd
    mov rdi,[r12+PH_H_ENV]
    mov rsi,[r12+PH_H_ENV_CAP]
    call process_exec_free
    mov rdi,[r12+PH_H_ENVP]
    mov rsi,[r12+PH_H_ENVP_CAP]
    call process_exec_free
    mov rdi,[r12+PH_H_ARGS]
    mov rsi,[r12+PH_H_ARGS_CAP]
    call process_exec_free
    mov rdi,r12
    mov esi,PH_H_BYTES
    call process_exec_free
    pop r12
    ret
process_hub_close_fd:
    test rdi,rdi
    js .Lph_close_done
    mov eax,3
    syscall
.Lph_close_done:
    ret

# Nonblocking progress of the actual native role-bank child.
# Ready requires both the complete SCM_RIGHTS packet and actual exit(0)/reap.
.global runtime_process_hub_ready
runtime_process_hub_ready:
    push r12
    mov r12,rdi
    call process_hub_identity
    test rax,rax
    js .Lph_ready_done
    lea rdi,[r12+PH_H_LOCK]
    call process_exec_lock
    mov rdi,r12
    call process_hub_bank_poll
    push rax
    lea rdi,[r12+PH_H_LOCK]
    call process_exec_unlock
    pop rax
.Lph_ready_done:
    pop r12
    ret

process_hub_bank_poll:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12,rdi
    cmp QWORD PTR [r12+PH_H_READY],1
    je .Lph_bank_ready
    cmp QWORD PTR [r12+PH_H_RECEIVED],0
    jne .Lph_bank_wait
    cmp QWORD PTR [r12+PH_H_ERROR],0
    jne .Lph_bank_wait
    lea rdi,[r12+PH_H_MSG]
    mov esi,64
    call process_exec_zero
    lea rax,[r12+PH_H_BANK]
    mov [r12+PH_H_IOV],rax
    mov QWORD PTR [r12+PH_H_IOV+8],896
    lea rax,[r12+PH_H_IOV]
    mov [r12+PH_H_MSG+16],rax
    mov QWORD PTR [r12+PH_H_MSG+24],1
    lea rax,[r12+PH_H_CMSG]
    mov [r12+PH_H_MSG+32],rax
    mov QWORD PTR [r12+PH_H_MSG+40],128
    mov rdi,[r12+PH_H_SOCKET]
    lea rsi,[r12+PH_H_MSG]
    mov edx,1073741888
    mov eax,47
    syscall
    cmp rax,-11
    je .Lph_bank_wait
    cmp rax,-4
    je .Lph_bank_wait
    test rax,rax
    js .Lph_bank_sys_error
    mov r13,rax
    # Capture every received FD before checking the payload contract.
    cmp QWORD PTR [r12+PH_H_MSG+40],16
    jb .Lph_bank_protocol
    cmp DWORD PTR [r12+PH_H_CMSG+8],1
    jne .Lph_bank_protocol
    cmp DWORD PTR [r12+PH_H_CMSG+12],1
    jne .Lph_bank_protocol
    mov r14,[r12+PH_H_CMSG]
    cmp r14,16
    jb .Lph_bank_protocol
    cmp r14,128
    ja .Lph_bank_protocol
    sub r14,16
    test r14,3
    jnz .Lph_bank_protocol
    shr r14,2
    xor ebx,ebx
.Lph_bank_received_fds:
    cmp rbx,r14
    jae .Lph_bank_received_all
    movsxd rdi,DWORD PTR [r12+PH_H_CMSG+16+rbx*4]
    mov [r12+PH_H_FDS+rbx*8],rdi
    lea rax,[rbx+1]
    mov [r12+PH_H_FD_COUNT],rax
    call process_hub_promote_fd
    test rax,rax
    js .Lph_bank_sys_error
    mov [r12+PH_H_FDS+rbx*8],rax
    inc rbx
    jmp .Lph_bank_received_fds
.Lph_bank_received_all:
    cmp r13,896
    jne .Lph_bank_protocol
    cmp r14,13
    jne .Lph_bank_protocol
    test DWORD PTR [r12+PH_H_MSG+48],40
    jnz .Lph_bank_protocol
    mov rax,0x314b4e4142525048
    cmp [r12+PH_H_BANK],rax
    jne .Lph_bank_protocol
    cmp QWORD PTR [r12+PH_H_BANK+8],1
    jne .Lph_bank_protocol
    cmp QWORD PTR [r12+PH_H_BANK+16],13
    jne .Lph_bank_protocol
    cmp QWORD PTR [r12+PH_H_BANK+24],64
    jne .Lph_bank_protocol
    xor ebx,ebx
.Lph_bank_bind_actual_fds:
    mov rax,rbx
    shl rax,6
    lea r13,[r12+rax+PH_H_BANK+64]
    cmp [r13],rbx
    jne .Lph_bank_protocol
    cmp QWORD PTR [r13+8],0
    jne .Lph_bank_protocol
    cmp QWORD PTR [r13+16],0
    je .Lph_bank_protocol
    cmp QWORD PTR [r13+56],0
    jne .Lph_bank_protocol
    mov rax,[r12+PH_H_FDS+rbx*8]
    mov [r13+8],rax
    inc rbx
    cmp rbx,13
    jb .Lph_bank_bind_actual_fds
    mov QWORD PTR [r12+PH_H_RECEIVED],1
    jmp .Lph_bank_wait
.Lph_bank_sys_error:
    neg rax
    mov [r12+PH_H_ERROR],rax
    jmp .Lph_bank_wait
.Lph_bank_protocol:
    mov QWORD PTR [r12+PH_H_ERROR],71
.Lph_bank_wait:
    cmp QWORD PTR [r12+PH_H_WAITED],1
    je .Lph_bank_evaluate
    mov rdi,[r12+PH_H_LOADER]
    lea rsi,[r12+PH_H_CHILD_STATUS]
    mov edx,1
    xor r10d,r10d
    mov eax,61
    syscall
    cmp rax,-4
    je .Lph_bank_pending
    test rax,rax
    jz .Lph_bank_pending
    js .Lph_bank_wait_error
    cmp rax,[r12+PH_H_LOADER]
    jne .Lph_bank_protocol
    mov QWORD PTR [r12+PH_H_WAITED],1
    mov eax,DWORD PTR [r12+PH_H_CHILD_STATUS]
    mov [r12+PH_H_STATUS],rax
    mov rdi,[r12+PH_H_IMAGE_FD]
    mov QWORD PTR [r12+PH_H_IMAGE_FD],-1
    call process_hub_close_fd
    jmp .Lph_bank_evaluate
.Lph_bank_wait_error:
    neg rax
    mov [r12+PH_H_ERROR],rax
    # ECHILD still does not establish the expected child's exact successful exit.
    mov QWORD PTR [r12+PH_H_WAITED],1
    mov QWORD PTR [r12+PH_H_STATUS],-1
.Lph_bank_evaluate:
    cmp QWORD PTR [r12+PH_H_STATUS],0
    jne .Lph_bank_terminal_error
    cmp QWORD PTR [r12+PH_H_ERROR],0
    jne .Lph_bank_return_error
    cmp QWORD PTR [r12+PH_H_RECEIVED],1
    jne .Lph_bank_pending
    mov rdi,[r12+PH_H_SOCKET]
    mov QWORD PTR [r12+PH_H_SOCKET],-1
    call process_hub_close_fd
    mov QWORD PTR [r12+PH_H_READY],1
.Lph_bank_ready:
    xor eax,eax
    jmp .Lph_bank_done
.Lph_bank_terminal_error:
    cmp QWORD PTR [r12+PH_H_ERROR],0
    jne .Lph_bank_return_error
    mov QWORD PTR [r12+PH_H_ERROR],71
.Lph_bank_return_error:
    mov rax,[r12+PH_H_ERROR]
    neg rax
    jmp .Lph_bank_done
.Lph_bank_pending:
    cmp QWORD PTR [r12+PH_H_ERROR],0
    jne .Lph_bank_return_error
    mov eax,1
.Lph_bank_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Newly owned descriptors may initially occupy closed standard slots.
# Promote only that received/new descriptor; borrowed parent FD2 remains valid.
process_hub_promote_fd:
    mov rax,rdi
    test rax,rax
    js .Lph_promote_invalid
    cmp rax,3
    jae .Lph_promote_done
    push rdi
    mov esi,1030
    mov edx,3
    mov eax,72
    syscall
    test rax,rax
    js .Lph_promote_pop
    push rax
    mov rdi,[rsp+8]
    mov eax,3
    syscall
    pop rax
.Lph_promote_pop:
    add rsp,8
.Lph_promote_done:
    ret
.Lph_promote_invalid:
    mov rax,-9
    ret

# (future4096, hub, immutable request, extent, actual ownerFD, actual legacyFD).
# Success 0 means admitted; poll returns 1 pending or 0 terminal.
# The engine's +456 mirror is owned by the embedding boundary and is preserved.
.global runtime_process_request_start
runtime_process_request_start:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,48
    mov r13,rdi
    mov r12,rsi
    mov [rsp],rdx
    mov [rsp+8],rcx
    mov [rsp+16],r8
    mov [rsp+24],r9
    test r13,r13
    jz .Lph_start_invalid
    cmp QWORD PTR [r13],0
    jne .Lph_start_invalid
    cmp QWORD PTR [r13+PH_F_STATE],0
    jne .Lph_start_invalid
    cmp QWORD PTR [r13+PH_F_NODE],0
    jne .Lph_start_invalid
    cmp QWORD PTR [r13+PH_F_OUTPUT],0
    jne .Lph_start_invalid
    test rdx,rdx
    jz .Lph_start_invalid
    cmp rcx,80
    jb .Lph_start_invalid
    test r8,r8
    js .Lph_start_invalid
    test r9,r9
    js .Lph_start_invalid
    cmp r8,2147483647
    ja .Lph_start_invalid
    cmp r9,2147483647
    ja .Lph_start_invalid
    mov rdi,r12
    call process_hub_identity
    test rax,rax
    js .Lph_start_done
    lea rdi,[r12+PH_H_LOCK]
    call process_exec_lock
    cmp QWORD PTR [r12+PH_H_CLOSING],0
    jne .Lph_start_closed
    mov edi,PH_N_BYTES
    call process_exec_alloc
    test rax,rax
    js .Lph_start_unlock
    mov r14,rax
    mov rax,PH_N_MAGIC
    mov [r14],rax
    mov [r14+PH_N_HUB],r12
    mov [r14+PH_N_FUTURE],r13
    mov QWORD PTR [r14+PH_N_OWNER],-1
    mov QWORD PTR [r14+PH_N_LEGACY],-1
    mov rdi,[rsp+16]
    mov esi,1030
    mov edx,3
    mov eax,72
    syscall
    test rax,rax
    js .Lph_start_node_error
    mov [r14+PH_N_OWNER],rax
    mov rdi,[rsp+24]
    mov esi,1030
    mov edx,3
    mov eax,72
    syscall
    test rax,rax
    js .Lph_start_node_error
    mov [r14+PH_N_LEGACY],rax
    mov rdi,[rsp+8]
    call process_exec_alloc
    test rax,rax
    js .Lph_start_node_error
    mov [r14+PH_N_INPUT],rax
    mov [r14+PH_N_INPUT_CAP],rdx
    mov rcx,[rsp+8]
    mov [r14+PH_N_LENGTH],rcx
    mov rdi,rax
    mov rsi,[rsp]
    mov rdx,rcx
    call process_exec_copy
    mov rax,[r12+PH_H_HEAD]
    mov [r14+PH_N_NEXT],rax
    mov [r12+PH_H_HEAD],r14
    inc QWORD PTR [r12+PH_H_ACTIVE]
    mov rax,PH_F_MAGIC
    mov [r13],rax
    mov QWORD PTR [r13+PH_F_STATE],1
    mov [r13+PH_F_HUB],r12
    mov rax,[r12+PH_H_PID]
    mov [r13+PH_F_PID],rax
    mov rax,[rsp]
    mov [r13+PH_F_INPUT],rax
    mov rax,[rsp+8]
    mov [r13+PH_F_LENGTH],rax
    mov [r13+PH_F_NODE],r14
    mov QWORD PTR [r13+PH_F_EXTENT],0
    mov eax,0xffffffdf
    mov [r13+PH_F_RAW],rax
    xor eax,eax
    jmp .Lph_start_unlock
.Lph_start_node_error:
    mov [rsp+32],rax
    mov rdi,r14
    call process_hub_free_node
    mov rax,[rsp+32]
    jmp .Lph_start_unlock
.Lph_start_closed:
    mov rax,-125
.Lph_start_unlock:
    push rax
    lea rdi,[r12+PH_H_LOCK]
    call process_exec_unlock
    pop rax
    jmp .Lph_start_done
.Lph_start_invalid:
    mov rax,-22
.Lph_start_done:
    add rsp,48
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Construct the *internal* raw spans. HIA owns the complete external controller,
# command and inherited-capability frame, including all length/error decisions.
process_hub_prepare_request:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,16
    mov r13,rdi
    mov r12,[r13+PH_N_HUB]
    cmp QWORD PTR [r12+PH_H_EXEC],0
    jne .Lph_prepare_input
    xor edi,edi
    xor esi,esi
    call process_exec_direct_start
    test rax,rax
    js .Lph_prepare_done
    mov [r12+PH_H_EXEC],rax
.Lph_prepare_input:
    mov rdi,[r13+PH_N_LENGTH]
    add rdi,1024
    jc .Lph_prepare_invalid
    add rdi,[r12+PH_H_ENV_BYTES]
    jc .Lph_prepare_invalid
    mov [r13+PH_N_FRAME_LEN],rdi
    call process_exec_alloc
    test rax,rax
    js .Lph_prepare_done
    mov [r13+PH_N_FRAME_IN],rax
    mov [r13+PH_N_FRAME_IN_CAP],rdx
    mov r14,rax
    mov rax,PH_FRAME_MAGIC
    mov [r14],rax
    mov QWORD PTR [r14+8],1
    mov rax,[r12+PH_H_PID]
    mov [r14+16],rax
    mov rax,[r13+PH_N_OWNER]
    mov [r14+24],rax
    mov rax,[r13+PH_N_LEGACY]
    mov [r14+32],rax
    mov rax,[r12+PH_H_CACHE]
    mov [r14+40],rax
    mov rax,[r13+PH_N_LENGTH]
    mov [r14+48],rax
    mov rax,[r12+PH_H_ENV_COUNT]
    mov [r14+56],rax
    mov rax,[r12+PH_H_ENV_BYTES]
    mov [r14+64],rax
    lea rdi,[r14+128]
    lea rsi,[r12+PH_H_BANK]
    mov edx,896
    call process_exec_copy
    lea rdi,[r14+1024]
    mov rsi,[r13+PH_N_INPUT]
    mov rdx,[r13+PH_N_LENGTH]
    call process_exec_copy
    lea rdi,[r14+1024]
    add rdi,[r13+PH_N_LENGTH]
    mov rsi,[r12+PH_H_ENV]
    mov rdx,[r12+PH_H_ENV_BYTES]
    call process_exec_copy
    mov edi,4096
    call process_exec_alloc
    test rax,rax
    js .Lph_prepare_done
    mov [r13+PH_N_FRAME_OUT],rax
    mov [r13+PH_N_FRAME_OUT_CAP],rdx
.Lph_prepare_invoke:
    mov rdi,[r13+PH_N_FRAME_IN]
    mov rsi,[r13+PH_N_FRAME_LEN]
    mov rdx,[r13+PH_N_FRAME_OUT]
    mov rcx,[r13+PH_N_FRAME_OUT_CAP]
    lea r8,[r13+512]
    mov r9d,256
    call QWORD PTR [r12+PH_H_FRAMES]
    cmp eax,0xffffffd0
    je .Lph_prepare_grow
    cmp eax,64
    jne .Lph_prepare_protocol
    mov r14,[r13+PH_N_FRAME_OUT]
    mov rax,PH_FRAME_REPLY
    cmp [r14],rax
    jne .Lph_prepare_protocol
    cmp QWORD PTR [r14+32],64
    jne .Lph_prepare_protocol
    cmp QWORD PTR [r14+48],0
    jne .Lph_prepare_protocol
    cmp QWORD PTR [r14+56],0
    jne .Lph_prepare_protocol
    mov rax,[r14+40]
    add rax,64
    jc .Lph_prepare_protocol
    cmp rax,[r13+PH_N_FRAME_OUT_CAP]
    ja .Lph_prepare_protocol
    mov [r13+PH_N_FRAME_OUT_LEN],rax
    mov rax,[r14+8]
    add rax,[r14+16]
    jc .Lph_prepare_protocol
    add rax,[r14+24]
    jc .Lph_prepare_protocol
    cmp rax,[r14+40]
    jne .Lph_prepare_protocol
    mov QWORD PTR [r13+PH_N_OPTIONS],-1
    mov QWORD PTR [r13+PH_N_OPTIONS+8],-1
    lea rax,[r14+64]
    add rax,[r14+8]
    add rax,[r14+16]
    mov [r13+PH_N_OPTIONS+48],rax
    mov rax,[r14+24]
    mov [r13+PH_N_OPTIONS+56],rax
    mov rdi,[r12+PH_H_EXEC]
    lea rsi,[r14+64]
    mov rdx,[r14+8]
    lea rcx,[rsi+rdx]
    mov r8,[r14+16]
    lea r9,[r13+PH_N_OPTIONS]
    call process_exec_direct_submit_controller
    test rax,rax
    js .Lph_prepare_done
    mov [r13+PH_N_REQUEST],rax
    mov QWORD PTR [r13+PH_N_PHASE],1
    # submit_controller owns exact independent copies before it returns.
    mov rdi,[r13+PH_N_FRAME_IN]
    mov rsi,[r13+PH_N_FRAME_IN_CAP]
    call process_exec_free
    mov QWORD PTR [r13+PH_N_FRAME_IN],0
    mov QWORD PTR [r13+PH_N_FRAME_IN_CAP],0
    mov rdi,[r13+PH_N_FRAME_OUT]
    mov rsi,[r13+PH_N_FRAME_OUT_CAP]
    call process_exec_free
    mov QWORD PTR [r13+PH_N_FRAME_OUT],0
    mov QWORD PTR [r13+PH_N_FRAME_OUT_CAP],0
    xor eax,eax
    jmp .Lph_prepare_done
.Lph_prepare_grow:
    mov r14,[r13+PH_N_FRAME_OUT]
    mov rax,PH_GROW_MAGIC
    cmp [r14],rax
    jne .Lph_prepare_protocol
    cmp QWORD PTR [r14+8],2
    jne .Lph_prepare_protocol
    mov rdi,[r14+16]
    cmp rdi,[r13+PH_N_FRAME_OUT_CAP]
    jbe .Lph_prepare_protocol
    call process_exec_alloc
    test rax,rax
    js .Lph_prepare_done
    mov [rsp],rax
    mov [rsp+8],rdx
    mov rdi,[r13+PH_N_FRAME_OUT]
    mov rsi,[r13+PH_N_FRAME_OUT_CAP]
    call process_exec_free
    mov rax,[rsp]
    mov [r13+PH_N_FRAME_OUT],rax
    mov rax,[rsp+8]
    mov [r13+PH_N_FRAME_OUT_CAP],rax
    jmp .Lph_prepare_invoke
.Lph_prepare_protocol:
    mov rax,-71
    jmp .Lph_prepare_done
.Lph_prepare_invalid:
    mov rax,-22
.Lph_prepare_done:
    add rsp,16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

process_hub_free_node:
    push r12
    mov r12,rdi
    mov rdi,[r12+PH_N_OWNER]
    call process_hub_close_fd
    mov rdi,[r12+PH_N_LEGACY]
    call process_hub_close_fd
    mov rdi,[r12+PH_N_INPUT]
    mov rsi,[r12+PH_N_INPUT_CAP]
    call process_exec_free
    mov rdi,[r12+PH_N_FRAME_IN]
    mov rsi,[r12+PH_N_FRAME_IN_CAP]
    call process_exec_free
    mov rdi,[r12+PH_N_FRAME_OUT]
    mov rsi,[r12+PH_N_FRAME_OUT_CAP]
    call process_exec_free
    mov rdi,r12
    mov esi,PH_N_BYTES
    call process_exec_free
    pop r12
    ret

# Called with the hub gate held. Caller completion never revokes child custody.
process_hub_node_progress:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r13,rdi
    mov r12,[r13+PH_N_HUB]
    mov r14,[r13+PH_N_FUTURE]
    cmp QWORD PTR [r13+PH_N_PHASE],2
    je .Lph_node_pending
    cmp QWORD PTR [r13+PH_N_PHASE],1
    je .Lph_node_running
    cmp QWORD PTR [r13+PH_N_DROP],0
    jne .Lph_node_drop_complete
    mov rdi,r12
    call process_hub_bank_poll
    cmp rax,1
    je .Lph_node_pending
    test rax,rax
    js .Lph_node_error
    mov rdi,r13
    call process_hub_prepare_request
    test rax,rax
    js .Lph_node_error
.Lph_node_running:
    cmp QWORD PTR [r13+PH_N_DROP],0
    je .Lph_node_observe
    mov rdi,[r13+PH_N_REQUEST]
    call process_exec_direct_cancel
.Lph_node_observe:
    mov rdi,[r13+PH_N_REQUEST]
    lea rsi,[r13+PH_N_RESULT]
    call process_exec_direct_result
    cmp rax,1
    je .Lph_node_pending
    test rax,rax
    js .Lph_node_quarantine
    # R_DONE also publishes quarantined waiters. Only original phase5 proves
    # original registry removal, guard release and child cleanup all completed.
    mov rbx,[r13+PH_N_REQUEST]
    cmp QWORD PTR [rbx+R_PHASE],5
    jne .Lph_node_quarantine
    cmp QWORD PTR [r13+PH_N_DROP],0
    jne .Lph_node_drop_complete
    cmp QWORD PTR [r13+PH_N_RESULT+16],0
    jne .Lph_node_capture_error
    cmp QWORD PTR [r13+PH_N_RESULT+40],0
    jne .Lph_node_protocol
    mov r15,[r13+PH_N_RESULT+48]
    mov rbx,[r13+PH_N_RESULT+56]
    cmp rbx,32
    jb .Lph_node_protocol
    test r15,r15
    jz .Lph_node_protocol
    mov rax,PH_BUSINESS_MAGIC
    cmp [r15],rax
    jne .Lph_node_protocol
    cmp QWORD PTR [r15+8],1
    jbe .Lph_node_record_kind_admitted
    cmp QWORD PTR [r15+8],2
    jne .Lph_node_protocol
    cmp QWORD PTR [r13+PH_N_LENGTH],80
    jb .Lph_node_protocol
    mov rax,[r13+PH_N_INPUT]
    test rax,rax
    jz .Lph_node_protocol
    mov rdx,0x3330305157525048 /* exact owned HPRWQ003 */
    cmp [rax],rdx
    jne .Lph_node_protocol
.Lph_node_record_kind_admitted:
    cmp QWORD PTR [r15+24],0
    jne .Lph_node_protocol
    mov rax,[r15+16]
    add rax,32
    jc .Lph_node_protocol
    cmp rax,rbx
    jne .Lph_node_protocol
    mov rdi,rbx
    call process_exec_alloc
    test rax,rax
    js .Lph_node_error
    mov [r14+PH_F_OUTPUT],rax
    mov [r14+PH_F_OUTPUT_CAP],rdx
    mov [r14+PH_F_EXTENT],rbx
    mov rdi,rax
    mov rsi,r15
    mov rdx,rbx
    call process_exec_copy
    mov QWORD PTR [r14+PH_F_RAW],32
    mov QWORD PTR [r14+PH_F_ERROR],0
    jmp .Lph_node_complete
.Lph_node_capture_error:
    mov rax,[r13+PH_N_RESULT+32]
    test rax,rax
    jnz .Lph_node_capture_errno
    mov eax,5
.Lph_node_capture_errno:
    neg rax
    jmp .Lph_node_error
.Lph_node_protocol:
    mov rax,-71
.Lph_node_error:
    neg rax
    mov [r14+PH_F_ERROR],rax
    mov eax,0xfffffffc
    mov [r14+PH_F_RAW],rax
    mov QWORD PTR [r14+PH_F_EXTENT],0
    jmp .Lph_node_complete
.Lph_node_drop_complete:
    mov eax,0xfffffff7
    mov [r14+PH_F_RAW],rax
    mov QWORD PTR [r14+PH_F_ERROR],0
    mov QWORD PTR [r14+PH_F_EXTENT],0
.Lph_node_complete:
    mov rdi,r13
    call process_hub_complete_node
    xor eax,eax
    jmp .Lph_node_done
.Lph_node_quarantine:
    # Settle the caller's error, retaining the exact node, FDs, original request
    # and hub registry row. No completed error is mistaken for child reaping.
    mov QWORD PTR [r14+PH_F_ERROR],71
    mov eax,0xfffffffc
    mov [r14+PH_F_RAW],rax
    mov QWORD PTR [r14+PH_F_EXTENT],0
    mov QWORD PTR [r14+PH_F_NODE],0
    mov QWORD PTR [r14+PH_F_STATE],2
    mov QWORD PTR [r13+PH_N_FUTURE],0
    mov QWORD PTR [r13+PH_N_PHASE],2
    xor eax,eax
    jmp .Lph_node_done
.Lph_node_pending:
    mov eax,1
.Lph_node_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Only a request with no child or the original completed phase5 reaches here.
process_hub_complete_node:
    push r12
    push r13
    push r14
    mov r13,rdi
    mov r12,[r13+PH_N_HUB]
    mov r14,[r13+PH_N_FUTURE]
    mov rdi,[r13+PH_N_REQUEST]
    test rdi,rdi
    jz .Lph_complete_unlink
    mov QWORD PTR [r13+PH_N_REQUEST],0
    call process_exec_direct_request_release
.Lph_complete_unlink:
    lea rdi,[r12+PH_H_HEAD]
.Lph_complete_find:
    mov rax,[rdi]
    cmp rax,r13
    je .Lph_complete_found
    test rax,rax
    jz .Lph_complete_invariant
    lea rdi,[rax+PH_N_NEXT]
    jmp .Lph_complete_find
.Lph_complete_found:
    mov rax,[r13+PH_N_NEXT]
    mov [rdi],rax
    dec QWORD PTR [r12+PH_H_ACTIVE]
    mov QWORD PTR [r14+PH_F_NODE],0
    mov QWORD PTR [r14+PH_F_STATE],2
    mov rdi,r13
    call process_hub_free_node
    jmp .Lph_complete_done
.Lph_complete_invariant:
    # Do not free an allocation whose original registry custody was lost.
    mov QWORD PTR [r12+PH_H_ERROR],71
.Lph_complete_done:
    pop r14
    pop r13
    pop r12
    ret

process_hub_future_identity:
    test rdi,rdi
    jz .Lph_future_invalid
    mov rax,PH_F_MAGIC
    cmp [rdi],rax
    jne .Lph_future_invalid
    mov eax,39
    syscall
    cmp rax,[rdi+PH_F_PID]
    jne .Lph_future_invalid
    cmp QWORD PTR [rdi+PH_F_STATE],1
    je .Lph_future_valid
    cmp QWORD PTR [rdi+PH_F_STATE],2
    jne .Lph_future_invalid
.Lph_future_valid:
    xor eax,eax
    ret
.Lph_future_invalid:
    mov rax,-22
    ret

.global runtime_process_request_poll
runtime_process_request_poll:
    xor esi,esi
    jmp process_hub_future_progress
.global runtime_process_request_drop
runtime_process_request_drop:
    mov esi,1
process_hub_future_progress:
    push r12
    push r13
    push r14
    mov r13,rdi
    mov r14,rsi
    call process_hub_future_identity
    test rax,rax
    js .Lph_future_done
    cmp QWORD PTR [r13+PH_F_STATE],2
    je .Lph_future_terminal
    mov r12,[r13+PH_F_HUB]
    mov rdi,r12
    call process_hub_identity
    test rax,rax
    js .Lph_future_done
    lea rdi,[r12+PH_H_LOCK]
    call process_exec_lock
    cmp QWORD PTR [r13+PH_F_STATE],2
    je .Lph_future_unlock_terminal
    mov rdi,[r13+PH_F_NODE]
    test rdi,rdi
    jz .Lph_future_bad_node
    cmp [rdi+PH_N_HUB],r12
    jne .Lph_future_bad_node
    cmp [rdi+PH_N_FUTURE],r13
    jne .Lph_future_bad_node
    test r14,r14
    jz .Lph_future_node_ready
    mov QWORD PTR [rdi+PH_N_DROP],1
.Lph_future_node_ready:
    call process_hub_node_progress
    jmp .Lph_future_unlock
.Lph_future_bad_node:
    mov rax,-71
    jmp .Lph_future_unlock
.Lph_future_unlock_terminal:
    xor eax,eax
.Lph_future_unlock:
    push rax
    lea rdi,[r12+PH_H_LOCK]
    call process_exec_unlock
    pop rax
    jmp .Lph_future_done
.Lph_future_terminal:
    xor eax,eax
.Lph_future_done:
    pop r14
    pop r13
    pop r12
    ret

.global runtime_process_request_reset
runtime_process_request_reset:
    push r12
    push r13
    mov r12,rdi
    test r12,r12
    jz .Lph_reset_invalid
    cmp QWORD PTR [r12],0
    je .Lph_reset_empty
    call process_hub_future_identity
    test rax,rax
    js .Lph_reset_done
    cmp QWORD PTR [r12+PH_F_STATE],2
    jne .Lph_reset_busy
    cmp QWORD PTR [r12+PH_F_NODE],0
    jne .Lph_reset_busy
    mov rdi,[r12+PH_F_OUTPUT]
    mov rsi,[r12+PH_F_OUTPUT_CAP]
    call process_exec_free
    mov r13,[r12+PH_F_ENGINE]
    mov rdi,r12
    mov esi,4096
    call process_exec_zero
    mov [r12+PH_F_ENGINE],r13
.Lph_reset_empty:
    xor eax,eax
    jmp .Lph_reset_done
.Lph_reset_busy:
    mov rax,-16
    jmp .Lph_reset_done
.Lph_reset_invalid:
    mov rax,-22
.Lph_reset_done:
    pop r13
    pop r12
    ret

.global runtime_process_hub_shutdown
runtime_process_hub_shutdown:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12,rdi
    call process_hub_identity
    test rax,rax
    js .Lph_shutdown_done
    lea rdi,[r12+PH_H_LOCK]
    call process_exec_lock
    mov QWORD PTR [r12+PH_H_CLOSING],1
    cmp QWORD PTR [r12+PH_H_FINISHED],1
    je .Lph_shutdown_complete
    cmp QWORD PTR [r12+PH_H_WAITED],1
    je .Lph_shutdown_bank_progress
    cmp QWORD PTR [r12+PH_H_KILLED],1
    je .Lph_shutdown_bank_progress
    mov rdi,[r12+PH_H_LOADER]
    mov esi,9
    mov eax,62
    syscall
    test rax,rax
    jns .Lph_shutdown_killed
    cmp rax,-3
    jne .Lph_shutdown_unlock
.Lph_shutdown_killed:
    mov QWORD PTR [r12+PH_H_KILLED],1
.Lph_shutdown_bank_progress:
    mov rdi,r12
    call process_hub_bank_poll
    mov r13,[r12+PH_H_HEAD]
.Lph_shutdown_nodes:
    test r13,r13
    jz .Lph_shutdown_executor
    mov r14,[r13+PH_N_NEXT]
    mov QWORD PTR [r13+PH_N_DROP],1
    mov rdi,r13
    call process_hub_node_progress
    mov r13,r14
    jmp .Lph_shutdown_nodes
.Lph_shutdown_executor:
    mov rdi,[r12+PH_H_EXEC]
    test rdi,rdi
    jz .Lph_shutdown_check
    call process_exec_direct_shutdown
    test rax,rax
    js .Lph_shutdown_unlock
    jnz .Lph_shutdown_pending
.Lph_shutdown_check:
    cmp QWORD PTR [r12+PH_H_WAITED],1
    jne .Lph_shutdown_pending
    cmp QWORD PTR [r12+PH_H_ACTIVE],0
    jne .Lph_shutdown_pending
    mov QWORD PTR [r12+PH_H_FINISHED],1
.Lph_shutdown_complete:
    xor eax,eax
    jmp .Lph_shutdown_unlock
.Lph_shutdown_pending:
    mov eax,1
.Lph_shutdown_unlock:
    push rax
    lea rdi,[r12+PH_H_LOCK]
    call process_exec_unlock
    pop rax
.Lph_shutdown_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.global runtime_process_hub_destroy
runtime_process_hub_destroy:
    push r12
    mov r12,rdi
    call process_hub_identity
    test rax,rax
    js .Lph_destroy_done
    cmp QWORD PTR [r12+PH_H_FINISHED],1
    jne .Lph_destroy_busy
    cmp QWORD PTR [r12+PH_H_ACTIVE],0
    jne .Lph_destroy_busy
    cmp QWORD PTR [r12+PH_H_WAITED],1
    jne .Lph_destroy_busy
    mov QWORD PTR [r12],0
    mov rdi,r12
    call process_hub_free_context
    xor eax,eax
    jmp .Lph_destroy_done
.Lph_destroy_busy:
    mov rax,-16
.Lph_destroy_done:
    pop r12
    ret

.section .rodata
process_hub_loader_name: .asciz "hia-process-role-bank"
process_hub_cache_name: .asciz "hia-process-replay-cache"
process_hub_empty: .byte 0
.section .note.GNU-stack,"",@progbits
