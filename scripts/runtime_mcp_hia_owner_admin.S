/* Bounded capture of seven actual argv strings. The HIA leaf alone validates
 * option spelling, controller-path form and digest syntax. Old argc1/3 flow
 * remains in the exact predecessor configuration boundary. */
.intel_syntax noprefix
.section .text
.equ CG_HIA_ADMIN,1160
.equ CG_HIA_ADMIN_CAP,1168
.global runtime_hia_admin_capture
runtime_hia_admin_capture:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    sub rsp,16
    mov rbp,rbx
    cmp qword ptr [r15+CG_HIA_ADMIN],0
    jne hia_admin_capture_invalid
    mov edi,65536
    call view_allocate
    cmp rax,-4095
    jae hia_admin_capture_invalid
    mov r12,rax
    mov rax,0x31304d4441415248 /* HRAADM01 */
    mov [r12],rax
    mov qword ptr [r12+8],7
    mov qword ptr [r12+16],0
    xor r13d,r13d
    mov r14d,80
hia_admin_capture_argument:
    mov rsi,[rbp+r13*8+8]
    test rsi,rsi
    jz hia_admin_capture_release_invalid
    xor ecx,ecx
hia_admin_capture_length:
    cmp rcx,4096
    jae hia_admin_capture_release_invalid
    cmp byte ptr [rsi+rcx],0
    je hia_admin_capture_copy
    inc rcx
    jmp hia_admin_capture_length
hia_admin_capture_copy:
    mov [r12+r13*8+24],rcx
    lea rdi,[r12+r14]
    add r14,rcx
    rep movsb
    inc r13d
    cmp r13d,7
    jb hia_admin_capture_argument
    mov rdi,r12
    mov rsi,r14
    lea rdx,[r12+32768]
    mov ecx,64
    lea r8,[r12+36864]
    mov r9d,4096
    call runtime_hia_admin_call
    cmp rax,64
    jne hia_admin_capture_release_invalid
    lea rbx,[r12+32768]
    mov rax,0x3130524d44415248 /* HRADMR01 */
    cmp [rbx],rax
    jne hia_admin_capture_release_invalid
    cmp qword ptr [rbx+48],64
    jne hia_admin_capture_release_invalid
    cmp qword ptr [rbx+56],0
    jne hia_admin_capture_release_invalid
    xor r13d,r13d
hia_admin_capture_result_span:
    mov rax,[rbx+r13*8+8]
    cmp rax,80
    jb hia_admin_capture_release_invalid
    add rax,[rbx+r13*8+16]
    jc hia_admin_capture_release_invalid
    cmp rax,r14
    ja hia_admin_capture_release_invalid
    add r13d,2
    cmp r13d,6
    jb hia_admin_capture_result_span
    mov [r15+CG_HIA_ADMIN],r12
    mov qword ptr [r15+CG_HIA_ADMIN_CAP],65536
    xor eax,eax
    jmp hia_admin_capture_done
hia_admin_capture_release_invalid:
    mov rdi,r12
    mov esi,69632
    mov eax,11
    syscall
hia_admin_capture_invalid:
    mov eax,1
hia_admin_capture_done:
    add rsp,16
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.global runtime_hia_admin_release
runtime_hia_admin_release:
    mov rdi,[r15+CG_HIA_ADMIN]
    test rdi,rdi
    jz hia_admin_released
    cmp qword ptr [r15+CG_HIA_ADMIN_CAP],65536
    jne hia_admin_release_invalid
    mov esi,69632
    mov eax,11
    syscall
    test rax,rax
    jnz hia_admin_release_return
    mov qword ptr [r15+CG_HIA_ADMIN],0
    mov qword ptr [r15+CG_HIA_ADMIN_CAP],0
hia_admin_released:
    xor eax,eax
hia_admin_release_return:
    ret
hia_admin_release_invalid:
    mov rax,-22
    ret
runtime_hia_admin_call:
    .byte 0xe8
hia_admin_call_displacement:
    .long 0
    ret
