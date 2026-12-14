/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Private SSH-shaped process fixture. Fixed argv validation and kernel effects
 * only; normal mode executes the real generated native entry command. */
.intel_syntax noprefix
.section .text
.global _start
_start:
    mov rbx,rsp
    cmp QWORD PTR [rbx],12
    jne bad
    xor r12d,r12d
arg_loop:
    mov rdi,[rbx+8+r12*8]
    lea rax,[rip+arguments]
    mov rsi,[rax+r12*8]
    call equal
    test eax,eax
    jz bad
    inc r12
    cmp r12,11
    jne arg_loop
    lea r14,[rbx+112]
    mov r15,r14
    xor r13d,r13d
env_loop:
    mov rdi,[r15]
    test rdi,rdi
    jz environment_done
    lea rsi,[rip+mode_exit]
    call equal
    test eax,eax
    jz env_invalid
    mov r13d,1
env_invalid:
    mov rdi,[r15]
    lea rsi,[rip+mode_invalid]
    call equal
    test eax,eax
    jz env_sleep
    mov r13d,2
env_sleep:
    mov rdi,[r15]
    lea rsi,[rip+mode_sleep]
    call equal
    test eax,eax
    jz env_marker
    mov r13d,3
env_marker:
    mov rdi,[r15]
    lea rsi,[rip+marker_prefix]
    xor ecx,ecx
marker_compare:
    cmp byte ptr [rsi+rcx],0
    je marker_found
    mov al,[rdi+rcx]
    cmp al,[rsi+rcx]
    jne env_next
    inc rcx
    jmp marker_compare
marker_found:
    lea rsi,[rdi+rcx]
    mov rdi,-100
    mov edx,1089
    mov r10d,384
    mov eax,257
    syscall
    test rax,rax
    js bad
    mov ebp,eax
    mov rdi,rax
    lea rsi,[rip+mark]
    mov edx,1
    mov eax,1
    syscall
    cmp rax,1
    jne bad
    mov edi,ebp
    mov eax,3
    syscall
env_next:
    add r15,8
    jmp env_loop
environment_done:
    cmp r13,1
    je exiting
    cmp r13,2
    je invalid_json
    cmp r13,3
    jne execute_native
    lea rdi,[rip+delay]
    xor esi,esi
    mov eax,35
    syscall
execute_native:
    sub rsp,32
    lea rax,[rip+shell_name]
    mov [rsp],rax
    lea rax,[rip+shell_option]
    mov [rsp+8],rax
    mov rax,[rbx+96]
    mov [rsp+16],rax
    mov qword ptr [rsp+24],0
    lea rdi,[rip+shell_path]
    mov rsi,rsp
    mov rdx,r14
    mov eax,59
    syscall
    jmp bad
exiting:
    mov edi,1
    lea rsi,[rip+out_error]
    mov edx,out_error_end-out_error
    mov eax,1
    syscall
    mov edi,2
    lea rsi,[rip+err_error]
    mov edx,err_error_end-err_error
    mov eax,1
    syscall
    mov edi,7
    jmp exit
invalid_json:
    mov edi,1
    lea rsi,[rip+json_error]
    mov edx,json_error_end-json_error
    mov eax,1
    syscall
    xor edi,edi
    jmp exit
bad:
    mov edi,99
exit:
    mov eax,60
    syscall
equal:
    xor ecx,ecx
equal_loop:
    mov al,[rdi+rcx]
    cmp al,[rsi+rcx]
    jne different
    test al,al
    jz same
    inc rcx
    jmp equal_loop
same:
    mov eax,1
    ret
different:
    xor eax,eax
    ret
.section .rodata
arguments:
    .quad arg0,arg1,arg2,arg3,arg2,arg5,arg2,arg7,arg2,arg9,arg10
arg0:.asciz "ssh"
arg1:.asciz "-T"
arg2:.asciz "-o"
arg3:.asciz "BatchMode=yes"
arg5:.asciz "ConnectTimeout=8"
arg7:.asciz "StrictHostKeyChecking=yes"
arg9:.asciz "ForwardAgent=no"
arg10:.asciz "native-loopback"
mode_exit:.asciz "HIA_TEST_MODE=exit"
mode_invalid:.asciz "HIA_TEST_MODE=invalid"
mode_sleep:.asciz "HIA_TEST_MODE=sleep"
marker_prefix:.asciz "HIA_TEST_MARKER="
mark:.byte 88
delay:.quad 20,0
shell_name:.asciz "sh"
shell_option:.asciz "-c"
shell_path:.asciz "/bin/sh"
out_error:.ascii " \t failed output \n"
out_error_end:
err_error:.ascii "\n failed stderr \t"
err_error_end:
json_error:.byte 123,34,120,34,58,255
json_error_end:
.section .note.GNU-stack,"",@progbits
