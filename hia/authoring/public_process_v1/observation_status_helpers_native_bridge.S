/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Mechanical Linux x86-64 installed status-helper carrier.
 * HIA owns role/version selection and all sticky success/failure decisions.
 * One process capability, four independent slots, no libc/TLS/writable global.
 */
.intel_syntax noprefix
.section .text

.global runtime_observation_status_helpers_new
.hidden runtime_observation_status_helpers_new
.type runtime_observation_status_helpers_new,@function
runtime_observation_status_helpers_new:
    push rbx
    push rbp
    mov rbx,rdi
    mov rbp,rsi
    test rbx,rbx
    jz .Lstatus_new_null
    test rbp,rbp
    jz .Lstatus_new_null
    xor edi,edi
    mov esi,4096
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lstatus_new_null
    mov [rax],rax
    mov rdx,0x3150414346534a50 /* PJSFCAP1 */
    mov [rax+8],rdx
    mov [rax+16],rbx
    mov [rax+24],rbp
    jmp .Lstatus_new_done
.Lstatus_new_null:
    xor eax,eax
.Lstatus_new_done:
    pop rbp
    pop rbx
    ret
.size runtime_observation_status_helpers_new,.-runtime_observation_status_helpers_new

.Lstatus_validate:
    test rdi,rdi
    jz .Lstatus_validate_bad
    cmp [rdi],rdi
    jne .Lstatus_validate_bad
    mov rax,0x3150414346534a50
    cmp [rdi+8],rax
    jne .Lstatus_validate_bad
    cmp qword ptr [rdi+16],0
    je .Lstatus_validate_bad
    cmp qword ptr [rdi+24],0
    je .Lstatus_validate_bad
    mov rax,[rdi+32]
    or rax,[rdi+40]
    or rax,[rdi+48]
    or rax,[rdi+56]
    jnz .Lstatus_validate_bad
    xor eax,eax
    ret
.Lstatus_validate_bad:
    mov eax,1
    ret

/* Nonrecursive per-role mutex; x86 locked operations provide acquire/release.
 * Retrying a futex wait is independent of the one-shot fcntl operation below.
 */
.Lstatus_lock:
    xor eax,eax
    mov edx,1
    lock cmpxchg dword ptr [rdi],edx
    je .Lstatus_lock_ok
.Lstatus_lock_wait:
    mov eax,2
    xchg dword ptr [rdi],eax
    test eax,eax
    jz .Lstatus_lock_ok
    mov esi,128
    mov edx,2
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
    mov eax,202
    syscall
    test rax,rax
    jz .Lstatus_lock_wait
    cmp rax,-4
    je .Lstatus_lock_wait
    cmp rax,-11
    je .Lstatus_lock_wait
    mov eax,1
    ret
.Lstatus_lock_ok:
    xor eax,eax
    ret
.Lstatus_unlock:
    xor eax,eax
    xchg dword ptr [rdi],eax
    cmp eax,2
    jne .Lstatus_unlock_done
    mov esi,129
    mov edx,1
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
    mov eax,202
    syscall
.Lstatus_unlock_done:
    ret

.global runtime_observation_status_helpers_selected
.hidden runtime_observation_status_helpers_selected
.type runtime_observation_status_helpers_selected,@function
runtime_observation_status_helpers_selected:
    mov r8,rcx
    mov rcx,rdx
    mov rdx,rsi
    mov esi,1
    jmp .Lstatus_invoke
.size runtime_observation_status_helpers_selected,.-runtime_observation_status_helpers_selected

.global runtime_observation_status_helpers_acquire
.hidden runtime_observation_status_helpers_acquire
.type runtime_observation_status_helpers_acquire,@function
runtime_observation_status_helpers_acquire:
    mov r8,rcx
    mov rcx,rdx
    mov rdx,rsi
    mov esi,2
    jmp .Lstatus_invoke
.size runtime_observation_status_helpers_acquire,.-runtime_observation_status_helpers_acquire

/* Private SysV(cap,action,role,out,capacity). Stack: request1760, reply112,
 * work8, pending-owned-fd8, locked8, status8, alignment8 = 1912 bytes.
 */
.Lstatus_invoke:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,1912
    mov rbp,rdi
    mov rbx,rsi
    mov r12,rdx
    mov r13,rcx
    mov r14,r8
    xor r15d,r15d
    mov qword ptr [rsp+1880],-1
    mov qword ptr [rsp+1888],0
    mov eax,0xffffffff
    mov [rsp+1896],rax
    call .Lstatus_validate
    test eax,eax
    jnz .Lstatus_return
    cmp r12,4
    ja .Lstatus_return
    test r13,r13
    jz .Lstatus_return
    cmp r14,112
    jb .Lstatus_short
    cmp rbx,2
    jne .Lstatus_make_query
    cmp r12,4
    je .Lstatus_make_query
    imul rax,r12,48
    lea r15,[rbp+rax+64]
    cmp dword ptr [r15+4],0
    jne .Lstatus_return
    cmp qword ptr [r15+40],0
    jne .Lstatus_return
    mov rdi,r15
    call .Lstatus_lock
    test eax,eax
    jnz .Lstatus_resource
    mov qword ptr [rsp+1888],1
.Lstatus_make_query:
    mov rdi,rsp
    xor eax,eax
    mov ecx,235
    cld
    rep stosq
    mov rax,0x3130305146534a50 /* PJSFQ001 */
    mov [rsp],rax
    mov [rsp+8],rbx
    mov [rsp+16],r12
    test r15,r15
    jz .Lstatus_snapshot
    mov rax,[r15+8]
    mov [rsp+40],rax
    mov rax,[r15+16]
    mov [rsp+48],rax
    mov rax,[r15+24]
    mov [rsp+56],rax
    mov rax,[r15+32]
    mov [rsp+64],rax
.Lstatus_snapshot:
    mov rax,[rbp+24]
    mov rsi,[rax]              /* one acquire load of actual startup cell */
    test rsi,rsi
    jz .Lstatus_policy
    mov [rsp+24],rsi
    mov qword ptr [rsp+32],1648
    lea rdi,[rsp+112]
    movsq
    add rsi,80                /* original startup work+88 */
    mov ecx,5
    rep movsq
    add rsi,384               /* original startup work+512 */
    mov ecx,200
    rep movsq
.Lstatus_policy:
    mov rdi,rsp
    mov esi,1760
    lea rdx,[rsp+1760]
    mov ecx,112
    lea r8,[rsp+1872]
    mov r9d,8
    call qword ptr [rbp+16]
    cmp rax,112
    jne .Lstatus_policy_error
    mov rax,0x3130305246534a50 /* PJSFR001 */
    cmp [rsp+1760],rax
    jne .Lstatus_return
    cmp qword ptr [rsp+1768],1
    ja .Lstatus_return
    cmp qword ptr [rsp+1776],1
    ja .Lstatus_return
    cmp qword ptr [rsp+1784],2
    ja .Lstatus_return
    cmp qword ptr [rsp+1800],2
    ja .Lstatus_return
    cmp qword ptr [rsp+1808],4095
    ja .Lstatus_return
    cmp qword ptr [rsp+1816],2
    ja .Lstatus_return
    cmp qword ptr [rsp+1824],3
    ja .Lstatus_return
    mov rax,[rsp+24]
    cmp [rsp+1840],rax
    jne .Lstatus_return
    cmp [rsp+1848],r12
    jne .Lstatus_return
    mov rax,[rsp+8]
    cmp [rsp+1856],rax
    jne .Lstatus_return
    cmp qword ptr [rsp+1864],0
    jne .Lstatus_return
    cmp qword ptr [rsp+1768],0
    je .Lstatus_deliver
    cmp rbx,2
    jne .Lstatus_return
    cmp qword ptr [rsp+8],2
    jne .Lstatus_return
    cmp qword ptr [rsp+40],0
    jne .Lstatus_return
    cmp qword ptr [rsp+1776],1
    jne .Lstatus_return
    cmp qword ptr [rsp+1784],0
    jne .Lstatus_return
    cmp qword ptr [rsp+1792],-1
    jne .Lstatus_return
    mov rax,[rsp+1800]
    or rax,[rsp+1808]
    or rax,[rsp+1816]
    or rax,[rsp+1824]
    jnz .Lstatus_return
    mov rdi,[rsp+1832]
    cmp rdi,0x7fffffff
    ja .Lstatus_return
    mov esi,1030              /* actual std F_DUPFD_CLOEXEC */
    mov edx,3                 /* actual std minimum descriptor */
    mov eax,72
    syscall                   /* exactly once; EINTR is an error, not a loop */
    mov [rsp+72],rax
    cmp rax,0x7fffffff
    ja .Lstatus_dup_recorded
    mov [rsp+1880],rax
.Lstatus_dup_recorded:
    mov qword ptr [rsp+8],3
    lea rdi,[rsp+1760]
    xor eax,eax
    mov ecx,14
    rep stosq
    jmp .Lstatus_policy
.Lstatus_deliver:
    cmp qword ptr [rsp+1832],-1
    jne .Lstatus_return
    cmp rbx,1
    jne .Lstatus_acquired_result
    cmp qword ptr [rsp+8],1
    jne .Lstatus_return
    cmp qword ptr [rsp+1792],-1
    jne .Lstatus_return
    mov rax,[rsp+1784]
    or rax,[rsp+1800]
    or rax,[rsp+1808]
    or rax,[rsp+1816]
    or rax,[rsp+1824]
    jnz .Lstatus_return
    jmp .Lstatus_copy
.Lstatus_acquired_result:
    cmp qword ptr [rsp+1784],0
    jne .Lstatus_error_result
    mov rax,[rsp+1792]
    cmp rax,3
    jb .Lstatus_return
    cmp rax,0x7fffffff
    ja .Lstatus_return
    cmp qword ptr [rsp+1808],0
    jne .Lstatus_return
    cmp qword ptr [rsp+1824],0
    jne .Lstatus_return
    cmp r12,4
    je .Lstatus_raw_success
    cmp qword ptr [rsp+1800],1
    jne .Lstatus_return
    cmp qword ptr [rsp+1816],1
    je .Lstatus_commit_success
    cmp qword ptr [rsp+1816],0
    jne .Lstatus_return
    cmp qword ptr [rsp+40],1
    jne .Lstatus_return
    cmp [rsp+48],rax
    jne .Lstatus_return
    cmp qword ptr [rsp+1880],-1
    jne .Lstatus_return
    jmp .Lstatus_copy
.Lstatus_commit_success:
    cmp qword ptr [rsp+40],0
    jne .Lstatus_return
    cmp [rsp+1880],rax
    jne .Lstatus_return
    test r15,r15
    jz .Lstatus_return
    mov [r15+16],rax
    mov qword ptr [r15+24],0
    mov qword ptr [r15+32],0
    mov qword ptr [r15+8],1
    mov qword ptr [rsp+1880],-1
    jmp .Lstatus_copy
.Lstatus_raw_success:
    cmp qword ptr [rsp+1800],2
    jne .Lstatus_return
    cmp qword ptr [rsp+1816],0
    jne .Lstatus_return
    cmp [rsp+1880],rax
    jne .Lstatus_return
    jmp .Lstatus_copy
.Lstatus_error_result:
    cmp qword ptr [rsp+1792],-1
    jne .Lstatus_return
    cmp qword ptr [rsp+1800],0
    jne .Lstatus_return
    cmp qword ptr [rsp+1824],0
    je .Lstatus_return
    cmp qword ptr [rsp+1880],-1
    jne .Lstatus_return
    cmp qword ptr [rsp+1784],1
    jne .Lstatus_errno_result
    cmp qword ptr [rsp+1808],0
    jne .Lstatus_return
    jmp .Lstatus_failure_commit
.Lstatus_errno_result:
    cmp qword ptr [rsp+1808],0
    je .Lstatus_return
.Lstatus_failure_commit:
    cmp qword ptr [rsp+1816],0
    je .Lstatus_copy
    cmp qword ptr [rsp+1816],2
    jne .Lstatus_return
    test r15,r15
    jz .Lstatus_return
    cmp qword ptr [rsp+40],0
    jne .Lstatus_return
    mov qword ptr [r15+16],0
    mov rax,[rsp+1808]
    mov [r15+24],rax
    mov rax,[rsp+1784]
    mov [r15+32],rax
    mov qword ptr [r15+8],2
.Lstatus_copy:
    mov rdi,r13
    lea rsi,[rsp+1760]
    mov ecx,14
    rep movsq
    mov qword ptr [rsp+1880],-1 /* cache or caller now owns a successful clone */
    mov qword ptr [rsp+1896],112
    jmp .Lstatus_return
.Lstatus_policy_error:
    mov edx,0xfffffffe
    cmp rax,rdx
    jne .Lstatus_return
.Lstatus_short:
    mov eax,0xfffffffe
    mov [rsp+1896],rax
    jmp .Lstatus_return
.Lstatus_resource:
    mov eax,0xfffffffc
    mov [rsp+1896],rax
.Lstatus_return:
    mov rdi,[rsp+1880]
    cmp rdi,-1
    je .Lstatus_unlock_return
    mov eax,3
    syscall                   /* File Drop never retries Linux close */
.Lstatus_unlock_return:
    cmp qword ptr [rsp+1888],0
    je .Lstatus_pop
    mov rdi,r15
    call .Lstatus_unlock
.Lstatus_pop:
    mov rax,[rsp+1896]
    add rsp,1912
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.global runtime_observation_status_helpers_free
.hidden runtime_observation_status_helpers_free
.type runtime_observation_status_helpers_free,@function
runtime_observation_status_helpers_free:
    test rdi,rdi
    jz .Lstatus_free_null
    push rbx
    push r12
    push r13
    mov rbx,rdi
    call .Lstatus_validate
    test eax,eax
    jnz .Lstatus_free_bad
    lea r12,[rbx+64]
    lea r13,[rbx+256]
.Lstatus_free_validate:
    cmp qword ptr [r12],0
    jne .Lstatus_free_bad
    cmp qword ptr [r12+8],2
    ja .Lstatus_free_bad
    cmp qword ptr [r12+40],0
    jne .Lstatus_free_bad
    cmp qword ptr [r12+8],1
    jne .Lstatus_free_validate_next
    cmp qword ptr [r12+16],3
    jb .Lstatus_free_bad
    cmp qword ptr [r12+16],0x7fffffff
    ja .Lstatus_free_bad
.Lstatus_free_validate_next:
    add r12,48
    cmp r12,r13
    jb .Lstatus_free_validate
    lea r12,[rbx+64]
.Lstatus_free_slot:
    cmp qword ptr [r12+8],1
    jne .Lstatus_free_next
    mov rdi,[r12+16]
    mov eax,3
    syscall
.Lstatus_free_next:
    add r12,48
    cmp r12,r13
    jb .Lstatus_free_slot
    mov qword ptr [rbx+8],0
    mov rdi,rbx
    mov esi,4096
    mov eax,11
    syscall
    xor eax,eax
    jmp .Lstatus_free_done
.Lstatus_free_bad:
    mov eax,0xffffffff
.Lstatus_free_done:
    pop r13
    pop r12
    pop rbx
    ret
.Lstatus_free_null:
    xor eax,eax
    ret
.size runtime_observation_status_helpers_free,.-runtime_observation_status_helpers_free
.section .note.GNU-stack,"",@progbits
