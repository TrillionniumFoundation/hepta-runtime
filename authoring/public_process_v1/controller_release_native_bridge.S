/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Mechanical Linux x86-64 carrier for the unchanged release/capture HIA.
 * New private *_text ABI. No libc, TLS, static writable data or new policy.
 * Cache: cell0, metadata8, shared-anchor16, reserved24; eight slots at32,
 * each {u32 mutex,u32 padding,map{start,mapped,bytes,capacity}} (40 bytes).
 * A cache and every immutable role loan retire only after all borrowers.
 */
.intel_syntax noprefix
.section .text

.global runtime_controller_release_cache_new_text
.hidden runtime_controller_release_cache_new_text
.type runtime_controller_release_cache_new_text,@function
runtime_controller_release_cache_new_text:
    push rbx
    push rbp
    push r12
    mov rbx,rdi
    mov rbp,rsi
    mov r12,rdx
    test rbx,rbx
    jz .Lrelease_text_new_null
    test rbp,rbp
    jz .Lrelease_text_new_null
    mov rdi,r12
    call hia_runtime_statx_native_validate
    test eax,eax
    jnz .Lrelease_text_new_null
    xor edi,edi
    mov esi,4096
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lrelease_text_new_null
    mov [rax],rbx
    mov [rax+8],rbp
    mov [rax+16],r12
    jmp .Lrelease_text_new_done
.Lrelease_text_new_null:
    xor eax,eax
.Lrelease_text_new_done:
    pop r12
    pop rbp
    pop rbx
    ret
.size runtime_controller_release_cache_new_text,.-runtime_controller_release_cache_new_text

.global runtime_controller_release_cache_free_text
.hidden runtime_controller_release_cache_free_text
.type runtime_controller_release_cache_free_text,@function
runtime_controller_release_cache_free_text:
    test rdi,rdi
    jz .Lrelease_text_free_return
    push rbx
    push r12
    push r13
    mov rbx,rdi
    lea r12,[rbx+32]
    lea r13,[rbx+352]
.Lrelease_text_free_slot:
    mov rdi,[r12+8]
    test rdi,rdi
    jz .Lrelease_text_free_next
    mov rsi,[r12+16]
    mov eax,11
    syscall
.Lrelease_text_free_next:
    add r12,40
    cmp r12,r13
    jb .Lrelease_text_free_slot
    mov rdi,rbx
    mov esi,4096
    mov eax,11
    syscall
    pop r13
    pop r12
    pop rbx
.Lrelease_text_free_return:
    ret
.size runtime_controller_release_cache_free_text,.-runtime_controller_release_cache_free_text

/* Shared mechanical equivalent of both original map_work/allocate helpers.
 * SysV(requested, map32) -> 0/-1. Linux domain has 4096-byte pages.
 * The logical capacity stays exact; both rounded-map ends remain PROT_NONE.
 */
.global runtime_controller_release_map_text
.hidden runtime_controller_release_map_text
.type runtime_controller_release_map_text,@function
runtime_controller_release_map_text:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov r12,rdi
    mov r13,rsi
    test r12,r12
    jz .Lrelease_text_map_fail
    cmp r12,-12289             /* SIZE_MAX - 3*4096 */
    ja .Lrelease_text_map_fail
    lea rbx,[r12+4095]
    and rbx,-4096
    lea rbp,[rbx+8192]
    xor edi,edi
    mov rsi,rbp
    xor edx,edx
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lrelease_text_map_fail
    mov r14,rax
    lea rdi,[r14+4096]
    mov rsi,rbx
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz .Lrelease_text_map_unmap
    mov [r13],r14
    mov [r13+8],rbp
    lea rax,[r14+4096]
    mov [r13+16],rax
    mov [r13+24],r12
    xor eax,eax
    jmp .Lrelease_text_map_done
.Lrelease_text_map_unmap:
    mov rdi,r14
    mov rsi,rbp
    mov eax,11
    syscall
.Lrelease_text_map_fail:
    mov eax,-1
.Lrelease_text_map_done:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.size runtime_controller_release_map_text,.-runtime_controller_release_map_text

/* Private non-recursive per-role mutex. 0=free,1=held,2=held/contended.
 * Acquire/release ordering is supplied by locked xchg/cmpxchg on x86-64.
 * A waiter publishes state2 before sleeping and always checks it again.
 */
.Lrelease_text_lock:
    xor eax,eax
    mov edx,1
    lock cmpxchg dword ptr [rdi],edx
    je .Lrelease_text_lock_acquired
.Lrelease_text_lock_contended:
    mov eax,2
    xchg dword ptr [rdi],eax
    test eax,eax
    jz .Lrelease_text_lock_acquired
    mov esi,128                /* FUTEX_WAIT_PRIVATE */
    mov edx,2
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
    mov eax,202
    syscall
    test rax,rax
    jz .Lrelease_text_lock_contended
    cmp rax,-4
    je .Lrelease_text_lock_contended
    cmp rax,-11
    je .Lrelease_text_lock_contended
    mov eax,1
    ret
.Lrelease_text_lock_acquired:
    xor eax,eax
    ret
.Lrelease_text_unlock:
    xor eax,eax
    xchg dword ptr [rdi],eax
    cmp eax,2
    jne .Lrelease_text_unlock_done
    mov esi,129                /* FUTEX_WAKE_PRIVATE */
    mov edx,1
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
    mov eax,202
    syscall
.Lrelease_text_unlock_done:
    ret

/* 11-argument SysV ABI; original image4/view32/trace32 layouts retained.
 * Frame: immutable args0..80,code88,steps96,small104,local-cap112,
 * slot120,work128,sequence136,effect144,query160..1919,
 * projected1920..2111,reply2112..6335,padding6336..6343.
 */
.global runtime_controller_release_text
.hidden runtime_controller_release_text
.type runtime_controller_release_text,@function
runtime_controller_release_text:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,6344
    mov [rsp],rdi
    mov [rsp+8],rsi
    mov [rsp+16],rdx
    mov [rsp+24],rcx
    mov [rsp+32],r8
    mov [rsp+40],r9
    mov rax,[rsp+6400]
    mov [rsp+48],rax
    mov rax,[rsp+6408]
    mov [rsp+56],rax
    mov rax,[rsp+6416]
    mov [rsp+64],rax
    mov rax,[rsp+6424]
    mov [rsp+72],rax
    mov rax,[rsp+6432]
    mov [rsp+80],rax
    mov qword ptr [rsp+96],0
    mov qword ptr [rsp+104],0
    mov eax,0xffffffff
    mov [rsp+88],rax
    test rdi,rdi
    jz .Lrelease_text_return
    cmp qword ptr [rdi],0
    je .Lrelease_text_return
    cmp qword ptr [rdi+8],0
    je .Lrelease_text_return
    cmp qword ptr [rdi+16],0
    je .Lrelease_text_return
    cmp qword ptr [rdi+24],0
    je .Lrelease_text_return
    test rsi,rsi
    jz .Lrelease_text_return
    cmp qword ptr [rsi],0
    je .Lrelease_text_return
    test r9,r9
    jz .Lrelease_text_return
    cmp qword ptr [rsp+56],0
    je .Lrelease_text_return
    cmp qword ptr [rsp+80],0
    je .Lrelease_text_return
    mov rdi,[rsp+56]
    xor eax,eax
    mov ecx,4
    cld
    rep stosq
    mov rax,[rsp+80]
    mov qword ptr [rax],0
    lea rdi,[rsp+160]
    xor eax,eax
    mov ecx,244                /* complete query and projected output */
    rep stosq
    mov rax,[rsp+8]
    mov rax,[rax]
    mov rbx,[rax]              /* original one acquire load of startup cell */
    test rbx,rbx
    jz .Lrelease_text_query_header
    mov [rsp+184],rbx
    mov qword ptr [rsp+192],1648
    lea rdi,[rsp+272]
    mov rsi,rbx
    mov ecx,1
    rep movsq
    lea rdi,[rsp+280]
    lea rsi,[rbx+88]
    mov ecx,5
    rep movsq
    lea rdi,[rsp+320]
    lea rsi,[rbx+512]
    mov ecx,200
    rep movsq
.Lrelease_text_query_header:
    mov rax,0x313030514c524348 /* HCRLQ001 */
    mov [rsp+160],rax
    mov rax,[rsp+16]
    mov [rsp+168],rax
    mov rax,[rsp+24]
    mov [rsp+176],rax
    mov rsi,[rsp+32]
    test rsi,rsi
    jz .Lrelease_text_project
    lea rdi,[rsp+208]
    mov ecx,8
    rep movsq
.Lrelease_text_project:
    lea rdi,[rsp+160]
    mov esi,1760
    lea rdx,[rsp+1920]
    mov ecx,192
    lea r8,[rsp+104]
    mov r9d,8
    mov rax,[rsp]
    call qword ptr [rax]
    cmp rax,192
    je .Lrelease_text_projected
    mov edx,0xfffffffe
    cmp rax,rdx
    jne .Lrelease_text_invalid
    mov [rsp+88],rax
    jmp .Lrelease_text_return
.Lrelease_text_projected:
    mov rax,0x313030524c524348 /* HCRLR001 */
    cmp [rsp+1920],rax
    jne .Lrelease_text_invalid
    mov rax,0x3130305143534a50 /* PJSCQ001 */
    cmp [rsp+1936],rax
    jne .Lrelease_text_invalid
    cmp qword ptr [rsp+1952],8
    jae .Lrelease_text_invalid
    mov rax,[rsp+1928]
    cmp rax,-1
    je .Lrelease_text_slot
    cmp rax,0x7fffffff
    ja .Lrelease_text_invalid
.Lrelease_text_slot:
    mov rax,[rsp+1952]
    lea rax,[rax+rax*4]
    mov rdi,[rsp+8]
    lea rdi,[rdi+rax*8+32]
    mov [rsp+120],rdi
    call .Lrelease_text_lock
    test eax,eax
    jnz .Lrelease_text_invalid
    mov rax,[rsp+48]
    mov edx,4224
    cmp rax,rdx
    cmova rax,rdx
    mov [rsp+112],rax
.Lrelease_text_capture:
    mov r14,[rsp+120]
    add r14,8
    mov [rsp+128],r14
    mov r8,[r14+16]
    mov r9,[r14+24]
    test r8,r8
    jnz .Lrelease_text_capture_call
    lea r8,[rsp+104]
    mov r9d,8
.Lrelease_text_capture_call:
    lea rdi,[rsp+1936]
    mov esi,176
    lea rdx,[rsp+2112]
    mov rcx,[rsp+112]
    mov rax,[rsp]
    call qword ptr [rax+8]
    mov [rsp+88],rax
    mov edx,0xffffffd0
    cmp rax,rdx
    je .Lrelease_text_grow
    mov edx,0xfffffff0
    cmp rax,rdx
    jne .Lrelease_text_capture_done
    mov r14,[rsp+128]
    mov r12,[r14+16]
    test r12,r12
    jz .Lrelease_text_capture_invalid
    cmp qword ptr [r14+24],344
    jb .Lrelease_text_capture_invalid
    mov rax,0x3130305843534a50 /* PJSCX001 */
    cmp [r12+256],rax
    jne .Lrelease_text_capture_invalid
    cmp qword ptr [rsp+96],-1
    je .Lrelease_text_capture_invalid
    mov rax,[r12+264]
    mov [rsp+136],rax
    mov rax,[r12+272]
    mov [rsp+144],rax
    mov rdi,r12
    mov rsi,[r14+24]
    mov rdx,[rsp+1928]
    mov rax,[rsp]
    mov rcx,[rax+16]
    mov r8,[rax+24]
    mov rax,[rsp+8]
    mov r9,[rax+8]
    mov rax,[rax+16]
    sub rsp,16
    mov [rsp],rax
    call runtime_observation_capture_effect_text
    add rsp,16
    test eax,eax
    jnz .Lrelease_text_capture_invalid
    mov rdi,[rsp+64]
    test rdi,rdi
    jz .Lrelease_text_step
    mov rcx,[rsp+96]
    cmp rcx,[rsp+72]
    jae .Lrelease_text_step
    shl rcx,5
    add rdi,rcx
    mov rax,[rsp+136]
    mov [rdi],rax
    mov rax,[rsp+144]
    mov [rdi+8],rax
    mov rax,[r12+320]
    mov [rdi+16],rax
    mov rax,[r12+328]
    mov [rdi+24],rax
.Lrelease_text_step:
    inc qword ptr [rsp+96]
    jmp .Lrelease_text_capture
.Lrelease_text_grow:
    mov r14,[rsp+128]
    cmp qword ptr [r14+16],0
    jne .Lrelease_text_capture_invalid
    cmp qword ptr [rsp+112],32
    jb .Lrelease_text_capture_invalid
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rsp+2112],rax
    jne .Lrelease_text_capture_invalid
    cmp qword ptr [rsp+2120],1
    jne .Lrelease_text_capture_invalid
    cmp qword ptr [rsp+2136],0
    jne .Lrelease_text_capture_invalid
    mov rdi,[rsp+2128]
    cmp rdi,8
    jbe .Lrelease_text_capture_invalid
    mov rsi,r14
    call runtime_controller_release_map_text
    test eax,eax
    jnz .Lrelease_text_capture_invalid
    jmp .Lrelease_text_capture
.Lrelease_text_capture_invalid:
    mov eax,0xffffffff
    mov [rsp+88],rax
.Lrelease_text_capture_done:
    mov rdi,[rsp+80]
    mov rax,[rsp+96]
    mov [rdi],rax
    mov rax,[rsp+88]
    cmp rax,[rsp+112]
    ja .Lrelease_text_finish_unlock
    cmp rax,40
    jb .Lrelease_text_result_invalid
    mov rdx,0x31303052524e4a50 /* PJNRR001 */
    cmp [rsp+2112],rdx
    jne .Lrelease_text_result_invalid
    sub rax,40
    cmp [rsp+2144],rax
    jne .Lrelease_text_result_invalid
    mov rax,[rsp+16]
    cmp [rsp+2128],rax
    jne .Lrelease_text_result_invalid
    mov rax,[rsp+24]
    cmp [rsp+2136],rax
    jne .Lrelease_text_result_invalid
    cmp qword ptr [rsp+2120],1
    ja .Lrelease_text_result_invalid
    jne .Lrelease_text_result_success
    jmp .Lrelease_text_result_copy
.Lrelease_text_result_success:
    cmp qword ptr [rsp+16],3
    jne .Lrelease_text_result_copy
    mov r14,[rsp+128]
    mov r12,[r14+16]
    test r12,r12
    jz .Lrelease_text_result_invalid
    cmp qword ptr [r14+24],8192
    jb .Lrelease_text_result_invalid
    cmp qword ptr [r12+24],7
    jne .Lrelease_text_result_invalid
    mov rax,[r12+32]
    test rax,rax
    jz .Lrelease_text_result_invalid
    mov rdx,[r14+24]
    sub rdx,8192
    cmp rax,rdx
    ja .Lrelease_text_result_invalid
    mov rdi,[rsp+56]
    lea rdx,[r12+8192]
    mov [rdi],rdx
    mov [rdi+8],rax
    mov rax,[rsp+1968]
    mov [rdi+16],rax
    mov rax,[rsp+1952]
    mov [rdi+24],rax
.Lrelease_text_result_copy:
    mov rdi,[rsp+40]
    lea rsi,[rsp+2112]
    mov rcx,[rsp+88]
    cld
    rep movsb
    jmp .Lrelease_text_finish_unlock
.Lrelease_text_result_invalid:
    mov eax,0xffffffff
    mov [rsp+88],rax
.Lrelease_text_finish_unlock:
    mov rdi,[rsp+120]
    call .Lrelease_text_unlock
    jmp .Lrelease_text_return
.Lrelease_text_invalid:
    mov eax,0xffffffff
    mov [rsp+88],rax
.Lrelease_text_return:
    mov eax,dword ptr [rsp+88]
    add rsp,6344
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.size runtime_controller_release_text,.-runtime_controller_release_text
.section .note.GNU-stack,"",@progbits
