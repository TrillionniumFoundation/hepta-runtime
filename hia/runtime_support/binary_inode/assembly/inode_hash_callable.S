/* Fixed inode-hash syscall transport. Business decisions and SHA are HIA.
 * The immutable graph provides three admitted HIA entry addresses. The target
 * descriptor is borrowed: this file contains no open, dup, close or seek.
 * An optional trusted observer can record byte spans, never substitute effects.
 */
.intel_syntax noprefix
.section .text
.macro I_ENTER
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
.endm
.macro I_LEAVE
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.endm
.equ I_MAGIC, 0x31305854434e4948 /* HINCTX01 */
.equ I_REQUEST, 0x31303051484e4948 /* HINHQ001 */
.equ I_RESPONSE, 0x31303052484e4948 /* HINHR001 */
.equ I_INVALID, 0xffffffff
.equ I_BUSY, 0xfffffffd
.equ I_RESOURCE, 0xfffffffc
.equ I_FAULT, 0xfffffffb
.equ I_MAX_INPUT, 50331648
.equ I_MAX_OUTPUT, 33554432
.equ I_MAX_WORK, 134217728

/* Context: magic0, creator8, owner16, SHA24, overlay32, borrowed fd40,
 * lock48:u32, state52:u32 (0 idle, 2 leased, 3 fault), sequence56, mode64,
 * leased length72; input80/cap88/length96; output104/cap112;
 * workspace120/cap128; child output136/cap144; child work152/cap160;
 * observer168/opaque176; in-progress allocation184/cap192.
 * Every arena has a trailing inaccessible page. A failed growth retains both
 * old and new mappings in distinct ownership slots for exact destroy retry.
 */

/* r12=context, edi=pointer/capacity slot offset, rsi=needed, rdx=maximum. */
.Li_grow:
    I_ENTER
    mov qword ptr [r12+200], 0
    lea r13, [r12+rdi]
    test rsi, rsi
    jz .Li_grow_invalid
    cmp rsi, rdx
    ja .Li_grow_invalid
    add rsi, 4095
    jc .Li_grow_invalid
    and rsi, -4096
    mov r14, rsi
    cmp r14, [r13+8]
    jbe .Li_grow_ok
    cmp qword ptr [r12+184], 0
    jne .Li_grow_invalid
    xor edi, edi
    lea rsi, [r14+4096]
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .Li_grow_resource
    mov r15, rax
    mov [r12+184], rax
    mov [r12+192], r14
    lea rdi, [rax+r14]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    jnz .Li_grow_resource
    mov rbx, [r13]
    mov rbp, [r13+8]
    test rbp, rbp
    jz .Li_grow_install
    test rbx, rbx
    jz .Li_grow_invalid
    mov rdi, r15
    mov rsi, rbx
    mov rcx, rbp
    rep movsb
    mov rdi, rbx
    lea rsi, [rbp+4096]
    mov eax, 11
    syscall
    test rax, rax
    jnz .Li_grow_resource
.Li_grow_install:
    mov [r13], r15
    mov [r13+8], r14
    mov qword ptr [r12+184], 0
    mov qword ptr [r12+192], 0
.Li_grow_ok:
    xor eax, eax
    I_LEAVE
.Li_grow_invalid:
    mov eax, I_INVALID
    I_LEAVE
.Li_grow_resource:
    mov [r12+200], rax
    mov eax, I_RESOURCE
    I_LEAVE

/* Validates creator PID before acquiring the non-reentrant private lock. */
.Li_lock:
    test r12, r12
    jz .Li_lock_invalid
    test r12, 4095
    jnz .Li_lock_invalid
    movabs rax, I_MAGIC
    cmp [r12], rax
    jne .Li_lock_invalid
    mov eax, 39
    syscall
    cmp [r12+8], rax
    jne .Li_lock_invalid
    xor eax, eax
    mov edx, 1
    lock cmpxchg dword ptr [r12+48], edx
    jnz .Li_lock_busy
    xor eax, eax
    ret
.Li_lock_invalid:
    mov eax, I_INVALID
    ret
.Li_lock_busy:
    mov eax, I_BUSY
    ret

/* callback(opaque,event,span,length,aux1,aux2); nonzero aborts the invocation. */
.Li_observe:
    mov rax, [r12+168]
    test rax, rax
    jz .Li_observe_none
    mov rdi, [r12+176]
    sub rsp, 8
    call rax
    add rsp, 8
    ret
.Li_observe_none:
    xor eax, eax
    ret

/* create(owner, SHA, overlay, borrowed fd, observer-or-zero, opaque) -> context.
 * Entries and observer are trusted graph bindings, never request packet fields.
 */
.global inode_hash_create
.type inode_hash_create,@function
inode_hash_create:
    I_ENTER
    mov r13, rdi
    mov r14, rsi
    mov r15, rdx
    mov rbx, rcx
    mov rbp, r8
    mov [rsp], r9
    test r13, r13
    jz .Li_create_bad
    test r14, r14
    jz .Li_create_bad
    test r15, r15
    jz .Li_create_bad
    cmp rbx, 2147483647
    ja .Li_create_bad
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .Li_create_bad
    mov r12, rax
    movabs rax, I_MAGIC
    mov [r12], rax
    mov [r12+16], r13
    mov [r12+24], r14
    mov [r12+32], r15
    mov [r12+40], rbx
    mov [r12+168], rbp
    mov rax, [rsp]
    mov [r12+176], rax
    mov eax, 39
    syscall
    mov [r12+8], rax
    mov rax, r12
    I_LEAVE
.Li_create_bad:
    xor eax, eax
    I_LEAVE
.size inode_hash_create,.-inode_hash_create

/* invoke(context, immutable external command1 with fd word zero, length). */
.global inode_hash_invoke
.type inode_hash_invoke,@function
inode_hash_invoke:
    I_ENTER
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    call .Li_lock
    test eax, eax
    jnz .Li_invoke_return
    cmp dword ptr [r12+52], 2
    je .Li_invoke_busy
    cmp dword ptr [r12+52], 0
    jne .Li_invoke_fault
    test r13, r13
    jz .Li_invoke_invalid
    cmp r14, 96
    jb .Li_invoke_invalid
    cmp r14, I_MAX_INPUT
    ja .Li_invoke_invalid
    mov r15, r13
    add r15, r14
    jc .Li_invoke_invalid
    lea rax, [r12+4096]
    cmp r13, rax
    jae .Li_check_arena_alias
    cmp r15, r12
    ja .Li_invoke_invalid
.Li_check_arena_alias:
    mov ebx, 80
.Li_check_alias_next:
    mov rax, [r12+rbx]
    test rax, rax
    jz .Li_check_alias_advance
    mov rdx, [r12+rbx+8]
    lea rdx, [rax+rdx+4096]
    cmp r13, rdx
    jae .Li_check_alias_advance
    cmp r15, rax
    ja .Li_invoke_invalid
.Li_check_alias_advance:
    cmp ebx, 80
    jne .Li_check_alias_regular
    mov ebx, 104
    jmp .Li_check_alias_next
.Li_check_alias_regular:
    cmp ebx, 152
    je .Li_check_packet
    add ebx, 16
    jmp .Li_check_alias_next
.Li_check_packet:
    movabs rax, I_REQUEST
    cmp [r13], rax
    jne .Li_invoke_invalid
    cmp qword ptr [r13+8], 1
    jne .Li_invoke_invalid
    cmp qword ptr [r13+16], 0
    jne .Li_invoke_invalid
    cmp qword ptr [r13+32], 0
    jne .Li_invoke_invalid
    mov qword ptr [r12+56], 0
    mov qword ptr [r12+72], 0
    mov rax, [r13+24]
    mov [r12+64], rax
    mov edi, 80
    mov rsi, r14
    mov edx, I_MAX_INPUT
    call .Li_grow
    test eax, eax
    jnz .Li_invoke_fail_code
    mov rdi, [r12+80]
    mov rsi, r13
    mov rcx, r14
    rep movsb
    mov rax, [r12+80]
    mov rdx, [r12+40]
    mov [rax+32], rdx
    mov [r12+96], r14
    mov edi, 104
    mov esi, 4096
    mov edx, I_MAX_OUTPUT
    call .Li_grow
    test eax, eax
    jnz .Li_invoke_fail_code
    mov edi, 120
    mov esi, 4096
    mov edx, I_MAX_WORK
    call .Li_grow
    test eax, eax
    jnz .Li_invoke_fail_code
    mov edi, 136
    mov esi, 4096
    mov edx, 4096
    call .Li_grow
    test eax, eax
    jnz .Li_invoke_fail_code
    mov edi, 152
    mov esi, 4096
    mov edx, 4096
    call .Li_grow
    test eax, eax
    jnz .Li_invoke_fail_code
.Li_owner:
    mov esi, 1
    mov rdx, [r12+80]
    mov rcx, [r12+96]
    mov r8, [r12+120]
    mov r9, [r12+128]
    call .Li_observe
    test rax, rax
    jnz .Li_invoke_fault
    mov rdi, [r12+104]
    xor eax, eax
    mov ecx, 8
    rep stosq
    mov rdi, [r12+80]
    mov rsi, [r12+96]
    mov rdx, [r12+104]
    mov rcx, [r12+112]
    mov r8, [r12+120]
    mov r9, [r12+128]
    call qword ptr [r12+16]
    mov r13d, eax
    mov esi, 2
    mov rdx, [r12+104]
    mov rcx, [r12+112]
    mov r8, r13
    mov r9, [r12+120]
    call .Li_observe
    test rax, rax
    jnz .Li_invoke_fault
    cmp r13, 64
    jne .Li_invoke_native_failed
    mov rbx, [r12+104]
    movabs rax, I_RESPONSE
    cmp [rbx], rax
    jne .Li_invoke_fault
    mov rax, [rbx+56]
    mov rdx, [r12+112]
    sub rdx, 64
    cmp rax, rdx
    ja .Li_invoke_fault
    mov rax, [rbx+8]
    cmp rax, 4
    je .Li_growth
    cmp rax, 5
    je .Li_growth
    cmp rax, 0
    je .Li_terminal
    cmp rax, 3
    je .Li_terminal
    cmp rax, 1
    je .Li_action_sequence
    cmp rax, 2
    jne .Li_invoke_fault
.Li_action_sequence:
    mov r15, [r12+56]
    add r15, 1
    jc .Li_invoke_fault
    cmp [rbx+16], r15
    jne .Li_invoke_fault
    mov [r12+56], r15
    cmp qword ptr [rbx+8], 2
    je .Li_child
    cmp qword ptr [rbx+56], 0
    jne .Li_invoke_fault
    mov rax, [r12+40]
    cmp [rbx+32], rax
    jne .Li_invoke_fault
    mov rbp, [rbx+24]
    cmp rbp, 1
    je .Li_stat_prepare
    cmp rbp, 2
    jne .Li_invoke_fault
    mov r15, [rbx+40]
    test r15, r15
    jz .Li_invoke_fault
    cmp r15, 1048576
    ja .Li_invoke_fault
    cmp qword ptr [rbx+48], 0
    jl .Li_invoke_fault
    lea rsi, [r15+96]
    jmp .Li_effect_prepare
.Li_stat_prepare:
    cmp qword ptr [rbx+40], 0
    jne .Li_invoke_fault
    cmp qword ptr [rbx+48], 0
    jne .Li_invoke_fault
    mov esi, 240
.Li_effect_prepare:
    mov edi, 80
    mov edx, I_MAX_INPUT
    call .Li_grow
    test eax, eax
    jnz .Li_effect_allocate_failed
    mov esi, 3
    mov rdx, rbx
    mov ecx, 64
    mov r8, [r12+40]
    mov r9, rbp
    call .Li_observe
    test rax, rax
    jnz .Li_invoke_fault
    mov rdi, [r12+40]
    mov rsi, [r12+80]
    add rsi, 96
    cmp rbp, 1
    jne .Li_pread
    mov eax, 5
    syscall
    mov r13, rax
    xor r14d, r14d
    test rax, rax
    jnz .Li_effect_negative
    mov r14d, 144
    jmp .Li_effect_after
.Li_pread:
    mov rdx, r15
    mov r10, [rbx+48]
    mov eax, 17
    syscall
    mov r13, rax
    xor r14d, r14d
    test rax, rax
    js .Li_effect_negative
    cmp rax, r15
    ja .Li_invoke_fault
    mov r14, rax
    jmp .Li_effect_after
.Li_effect_negative:
    test r13, r13
    jns .Li_invoke_fault
    cmp r13, -4095
    jl .Li_invoke_fault
.Li_effect_after:
    mov esi, 4
    mov rdx, [r12+80]
    add rdx, 96
    mov rcx, r14
    mov r8, r13
    mov r9, rbp
    call .Li_observe
    test rax, rax
    jnz .Li_invoke_fault
    jmp .Li_resume
.Li_effect_allocate_failed:
    cmp rbp, 2
    jne .Li_invoke_fail_code
    cmp qword ptr [r12+200], -12
    jne .Li_invoke_fail_code
    cmp qword ptr [r12+184], 0
    jne .Li_invoke_fail_code
    mov esi, 9
    mov rdx, rbx
    mov ecx, 64
    mov r8d, 12
    mov r9d, 2
    call .Li_observe
    test rax, rax
    jnz .Li_invoke_fault
    mov rbx, [r12+80]
    mov rdi, rbx
    xor eax, eax
    mov ecx, 12
    rep stosq
    movabs rax, I_REQUEST
    mov [rbx], rax
    mov qword ptr [rbx+8], 3
    mov rax, [r12+56]
    mov [rbx+16], rax
    mov qword ptr [rbx+24], 12
    mov qword ptr [r12+96], 96
    jmp .Li_owner
.Li_child:
    cmp qword ptr [rbx+32], 0
    jne .Li_invoke_fault
    cmp qword ptr [rbx+40], 0
    jne .Li_invoke_fault
    cmp qword ptr [rbx+48], 0
    jne .Li_invoke_fault
    cmp qword ptr [rbx+56], 8
    jb .Li_invoke_fault
    mov rbp, [rbx+24]
    cmp rbp, 1
    je .Li_child_sha
    cmp rbp, 2
    jne .Li_invoke_fault
    movabs rax, 0x313051564f4e4948 /* HINOVQ01 */
    cmp [rbx+64], rax
    jne .Li_invoke_fault
    mov r15, [r12+32]
    jmp .Li_child_call
.Li_child_sha:
    movabs rax, 0x314345444f435248 /* HRCODEC1 */
    cmp [rbx+64], rax
    jne .Li_invoke_fault
    mov r15, [r12+24]
.Li_child_call:
    mov esi, 5
    lea rdx, [rbx+64]
    mov rcx, [rbx+56]
    mov r8, rbp
    mov r9, [r12+152]
    call .Li_observe
    test rax, rax
    jnz .Li_invoke_fault
    lea rdi, [rbx+64]
    mov rsi, [rbx+56]
    mov rdx, [r12+136]
    mov rcx, [r12+144]
    mov r8, [r12+152]
    mov r9, [r12+160]
    call r15
    mov r13d, eax
    test r13, r13
    jz .Li_invoke_fault
    cmp r13, [r12+144]
    ja .Li_invoke_fault
    mov esi, 6
    mov rdx, [r12+136]
    mov rcx, r13
    mov r8, rbp
    mov r9, [r12+152]
    call .Li_observe
    test rax, rax
    jnz .Li_invoke_fault
    mov edi, 80
    lea rsi, [r13+96]
    mov edx, I_MAX_INPUT
    call .Li_grow
    test eax, eax
    jnz .Li_invoke_fail_code
    mov rdi, [r12+80]
    add rdi, 96
    mov rsi, [r12+136]
    mov rcx, r13
    rep movsb
    mov r14, r13
.Li_resume:
    mov rbx, [r12+80]
    mov rdi, rbx
    xor eax, eax
    mov ecx, 12
    rep stosq
    movabs rax, I_REQUEST
    mov [rbx], rax
    mov qword ptr [rbx+8], 2
    mov rax, [r12+56]
    mov [rbx+16], rax
    mov [rbx+24], r13
    mov [rbx+88], r14
    lea rax, [r14+96]
    mov [r12+96], rax
    jmp .Li_owner
.Li_growth:
    cmp qword ptr [rbx+16], 0
    jne .Li_invoke_fault
    cmp qword ptr [rbx+24], 0
    jne .Li_invoke_fault
    cmp qword ptr [rbx+40], 0
    jne .Li_invoke_fault
    cmp qword ptr [rbx+48], 0
    jne .Li_invoke_fault
    cmp qword ptr [rbx+56], 0
    jne .Li_invoke_fault
    mov rsi, [rbx+32]
    cmp qword ptr [rbx+8], 4
    je .Li_grow_work
    cmp rsi, [r12+112]
    jbe .Li_invoke_fault
    mov edi, 104
    mov edx, I_MAX_OUTPUT
    jmp .Li_grow_dispatch
.Li_grow_work:
    cmp rsi, [r12+128]
    jbe .Li_invoke_fault
    mov edi, 120
    mov edx, I_MAX_WORK
.Li_grow_dispatch:
    call .Li_grow
    test eax, eax
    jnz .Li_invoke_fail_code
    jmp .Li_owner
.Li_terminal:
    mov rax, [r12+56]
    cmp [rbx+16], rax
    jne .Li_invoke_fault
    mov rax, [r12+64]
    cmp [rbx+24], rax
    jne .Li_invoke_fault
    cmp qword ptr [rbx+32], 0
    jne .Li_invoke_fault
    cmp qword ptr [rbx+40], 0
    jne .Li_invoke_fault
    cmp qword ptr [rbx+48], 0
    jne .Li_invoke_fault
    mov r13, [rbx+56]
    test r13, r13
    jz .Li_invoke_fault
    cmp r13, 512
    ja .Li_invoke_fault
    add r13, 64
    mov esi, 8
    mov rdx, rbx
    mov rcx, r13
    mov r8, [rbx+8]
    mov r9, [rbx+24]
    call .Li_observe
    test rax, rax
    jnz .Li_invoke_fault
    mov [r12+72], r13
    mov dword ptr [r12+52], 2
    mov rax, r13
    jmp .Li_invoke_unlock
.Li_invoke_native_failed:
    mov eax, I_FAULT
    cmp r13d, I_INVALID
    cmove eax, r13d
    jmp .Li_invoke_fail_code
.Li_invoke_fault:
    mov eax, I_FAULT
.Li_invoke_fail_code:
    mov dword ptr [r12+52], 3
    mov qword ptr [r12+72], 0
    jmp .Li_invoke_unlock
.Li_invoke_invalid:
    mov eax, I_INVALID
    jmp .Li_invoke_unlock
.Li_invoke_busy:
    mov eax, I_BUSY
.Li_invoke_unlock:
    mov dword ptr [r12+48], 0
.Li_invoke_return:
    I_LEAVE
.size inode_hash_invoke,.-inode_hash_invoke

.global inode_hash_output
.type inode_hash_output,@function
inode_hash_output:
    I_ENTER
    mov r12, rdi
    call .Li_lock
    test eax, eax
    jnz .Li_output_return
    mov eax, I_INVALID
    cmp dword ptr [r12+52], 2
    jne .Li_output_unlock
    mov rax, [r12+104]
.Li_output_unlock:
    mov dword ptr [r12+48], 0
.Li_output_return:
    I_LEAVE
.size inode_hash_output,.-inode_hash_output

.global inode_hash_release
.type inode_hash_release,@function
inode_hash_release:
    I_ENTER
    mov r12, rdi
    call .Li_lock
    test eax, eax
    jnz .Li_release_return
    mov eax, I_INVALID
    cmp dword ptr [r12+52], 2
    jne .Li_release_unlock
    mov dword ptr [r12+52], 0
    mov qword ptr [r12+72], 0
    xor eax, eax
.Li_release_unlock:
    mov dword ptr [r12+48], 0
.Li_release_return:
    I_LEAVE
.size inode_hash_release,.-inode_hash_release

/* Destroy only owned mappings. Failed unmaps remain registered for retry.
 * An outstanding output lease or reentrant invocation is never destroyed.
 */
.global inode_hash_destroy
.type inode_hash_destroy,@function
inode_hash_destroy:
    I_ENTER
    mov r12, rdi
    call .Li_lock
    test eax, eax
    jnz .Li_destroy_return
    cmp dword ptr [r12+52], 2
    je .Li_destroy_busy
    mov dword ptr [r12+52], 3
    xor r13d, r13d
    mov ebx, 80
.Li_destroy_next:
    mov rdi, [r12+rbx]
    mov rsi, [r12+rbx+8]
    test rdi, rdi
    jz .Li_destroy_advance
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Li_destroy_failed
    mov qword ptr [r12+rbx], 0
    mov qword ptr [r12+rbx+8], 0
    jmp .Li_destroy_advance
.Li_destroy_failed:
    mov r13d, 1
.Li_destroy_advance:
    cmp ebx, 80
    jne .Li_destroy_regular
    mov ebx, 104
    jmp .Li_destroy_next
.Li_destroy_regular:
    cmp ebx, 152
    jne .Li_destroy_temp
    mov ebx, 184
    jmp .Li_destroy_next
.Li_destroy_temp:
    cmp ebx, 184
    je .Li_destroy_context
    add ebx, 16
    jmp .Li_destroy_next
.Li_destroy_context:
    test r13d, r13d
    jnz .Li_destroy_resource
    mov rdi, r12
    mov esi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Li_destroy_resource
    xor eax, eax
    I_LEAVE
.Li_destroy_resource:
    mov eax, I_RESOURCE
    jmp .Li_destroy_unlock
.Li_destroy_busy:
    mov eax, I_BUSY
.Li_destroy_unlock:
    mov dword ptr [r12+48], 0
.Li_destroy_return:
    I_LEAVE
.size inode_hash_destroy,.-inode_hash_destroy
.section .note.GNU-stack,"",@progbits
