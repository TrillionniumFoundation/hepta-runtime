/* Fixed inode-write syscall transport. Ordered business decisions are HIA.
 * Two admitted HIA entries provide the loop and typed offset calculation.
 * The target descriptor is borrowed: no open, dup, close, seek or unlock.
 * Trusted observers record actual byte spans; syscall results are never replaced.
 */
.intel_syntax noprefix
.section .text
.macro IW_ENTER
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
.endm
.macro IW_LEAVE
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.endm
.equ IW_MAGIC, 0x31585443574e4948 /* HINWCTX1 */
.equ IW_REQUEST, 0x31303051574e4948 /* HINWQ001 */
.equ IW_RESPONSE, 0x31303052574e4948 /* HINWR001 */
.equ IW_INVALID, 0xffffffff
.equ IW_BUSY, 0xfffffffd
.equ IW_RESOURCE, 0xfffffffc
.equ IW_FAULT, 0xfffffffb
.equ IW_MAX_INPUT, 50331648
.equ IW_MAX_OUTPUT, 33554432
.equ IW_MAX_WORK, 134217728

/* Context: magic0, creator8, owner16, offset24, reserved32, borrowed fd40,
 * lock48:u32, state52:u32 (0 idle, 2 leased, 3 fault), sequence56, mode64,
 * leased length72; input80/cap88/length96; output104/cap112;
 * workspace120/cap128; child output136/cap144; child work152/cap160;
 * observer168/opaque176; in-progress allocation184/cap192;
 * slice view200/length208, owned slice216/cap224, grow errno232, slice kind240.
 * Slice kind0=none, 1=borrowed workspace span, 2=owned copied tail.
 * Every arena has a trailing inaccessible page. A failed growth retains both
 * old and new mappings in distinct ownership slots for exact destroy retry.
 */

/* r12=context, edi=pointer/capacity slot offset, rsi=needed, rdx=maximum. */
.Liw_grow:
    IW_ENTER
    mov qword ptr [r12+232], 0
    lea r13, [r12+rdi]
    test rsi, rsi
    jz .Liw_grow_invalid
    cmp rsi, rdx
    ja .Liw_grow_invalid
    add rsi, 4095
    jc .Liw_grow_invalid
    and rsi, -4096
    mov r14, rsi
    cmp r14, [r13+8]
    jbe .Liw_grow_ok
    cmp qword ptr [r12+184], 0
    jne .Liw_grow_invalid
    xor edi, edi
    lea rsi, [r14+4096]
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .Liw_grow_resource
    mov r15, rax
    mov [r12+184], rax
    mov [r12+192], r14
    lea rdi, [rax+r14]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    jnz .Liw_grow_resource
    mov rbx, [r13]
    mov rbp, [r13+8]
    test rbp, rbp
    jz .Liw_grow_install
    test rbx, rbx
    jz .Liw_grow_invalid
    mov rdi, r15
    mov rsi, rbx
    mov rcx, rbp
    rep movsb
    mov rdi, rbx
    lea rsi, [rbp+4096]
    mov eax, 11
    syscall
    test rax, rax
    jnz .Liw_grow_resource
.Liw_grow_install:
    mov [r13], r15
    mov [r13+8], r14
    mov qword ptr [r12+184], 0
    mov qword ptr [r12+192], 0
.Liw_grow_ok:
    xor eax, eax
    IW_LEAVE
.Liw_grow_invalid:
    mov eax, IW_INVALID
    IW_LEAVE
.Liw_grow_resource:
    mov [r12+232], rax
    mov eax, IW_RESOURCE
    IW_LEAVE

/* Validates creator PID before acquiring the non-reentrant private lock. */
.Liw_lock:
    test r12, r12
    jz .Liw_lock_invalid
    test r12, 4095
    jnz .Liw_lock_invalid
    movabs rax, IW_MAGIC
    cmp [r12], rax
    jne .Liw_lock_invalid
    mov eax, 39
    syscall
    cmp [r12+8], rax
    jne .Liw_lock_invalid
    xor eax, eax
    mov edx, 1
    lock cmpxchg dword ptr [r12+48], edx
    jnz .Liw_lock_busy
    xor eax, eax
    ret
.Liw_lock_invalid:
    mov eax, IW_INVALID
    ret
.Liw_lock_busy:
    mov eax, IW_BUSY
    ret

/* callback(opaque,event,span,length,aux1,aux2); nonzero aborts the invocation. */
.Liw_observe:
    mov rax, [r12+168]
    test rax, rax
    jz .Liw_observe_none
    mov rdi, [r12+176]
    sub rsp, 8
    call rax
    add rsp, 8
    ret
.Liw_observe_none:
    xor eax, eax
    ret

/* create(owner, offset, borrowed fd, observer-or-zero, opaque) -> context.
 * Entries and observer are trusted graph bindings, never request packet fields.
 */
.global inode_write_create
.type inode_write_create,@function
inode_write_create:
    IW_ENTER
    mov r13, rdi
    mov r14, rsi
    mov rbx, rdx
    mov rbp, rcx
    mov [rsp], r8
    test r13, r13
    jz .Liw_create_bad
    test r14, r14
    jz .Liw_create_bad
    cmp rbx, 2147483647
    ja .Liw_create_bad
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .Liw_create_bad
    mov r12, rax
    movabs rax, IW_MAGIC
    mov [r12], rax
    mov [r12+16], r13
    mov [r12+24], r14
    mov [r12+40], rbx
    mov [r12+168], rbp
    mov rax, [rsp]
    mov [r12+176], rax
    mov eax, 39
    syscall
    mov [r12+8], rax
    mov rax, r12
    IW_LEAVE
.Liw_create_bad:
    xor eax, eax
    IW_LEAVE
.size inode_write_create,.-inode_write_create

/* invoke(context, immutable external command1 with fd word zero, length). */
.global inode_write_invoke
.type inode_write_invoke,@function
inode_write_invoke:
    IW_ENTER
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    call .Liw_lock
    test eax, eax
    jnz .Liw_invoke_return
    cmp dword ptr [r12+52], 2
    je .Liw_invoke_busy
    cmp dword ptr [r12+52], 0
    jne .Liw_invoke_fault
    test r13, r13
    jz .Liw_invoke_invalid
    cmp r14, 96
    jb .Liw_invoke_invalid
    cmp r14, IW_MAX_INPUT
    ja .Liw_invoke_invalid
    mov r15, r13
    add r15, r14
    jc .Liw_invoke_invalid
    lea rax, [r12+4096]
    cmp r13, rax
    jae .Liw_check_arena_alias
    cmp r15, r12
    ja .Liw_invoke_invalid
.Liw_check_arena_alias:
    mov ebx, 80
.Liw_check_alias_next:
    mov rax, [r12+rbx]
    test rax, rax
    jz .Liw_check_alias_advance
    mov rdx, [r12+rbx+8]
    lea rdx, [rax+rdx+4096]
    cmp r13, rdx
    jae .Liw_check_alias_advance
    cmp r15, rax
    ja .Liw_invoke_invalid
.Liw_check_alias_advance:
    cmp ebx, 80
    jne .Liw_check_alias_regular
    mov ebx, 104
    jmp .Liw_check_alias_next
.Liw_check_alias_regular:
    cmp ebx, 216
    je .Liw_check_packet
    cmp ebx, 152
    jne .Liw_check_alias_step
    mov ebx, 216
    jmp .Liw_check_alias_next
.Liw_check_alias_step:
    add ebx, 16
    jmp .Liw_check_alias_next
.Liw_check_packet:
    movabs rax, IW_REQUEST
    cmp [r13], rax
    jne .Liw_invoke_invalid
    cmp qword ptr [r13+8], 1
    jne .Liw_invoke_invalid
    cmp qword ptr [r13+16], 0
    jne .Liw_invoke_invalid
    cmp qword ptr [r13+32], 0
    jne .Liw_invoke_invalid
    mov qword ptr [r12+56], 0
    mov qword ptr [r12+72], 0
    mov rax, [r13+24]
    mov [r12+64], rax
    mov edi, 80
    mov rsi, r14
    mov edx, IW_MAX_INPUT
    call .Liw_grow
    test eax, eax
    jnz .Liw_invoke_fail_code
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
    mov edx, IW_MAX_OUTPUT
    call .Liw_grow
    test eax, eax
    jnz .Liw_invoke_fail_code
    mov edi, 120
    mov esi, 4096
    mov edx, IW_MAX_WORK
    call .Liw_grow
    test eax, eax
    jnz .Liw_invoke_fail_code
    mov edi, 136
    mov esi, 4096
    mov edx, 4096
    call .Liw_grow
    test eax, eax
    jnz .Liw_invoke_fail_code
    mov edi, 152
    mov esi, 4096
    mov edx, 4096
    call .Liw_grow
    test eax, eax
    jnz .Liw_invoke_fail_code
.Liw_owner:
    mov esi, 1
    mov rdx, [r12+80]
    mov rcx, [r12+96]
    mov r8, [r12+120]
    mov r9, [r12+128]
    call .Liw_observe
    test rax, rax
    jnz .Liw_invoke_fault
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
    call .Liw_observe
    test rax, rax
    jnz .Liw_invoke_fault
    cmp r13, 64
    jne .Liw_invoke_native_failed
    mov rbx, [r12+104]
    movabs rax, IW_RESPONSE
    cmp [rbx], rax
    jne .Liw_invoke_fault
    mov rax, [rbx+56]
    mov rdx, [r12+112]
    sub rdx, 64
    cmp rax, rdx
    ja .Liw_invoke_fault
    mov rax, [rbx+8]
    cmp rax, 4
    je .Liw_growth
    cmp rax, 5
    je .Liw_growth
    cmp rax, 0
    je .Liw_terminal
    cmp rax, 3
    je .Liw_terminal
    cmp rax, 1
    je .Liw_action_sequence
    cmp rax, 2
    jne .Liw_invoke_fault
.Liw_action_sequence:
    mov r15, [r12+56]
    add r15, 1
    jc .Liw_invoke_fault
    cmp [rbx+16], r15
    jne .Liw_invoke_fault
    mov [r12+56], r15
    cmp qword ptr [rbx+8], 2
    je .Liw_child
    cmp qword ptr [rbx+56], 0
    jne .Liw_invoke_fault
    mov rbp, [rbx+24]
    cmp rbp, 1
    jb .Liw_invoke_fault
    cmp rbp, 4
    ja .Liw_invoke_fault
    cmp rbp, 1
    je .Liw_validate_slice
    cmp rbp, 4
    je .Liw_validate_release
    mov rax, [r12+40]
    cmp [rbx+32], rax
    jne .Liw_invoke_fault
    cmp rbp, 3
    je .Liw_validate_sync
    cmp qword ptr [r12+240], 1
    jb .Liw_invoke_fault
    cmp qword ptr [r12+240], 2
    ja .Liw_invoke_fault
    mov rax, [r12+208]
    test rax, rax
    jz .Liw_invoke_fault
    cmp rax, [rbx+40]
    jne .Liw_invoke_fault
    cmp rax, 16777216
    ja .Liw_invoke_fault
    cmp qword ptr [r12+200], 0
    je .Liw_invoke_fault
    jmp .Liw_effect_observe
.Liw_validate_sync:
    cmp qword ptr [r12+240], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+40], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+48], 0
    jne .Liw_invoke_fault
    jmp .Liw_effect_observe
.Liw_validate_release:
    cmp qword ptr [rbx+32], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+40], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+48], 0
    jne .Liw_invoke_fault
    cmp qword ptr [r12+240], 1
    jb .Liw_invoke_fault
    cmp qword ptr [r12+240], 2
    ja .Liw_invoke_fault
    jmp .Liw_effect_observe
.Liw_validate_slice:
    cmp qword ptr [r12+240], 0
    jne .Liw_invoke_fault
    cmp qword ptr [r12+216], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+48], 1
    ja .Liw_invoke_fault
    mov rax, [rbx+32]
    cmp rax, [r12+128]
    ja .Liw_invoke_fault
    mov rdx, [r12+128]
    sub rdx, rax
    mov r15, [rbx+40]
    test r15, r15
    jz .Liw_invoke_fault
    cmp r15, 16777216
    ja .Liw_invoke_fault
    cmp r15, rdx
    ja .Liw_invoke_fault
.Liw_effect_observe:
    mov esi, 3
    mov rdx, rbx
    mov ecx, 64
    mov r8, [r12+40]
    mov r9, rbp
    call .Liw_observe
    test rax, rax
    jnz .Liw_invoke_fault
    cmp rbp, 1
    je .Liw_slice
    cmp rbp, 4
    je .Liw_slice_release
    mov rdi, [r12+40]
    cmp rbp, 3
    je .Liw_fsync
    mov rsi, [r12+200]
    mov rdx, [r12+208]
    mov r10, [rbx+48]
    mov eax, 18
    syscall
    mov r13, rax
    test rax, rax
    js .Liw_effect_negative
    cmp rax, [r12+208]
    ja .Liw_invoke_fault
    jmp .Liw_effect_after
.Liw_fsync:
    mov eax, 74
    syscall
    mov r13, rax
    test rax, rax
    js .Liw_effect_negative
    jnz .Liw_invoke_fault
    jmp .Liw_effect_after
.Liw_slice:
    mov r15, [rbx+40]
    cmp qword ptr [rbx+48], 0
    je .Liw_slice_borrow
    mov edi, 216
    mov rsi, r15
    mov edx, 16777216
    call .Liw_grow
    test eax, eax
    jnz .Liw_slice_failed
    mov rdi, [r12+216]
    mov rsi, [r12+120]
    add rsi, [rbx+32]
    mov rcx, r15
    rep movsb
    mov rax, [r12+216]
    mov [r12+200], rax
    mov [r12+208], r15
    mov qword ptr [r12+240], 2
    xor r13d, r13d
    jmp .Liw_effect_after
.Liw_slice_borrow:
    mov rax, [r12+120]
    add rax, [rbx+32]
    mov [r12+200], rax
    mov [r12+208], r15
    mov qword ptr [r12+240], 1
    xor r13d, r13d
    jmp .Liw_effect_after
.Liw_slice_failed:
    cmp eax, IW_RESOURCE
    jne .Liw_invoke_fail_code
    cmp qword ptr [r12+232], -12
    jne .Liw_invoke_fail_code
    cmp qword ptr [r12+184], 0
    jne .Liw_invoke_fail_code
    cmp qword ptr [r12+216], 0
    jne .Liw_invoke_fail_code
    mov r13, -12
    jmp .Liw_effect_after
.Liw_slice_release:
    cmp qword ptr [r12+240], 1
    je .Liw_slice_clear
    mov rdi, [r12+216]
    test rdi, rdi
    jz .Liw_invoke_fault
    cmp rdi, [r12+200]
    jne .Liw_invoke_fault
    mov rsi, [r12+224]
    cmp rsi, [r12+208]
    jb .Liw_invoke_fault
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Liw_slice_release_failed
    mov qword ptr [r12+216], 0
    mov qword ptr [r12+224], 0
.Liw_slice_clear:
    mov qword ptr [r12+200], 0
    mov qword ptr [r12+208], 0
    mov qword ptr [r12+240], 0
    xor r13d, r13d
    jmp .Liw_effect_after
.Liw_slice_release_failed:
    mov eax, IW_RESOURCE
    jmp .Liw_invoke_fail_code
.Liw_effect_negative:
    cmp r13, -4095
    jl .Liw_invoke_fault
.Liw_effect_after:
    xor r14d, r14d
    mov esi, 4
    mov rdx, [r12+80]
    add rdx, 96
    xor ecx, ecx
    mov r8, r13
    mov r9, rbp
    call .Liw_observe
    test rax, rax
    jnz .Liw_invoke_fault
    jmp .Liw_resume
.Liw_child:
    cmp qword ptr [rbx+32], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+40], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+48], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+56], 8
    jb .Liw_invoke_fault
    mov rbp, [rbx+24]
    cmp rbp, 1
    jne .Liw_invoke_fault
    movabs rax, 0x3130514f574e4948 /* HINWOQ01 */
    cmp [rbx+64], rax
    jne .Liw_invoke_fault
    mov r15, [r12+24]
.Liw_child_call:
    mov esi, 5
    lea rdx, [rbx+64]
    mov rcx, [rbx+56]
    mov r8, rbp
    mov r9, [r12+152]
    call .Liw_observe
    test rax, rax
    jnz .Liw_invoke_fault
    lea rdi, [rbx+64]
    mov rsi, [rbx+56]
    mov rdx, [r12+136]
    mov rcx, [r12+144]
    mov r8, [r12+152]
    mov r9, [r12+160]
    call r15
    mov r13d, eax
    test r13, r13
    jz .Liw_invoke_fault
    cmp r13, [r12+144]
    ja .Liw_invoke_fault
    mov esi, 6
    mov rdx, [r12+136]
    mov rcx, r13
    mov r8, rbp
    mov r9, [r12+152]
    call .Liw_observe
    test rax, rax
    jnz .Liw_invoke_fault
    mov edi, 80
    lea rsi, [r13+96]
    mov edx, IW_MAX_INPUT
    call .Liw_grow
    test eax, eax
    jnz .Liw_invoke_fail_code
    mov rdi, [r12+80]
    add rdi, 96
    mov rsi, [r12+136]
    mov rcx, r13
    rep movsb
    mov r14, r13
.Liw_resume:
    mov rbx, [r12+80]
    mov rdi, rbx
    xor eax, eax
    mov ecx, 12
    rep stosq
    movabs rax, IW_REQUEST
    mov [rbx], rax
    mov qword ptr [rbx+8], 2
    mov rax, [r12+56]
    mov [rbx+16], rax
    mov [rbx+24], r13
    mov [rbx+88], r14
    lea rax, [r14+96]
    mov [r12+96], rax
    jmp .Liw_owner
.Liw_growth:
    cmp qword ptr [rbx+16], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+24], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+40], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+48], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+56], 0
    jne .Liw_invoke_fault
    mov rsi, [rbx+32]
    cmp qword ptr [rbx+8], 4
    je .Liw_grow_work
    cmp rsi, [r12+112]
    jbe .Liw_invoke_fault
    mov edi, 104
    mov edx, IW_MAX_OUTPUT
    jmp .Liw_grow_dispatch
.Liw_grow_work:
    cmp rsi, [r12+128]
    jbe .Liw_invoke_fault
    mov edi, 120
    mov edx, IW_MAX_WORK
.Liw_grow_dispatch:
    call .Liw_grow
    test eax, eax
    jnz .Liw_invoke_fail_code
    jmp .Liw_owner
.Liw_terminal:
    mov rax, [r12+56]
    cmp [rbx+16], rax
    jne .Liw_invoke_fault
    mov rax, [r12+64]
    cmp [rbx+24], rax
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+32], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+40], 0
    jne .Liw_invoke_fault
    cmp qword ptr [rbx+48], 0
    jne .Liw_invoke_fault
    cmp qword ptr [r12+240], 0
    jne .Liw_invoke_fault
    cmp qword ptr [r12+216], 0
    jne .Liw_invoke_fault
    mov r13, [rbx+56]
    cmp qword ptr [rbx+8], 0
    jne .Liw_terminal_error
    test r13, r13
    jnz .Liw_invoke_fault
    jmp .Liw_terminal_size
.Liw_terminal_error:
    cmp r13, 64
    jb .Liw_invoke_fault
.Liw_terminal_size:
    cmp r13, 512
    ja .Liw_invoke_fault
    add r13, 64
    mov esi, 8
    mov rdx, rbx
    mov rcx, r13
    mov r8, [rbx+8]
    mov r9, [rbx+24]
    call .Liw_observe
    test rax, rax
    jnz .Liw_invoke_fault
    mov [r12+72], r13
    mov dword ptr [r12+52], 2
    mov rax, r13
    jmp .Liw_invoke_unlock
.Liw_invoke_native_failed:
    mov eax, IW_FAULT
    cmp r13d, IW_INVALID
    cmove eax, r13d
    jmp .Liw_invoke_fail_code
.Liw_invoke_fault:
    mov eax, IW_FAULT
.Liw_invoke_fail_code:
    mov dword ptr [r12+52], 3
    mov qword ptr [r12+72], 0
    jmp .Liw_invoke_unlock
.Liw_invoke_invalid:
    mov eax, IW_INVALID
    jmp .Liw_invoke_unlock
.Liw_invoke_busy:
    mov eax, IW_BUSY
.Liw_invoke_unlock:
    mov dword ptr [r12+48], 0
.Liw_invoke_return:
    IW_LEAVE
.size inode_write_invoke,.-inode_write_invoke

.global inode_write_output
.type inode_write_output,@function
inode_write_output:
    IW_ENTER
    mov r12, rdi
    call .Liw_lock
    test eax, eax
    jnz .Liw_output_return
    mov eax, IW_INVALID
    cmp dword ptr [r12+52], 2
    jne .Liw_output_unlock
    mov rax, [r12+104]
.Liw_output_unlock:
    mov dword ptr [r12+48], 0
.Liw_output_return:
    IW_LEAVE
.size inode_write_output,.-inode_write_output

.global inode_write_release
.type inode_write_release,@function
inode_write_release:
    IW_ENTER
    mov r12, rdi
    call .Liw_lock
    test eax, eax
    jnz .Liw_release_return
    mov eax, IW_INVALID
    cmp dword ptr [r12+52], 2
    jne .Liw_release_unlock
    mov dword ptr [r12+52], 0
    mov qword ptr [r12+72], 0
    xor eax, eax
.Liw_release_unlock:
    mov dword ptr [r12+48], 0
.Liw_release_return:
    IW_LEAVE
.size inode_write_release,.-inode_write_release

/* Destroy only owned mappings. Failed unmaps remain registered for retry.
 * An outstanding output lease or reentrant invocation is never destroyed.
 */
.global inode_write_destroy
.type inode_write_destroy,@function
inode_write_destroy:
    IW_ENTER
    mov r12, rdi
    call .Liw_lock
    test eax, eax
    jnz .Liw_destroy_return
    cmp dword ptr [r12+52], 2
    je .Liw_destroy_busy
    mov dword ptr [r12+52], 3
    xor r13d, r13d
    mov ebx, 80
.Liw_destroy_next:
    mov rdi, [r12+rbx]
    mov rsi, [r12+rbx+8]
    test rdi, rdi
    jz .Liw_destroy_advance
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Liw_destroy_failed
    mov qword ptr [r12+rbx], 0
    mov qword ptr [r12+rbx+8], 0
    jmp .Liw_destroy_advance
.Liw_destroy_failed:
    mov r13d, 1
.Liw_destroy_advance:
    cmp ebx, 80
    jne .Liw_destroy_regular
    mov ebx, 104
    jmp .Liw_destroy_next
.Liw_destroy_regular:
    cmp ebx, 152
    jne .Liw_destroy_temp
    mov ebx, 184
    jmp .Liw_destroy_next
.Liw_destroy_temp:
    cmp ebx, 216
    je .Liw_destroy_context
    cmp ebx, 184
    jne .Liw_destroy_step
    mov ebx, 216
    jmp .Liw_destroy_next
.Liw_destroy_step:
    add ebx, 16
    jmp .Liw_destroy_next
.Liw_destroy_context:
    test r13d, r13d
    jnz .Liw_destroy_resource
    mov rdi, r12
    mov esi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Liw_destroy_resource
    xor eax, eax
    IW_LEAVE
.Liw_destroy_resource:
    mov eax, IW_RESOURCE
    jmp .Liw_destroy_unlock
.Liw_destroy_busy:
    mov eax, IW_BUSY
.Liw_destroy_unlock:
    mov dword ptr [r12+48], 0
.Liw_destroy_return:
    IW_LEAVE
.size inode_write_destroy,.-inode_write_destroy
.section .note.GNU-stack,"",@progbits
