/* Copyright 2026 Muvon Un Limited
 * SPDX-License-Identifier: Apache-2.0
 * Fixed upload JSON/receipt byte graph. All application policy is HIA.
 * Immutable image entries and the journal callback are trusted graph bindings.
 */
.intel_syntax noprefix
.section .text
.macro W_ENTER
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
.endm
.macro W_LEAVE
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.endm
.equ W_MAGIC, 0x3130494347554248 /* HBUGCI01 */
.equ W_INVALID, 0xffffffff
.equ W_BUSY, 0xfffffffd
.equ W_RESOURCE, 0xfffffffc
.equ W_MAX_WORK, 268435456
.equ W_MAX_OUT, 134217728
.equ W_MAX_INPUT, 134217728
.equ W_REPLY_CAP, 4096
.equ W_CHILD_OUT, 4096

/* rdi nonzero page-aligned capacity; return a zeroed RW arena plus an inaccessible
 * final guard page. No input bytes select a mapping or a code entry. */
.Lbg_map:
    test rdi, rdi
    jz .Lbg_map_bad
    test rdi, 4095
    jnz .Lbg_map_bad
    cmp rdi, W_MAX_WORK
    ja .Lbg_map_bad
    push rbx
    mov rbx, rdi
    lea rsi, [rdi+4096]
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .Lbg_map_done
    push rax
    lea rdi, [rax+rbx]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    jnz .Lbg_map_guard_failed
    pop rax
    jmp .Lbg_map_done
.Lbg_map_guard_failed:
    pop rdi
    lea rsi, [rbx+4096]
    mov eax, 11
    syscall
    mov rax, -12
.Lbg_map_done:
    pop rbx
    ret
.Lbg_map_bad:
    mov rax, -22
    ret

/* Grow a pointer/capacity pair in a private context. rdi points to the pair,
 * rsi is the required extent. Every old byte is copied, the extension is zero.
 * The old mapping is retired only after allocation and copy are complete. */
.Lbg_grow:
    W_ENTER
    mov r12, rdi
    mov r13, rsi
    test r13, r13
    jz .Lbg_grow_bad
    cmp r13, W_MAX_WORK
    ja .Lbg_grow_bad
    add r13, 4095
    jc .Lbg_grow_bad
    and r13, -4096
    cmp r13, [r12+8]
    jbe .Lbg_grow_ok
    mov rdi, r13
    call .Lbg_map
    cmp rax, -4095
    jae .Lbg_grow_resource
    mov r14, rax
    mov rdi, rax
    mov rsi, [r12]
    mov rcx, [r12+8]
    test rcx, rcx
    jz .Lbg_grow_install
    test rsi, rsi
    jz .Lbg_grow_new_failed
    rep movsb
    mov rdi, [r12]
    mov rsi, [r12+8]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbg_grow_new_failed
.Lbg_grow_install:
    mov [r12], r14
    mov [r12+8], r13
.Lbg_grow_ok:
    xor eax, eax
    jmp .Lbg_grow_done
.Lbg_grow_new_failed:
    mov rdi, r14
    lea rsi, [r13+4096]
    mov eax, 11
    syscall
.Lbg_grow_resource:
    mov eax, W_RESOURCE
    jmp .Lbg_grow_done
.Lbg_grow_bad:
    mov eax, W_INVALID
.Lbg_grow_done:
    W_LEAVE


/* The only selectable roots are the two statically installed HIA actors. */
.global binary_upload_json_create
binary_upload_json_create:
    lea rdx, [rip+.Lbg_json]
    mov ecx, 1
    jmp .Lbg_create
.global binary_upload_receipt_create
binary_upload_receipt_create:
    lea rdx, [rip+.Lbg_receipt]
    mov ecx, 2
.Lbg_create:
    W_ENTER
    mov r13, rdi
    mov r14, rsi
    mov r15, rdx
    mov ebx, ecx
    mov edi, 4096
    call .Lbg_map
    cmp rax, -4095
    jae .Lbg_create_return
    mov r12, rax
    mov rax, W_MAGIC
    mov [r12], rax
    mov qword ptr [r12+8], 4096
    mov [r12+16], r15
    mov [r12+40], r13
    mov [r12+48], r14
    mov [r12+384], rbx
    mov eax, 39
    syscall
    mov [r12+480], rax
    lea rdi, [r12+88]
    mov esi, 4096
    call .Lbg_grow
    test eax, eax
    jnz .Lbg_create_fail
    lea rdi, [r12+104]
    mov esi, 4096
    call .Lbg_grow
    test eax, eax
    jnz .Lbg_create_fail
    mov rax, r12
    jmp .Lbg_create_return
.Lbg_create_fail:
    mov rdi, r12
    call binary_upload_graph_destroy
    mov rax, -12
.Lbg_create_return:
    W_LEAVE

/* rdi is a trusted graph context. PID prevents accidental post-fork reuse. */
.Lbg_validate:
    test rdi, rdi
    jz .Lbg_validate_bad
    test rdi, 4095
    jnz .Lbg_validate_bad
    mov rax, W_MAGIC
    cmp [rdi], rax
    jne .Lbg_validate_bad
    cmp qword ptr [rdi+8], 4096
    jne .Lbg_validate_bad
    mov eax, 39
    syscall
    cmp [rdi+480], rax
    jne .Lbg_validate_bad
    xor eax, eax
    ret
.Lbg_validate_bad:
    mov eax, W_INVALID
    ret

.global binary_upload_graph_release
binary_upload_graph_release:
    call .Lbg_validate
    test eax, eax
    jnz .Lbg_release_return
    cmp qword ptr [rdi+56], 2
    jne .Lbg_release_bad
    mov qword ptr [rdi+56], 0
    mov qword ptr [rdi+168], 0
    mov qword ptr [rdi+176], 0
    xor eax, eax
.Lbg_release_return:
    ret
.Lbg_release_bad:
    mov eax, W_INVALID
    ret
.global binary_upload_graph_output
binary_upload_graph_output:
    call .Lbg_validate
    test eax, eax
    jnz .Lbg_get_bad
    cmp qword ptr [rdi+56], 2
    jne .Lbg_get_bad
    mov rax, [rdi+104]
    ret
.global binary_upload_graph_output_length
binary_upload_graph_output_length:
    call .Lbg_validate
    test eax, eax
    jnz .Lbg_get_bad
    cmp qword ptr [rdi+56], 2
    jne .Lbg_get_bad
    mov rax, [rdi+168]
    ret
.Lbg_get_bad:
    xor eax, eax
    ret

.global binary_upload_graph_destroy
binary_upload_graph_destroy:
    W_ENTER
    mov r12, rdi
    call .Lbg_validate
    test eax, eax
    jnz .Lbg_destroy_return
    mov rax, [r12+56]
    cmp rax, 1
    je .Lbg_destroy_busy
    cmp rax, 2
    je .Lbg_destroy_busy
    cmp rax, 3
    ja .Lbg_destroy_bad
    lea r13, [rip+.Lbg_pairs]
    mov ebx, 6
.Lbg_destroy_pair:
    mov r14, [r13]
    mov rdi, [r12+r14]
    test rdi, rdi
    jz .Lbg_destroy_pair_next
    mov rsi, [r12+r14+8]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbg_destroy_resource
    mov qword ptr [r12+r14], 0
    mov qword ptr [r12+r14+8], 0
.Lbg_destroy_pair_next:
    add r13, 8
    dec ebx
    jnz .Lbg_destroy_pair
    mov rdi, r12
    mov esi, 8192
    mov eax, 11
    syscall
    jmp .Lbg_destroy_return
.Lbg_destroy_busy:
    mov eax, W_BUSY
    jmp .Lbg_destroy_return
.Lbg_destroy_bad:
    mov eax, W_INVALID
    jmp .Lbg_destroy_return
.Lbg_destroy_resource:
    mov eax, W_RESOURCE
.Lbg_destroy_return:
    W_LEAVE
.balign 8
.Lbg_pairs:
    .quad 64,88,104,120,448,464

/* Invoke copies one immutable start. No request byte selects a code address. */
.global binary_upload_graph_invoke
binary_upload_graph_invoke:
    W_ENTER
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    call .Lbg_validate
    test eax, eax
    jnz .Lbg_invoke_reject
    cmp qword ptr [r12+56], 0
    jne .Lbg_invoke_busy
    test r13, r13
    jz .Lbg_invoke_reject
    cmp r14, W_MAX_INPUT
    ja .Lbg_invoke_reject
    cmp r14, 96
    jb .Lbg_invoke_reject
    cmp qword ptr [r13+8], 1
    jne .Lbg_invoke_reject
    cmp qword ptr [r13+16], 0
    jne .Lbg_invoke_reject
    cmp qword ptr [r12+384], 1
    jne .Lbg_invoke_receipt
    mov rax, 0x313030514a554248
    cmp [r13], rax
    jne .Lbg_invoke_reject
    lea rax, [r14-96]
    cmp [r13+88], rax
    jne .Lbg_invoke_reject
    jmp .Lbg_invoke_admitted
.Lbg_invoke_receipt:
    cmp qword ptr [r12+384], 2
    jne .Lbg_invoke_reject
    cmp r14, 160
    jb .Lbg_invoke_reject
    mov rax, 0x3130305152554248
    cmp [r13], rax
    jne .Lbg_invoke_reject
    lea rax, [r14-160]
    cmp [r13+152], rax
    jne .Lbg_invoke_reject
.Lbg_invoke_admitted:
    cmp qword ptr [r12+192], -1
    je .Lbg_invoke_reject
    lea rdi, [r12+64]
    mov rsi, r14
    call .Lbg_grow
    test eax, eax
    jnz .Lbg_invoke_return
    mov rdi, [r12+64]
    mov rsi, r13
    mov rcx, r14
    rep movsb
    mov rdi, [r12+88]
    mov rcx, [r12+96]
    shr rcx, 3
    xor eax, eax
    rep stosq
    mov rax, [r12+64]
    mov [r12+200], rax
    mov [r12+208], r14
    mov [r12+80], r14
    inc qword ptr [r12+192]
    mov qword ptr [r12+216], 0
    mov qword ptr [r12+248], 0
    mov qword ptr [r12+56], 1
    mov qword ptr [r12+168], 0
    mov qword ptr [r12+176], 0
    jmp .Lbg_invoke_loop
/* Callback is observational and cannot replace any effect or child result. */
.Lbg_emit:
    W_ENTER
    mov rbx, [r12+40]
    test rbx, rbx
    jz .Lbg_emit_ok
    mov rdi, [r12+48]
    mov rsi, r12
    call rbx
    jmp .Lbg_emit_return
.Lbg_emit_ok:
    xor eax, eax
.Lbg_emit_return:
    W_LEAVE

.Lbg_invoke_loop:
    inc qword ptr [r12+248]
    jz .Lbg_invoke_failed
    mov rdi, [r12+104]
    mov rcx, [r12+112]
    shr rcx, 3
    mov rax, 0xa5a5a5a5a5a5a5a5
    rep stosq
    mov edx, 1
    mov rcx, [r12+200]
    mov r8, [r12+208]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    mov edx, 10
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    mov edx, 12
    mov rcx, [r12+104]
    mov r8, [r12+112]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    mov rdi, [r12+200]
    mov rsi, [r12+208]
    mov rdx, [r12+104]
    mov rcx, [r12+112]
    mov r8, [r12+88]
    mov r9, [r12+96]
    call qword ptr [r12+16]
    mov [r12+176], rax
    mov edx, 2
    mov rcx, [r12+104]
    mov r8, [r12+112]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    mov edx, 11
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    cmp qword ptr [r12+176], 64
    jne .Lbg_invoke_failed
    mov rbp, [r12+104]
    mov rax, 0x313030524a554248
    cmp [rbp], rax
    jne .Lbg_invoke_failed
    mov rax, [r12+112]
    sub rax, 64
    cmp [rbp+56], rax
    ja .Lbg_invoke_failed
    mov rbx, [rbp+8]
    cmp rbx, 5
    ja .Lbg_invoke_failed
    test rbx, rbx
    jz .Lbg_invoke_final
    cmp rbx, 4
    jae .Lbg_invoke_growth
    cmp rbx, 2
    jne .Lbg_invoke_failed
    mov rax, [r12+216]
    inc rax
    jz .Lbg_invoke_failed
    cmp [rbp+16], rax
    jne .Lbg_invoke_failed
    mov [r12+216], rax
    jmp .Lbg_invoke_child


.Lbg_invoke_child:
    mov rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+48]
    jnz .Lbg_invoke_failed
    mov edx, 5
    lea rcx, [rbp+64]
    mov r8, [rbp+56]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    mov rbx, [rbp+24]
    cmp rbx, 1
    je .Lbg_child_bytes
    cmp qword ptr [rbp+56], 64
    jb .Lbg_invoke_failed
    cmp rbx, 2
    jne .Lbg_child_policy
    cmp qword ptr [r12+384], 1
    jne .Lbg_invoke_failed
    lea rax, [rip+.Lbg_value]
    mov [r12+320], rax
    mov rax, 0x313051534a595048
    cmp [rbp+64], rax
    jne .Lbg_invoke_failed
    jmp .Lbg_child_value_extent
.Lbg_child_policy:
    cmp rbx, 3
    jne .Lbg_invoke_failed
    cmp qword ptr [r12+384], 2
    jne .Lbg_invoke_failed
    lea rax, [rip+.Lbg_policy]
    mov [r12+320], rax
    mov rax, 0x3130305652554248
    cmp [rbp+64], rax
    jne .Lbg_invoke_failed
.Lbg_child_value_extent:
    mov rax, [rbp+80]
    add rax, [rbp+88]
    jc .Lbg_invoke_failed
    mov rbx, rax
    imul rax, rax, 4
    jo .Lbg_invoke_failed
    mov rcx, [rbp+56]
    sub rcx, 64
    cmp rax, rcx
    jne .Lbg_invoke_failed
    imul rax, rbx, 24
    jo .Lbg_invoke_failed
    add rax, 128
    jc .Lbg_invoke_failed
    cmp rax, 4096
    jae .Lbg_child_value_out
    mov eax, 4096
.Lbg_child_value_out:
    mov [r12+328], rax
    imul rax, rbx, 72
    jo .Lbg_invoke_failed
    add rax, 16480
    jc .Lbg_invoke_failed
    mov [r12+336], rax
    jmp .Lbg_child_buffers
.Lbg_child_bytes:
    lea rax, [rip+.Lbg_bytes]
    mov [r12+320], rax
    mov rax, [rbp+56]
    imul rax, rax, 4
    jo .Lbg_invoke_failed
    add rax, 64
    jc .Lbg_invoke_failed
    cmp rax, 512
    jae .Lbg_child_bytes_out
    mov eax, 512
.Lbg_child_bytes_out:
    mov [r12+328], rax
    mov qword ptr [r12+336], 1024
.Lbg_child_buffers:
    cmp qword ptr [r12+328], W_MAX_OUT
    ja .Lbg_invoke_failed
    cmp qword ptr [r12+336], W_MAX_WORK
    ja .Lbg_invoke_failed
    lea rdi, [r12+448]
    mov rsi, [r12+328]
    call .Lbg_grow
    test eax, eax
    jnz .Lbg_invoke_resource
    lea rdi, [r12+464]
    mov rsi, [r12+336]
    call .Lbg_grow
    test eax, eax
    jnz .Lbg_invoke_resource
    mov rdi, [r12+448]
    mov rcx, [r12+328]
    mov eax, 0xa5
    rep stosb
    mov rdi, [r12+464]
    mov rcx, [r12+336]
    xor eax, eax
    rep stosb
    mov edx, 13
    mov rcx, [r12+448]
    mov r8, [r12+328]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    mov edx, 14
    mov rcx, [r12+464]
    mov r8, [r12+336]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    lea rdi, [rbp+64]
    mov rsi, [rbp+56]
    mov rdx, [r12+448]
    mov rcx, [r12+328]
    mov r8, [r12+464]
    mov r9, [r12+336]
    call qword ptr [r12+320]
    cmp rax, 64
    jb .Lbg_invoke_failed
    cmp rax, [r12+328]
    ja .Lbg_invoke_failed
    mov [r12+232], rax
    mov [r12+240], rax
    mov edx, 6
    mov rcx, [r12+448]
    mov r8, [r12+328]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    mov edx, 7
    mov rcx, [r12+464]
    mov r8, [r12+336]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    lea rdi, [r12+120]
    mov rsi, [r12+240]
    add rsi, 96
    call .Lbg_grow
    test eax, eax
    jnz .Lbg_invoke_resource
    mov rdi, [r12+120]
    add rdi, 96
    mov rsi, [r12+448]
    mov rcx, [r12+240]
    rep movsb
    jmp .Lbg_invoke_reply
.Lbg_invoke_reply:
    mov rbx, [r12+120]
    mov rax, 0x313030514a554248
    mov [rbx], rax
    mov qword ptr [rbx+8], 2
    mov rax, [r12+216]
    mov [rbx+16], rax
    mov rax, [r12+232]
    mov [rbx+24], rax
    mov qword ptr [rbx+32], 0
    mov qword ptr [rbx+40], 0
    mov qword ptr [rbx+48], 0
    mov qword ptr [rbx+56], 0
    mov qword ptr [rbx+64], 0
    mov qword ptr [rbx+72], 0
    mov qword ptr [rbx+80], 0
    mov rax, [r12+240]
    cmp rax, [r12+128]
    ja .Lbg_invoke_failed
    mov [rbx+88], rax
    add rax, 96
    cmp rax, [r12+128]
    ja .Lbg_invoke_failed
    mov [r12+200], rbx
    mov [r12+208], rax
    mov edx, 9
    mov rcx, rbx
    mov r8, rax
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    jmp .Lbg_invoke_loop
.Lbg_invoke_growth:
    mov rax, [rbp+16]
    or rax, [rbp+24]
    or rax, [rbp+40]
    or rax, [rbp+48]
    or rax, [rbp+56]
    jnz .Lbg_invoke_failed
    mov r13, [rbp+32]
    cmp rbx, 4
    jne .Lbg_invoke_output_growth
    cmp r13, [r12+96]
    jbe .Lbg_invoke_failed
    cmp r13, W_MAX_WORK
    ja .Lbg_invoke_failed
    mov edx, 3
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    lea rdi, [r12+88]
    mov rsi, r13
    call .Lbg_grow
    test eax, eax
    jnz .Lbg_invoke_resource
    mov edx, 4
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbg_emit
    test rax, rax
    jnz .Lbg_invoke_failed
    jmp .Lbg_invoke_loop
.Lbg_invoke_output_growth:
    cmp r13, [r12+112]
    jbe .Lbg_invoke_failed
    cmp r13, W_MAX_OUT
    ja .Lbg_invoke_failed
    lea rdi, [r12+104]
    mov rsi, r13
    call .Lbg_grow
    test eax, eax
    jnz .Lbg_invoke_resource
    jmp .Lbg_invoke_loop

.Lbg_invoke_final:
    mov rax, [rbp+24]
    or rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+48]
    jnz .Lbg_invoke_failed
    mov rax, [rbp+16]
    cmp [r12+216], rax
    jne .Lbg_invoke_failed
    cmp qword ptr [rbp+56], 64
    jb .Lbg_invoke_failed
    mov rax, [rbp+56]
    add rax, 64
    mov [r12+168], rax
    mov qword ptr [r12+56], 2
    mov eax, 64
    jmp .Lbg_invoke_return
.Lbg_invoke_resource:
    mov eax, W_RESOURCE
    jmp .Lbg_invoke_record_failure
.Lbg_invoke_failed:
    mov eax, W_INVALID
.Lbg_invoke_record_failure:
    mov [r12+176], rax
    mov qword ptr [r12+56], 3
    mov qword ptr [r12+168], 0
    jmp .Lbg_invoke_return
.Lbg_invoke_busy:
    mov eax, W_BUSY
    jmp .Lbg_invoke_return
.Lbg_invoke_reject:
    mov eax, W_INVALID
.Lbg_invoke_return:
    W_LEAVE

/* Fixed HIA image entries, bound by the complete build manifest. */
.balign 16
.Lbg_json:
    .byte 0xe9
.global binary_upload_graph_json_call_displacement
binary_upload_graph_json_call_displacement:
    .long 0
.balign 16
.Lbg_receipt:
    .byte 0xe9
.global binary_upload_graph_receipt_call_displacement
binary_upload_graph_receipt_call_displacement:
    .long 0
.balign 16
.Lbg_bytes:
    .byte 0xe9
.global binary_upload_graph_bytes_call_displacement
binary_upload_graph_bytes_call_displacement:
    .long 0
.balign 16
.Lbg_value:
    .byte 0xe9
.global binary_upload_graph_value_call_displacement
binary_upload_graph_value_call_displacement:
    .long 0
.balign 16
.Lbg_policy:
    .byte 0xe9
.global binary_upload_graph_policy_call_displacement
binary_upload_graph_policy_call_displacement:
    .long 0

.section .note.GNU-stack,"",@progbits
