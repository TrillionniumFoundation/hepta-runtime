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
.equ W_MAX_WORK, 1342177280
.equ W_MAX_OUT, 536870912
.equ W_MAX_INPUT, 16777216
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
binary_upload_json_create_flat:
    lea rdx, [rip+.Lbg_json]
    mov ecx, 1
    jmp .Lbg_create
.global binary_upload_receipt_create
binary_upload_receipt_create:
binary_upload_receipt_create_flat:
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
    call binary_upload_graph_destroy_flat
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
binary_upload_graph_release_flat:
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
binary_upload_graph_output_flat:
    call .Lbg_validate
    test eax, eax
    jnz .Lbg_get_bad
    cmp qword ptr [rdi+56], 2
    jne .Lbg_get_bad
    mov rax, [rdi+104]
    ret
.global binary_upload_graph_output_length
binary_upload_graph_output_length:
binary_upload_graph_output_length_flat:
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
binary_upload_graph_destroy_flat:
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
binary_upload_graph_invoke_flat:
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
binary_upload_graph_json_call_displacement_flat:
    .long 0
.balign 16
.Lbg_receipt:
    .byte 0xe9
.global binary_upload_graph_receipt_call_displacement
binary_upload_graph_receipt_call_displacement:
binary_upload_graph_receipt_call_displacement_flat:
    .long 0
.balign 16
.Lbg_bytes:
    .byte 0xe9
.global binary_upload_graph_bytes_call_displacement
binary_upload_graph_bytes_call_displacement:
binary_upload_graph_bytes_call_displacement_flat:
    .long 0
.balign 16
.Lbg_value:
    .byte 0xe9
.global binary_upload_graph_value_call_displacement
binary_upload_graph_value_call_displacement:
binary_upload_graph_value_call_displacement_flat:
    .long 0
.balign 16
.Lbg_policy:
    .byte 0xe9
.global binary_upload_graph_policy_call_displacement
binary_upload_graph_policy_call_displacement:
binary_upload_graph_policy_call_displacement_flat:
    .long 0

.section .note.GNU-stack,"",@progbits

/* Copyright 2026 Muvon Un Limited
 * SPDX-License-Identifier: Apache-2.0
 * Fixed metadata syscall capability. All file policy and JSON stay in HIA.
 * Immutable image entries and the journal callback are trusted graph bindings.
 */
.intel_syntax noprefix
.section .text
.macro UM_ENTER
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
.endm
.macro UM_LEAVE
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.endm
.equ UM_MAGIC, 0x313049434d4e4948 /* HINMCI01 */
.equ UM_INVALID, 0xffffffff
.equ UM_BUSY, 0xfffffffd
.equ UM_RESOURCE, 0xfffffffc
.equ UM_MAX_WORK, 268435456
.equ UM_MAX_OUT, 134217728
.equ UM_MAX_INPUT, 16777216
.equ UM_REPLY_CAP, 4096
.equ UM_CHILD_OUT, 4096

/* rdi nonzero page-aligned capacity; return a zeroed RW arena plus an inaccessible
 * final guard page. No input bytes select a mapping or a code entry. */
.Lbm_map:
    test rdi, rdi
    jz .Lbm_map_bad
    test rdi, 4095
    jnz .Lbm_map_bad
    cmp rdi, UM_MAX_WORK
    ja .Lbm_map_bad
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
    jae .Lbm_map_done
    push rax
    lea rdi, [rax+rbx]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    jnz .Lbm_map_guard_failed
    pop rax
    jmp .Lbm_map_done
.Lbm_map_guard_failed:
    pop rdi
    lea rsi, [rbx+4096]
    mov eax, 11
    syscall
    mov rax, -12
.Lbm_map_done:
    pop rbx
    ret
.Lbm_map_bad:
    mov rax, -22
    ret

/* Grow a pointer/capacity pair in a private context. rdi points to the pair,
 * rsi is the required extent. Every old byte is copied, the extension is zero.
 * The old mapping is retired only after allocation and copy are complete. */
.Lbm_grow:
    UM_ENTER
    mov r12, rdi
    mov r13, rsi
    test r13, r13
    jz .Lbm_grow_bad
    cmp r13, UM_MAX_WORK
    ja .Lbm_grow_bad
    add r13, 4095
    jc .Lbm_grow_bad
    and r13, -4096
    cmp r13, [r12+8]
    jbe .Lbm_grow_ok
    mov rdi, r13
    call .Lbm_map
    cmp rax, -4095
    jae .Lbm_grow_resource
    mov r14, rax
    mov rdi, rax
    mov rsi, [r12]
    mov rcx, [r12+8]
    test rcx, rcx
    jz .Lbm_grow_install
    test rsi, rsi
    jz .Lbm_grow_new_failed
    rep movsb
    mov rdi, [r12]
    mov rsi, [r12+8]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbm_grow_new_failed
.Lbm_grow_install:
    mov [r12], r14
    mov [r12+8], r13
.Lbm_grow_ok:
    xor eax, eax
    jmp .Lbm_grow_done
.Lbm_grow_new_failed:
    mov rdi, r14
    lea rsi, [r13+4096]
    mov eax, 11
    syscall
.Lbm_grow_resource:
    mov eax, UM_RESOURCE
    jmp .Lbm_grow_done
.Lbm_grow_bad:
    mov eax, UM_INVALID
.Lbm_grow_done:
    UM_LEAVE

/* Fixed graph: callback, callback context, one process orphan pool,
 * and the borrowed process-wide serialized entropy context. */
.global binary_upload_meta_create
binary_upload_meta_create:
binary_upload_meta_create_flat:
    UM_ENTER
    mov r13, rdi
    mov r14, rsi
    mov r15, rdx
    mov rbx, rcx
    test r15, r15
    jz .Lbm_create_bad
    test r15, 4095
    jnz .Lbm_create_bad
    movabs rax, 0x31303050524f5048
    cmp [r15], rax
    jne .Lbm_create_bad
    cmp qword ptr [r15+8], 4096
    jne .Lbm_create_bad
    test rbx, rbx
    jz .Lbm_create_bad
    test rbx, 4095
    jnz .Lbm_create_bad
    movabs rax, 0x31304943544e4548
    cmp [rbx], rax
    jne .Lbm_create_bad
    cmp qword ptr [rbx+8], 4096
    jne .Lbm_create_bad
    cmp qword ptr [rbx+56], 0
    jne .Lbm_create_bad
    cmp [rbx+376], r15
    jne .Lbm_create_bad
    mov eax, 39
    syscall
    cmp [r15+16], rax
    jne .Lbm_create_bad
    cmp [rbx+384], rax
    jne .Lbm_create_bad
    mov edi, 4096
    call .Lbm_map
    cmp rax, -4095
    jae .Lbm_create_return
    mov r12, rax
    mov rax, UM_MAGIC
    mov [r12], rax
    mov qword ptr [r12+8], 4096
    lea rax, [rip+.Lbm_body]
    mov [r12+16], rax
    mov [r12+40], r13
    mov [r12+48], r14
    mov [r12+376], r15
    mov [r12+408], rbx
    mov rax, [r15+16]
    mov [r12+480], rax
    lea rdi, [r12+256]
    mov rax, -1
    mov ecx, 8
    rep stosq
    lea rdi, [r12+88]
    mov esi, 8192
    call .Lbm_grow
    test eax, eax
    jnz .Lbm_create_fail
    lea rdi, [r12+104]
    mov esi, 4096
    call .Lbm_grow
    test eax, eax
    jnz .Lbm_create_fail
    lea rdi, [r12+120]
    mov esi, 6291553
    call .Lbm_grow
    test eax, eax
    jnz .Lbm_create_fail
    lea rdi, [r12+448]
    mov esi, 4096
    call .Lbm_grow
    test eax, eax
    jnz .Lbm_create_fail
    mov rax, [r12+448]
    mov [r12+136], rax
    lea rdi, [r12+464]
    mov esi, 4096
    call .Lbm_grow
    test eax, eax
    jnz .Lbm_create_fail
    mov rax, [r12+464]
    mov [r12+144], rax
    mov rdi, r13
    mov rsi, r14
    mov rdx, r15
    call binary_upload_json_create_flat
    cmp rax, -4095
    jae .Lbm_create_fail
    mov [r12+384], rax
    mov rdi, r13
    mov rsi, r14
    mov rdx, r15
    call binary_upload_receipt_create_flat
    cmp rax, -4095
    jae .Lbm_create_fail
    mov [r12+392], rax
    mov rax, r12
    jmp .Lbm_create_return
.Lbm_create_bad:
    mov rax, -22
    jmp .Lbm_create_return
.Lbm_create_fail:
    mov rdi, r12
    call binary_upload_meta_destroy_flat
    mov rax, -12
.Lbm_create_return:
    UM_LEAVE

/* Callback is observational and cannot replace any effect or child result. */
.Lbm_emit:
    UM_ENTER
    mov rbx, [r12+40]
    test rbx, rbx
    jz .Lbm_emit_ok
    mov rdi, [r12+48]
    mov rsi, r12
    call rbx
    jmp .Lbm_emit_return
.Lbm_emit_ok:
    xor eax, eax
.Lbm_emit_return:
    UM_LEAVE

.global binary_upload_meta_release
binary_upload_meta_release:
binary_upload_meta_release_flat:
    mov rax, UM_MAGIC
    cmp [rdi], rax
    jne .Lbm_release_bad
    cmp qword ptr [rdi+8], 4096
    jne .Lbm_release_bad
    cmp qword ptr [rdi+56], 2
    jne .Lbm_release_bad
    mov rax, [rdi+184]
    or rax, [rdi+344]
    or rax, [rdi+352]
    or rax, [rdi+360]
    or rax, [rdi+368]
    or rax, [rdi+576]
    or rax, [rdi+584]
    or rax, [rdi+592]
    jnz .Lbm_release_bad
    mov qword ptr [rdi+56], 0
    mov qword ptr [rdi+168], 0
    mov qword ptr [rdi+176], 0
    xor eax, eax
    ret
.Lbm_release_bad:
    mov eax, UM_INVALID
    ret

/* Shared pool and entropy context are never disposed by a write context. */
.global binary_upload_meta_destroy
binary_upload_meta_destroy:
binary_upload_meta_destroy_flat:
    UM_ENTER
    mov r12, rdi
    mov rax, UM_MAGIC
    cmp [r12], rax
    jne .Lbm_destroy_bad
    cmp qword ptr [r12+8], 4096
    jne .Lbm_destroy_bad
    mov rax, [r12+56]
    cmp rax, 1
    je .Lbm_destroy_busy
    cmp rax, 2
    je .Lbm_destroy_busy
    cmp rax, 3
    ja .Lbm_destroy_bad
    mov rdi, [r12+384]
    test rdi, rdi
    jz .Lbm_destroy_publish
    call binary_upload_graph_destroy_flat
    test rax, rax
    jnz .Lbm_destroy_resource
    mov qword ptr [r12+384], 0
.Lbm_destroy_publish:
    mov rdi, [r12+392]
    test rdi, rdi
    jz .Lbm_destroy_owned
    call binary_upload_graph_destroy_flat
    test rax, rax
    jnz .Lbm_destroy_resource
    mov qword ptr [r12+392], 0
.Lbm_destroy_owned:
    xor ebx, ebx
.Lbm_destroy_fd:
    mov rdi, [r12+256+rbx*8]
    cmp rdi, -1
    je .Lbm_destroy_fd_next
    mov eax, 3
    syscall
    mov qword ptr [r12+256+rbx*8], -1
    mov qword ptr [r12+512+rbx*8], 0
.Lbm_destroy_fd_next:
    inc ebx
    cmp ebx, 8
    jb .Lbm_destroy_fd
    mov qword ptr [r12+184], 0
    lea r13, [rip+.Lbm_pairs]
    mov ebx, 7
.Lbm_destroy_pair:
    mov r14, [r13]
    mov rdi, [r12+r14]
    test rdi, rdi
    jz .Lbm_destroy_pair_next
    mov rsi, [r12+r14+8]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbm_destroy_resource
    mov qword ptr [r12+r14], 0
    mov qword ptr [r12+r14+8], 0
.Lbm_destroy_pair_next:
    add r13, 8
    dec ebx
    jnz .Lbm_destroy_pair
    mov rdi, r12
    mov esi, 8192
    mov eax, 11
    syscall
    jmp .Lbm_destroy_return
.Lbm_destroy_busy:
    mov eax, UM_BUSY
    jmp .Lbm_destroy_return
.Lbm_destroy_resource:
    mov eax, UM_RESOURCE
    jmp .Lbm_destroy_return
.Lbm_destroy_bad:
    mov eax, UM_INVALID
.Lbm_destroy_return:
    UM_LEAVE
.balign 8
.Lbm_pairs:
    .quad 64,88,104,120,448,464,576

/* Only owned slots are returned; the parent is checked separately. */
.Lbm_fd_find:
    cmp rdi, 2147483647
    ja .Lbm_fd_find_bad
    cmp qword ptr [r12+184], 0
    je .Lbm_fd_find_bad
    xor eax, eax
.Lbm_fd_find_loop:
    cmp [r12+256+rax*8], rdi
    je .Lbm_fd_find_return
    inc eax
    cmp eax, 8
    jb .Lbm_fd_find_loop
.Lbm_fd_find_bad:
    mov rax, -1
.Lbm_fd_find_return:
    ret
.Lbm_name:
    test rsi, rsi
    jz .Lbm_name_bad
    mov rcx, rsi
    xor eax, eax
    repne scasb
    jne .Lbm_name_bad
    test rcx, rcx
    jnz .Lbm_name_bad
    xor eax, eax
    ret
.Lbm_name_bad:
    mov eax, UM_INVALID
    ret

.Lbm_scratch_map:
    test rdi, rdi
    jz .Lbm_scratch_map_bad
    test rdi, 4095
    jnz .Lbm_scratch_map_bad
    mov rax, 2147483648
    cmp rdi, rax
    ja .Lbm_scratch_map_bad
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
    jae .Lbm_scratch_map_done
    push rax
    lea rdi, [rax+rbx]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    jnz .Lbm_scratch_map_guard_failed
    pop rax
    jmp .Lbm_scratch_map_done
.Lbm_scratch_map_guard_failed:
    pop rdi
    lea rsi, [rbx+4096]
    mov eax, 11
    syscall
    mov rax, -12
.Lbm_scratch_map_done:
    pop rbx
    ret
.Lbm_scratch_map_bad:
    mov rax, -22
    ret


/* Closed effects. Registry provenance and fixed byte names, never HIA phases. */
.Lbm_capability:
    UM_ENTER
    mov qword ptr [r12+232], 0
    mov qword ptr [r12+240], 0
    cmp qword ptr [r12+352], 1
    jne .Lbm_cap_bad
    mov rbx, [rbp+24]
    cmp rbx, 14
    je .Lbm_cap_read_fields
    cmp qword ptr [rbp+48], 0
    jne .Lbm_cap_bad
    cmp rbx, 17
    je .Lbm_cap_reserve
    cmp rbx, 18
    je .Lbm_cap_release_scratch
    cmp rbx, 8
    je .Lbm_cap_seek_fields
    cmp rbx, 11
    je .Lbm_cap_write_fields
    cmp qword ptr [rbp+40], 0
    jne .Lbm_cap_bad
    cmp rbx, 1
    je .Lbm_cap_open
    cmp rbx, 7
    je .Lbm_cap_open
    cmp rbx, 13
    je .Lbm_cap_unlink
    cmp rbx, 15
    je .Lbm_cap_rename
    cmp qword ptr [rbp+56], 0
    jne .Lbm_cap_bad
    cmp rbx, 16
    je .Lbm_cap_parent_sync
    cmp rbx, 5
    je .Lbm_cap_geteuid
    jmp .Lbm_cap_owned
.Lbm_cap_seek_fields:
    mov rax, [rbp+40]
    cmp rax, 1
    jb .Lbm_cap_bad
    cmp rax, 2
    ja .Lbm_cap_bad
    cmp qword ptr [rbp+56], 0
    jne .Lbm_cap_bad
    jmp .Lbm_cap_owned
.Lbm_cap_write_fields:
    mov rax, [rbp+40]
    test rax, rax
    jz .Lbm_cap_bad
    cmp rax, [rbp+56]
    jne .Lbm_cap_bad
    jmp .Lbm_cap_owned
.Lbm_cap_read_fields:
    cmp qword ptr [rbp+56], 0
    jne .Lbm_cap_bad
    mov rax, [rbp+40]
    test rax, rax
    jz .Lbm_cap_bad
    cmp rax, 2147483647
    ja .Lbm_cap_bad
    mov rdx, [rbp+48]
    cmp rdx, rax
    ja .Lbm_cap_bad
    cmp rdx, 6291457
    ja .Lbm_cap_bad
.Lbm_cap_owned:
    mov rdi, [rbp+32]
    call .Lbm_fd_find
    cmp rax, -1
    je .Lbm_cap_bad
    mov r15, rax
    cmp rbx, 2
    je .Lbm_cap_stat
    cmp rbx, 3
    je .Lbm_cap_close
    cmp rbx, 4
    je .Lbm_cap_orphan
    mov rax, [r12+512+r15*8]
    cmp rbx, 11
    je .Lbm_cap_temp
    cmp rbx, 12
    je .Lbm_cap_temp
    cmp rax, 1
    jne .Lbm_cap_bad
    cmp rbx, 8
    je .Lbm_cap_seek
    cmp rbx, 9
    je .Lbm_cap_isatty
    cmp rbx, 14
    je .Lbm_cap_read
    jmp .Lbm_cap_bad
.Lbm_cap_temp:
    cmp rax, 3
    jne .Lbm_cap_bad
    cmp rbx, 11
    je .Lbm_cap_write
    jmp .Lbm_cap_fsync
.Lbm_cap_orphan:
    cmp qword ptr [r12+400], -1
    je .Lbm_cap_resource
    mov rdi, [r12+376]
    mov rsi, [rbp+32]
    mov rdx, r12
    mov rcx, [r12+192]
    call hia_process_orphans_append_flat
    test rax, rax
    jnz .Lbm_cap_resource
    mov qword ptr [r12+256+r15*8], -1
    mov qword ptr [r12+512+r15*8], 0
    dec qword ptr [r12+184]
    inc qword ptr [r12+400]
    jmp .Lbm_cap_ok
.Lbm_cap_open:
    mov rax, [rbp+32]
    cmp rax, [r12+344]
    jne .Lbm_cap_bad
    cmp qword ptr [r12+184], 8
    jae .Lbm_cap_bad
    xor r15d, r15d
.Lbm_cap_free_slot:
    cmp qword ptr [r12+256+r15*8], -1
    je .Lbm_cap_open_slot
    inc r15d
    cmp r15d, 8
    jb .Lbm_cap_free_slot
    jmp .Lbm_cap_bad
.Lbm_cap_open_slot:
    mov rax, [r12+88]
    lea rsi, [rax+8192]
    mov ecx, 83
    cmp rbx, 1
    je .Lbm_cap_open_name
    lea rsi, [rax+640]
    mov ecx, 51
.Lbm_cap_open_name:
    cmp [rbp+56], rcx
    jne .Lbm_cap_bad
    lea rdi, [rbp+64]
    repe cmpsb
    jne .Lbm_cap_bad
    lea rdi, [rbp+64]
    mov rsi, [rbp+56]
    call .Lbm_name
    test eax, eax
    jnz .Lbm_cap_bad
    mov rdi, [rbp+32]
    lea rsi, [rbp+64]
    mov edx, 657408
    cmp rbx, 1
    je .Lbm_cap_open_flags
    mov edx, 657601
.Lbm_cap_open_flags:
    mov r10d, 384
    mov eax, 257
    syscall
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lbm_cap_ok
    cmp rax, 2147483647
    ja .Lbm_cap_bad
    mov [r12+256+r15*8], rax
    mov eax, 1
    cmp rbx, 1
    je .Lbm_cap_open_role
    mov eax, 3
.Lbm_cap_open_role:
    mov [r12+512+r15*8], rax
    inc qword ptr [r12+184]
    jmp .Lbm_cap_ok
.Lbm_cap_stat:
    mov rdi, [r12+120]
    add rdi, 96
    xor eax, eax
    mov ecx, 18
    rep stosq
    mov rdi, [rbp+32]
    mov rsi, [r12+120]
    add rsi, 96
    mov eax, 5
    syscall
    mov [r12+232], rax
    test rax, rax
    jnz .Lbm_cap_ok
    mov qword ptr [r12+240], 144
    jmp .Lbm_cap_ok
.Lbm_cap_close:
    mov rdi, [rbp+32]
    mov eax, 3
    syscall
    mov [r12+232], rax
    mov qword ptr [r12+256+r15*8], -1
    mov qword ptr [r12+512+r15*8], 0
    dec qword ptr [r12+184]
    jmp .Lbm_cap_ok
.Lbm_cap_geteuid:
    cmp qword ptr [rbp+32], 0
    jne .Lbm_cap_bad
    mov eax, 107
    syscall
    mov [r12+232], rax
    jmp .Lbm_cap_ok
.Lbm_cap_seek:
    mov rdi, [rbp+32]
    xor esi, esi
    mov rdx, [rbp+40]
    mov eax, 8
    syscall
    mov [r12+232], rax
    jmp .Lbm_cap_ok
.Lbm_cap_isatty:
    mov rdi, [r12+120]
    add rdi, 96
    xor eax, eax
    mov ecx, 8
    rep stosq
    mov rdi, [rbp+32]
    mov esi, 0x802c542a
    mov rdx, [r12+120]
    add rdx, 96
    mov eax, 16
    syscall
    mov [r12+232], rax
    test rax, rax
    jnz .Lbm_cap_ok
    mov qword ptr [r12+240], 36
    jmp .Lbm_cap_ok
.Lbm_cap_write:
    mov rdi, [rbp+32]
    lea rsi, [rbp+64]
    mov rdx, [rbp+56]
    mov eax, 1
    syscall
    mov [r12+232], rax
    jmp .Lbm_cap_ok
.Lbm_cap_fsync:
    mov rdi, [rbp+32]
    mov eax, 74
    syscall
    mov [r12+232], rax
    jmp .Lbm_cap_ok
.Lbm_cap_unlink:
    mov rax, [rbp+32]
    cmp rax, [r12+344]
    jne .Lbm_cap_bad
    cmp qword ptr [rbp+56], 51
    jne .Lbm_cap_bad
    mov rsi, [r12+88]
    add rsi, 640
    lea rdi, [rbp+64]
    mov ecx, 51
    repe cmpsb
    jne .Lbm_cap_bad
    lea rdi, [rbp+64]
    mov esi, 51
    call .Lbm_name
    test eax, eax
    jnz .Lbm_cap_bad
    mov rdi, [rbp+32]
    lea rsi, [rbp+64]
    xor edx, edx
    mov eax, 263
    syscall
    mov [r12+232], rax
    jmp .Lbm_cap_ok
.Lbm_cap_rename:
    mov rax, [rbp+32]
    cmp rax, [r12+344]
    jne .Lbm_cap_bad
    cmp qword ptr [rbp+56], 134
    jne .Lbm_cap_bad
    mov rsi, [r12+88]
    add rsi, 640
    lea rdi, [rbp+64]
    mov ecx, 51
    repe cmpsb
    jne .Lbm_cap_bad
    mov rsi, [r12+88]
    add rsi, 8192
    mov ecx, 83
    repe cmpsb
    jne .Lbm_cap_bad
    lea rdi, [rbp+64]
    mov esi, 51
    call .Lbm_name
    test eax, eax
    jnz .Lbm_cap_bad
    lea rdi, [rbp+115]
    mov esi, 83
    call .Lbm_name
    test eax, eax
    jnz .Lbm_cap_bad
    mov rdi, [r12+344]
    lea rsi, [rbp+64]
    mov rdx, rdi
    lea r10, [rbp+115]
    mov eax, 264
    syscall
    mov [r12+232], rax
    jmp .Lbm_cap_ok
.Lbm_cap_parent_sync:
    mov rdi, [r12+344]
    cmp [rbp+32], rdi
    jne .Lbm_cap_bad
    mov eax, 74
    syscall
    mov [r12+232], rax
    jmp .Lbm_cap_ok
.Lbm_cap_read:
    mov r13, [r12+120]
    add r13, 96
    cmp qword ptr [rbp+40], 6291457
    jbe .Lbm_cap_read_do
    mov r13, [r12+576]
    test r13, r13
    jz .Lbm_cap_bad
    mov rax, [rbp+40]
    cmp rax, [r12+592]
    ja .Lbm_cap_bad
.Lbm_cap_read_do:
    mov rdi, [rbp+32]
    mov rsi, r13
    mov rdx, [rbp+40]
    xor eax, eax
    syscall
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lbm_cap_ok
    cmp rax, [rbp+40]
    ja .Lbm_cap_bad
    cmp rax, [rbp+48]
    jbe .Lbm_cap_read_prefix
    mov rax, [rbp+48]
.Lbm_cap_read_prefix:
    mov [r12+240], rax
    mov rdi, [r12+120]
    add rdi, 96
    cmp rdi, r13
    je .Lbm_cap_ok
    mov rsi, r13
    mov rcx, rax
    rep movsb
    jmp .Lbm_cap_ok
.Lbm_cap_reserve:
    mov rax, [rbp+32]
    or rax, [rbp+56]
    or rax, [r12+576]
    or rax, [r12+584]
    or rax, [r12+592]
    jnz .Lbm_cap_bad
    mov r13, [rbp+40]
    test r13, r13
    jz .Lbm_cap_bad
    cmp r13, 2147483647
    ja .Lbm_cap_bad
    lea rdi, [r13+4095]
    and rdi, -4096
    mov r14, rdi
    call .Lbm_scratch_map
    cmp rax, -4095
    jae .Lbm_cap_reserve_error
    mov [r12+576], rax
    mov [r12+584], r14
    mov [r12+592], r13
    jmp .Lbm_cap_ok
.Lbm_cap_reserve_error:
    mov [r12+232], rax
    jmp .Lbm_cap_ok
.Lbm_cap_release_scratch:
    mov rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+56]
    jnz .Lbm_cap_bad
    mov rdi, [r12+576]
    test rdi, rdi
    jz .Lbm_cap_bad
    mov rsi, [r12+584]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbm_cap_resource
    mov qword ptr [r12+576], 0
    mov qword ptr [r12+584], 0
    mov qword ptr [r12+592], 0
.Lbm_cap_ok:
    xor eax, eax
    jmp .Lbm_cap_done
.Lbm_cap_resource:
    mov eax, UM_RESOURCE
    jmp .Lbm_cap_done
.Lbm_cap_bad:
    mov eax, UM_INVALID
.Lbm_cap_done:
    UM_LEAVE
/* Fixed graph-only parent capability. Packet FD word is zero externally. */
.global binary_upload_meta_invoke_at
binary_upload_meta_invoke_at:
binary_upload_meta_invoke_at_flat:
    UM_ENTER
    mov r12, rdi
    mov r15, rsi
    mov r13, rdx
    mov r14, rcx
    cmp r15, 2147483647
    ja .Lbm_invoke_reject
    mov rax, UM_MAGIC
    cmp [r12], rax
    jne .Lbm_invoke_reject
    cmp qword ptr [r12+8], 4096
    jne .Lbm_invoke_reject
    cmp qword ptr [r12+56], 0
    jne .Lbm_invoke_busy
    mov rax, [r12+184]
    or rax, [r12+344]
    or rax, [r12+352]
    or rax, [r12+360]
    or rax, [r12+368]
    jnz .Lbm_invoke_reject
    cmp r14, 178
    jb .Lbm_invoke_reject
    cmp r14, UM_MAX_INPUT
    ja .Lbm_invoke_reject
    test r13, r13
    jz .Lbm_invoke_reject
    mov rax, 0x313030514d4e4948
    cmp [r13], rax
    jne .Lbm_invoke_reject
    cmp qword ptr [r13+8], 1
    jne .Lbm_invoke_reject
    mov rax, [r13+24]
    cmp rax, 1
    jb .Lbm_invoke_reject
    cmp rax, 3
    ja .Lbm_invoke_reject
    mov rax, [r13+16]
    or rax, [r13+32]
    or rax, [r13+56]
    or rax, [r13+64]
    or rax, [r13+72]
    or rax, [r13+80]
    or rax, [r12+576]
    or rax, [r12+584]
    or rax, [r12+592]
    jnz .Lbm_invoke_reject
    cmp qword ptr [r13+40], 82
    jne .Lbm_invoke_reject
    lea rax, [r14-96]
    cmp [r13+88], rax
    jne .Lbm_invoke_reject
    sub rax, 82
    cmp [r13+48], rax
    jne .Lbm_invoke_reject
    cmp qword ptr [r13+24], 1
    jne .Lbm_invoke_prior_ready
    test rax, rax
    jnz .Lbm_invoke_reject
.Lbm_invoke_prior_ready:
    cmp qword ptr [r12+192], -1
    je .Lbm_invoke_reject
    mov eax, 39
    syscall
    cmp [r12+480], rax
    jne .Lbm_invoke_reject
    mov rbx, [r12+384]
    cmp qword ptr [rbx+56], 0
    jne .Lbm_invoke_reject
    mov rbx, [r12+392]
    cmp qword ptr [rbx+56], 0
    jne .Lbm_invoke_reject
    mov rbx, [r12+408]
    cmp qword ptr [rbx+56], 0
    jne .Lbm_invoke_reject
    lea rdi, [r12+64]
    mov rsi, r14
    call .Lbm_grow
    test eax, eax
    jnz .Lbm_invoke_return
    mov rdi, [r12+64]
    mov rsi, r13
    mov rcx, r14
    rep movsb
    mov rax, [r12+64]
    mov [rax+32], r15
    mov [r12+344], r15
    mov qword ptr [r12+352], 1
    mov [r12+80], r14
    mov rax, [r13+24]
    mov [r12+600], rax
    mov rax, [r12+64]
    mov [r12+200], rax
    mov [r12+208], r14
    inc qword ptr [r12+192]
    mov qword ptr [r12+248], 0
    mov qword ptr [r12+56], 1
    mov qword ptr [r12+168], 0
    mov qword ptr [r12+176], 0
.Lbm_invoke_loop:
    inc qword ptr [r12+248]
    jz .Lbm_invoke_failed
    mov rdi, [r12+104]
    mov rcx, [r12+112]
    shr rcx, 3
    mov rax, 0xa5a5a5a5a5a5a5a5
    rep stosq
    mov edx, 1
    mov rcx, [r12+200]
    mov r8, [r12+208]
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_invoke_failed
    mov edx, 10
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_invoke_failed
    mov edx, 12
    mov rcx, [r12+104]
    mov r8, [r12+112]
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_invoke_failed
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
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_invoke_failed
    mov edx, 11
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_invoke_failed
    cmp qword ptr [r12+176], 64
    jne .Lbm_invoke_failed
    mov rbp, [r12+104]
    mov rax, 0x313030524d4e4948
    cmp [rbp], rax
    jne .Lbm_invoke_failed
    mov rax, [r12+112]
    sub rax, 64
    cmp [rbp+56], rax
    ja .Lbm_invoke_failed
    mov rbx, [rbp+8]
    cmp rbx, 5
    ja .Lbm_invoke_failed
    test rbx, rbx
    jz .Lbm_invoke_final
    cmp rbx, 3
    je .Lbm_invoke_final
    cmp rbx, 4
    jae .Lbm_invoke_growth
    mov rax, [rbp+16]
    mov [r12+216], rax
    mov rax, [rbp+24]
    mov [r12+224], rax
    cmp rbx, 2
    je .Lbm_invoke_child
    mov edx, 8
    mov rcx, rbp
    mov r8, [rbp+56]
    add r8, 64
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_invoke_failed
    call .Lbm_capability
    cmp eax, UM_RESOURCE
    je .Lbm_invoke_resource
    test eax, eax
    jnz .Lbm_invoke_failed
    jmp .Lbm_invoke_reply


.Lbm_invoke_child:
    mov rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+48]
    jnz .Lbm_invoke_failed
    cmp qword ptr [rbp+56], 96
    jb .Lbm_invoke_failed
    cmp qword ptr [rbp+72], 1
    jne .Lbm_invoke_failed
    cmp qword ptr [rbp+80], 0
    jne .Lbm_invoke_failed
    mov edx, 5
    lea rcx, [rbp+64]
    mov r8, [rbp+56]
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_invoke_failed
    mov rbx, [rbp+24]
    cmp rbx, 4
    je .Lbm_child_entropy
    cmp rbx, 5
    je .Lbm_child_json
    cmp rbx, 6
    jne .Lbm_invoke_failed
    cmp qword ptr [rbp+56], 160
    jb .Lbm_invoke_failed
    mov rax, 0x3130305152554248
    cmp [rbp+64], rax
    jne .Lbm_invoke_failed
    mov rax, [rbp+88]
    cmp rax, 2
    je .Lbm_child_receipt_ok
    cmp rax, 7
    jb .Lbm_invoke_failed
    cmp rax, 9
    ja .Lbm_invoke_failed
.Lbm_child_receipt_ok:
    mov rax, [r12+392]
    jmp .Lbm_child_graph
.Lbm_child_json:
    mov rax, 0x313030514a554248
    cmp [rbp+64], rax
    jne .Lbm_invoke_failed
    mov rax, [rbp+88]
    cmp rax, 1
    je .Lbm_child_json_operation_ok
    cmp rax, 3
    je .Lbm_child_json_operation_ok
    cmp rax, 4
    jne .Lbm_invoke_failed
    cmp qword ptr [r12+600], 3
    jne .Lbm_invoke_failed
.Lbm_child_json_operation_ok:
    cmp qword ptr [rbp+112], 20000
    jne .Lbm_invoke_failed
    mov rax, [r12+384]
.Lbm_child_graph:
    mov [r12+360], rax
    mov [r12+368], rbx
    mov rdi, rax
    lea rsi, [rbp+64]
    mov rdx, [rbp+56]
    call binary_upload_graph_invoke_flat
    cmp rax, 64
    jne .Lbm_invoke_failed
    mov rdi, [r12+360]
    mov rsi, [r12+368]
    jmp .Lbm_child_copied
.Lbm_child_entropy:
    cmp qword ptr [rbp+56], 96
    jne .Lbm_invoke_failed
    mov rax, 0x31303051544e4548
    cmp [rbp+64], rax
    jne .Lbm_invoke_failed
    cmp qword ptr [rbp+88], 2
    jne .Lbm_invoke_failed
    cmp qword ptr [rbp+96], 0
    jne .Lbm_invoke_failed
    mov rax, [r12+408]
    mov [r12+360], rax
    mov qword ptr [r12+368], 4
    mov rdi, rax
    lea rsi, [rbp+64]
    mov rdx, [rbp+56]
    call binary_entropy_invoke_flat
    cmp rax, 64
    jne .Lbm_invoke_failed
    mov rdi, [r12+408]
    mov esi, 4
.Lbm_child_copied:
    call .Lbm_copy_nested
    cmp eax, UM_RESOURCE
    je .Lbm_invoke_resource
    test eax, eax
    jnz .Lbm_invoke_failed
    jmp .Lbm_invoke_reply
.Lbm_invoke_reply:
    mov rbx, [r12+120]
    mov rax, 0x313030514d4e4948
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
    ja .Lbm_invoke_failed
    mov [rbx+88], rax
    add rax, 96
    cmp rax, [r12+128]
    ja .Lbm_invoke_failed
    mov [r12+200], rbx
    mov [r12+208], rax
    mov edx, 9
    mov rcx, rbx
    mov r8, rax
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_invoke_failed
    jmp .Lbm_invoke_loop
.Lbm_invoke_growth:
    mov rax, [rbp+16]
    or rax, [rbp+24]
    or rax, [rbp+40]
    or rax, [rbp+48]
    or rax, [rbp+56]
    jnz .Lbm_invoke_failed
    mov r13, [rbp+32]
    cmp rbx, 4
    jne .Lbm_invoke_output_growth
    cmp r13, [r12+96]
    jbe .Lbm_invoke_failed
    cmp r13, UM_MAX_WORK
    ja .Lbm_invoke_failed
    mov edx, 3
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_invoke_failed
    lea rdi, [r12+88]
    mov rsi, r13
    call .Lbm_grow
    test eax, eax
    jnz .Lbm_invoke_resource
    mov edx, 4
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_invoke_failed
    jmp .Lbm_invoke_loop
.Lbm_invoke_output_growth:
    cmp r13, [r12+112]
    jbe .Lbm_invoke_failed
    cmp r13, UM_MAX_OUT
    ja .Lbm_invoke_failed
    lea rdi, [r12+104]
    mov rsi, r13
    call .Lbm_grow
    test eax, eax
    jnz .Lbm_invoke_resource
    jmp .Lbm_invoke_loop
.Lbm_invoke_final:
    cmp qword ptr [r12+184], 0
    jne .Lbm_invoke_failed
    mov rax, [r12+360]
    or rax, [r12+368]
    or rax, [r12+576]
    or rax, [r12+584]
    or rax, [r12+592]
    jnz .Lbm_invoke_failed
    mov rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+48]
    jnz .Lbm_invoke_failed
    cmp qword ptr [rbp+8], 3
    je .Lbm_invoke_error
    cmp qword ptr [r12+600], 1
    jne .Lbm_final_save
    cmp qword ptr [rbp+24], 1
    ja .Lbm_invoke_failed
    cmp qword ptr [rbp+56], 6291456
    ja .Lbm_invoke_failed
    cmp qword ptr [rbp+24], 0
    jne .Lbm_invoke_borrow
    cmp qword ptr [rbp+56], 0
    jne .Lbm_invoke_failed
    jmp .Lbm_invoke_borrow
.Lbm_final_save:
    cmp qword ptr [rbp+24], 0
    jne .Lbm_invoke_failed
    jmp .Lbm_invoke_borrow
.Lbm_invoke_error:
    cmp qword ptr [rbp+24], 0
    jne .Lbm_invoke_failed
    cmp qword ptr [rbp+56], 64
    jb .Lbm_invoke_failed
    mov rax, 0x3130305252554248
    cmp [rbp+64], rax
    jne .Lbm_error_original
    cmp qword ptr [rbp+72], 1
    jne .Lbm_invoke_failed
    cmp qword ptr [rbp+88], 1
    jne .Lbm_invoke_failed
    mov rax, [rbp+80]
    or rax, [rbp+96]
    or rax, [rbp+104]
    or rax, [rbp+112]
    jnz .Lbm_invoke_failed
    jmp .Lbm_error_extent
.Lbm_error_original:
    mov rax, 0x3130305344524248
    cmp [rbp+64], rax
    je .Lbm_invoke_error_magic
    mov rax, 0x3130305253444d48
    cmp [rbp+64], rax
    je .Lbm_invoke_error_magic
    mov rax, 0x3130305245534f48 /* HOSER001 */
    cmp [rbp+64], rax
    jne .Lbm_invoke_failed
.Lbm_invoke_error_magic:
    cmp qword ptr [rbp+72], 3
    jne .Lbm_invoke_failed
.Lbm_error_extent:
    mov rax, [rbp+56]
    sub rax, 64
    cmp [rbp+120], rax
    jne .Lbm_invoke_failed
.Lbm_invoke_borrow:
    mov qword ptr [r12+344], 0
    mov qword ptr [r12+352], 0
    mov rax, [rbp+56]
    add rax, 64
    mov [r12+168], rax
    mov qword ptr [r12+56], 2
    mov eax, 64
    jmp .Lbm_invoke_return
.Lbm_invoke_resource:
    mov eax, UM_RESOURCE
    jmp .Lbm_invoke_record_failure
.Lbm_invoke_failed:
    mov eax, UM_INVALID
.Lbm_invoke_record_failure:
    mov [r12+176], rax
    /* A private allocation/observer failure cannot leave a child output loan.
     * Child failures retain their own operable ledger until context teardown. */
    mov rdi, [r12+360]
    test rdi, rdi
    jz .Lbm_failure_recorded
    cmp qword ptr [rdi+56], 2
    jne .Lbm_failure_recorded
    mov rsi, [r12+368]
    call .Lbm_release_child
.Lbm_failure_recorded:
    mov qword ptr [r12+344], 0
    mov qword ptr [r12+352], 0
    mov qword ptr [r12+360], 0
    mov qword ptr [r12+368], 0
    mov qword ptr [r12+56], 3
    mov qword ptr [r12+168], 0
    mov rax, [r12+176]
    jmp .Lbm_invoke_return
.Lbm_invoke_busy:
    mov eax, UM_BUSY
    jmp .Lbm_invoke_return
.Lbm_invoke_reject:
    mov eax, UM_INVALID
.Lbm_invoke_return:
    UM_LEAVE

/* Copy all actual borrowed output before releasing its fixed child.
 * Shared entropy is released but never reset, destroyed or closed. */
.Lbm_copy_nested:
    UM_ENTER
    mov r14, rdi
    mov r15, rsi
    cmp qword ptr [r14+56], 2
    jne .Lbm_copy_bad
    mov r13, [r14+168]
    cmp r13, 64
    jb .Lbm_copy_bad
    cmp r13, UM_MAX_OUT
    ja .Lbm_copy_bad
    mov rax, [r14+104]
    test rax, rax
    jz .Lbm_copy_bad
    cmp r13, [r14+112]
    ja .Lbm_copy_bad
    mov rbx, [rax+56]
    add rbx, 64
    jc .Lbm_copy_bad
    cmp r13, rbx
    jne .Lbm_copy_bad
    lea rdi, [r12+120]
    lea rsi, [r13+96]
    call .Lbm_grow
    test eax, eax
    jnz .Lbm_copy_resource
    mov edx, 6
    mov rcx, [r14+104]
    mov r8, r13
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_copy_bad
    mov edx, 15
    mov rcx, r14
    mov r8d, 4096
    call .Lbm_emit
    test rax, rax
    jnz .Lbm_copy_bad
    mov rdi, [r12+120]
    add rdi, 96
    mov rsi, [r14+104]
    mov rcx, r13
    rep movsb
    mov [r12+232], r13
    mov [r12+240], r13
    mov rdi, r14
    mov rsi, r15
    call .Lbm_release_child
    test rax, rax
    jnz .Lbm_copy_bad
    mov qword ptr [r12+360], 0
    mov qword ptr [r12+368], 0
    xor eax, eax
    jmp .Lbm_copy_done
.Lbm_copy_resource:
    mov eax, UM_RESOURCE
    jmp .Lbm_copy_done
.Lbm_copy_bad:
    mov eax, UM_INVALID
.Lbm_copy_done:
    UM_LEAVE


.Lbm_release_child:
    cmp rsi, 4
    je .Lbm_release_entropy
    cmp rsi, 5
    je .Lbm_release_graph
    cmp rsi, 6
    je .Lbm_release_graph
    mov eax, UM_INVALID
    ret
.Lbm_release_entropy:
    jmp binary_entropy_release_flat
.Lbm_release_graph:
    jmp binary_upload_graph_release_flat

.global binary_upload_meta_output
binary_upload_meta_output:
binary_upload_meta_output_flat:
    cmp qword ptr [rdi+56], 2
    jne .Lbm_output_bad
    mov rax, [rdi+104]
    ret
.global binary_upload_meta_output_length
binary_upload_meta_output_length:
binary_upload_meta_output_length_flat:
    cmp qword ptr [rdi+56], 2
    jne .Lbm_output_bad
    mov rax, [rdi+168]
    ret
.Lbm_output_bad:
    xor eax,eax
    ret

.balign 16
.Lbm_body:
    .byte 0xe9
.global binary_upload_meta_body_call_displacement
binary_upload_meta_body_call_displacement:
binary_upload_meta_body_call_displacement_flat:
    .long 0
.section .note.GNU-stack,"",@progbits

/* Copyright 2026 Muvon Un Limited
 * SPDX-License-Identifier: Apache-2.0
 * Process-lifetime entropy capability. All random/cache/UUID policy is HIA.
 * Immutable image entries and the journal callback are trusted graph bindings.
 */
.intel_syntax noprefix
.section .text
.macro E_ENTER
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
.endm
.macro E_LEAVE
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.endm
.equ E_MAGIC, 0x31304943544e4548 /* HENTCI01 */
.equ E_INVALID, 0xffffffff
.equ E_BUSY, 0xfffffffd
.equ E_RESOURCE, 0xfffffffc
.equ E_MAX_WORK, 1048576
.equ E_MAX_OUT, 4096
.equ E_MAX_INPUT, 96
.equ E_REPLY_CAP, 4096

/* rdi nonzero page-aligned capacity; return a zeroed RW arena plus an inaccessible
 * final guard page. No input bytes select a mapping or a code entry. */
.Lentropy_map:
    test rdi, rdi
    jz .Lentropy_map_bad
    test rdi, 4095
    jnz .Lentropy_map_bad
    cmp rdi, E_MAX_WORK
    ja .Lentropy_map_bad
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
    jae .Lentropy_map_done
    push rax
    lea rdi, [rax+rbx]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    jnz .Lentropy_map_guard_failed
    pop rax
    jmp .Lentropy_map_done
.Lentropy_map_guard_failed:
    pop rdi
    lea rsi, [rbx+4096]
    mov eax, 11
    syscall
    mov rax, -12
.Lentropy_map_done:
    pop rbx
    ret
.Lentropy_map_bad:
    mov rax, -22
    ret

/* Grow a pointer/capacity pair in a private context. rdi points to the pair,
 * rsi is the required extent. Every old byte is copied, the extension is zero.
 * The old mapping is retired only after allocation and copy are complete. */
.Lentropy_grow:
    E_ENTER
    mov r12, rdi
    mov r13, rsi
    test r13, r13
    jz .Lentropy_grow_bad
    cmp r13, E_MAX_WORK
    ja .Lentropy_grow_bad
    add r13, 4095
    jc .Lentropy_grow_bad
    and r13, -4096
    cmp r13, [r12+8]
    jbe .Lentropy_grow_ok
    mov rdi, r13
    call .Lentropy_map
    cmp rax, -4095
    jae .Lentropy_grow_resource
    mov r14, rax
    mov rdi, rax
    mov rsi, [r12]
    mov rcx, [r12+8]
    test rcx, rcx
    jz .Lentropy_grow_install
    test rsi, rsi
    jz .Lentropy_grow_new_failed
    rep movsb
    mov rdi, [r12]
    mov rsi, [r12+8]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lentropy_grow_new_failed
.Lentropy_grow_install:
    mov [r12], r14
    mov [r12+8], r13
.Lentropy_grow_ok:
    xor eax, eax
    jmp .Lentropy_grow_done
.Lentropy_grow_new_failed:
    mov rdi, r14
    lea rsi, [r13+4096]
    mov eax, 11
    syscall
.Lentropy_grow_resource:
    mov eax, E_RESOURCE
    jmp .Lentropy_grow_done
.Lentropy_grow_bad:
    mov eax, E_INVALID
.Lentropy_grow_done:
    E_LEAVE


/* Fixed process graph: callback, callback context, shared orphan pool.
 * The returned context and its cache stay alive until process exit. */
.global binary_entropy_create
binary_entropy_create:
binary_entropy_create_flat:
    E_ENTER
    mov r13, rdi
    mov r14, rsi
    mov r15, rdx
    test r15, r15
    jz .Lentropy_create_bad
    test r15, 4095
    jnz .Lentropy_create_bad
    movabs rax, 0x31303050524f5048
    cmp [r15], rax
    jne .Lentropy_create_bad
    cmp qword ptr [r15+8], 4096
    jne .Lentropy_create_bad
    mov eax, 39
    syscall
    cmp [r15+16], rax
    jne .Lentropy_create_bad
    mov edi, 4096
    call .Lentropy_map
    cmp rax, -4095
    jae .Lentropy_create_return
    mov r12, rax
    mov rax, E_MAGIC
    mov [r12], rax
    mov qword ptr [r12+8], 4096
    lea rax, [rip+.Lentropy_body]
    mov [r12+16], rax
    mov [r12+40], r13
    mov [r12+48], r14
    mov [r12+376], r15
    mov rax, [r15+16]
    mov [r12+384], rax
    lea rdi, [r12+256]
    mov rax, -1
    mov ecx, 8
    rep stosq
    lea rdi, [r12+64]
    mov esi, 4096
    call .Lentropy_grow
    test eax, eax
    jnz .Lentropy_create_fail
    lea rdi, [r12+88]
    mov esi, 4096
    call .Lentropy_grow
    test eax, eax
    jnz .Lentropy_create_fail
    lea rdi, [r12+104]
    mov esi, 4096
    call .Lentropy_grow
    test eax, eax
    jnz .Lentropy_create_fail
    lea rdi, [r12+120]
    mov esi, E_REPLY_CAP
    call .Lentropy_grow
    test eax, eax
    jnz .Lentropy_create_fail
    mov rax, r12
    jmp .Lentropy_create_return
.Lentropy_create_bad:
    mov rax, -22
    jmp .Lentropy_create_return
.Lentropy_create_fail:
    /* No syscall capability has been exposed at this point. */
    lea r13, [rip+.Lentropy_pairs]
    mov ebx, 4
.Lentropy_create_unmap:
    mov r14, [r13]
    mov rdi, [r12+r14]
    test rdi, rdi
    jz .Lentropy_create_next
    mov rsi, [r12+r14+8]
    add rsi, 4096
    mov eax, 11
    syscall
.Lentropy_create_next:
    add r13, 8
    dec ebx
    jnz .Lentropy_create_unmap
    mov rdi, r12
    mov esi, 8192
    mov eax, 11
    syscall
    mov rax, -12
.Lentropy_create_return:
    E_LEAVE
.balign 8
.Lentropy_pairs:
    .quad 64,88,104,120

/* Full input/output/workspace observations are never substitute results. */
.Lentropy_emit:
    E_ENTER
    mov rbx, [r12+40]
    test rbx, rbx
    jz .Lentropy_emit_ok
    mov rdi, [r12+48]
    mov rsi, r12
    call rbx
    jmp .Lentropy_emit_return
.Lentropy_emit_ok:
    xor eax, eax
.Lentropy_emit_return:
    E_LEAVE

/* The single live descriptor, if any, is exactly the HIA-declared cache.
 * There is no public reset or destroy; a release retires only an output loan. */
.Lentropy_cache_check:
    mov rdx, [r12+88]
    test rdx, rdx
    jz .Lentropy_cache_bad
    movabs rax, 0x31303057544e4548 /* HENTW001 */
    cmp [rdx], rax
    jne .Lentropy_cache_fresh
    cmp qword ptr [rdx+8], 99
    jne .Lentropy_cache_bad
    cmp qword ptr [rdx+96], -1
    jne .Lentropy_cache_bad
    mov rdi, [rdx+72]
    jmp .Lentropy_cache_slots
.Lentropy_cache_fresh:
    cmp qword ptr [r12+192], 0
    jne .Lentropy_cache_bad
    cmp qword ptr [rdx], 0
    jne .Lentropy_cache_bad
    mov rdi, -1
.Lentropy_cache_slots:
    xor ecx, ecx
    xor r8d, r8d
.Lentropy_cache_loop:
    mov rax, [r12+256+rcx*8]
    cmp rax, -1
    je .Lentropy_cache_next
    cmp rax, 2147483647
    ja .Lentropy_cache_bad
    cmp rax, rdi
    jne .Lentropy_cache_bad
    inc r8d
.Lentropy_cache_next:
    inc ecx
    cmp ecx, 8
    jb .Lentropy_cache_loop
    cmp r8, [r12+184]
    jne .Lentropy_cache_bad
    cmp rdi, -1
    je .Lentropy_cache_empty
    cmp r8, 1
    jne .Lentropy_cache_bad
    xor eax, eax
    ret
.Lentropy_cache_empty:
    test r8, r8
    jnz .Lentropy_cache_bad
    xor eax, eax
    ret
.Lentropy_cache_bad:
    mov eax, E_INVALID
    ret

.global binary_entropy_release
binary_entropy_release:
binary_entropy_release_flat:
    E_ENTER
    mov r12, rdi
    mov rax, E_MAGIC
    cmp [r12], rax
    jne .Lentropy_release_bad
    cmp qword ptr [r12+8], 4096
    jne .Lentropy_release_bad
    mov eax, 39
    syscall
    cmp [r12+384], rax
    jne .Lentropy_release_bad
    cmp qword ptr [r12+56], 2
    jne .Lentropy_release_bad
    call .Lentropy_cache_check
    test eax, eax
    jnz .Lentropy_release_bad
    mov qword ptr [r12+168], 0
    mov qword ptr [r12+176], 0
    mov qword ptr [r12+56], 0
    xor eax, eax
    jmp .Lentropy_release_return
.Lentropy_release_bad:
    mov eax, E_INVALID
.Lentropy_release_return:
    E_LEAVE

.Lentropy_fd_find:
    cmp rdi, 2147483647
    ja .Lentropy_fd_find_bad
    cmp qword ptr [r12+184], 0
    je .Lentropy_fd_find_bad
    xor eax, eax
.Lentropy_fd_find_loop:
    cmp [r12+256+rax*8], rdi
    je .Lentropy_fd_find_return
    inc eax
    cmp eax, 8
    jb .Lentropy_fd_find_loop
.Lentropy_fd_find_bad:
    mov rax, -1
.Lentropy_fd_find_return:
    ret

/* Six fixed syscalls; there are no retries or cache-policy decisions here. */
.Lentropy_capability:
    E_ENTER
    mov qword ptr [r12+232], 0
    mov qword ptr [r12+240], 0
    cmp qword ptr [rbp+56], 0
    jne .Lentropy_cap_bad
    cmp qword ptr [rbp+48], 0
    jne .Lentropy_cap_bad
    mov rbx, [rbp+24]
    cmp rbx, 1
    je .Lentropy_cap_random
    cmp rbx, 2
    je .Lentropy_cap_open
    cmp rbx, 3
    jb .Lentropy_cap_bad
    cmp rbx, 6
    ja .Lentropy_cap_bad
    mov rdi, [rbp+32]
    call .Lentropy_fd_find
    cmp rax, -1
    je .Lentropy_cap_bad
    mov r15, rax
    cmp rbx, 5
    je .Lentropy_cap_read
    cmp qword ptr [rbp+40], 0
    jne .Lentropy_cap_bad
    cmp rbx, 3
    je .Lentropy_cap_stat
    cmp rbx, 4
    je .Lentropy_cap_close
    mov rax, [r12+88]
    mov rdx, [rbp+32]
    cmp [rax+72], rdx
    jne .Lentropy_cap_bad
    cmp qword ptr [r12+400], -1
    je .Lentropy_cap_resource
    mov rdi, [r12+376]
    mov rsi, [rbp+32]
    mov rdx, r12
    mov rcx, [r12+192]
    call hia_process_orphans_append_flat
    test rax, rax
    jnz .Lentropy_cap_resource
    mov qword ptr [r12+256+r15*8], -1
    dec qword ptr [r12+184]
    inc qword ptr [r12+400]
    jmp .Lentropy_cap_ok
.Lentropy_cap_random:
    cmp qword ptr [rbp+40], 0
    jne .Lentropy_cap_bad
    mov rsi, [rbp+32]
    test rsi, rsi
    jz .Lentropy_cap_bad
    cmp rsi, 16
    ja .Lentropy_cap_bad
    mov rdi, [r12+120]
    add rdi, 96
    xor edx, edx
    mov eax, 318
    syscall
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lentropy_cap_ok
    cmp rax, [rbp+32]
    ja .Lentropy_cap_bad
    mov [r12+240], rax
    jmp .Lentropy_cap_ok
.Lentropy_cap_open:
    mov rax, [rbp+32]
    or rax, [rbp+40]
    jnz .Lentropy_cap_bad
    cmp qword ptr [r12+184], 8
    jae .Lentropy_cap_bad
    xor r15d, r15d
.Lentropy_cap_free_slot:
    cmp qword ptr [r12+256+r15*8], -1
    je .Lentropy_cap_open_slot
    inc r15d
    cmp r15d, 8
    jb .Lentropy_cap_free_slot
    jmp .Lentropy_cap_bad
.Lentropy_cap_open_slot:
    mov rdi, -100
    lea rsi, [rip+.Lentropy_device]
    mov edx, 524288
    xor r10d, r10d
    mov eax, 257
    syscall
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lentropy_cap_ok
    cmp rax, 2147483647
    ja .Lentropy_cap_bad
    mov [r12+256+r15*8], rax
    inc qword ptr [r12+184]
    jmp .Lentropy_cap_ok
.Lentropy_cap_stat:
    mov rdi, [r12+120]
    add rdi, 96
    xor eax, eax
    mov ecx, 18
    rep stosq
    mov rdi, [rbp+32]
    mov rsi, [r12+120]
    add rsi, 96
    mov eax, 5
    syscall
    mov [r12+232], rax
    test rax, rax
    jnz .Lentropy_cap_ok
    mov qword ptr [r12+240], 144
    jmp .Lentropy_cap_ok
.Lentropy_cap_close:
    mov rax, [r12+88]
    mov rdi, [rbp+32]
    cmp [rax+96], rdi
    jne .Lentropy_cap_bad
    cmp [rax+72], rdi
    je .Lentropy_cap_bad
    mov eax, 3
    syscall
    mov [r12+232], rax
    mov qword ptr [r12+256+r15*8], -1
    dec qword ptr [r12+184]
    jmp .Lentropy_cap_ok
.Lentropy_cap_read:
    mov rax, [r12+88]
    mov rdi, [rbp+32]
    cmp [rax+72], rdi
    jne .Lentropy_cap_bad
    mov rdx, [rbp+40]
    test rdx, rdx
    jz .Lentropy_cap_bad
    cmp rdx, 16
    ja .Lentropy_cap_bad
    mov rsi, [r12+120]
    add rsi, 96
    xor eax, eax
    syscall
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lentropy_cap_ok
    cmp rax, [rbp+40]
    ja .Lentropy_cap_bad
    mov [r12+240], rax
.Lentropy_cap_ok:
    xor eax, eax
    jmp .Lentropy_cap_done
.Lentropy_cap_resource:
    mov eax, E_RESOURCE
    jmp .Lentropy_cap_done
.Lentropy_cap_bad:
    mov eax, E_INVALID
.Lentropy_cap_done:
    E_LEAVE
.Lentropy_device:
    .asciz "/dev/urandom"

/* invoke(context, immutable 96-byte start packet, length).
 * Admission never reads a descriptor or native entry from the packet. */
.global binary_entropy_invoke
binary_entropy_invoke:
binary_entropy_invoke_flat:
    E_ENTER
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rax, E_MAGIC
    cmp [r12], rax
    jne .Lentropy_invoke_reject
    cmp qword ptr [r12+8], 4096
    jne .Lentropy_invoke_reject
    mov eax, 39
    syscall
    cmp [r12+384], rax
    jne .Lentropy_invoke_reject
    cmp r14, 96
    jne .Lentropy_invoke_reject
    test r13, r13
    jz .Lentropy_invoke_reject
    movabs rax, 0x31303051544e4548 /* HENTQ001 */
    cmp [r13], rax
    jne .Lentropy_invoke_reject
    cmp qword ptr [r13+8], 1
    jne .Lentropy_invoke_reject
    mov rax, [r13+24]
    cmp rax, 1
    jb .Lentropy_invoke_reject
    cmp rax, 2
    ja .Lentropy_invoke_reject
    mov rax, [r13+16]
    or rax, [r13+32]
    or rax, [r13+40]
    or rax, [r13+48]
    or rax, [r13+56]
    or rax, [r13+64]
    or rax, [r13+72]
    or rax, [r13+80]
    or rax, [r13+88]
    jnz .Lentropy_invoke_reject
    cmp qword ptr [r12+192], -1
    je .Lentropy_invoke_reject
    xor eax, eax
    mov edx, 1
    lock cmpxchg [r12+56], rdx
    jnz .Lentropy_invoke_busy
    call .Lentropy_cache_check
    test eax, eax
    jnz .Lentropy_invoke_unadmit
    mov rdi, [r12+64]
    test rdi, rdi
    jz .Lentropy_invoke_unadmit
    cmp qword ptr [r12+72], 96
    jb .Lentropy_invoke_unadmit
    mov rsi, r13
    mov ecx, 96
    rep movsb
    mov qword ptr [r12+80], 96
    mov rax, [r12+64]
    mov [r12+200], rax
    mov qword ptr [r12+208], 96
    inc qword ptr [r12+192]
    mov qword ptr [r12+248], 0
    mov qword ptr [r12+168], 0
    mov qword ptr [r12+176], 0
    jmp .Lentropy_invoke_loop
.Lentropy_invoke_unadmit:
    mov qword ptr [r12+56], 0
    jmp .Lentropy_invoke_reject

.Lentropy_invoke_loop:
    inc qword ptr [r12+248]
    jz .Lentropy_invoke_failed
    mov rdi, [r12+104]
    mov rcx, [r12+112]
    shr rcx, 3
    mov rax, 0xa5a5a5a5a5a5a5a5
    rep stosq
    mov edx, 1
    mov rcx, [r12+200]
    mov r8, [r12+208]
    call .Lentropy_emit
    test rax, rax
    jnz .Lentropy_invoke_failed
    mov edx, 10
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lentropy_emit
    test rax, rax
    jnz .Lentropy_invoke_failed
    mov edx, 12
    mov rcx, [r12+104]
    mov r8, [r12+112]
    call .Lentropy_emit
    test rax, rax
    jnz .Lentropy_invoke_failed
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
    call .Lentropy_emit
    test rax, rax
    jnz .Lentropy_invoke_failed
    mov edx, 11
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lentropy_emit
    test rax, rax
    jnz .Lentropy_invoke_failed
    cmp qword ptr [r12+176], 64
    jne .Lentropy_invoke_failed
    mov rbp, [r12+104]
    mov rax, 0x31303052544e4548
    cmp [rbp], rax
    jne .Lentropy_invoke_failed
    mov rax, [r12+112]
    sub rax, 64
    cmp [rbp+56], rax
    ja .Lentropy_invoke_failed
    mov rbx, [rbp+8]
    cmp rbx, 5
    ja .Lentropy_invoke_failed
    test rbx, rbx
    jz .Lentropy_invoke_final
    cmp rbx, 3
    je .Lentropy_invoke_final
    cmp rbx, 4
    jae .Lentropy_invoke_growth
    mov rax, [rbp+16]
    mov [r12+216], rax
    mov rax, [rbp+24]
    mov [r12+224], rax
    cmp rbx, 2
    je .Lentropy_invoke_failed
    mov edx, 8
    mov rcx, rbp
    mov r8, [rbp+56]
    add r8, 64
    call .Lentropy_emit
    test rax, rax
    jnz .Lentropy_invoke_failed
    call .Lentropy_capability
    cmp eax, E_RESOURCE
    je .Lentropy_invoke_resource
    test eax, eax
    jnz .Lentropy_invoke_failed
    jmp .Lentropy_invoke_reply
.Lentropy_invoke_reply:
    mov rbx, [r12+120]
    mov rax, 0x31303051544e4548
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
    ja .Lentropy_invoke_failed
    mov [rbx+88], rax
    add rax, 96
    cmp rax, [r12+128]
    ja .Lentropy_invoke_failed
    mov [r12+200], rbx
    mov [r12+208], rax
    mov edx, 9
    mov rcx, rbx
    mov r8, rax
    call .Lentropy_emit
    test rax, rax
    jnz .Lentropy_invoke_failed
    jmp .Lentropy_invoke_loop
.Lentropy_invoke_growth:
    mov rax, [rbp+16]
    or rax, [rbp+24]
    or rax, [rbp+40]
    or rax, [rbp+48]
    or rax, [rbp+56]
    jnz .Lentropy_invoke_failed
    mov r13, [rbp+32]
    cmp rbx, 4
    jne .Lentropy_invoke_output_growth
    cmp r13, [r12+96]
    jbe .Lentropy_invoke_failed
    cmp r13, E_MAX_WORK
    ja .Lentropy_invoke_failed
    mov edx, 3
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lentropy_emit
    test rax, rax
    jnz .Lentropy_invoke_failed
    lea rdi, [r12+88]
    mov rsi, r13
    call .Lentropy_grow
    test eax, eax
    jnz .Lentropy_invoke_resource
    mov edx, 4
    mov rcx, [r12+88]
    mov r8, [r12+96]
    call .Lentropy_emit
    test rax, rax
    jnz .Lentropy_invoke_failed
    jmp .Lentropy_invoke_loop
.Lentropy_invoke_output_growth:
    cmp r13, [r12+112]
    jbe .Lentropy_invoke_failed
    cmp r13, E_MAX_OUT
    ja .Lentropy_invoke_failed
    lea rdi, [r12+104]
    mov rsi, r13
    call .Lentropy_grow
    test eax, eax
    jnz .Lentropy_invoke_resource
    jmp .Lentropy_invoke_loop

.Lentropy_invoke_final:
    call .Lentropy_cache_check
    test eax, eax
    jnz .Lentropy_invoke_failed
    mov rax, [rbp+24]
    or rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+48]
    jnz .Lentropy_invoke_failed
    cmp qword ptr [rbp+8], 3
    je .Lentropy_invoke_error
    mov rax, [r12+64]
    cmp qword ptr [rax+24], 1
    jne .Lentropy_invoke_uuid
    cmp qword ptr [rbp+56], 16
    jne .Lentropy_invoke_failed
    jmp .Lentropy_invoke_borrow
.Lentropy_invoke_uuid:
    cmp qword ptr [rbp+56], 32
    jne .Lentropy_invoke_failed
    jmp .Lentropy_invoke_borrow
.Lentropy_invoke_error:
    cmp qword ptr [rbp+56], 64
    jb .Lentropy_invoke_failed
    movabs rax, 0x3130305344524248 /* HBRDS001 */
    cmp [rbp+64], rax
    jne .Lentropy_invoke_failed
    cmp qword ptr [rbp+72], 3
    jne .Lentropy_invoke_failed
    mov rax, [rbp+56]
    sub rax, 64
    cmp [rbp+120], rax
    jne .Lentropy_invoke_failed
.Lentropy_invoke_borrow:
    mov rax, [rbp+56]
    add rax, 64
    mov [r12+168], rax
    mov qword ptr [r12+56], 2
    mov eax, 64
    jmp .Lentropy_invoke_return
.Lentropy_invoke_resource:
    mov eax, E_RESOURCE
    jmp .Lentropy_invoke_record_failure
.Lentropy_invoke_failed:
    mov eax, E_INVALID
.Lentropy_invoke_record_failure:
    /* Preserve every cache/candidate FD and all unfinished state. The graph
     * must never replay an application of unknown completion. */
    mov [r12+176], rax
    mov qword ptr [r12+56], 3
    mov qword ptr [r12+168], 0
    jmp .Lentropy_invoke_return
.Lentropy_invoke_busy:
    mov eax, E_BUSY
    jmp .Lentropy_invoke_return
.Lentropy_invoke_reject:
    mov eax, E_INVALID
.Lentropy_invoke_return:
    E_LEAVE

.balign 16
.global binary_entropy_body_call_displacement
.Lentropy_body:
    .byte 0xe9
binary_entropy_body_call_displacement:
binary_entropy_body_call_displacement_flat:
    .long 0
.section .note.GNU-stack,"",@progbits

/* Copyright 2026 Muvon Un Limited
 * Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Fixed process-lifetime orphan inventory. It never duplicates or closes an FD.
 * The calling fixed capability adapter must first verify its own opened token.
 */
.intel_syntax noprefix
.section .text
.macro OP_ENTER
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
.endm
.macro OP_LEAVE
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.endm

/* One zeroed RW page followed by an inaccessible page. */
.Lhpo_map:
    push rbx
    xor edi, edi
    mov esi, 8192
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .Lhpo_map_return
    mov rbx, rax
    lea rdi, [rax+4096]
    mov esi, 4096
    xor edx, edx
    mov eax, 10
    syscall
    test rax, rax
    jnz .Lhpo_map_guard_failed
    mov rax, rbx
    jmp .Lhpo_map_return
.Lhpo_map_guard_failed:
    mov rdi, rbx
    mov esi, 8192
    mov eax, 11
    syscall
    mov rax, -12
.Lhpo_map_return:
    pop rbx
    ret

/* No arguments. Returns a private pool pointer or raw negative Linux errno.
 * The pool and its records intentionally have no in-process destroy operation. */
.global hia_process_orphans_create
hia_process_orphans_create:
hia_process_orphans_create_flat:
    OP_ENTER
    call .Lhpo_map
    cmp rax, -4095
    jae .Lhpo_create_return
    mov r12, rax
    movabs rax, 0x31303050524f5048 /* HPORP001 */
    mov [r12], rax
    mov qword ptr [r12+8], 4096
    mov eax, 39
    syscall
    mov [r12+16], rax
    mov rax, r12
.Lhpo_create_return:
    OP_LEAVE

/* rdi=trusted pool, rsi=owned FD, rdx=origin context, rcx=origin generation.
 * Success appends exactly one immutable record and returns zero.
 * A negative return appends no record; the caller retains its token.
 * Neither success nor failure invokes close, dup, fcntl, open or an FD callback. */
.global hia_process_orphans_append
hia_process_orphans_append:
hia_process_orphans_append_flat:
    OP_ENTER
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    test r12, r12
    jz .Lhpo_append_bad
    test r12, 4095
    jnz .Lhpo_append_bad
    cmp r13, 2147483647
    ja .Lhpo_append_bad
    test r14, r14
    jz .Lhpo_append_bad
    test r15, r15
    jz .Lhpo_append_bad
    movabs rax, 0x31303050524f5048
    cmp [r12], rax
    jne .Lhpo_append_bad
    cmp qword ptr [r12+8], 4096
    jne .Lhpo_append_bad
    mov eax, 39
    syscall
    cmp [r12+16], rax
    jne .Lhpo_append_bad
.Lhpo_lock:
    xor eax, eax
    mov edx, 1
    lock cmpxchg dword ptr [r12+24], edx
    jz .Lhpo_locked
    lea rdi, [r12+24]
    mov esi, 128 /* FUTEX_WAIT_PRIVATE */
    mov edx, 1
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 202
    syscall
    pause
    jmp .Lhpo_lock
.Lhpo_locked:
    cmp qword ptr [r12+48], -1
    je .Lhpo_locked_overflow
    mov rbp, [r12+40]
    test rbp, rbp
    jz .Lhpo_new_page
    movabs rax, 0x3130304c524f5048 /* HPORL001 */
    cmp [rbp], rax
    jne .Lhpo_locked_bad
    cmp [rbp+8], r12
    jne .Lhpo_locked_bad
    cmp qword ptr [rbp+16], 0
    jne .Lhpo_locked_bad
    cmp qword ptr [rbp+24], 126
    ja .Lhpo_locked_bad
    jb .Lhpo_append_record
.Lhpo_new_page:
    call .Lhpo_map
    cmp rax, -4095
    jae .Lhpo_locked_map_failed
    mov rbx, rax
    movabs rax, 0x3130304c524f5048
    mov [rbx], rax
    mov [rbx+8], r12
    mov rax, [r12+48]
    inc rax
    mov [rbx+32], rax
    test rbp, rbp
    jz .Lhpo_first_page
    mov [rbp+16], rbx
    jmp .Lhpo_install_tail
.Lhpo_first_page:
    cmp qword ptr [r12+32], 0
    jne .Lhpo_new_page_bad
    mov [r12+32], rbx
.Lhpo_install_tail:
    mov [r12+40], rbx
    inc qword ptr [r12+56]
    mov rbp, rbx
.Lhpo_append_record:
    mov rcx, [rbp+24]
    shl rcx, 5
    lea rdx, [rbp+rcx+64]
    mov [rdx], r13
    mov [rdx+8], r14
    mov [rdx+16], r15
    mov rax, [r12+48]
    inc rax
    mov [rdx+24], rax
    mov [r12+48], rax
    inc qword ptr [rbp+24]
    xor ebx, ebx
    jmp .Lhpo_unlock
.Lhpo_new_page_bad:
    mov rdi, rbx
    mov esi, 8192
    mov eax, 11
    syscall
.Lhpo_locked_bad:
    mov rbx, -22
    jmp .Lhpo_unlock
.Lhpo_locked_overflow:
    mov rbx, -75
    jmp .Lhpo_unlock
.Lhpo_locked_map_failed:
    mov rbx, rax
    inc qword ptr [r12+64]
.Lhpo_unlock:
    xor eax, eax
    xchg dword ptr [r12+24], eax
    lea rdi, [r12+24]
    mov esi, 129 /* FUTEX_WAKE_PRIVATE */
    mov edx, 1
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 202
    syscall
    mov rax, rbx
    jmp .Lhpo_append_return
.Lhpo_append_bad:
    mov rax, -22
.Lhpo_append_return:
    OP_LEAVE

.section .note.GNU-stack,"",@progbits

.section .text
.global _start
.type _start,@function
_start:
    xor eax,eax
    ret
.size _start,.-_start
