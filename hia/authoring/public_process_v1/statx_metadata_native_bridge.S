/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Mechanical syscall/memory carrier for the unchanged statx metadata HIA.
 * No fallback, availability or FileAttr construction policy is implemented here.
 */
.intel_syntax noprefix
.section .text
.global runtime_statx_metadata_native
.hidden runtime_statx_metadata_native
.type runtime_statx_metadata_native, @function

/* Production expands to the actual syscall. Test-only scripted interception
 * uses the raw Linux register ABI and is absent from production text. */
.macro STATX_NATIVE_EFFECT
.ifdef HIA_STATX_NATIVE_SCRIPTED
    call hia_statx_native_test_syscall
.else
    syscall
.endif
.endm

/* SysV: image, private anchor, mode, int fd, path, path_bytes, out, capacity.
 * Saved registers: rbx=image, rbp=anchor, r12=input, r13=work,
 *                  r14=path_bytes, r15=effect sequence.
 * Local frame: out0/mode8/fd16/path24/input_bytes32/work_bytes40/code48/
 *              action56/extent64/value72; answer96..319; padding320..327.
 */
runtime_statx_metadata_native:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 328
    mov rbx, rdi
    mov rbp, rsi
    mov qword ptr [rsp + 8], rdx
    movsxd rax, ecx
    mov qword ptr [rsp + 16], rax
    mov qword ptr [rsp + 24], r8
    mov r14, r9
    mov rax, qword ptr [rsp + 384]
    mov qword ptr [rsp], rax
    xor r12d, r12d
    xor r13d, r13d
    xor r15d, r15d
    test rbx, rbx
    jz .Lstatx_native_invalid
    mov rdi, rbp
    call hia_runtime_statx_native_validate
    test eax, eax
    jnz .Lstatx_native_invalid
    cmp qword ptr [rsp], 0
    je .Lstatx_native_invalid
    test r14, r14
    jz .Lstatx_native_path_pointer_valid
    cmp qword ptr [rsp + 24], 0
    je .Lstatx_native_invalid
.Lstatx_native_path_pointer_valid:
    cmp qword ptr [rsp + 8], 2
    ja .Lstatx_native_invalid
    cmp qword ptr [rsp + 8], 0
    jne .Lstatx_native_mode_valid
    test r14, r14
    jnz .Lstatx_native_invalid
.Lstatx_native_mode_valid:
    cmp qword ptr [rsp + 392], 224
    jb .Lstatx_native_short
    cmp r14, -1026 /* SIZE_MAX - 1025 */
    ja .Lstatx_native_resource
    lea rax, [r14 + 64]
    mov qword ptr [rsp + 32], rax
    lea rax, [r14 + 1025]
    mov qword ptr [rsp + 40], rax

    /* Two independent zero-initialized RW allocations, matching input/work
     * ownership of the C carrier. No availability state is allocated here. */
    xor edi, edi
    mov rsi, qword ptr [rsp + 32]
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .Lstatx_native_resource
    mov r12, rax
    xor edi, edi
    mov rsi, qword ptr [rsp + 40]
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .Lstatx_native_resource
    mov r13, rax
    mov rax, 0x3130514d53524a50 /* PJRSMQ01 */
    mov qword ptr [r12], rax
    mov qword ptr [r12 + 8], 1
    mov rax, qword ptr [rsp + 8]
    mov qword ptr [r12 + 16], rax
    mov rax, qword ptr [rsp + 16]
    mov qword ptr [r12 + 24], rax
    mov qword ptr [r12 + 32], r14
    lea rdi, [r12 + 64]
    mov rsi, qword ptr [rsp + 24]
    mov rcx, r14
    cld
    rep movsb

.Lstatx_native_call_image:
    mov rdi, r12
    mov rsi, qword ptr [rsp + 32]
    lea rdx, [rsp + 96]
    mov ecx, 224
    mov r8, r13
    mov r9, qword ptr [rsp + 40]
    call rbx
    mov edx, 0xfffffffd
    cmp rax, rdx
    jne .Lstatx_native_image_done
    mov rax, 0x3158464d53524a50 /* PJRSMFX1 */
    cmp qword ptr [r13 + 128], rax
    jne .Lstatx_native_invalid
    lea rax, [r15 + 1]
    cmp qword ptr [r13 + 136], rax
    jne .Lstatx_native_invalid
    mov rax, qword ptr [r13 + 144]
    cmp rax, 1
    jb .Lstatx_native_invalid
    cmp rax, 6
    ja .Lstatx_native_invalid
    mov qword ptr [rsp + 56], rax
    mov rax, qword ptr [r13 + 192]
    or rax, qword ptr [r13 + 200]
    or rax, qword ptr [r13 + 208]
    or rax, qword ptr [r13 + 216]
    jnz .Lstatx_native_invalid
.ifdef HIA_STATX_NATIVE_OBSERVED
    mov eax, 186
    syscall
    mov rdi, rax
    lea rsi, [r15 + 1]
    mov rdx, qword ptr [rsp + 56]
    call hia_statx_metadata_observed
.endif
    mov qword ptr [rsp + 64], 0
    mov rax, qword ptr [rsp + 56]
    cmp rax, 5
    jae .Lstatx_native_atomic
    cmp rax, 2
    je .Lstatx_native_probe
    mov rdx, qword ptr [rsp + 16]
    cmp qword ptr [r13 + 152], rdx
    jne .Lstatx_native_invalid
    cmp rax, 3
    je .Lstatx_native_fstat
    cmp qword ptr [r13 + 160], 1024
    jne .Lstatx_native_invalid
    cmp qword ptr [r13 + 168], r14
    jne .Lstatx_native_invalid
    xor edx, edx
    cmp qword ptr [rsp + 8], 0
    jne .Lstatx_native_nonempty_flags
    mov edx, 4096
    jmp .Lstatx_native_check_flags
.Lstatx_native_nonempty_flags:
    cmp qword ptr [rsp + 8], 2
    jne .Lstatx_native_check_flags
    mov edx, 256
.Lstatx_native_check_flags:
    cmp qword ptr [r13 + 176], rdx
    jne .Lstatx_native_invalid
    cmp byte ptr [r13 + r14 + 1024], 0
    jne .Lstatx_native_invalid
    test r14, r14
    jz .Lstatx_native_path_ready
    lea rdi, [r13 + 1024]
    mov rcx, r14
    xor eax, eax
    repne scasb
    je .Lstatx_native_invalid
.Lstatx_native_path_ready:
    cmp qword ptr [rsp + 56], 1
    jne .Lstatx_native_fstatat
    cmp qword ptr [r13 + 184], 4095
    jne .Lstatx_native_invalid
    mov rdi, qword ptr [rsp + 16]
    lea rsi, [r13 + 1024]
    mov rdx, qword ptr [r13 + 176]
    mov r10d, 4095
    lea r8, [r13 + 256]
    mov qword ptr [rsp + 64], 256
    mov eax, 332
    STATX_NATIVE_EFFECT
    jmp .Lstatx_native_syscall_done
.Lstatx_native_fstatat:
    cmp qword ptr [rsp + 56], 4
    jne .Lstatx_native_invalid
    cmp qword ptr [rsp + 8], 0
    je .Lstatx_native_invalid
    cmp qword ptr [r13 + 184], 0
    jne .Lstatx_native_invalid
    mov rdi, qword ptr [rsp + 16]
    lea rsi, [r13 + 1024]
    lea rdx, [r13 + 256]
    mov r10, qword ptr [r13 + 176]
    mov qword ptr [rsp + 64], 144
    mov eax, 262
    STATX_NATIVE_EFFECT
    jmp .Lstatx_native_syscall_done
.Lstatx_native_fstat:
    cmp qword ptr [rsp + 8], 0
    jne .Lstatx_native_invalid
    mov rdx, qword ptr [r13 + 160]
    or rdx, qword ptr [r13 + 168]
    or rdx, qword ptr [r13 + 176]
    or rdx, qword ptr [r13 + 184]
    jnz .Lstatx_native_invalid
    mov rdi, qword ptr [rsp + 16]
    lea rsi, [r13 + 256]
    mov qword ptr [rsp + 64], 144
    mov eax, 5
    STATX_NATIVE_EFFECT
    jmp .Lstatx_native_syscall_done
.Lstatx_native_probe:
    mov rdx, qword ptr [r13 + 152]
    or rdx, qword ptr [r13 + 160]
    or rdx, qword ptr [r13 + 168]
    or rdx, qword ptr [r13 + 176]
    jnz .Lstatx_native_invalid
    cmp qword ptr [r13 + 184], 4095
    jne .Lstatx_native_invalid
    xor edi, edi
    xor esi, esi
    xor edx, edx
    mov r10d, 4095
    xor r8d, r8d
    mov eax, 332
    STATX_NATIVE_EFFECT
.Lstatx_native_syscall_done:
    xor edx, edx
    test rax, rax
    jz .Lstatx_native_acknowledge
    cmp rax, -4095
    jb .Lstatx_native_invalid
    mov rdx, rax
    neg rdx
    mov qword ptr [rsp + 64], 0
    jmp .Lstatx_native_acknowledge

.Lstatx_native_atomic:
    mov rdx, qword ptr [r13 + 152]
    or rdx, qword ptr [r13 + 160]
    or rdx, qword ptr [r13 + 168]
    or rdx, qword ptr [r13 + 176]
    jnz .Lstatx_native_invalid
    mov rdi, rbp
    cmp rax, 6
    je .Lstatx_native_store
    cmp qword ptr [r13 + 184], 0
    jne .Lstatx_native_invalid
    lea rsi, [rsp + 72]
    call hia_runtime_statx_native_load
    test eax, eax
    jnz .Lstatx_native_invalid
    mov rax, qword ptr [rsp + 72]
    xor edx, edx
    jmp .Lstatx_native_acknowledge
.Lstatx_native_store:
    mov rsi, qword ptr [r13 + 184]
    call hia_runtime_statx_native_store
    test eax, eax
    jnz .Lstatx_native_invalid
    xor eax, eax
    xor edx, edx
.Lstatx_native_acknowledge:
    mov qword ptr [r13 + 192], 1
    mov qword ptr [r13 + 200], rax
    mov qword ptr [r13 + 208], rdx
    mov r10, qword ptr [rsp + 64]
    mov qword ptr [r13 + 216], r10
    mov qword ptr [r12 + 8], 2
    inc r15
    jmp .Lstatx_native_call_image

.Lstatx_native_image_done:
    cmp rax, 224
    je .Lstatx_native_answer
    mov edx, eax
    cmp rax, rdx
    jne .Lstatx_native_invalid
    cmp eax, 0xffff0000
    jb .Lstatx_native_invalid
    jmp .Lstatx_native_cleanup
.Lstatx_native_answer:
    mov rax, 0x3130524d53524a50 /* PJRSMR01 */
    cmp qword ptr [rsp + 96], rax
    jne .Lstatx_native_invalid
    cmp qword ptr [rsp + 104], 2
    ja .Lstatx_native_invalid
    cmp qword ptr [rsp + 120], 1
    ja .Lstatx_native_invalid
    mov rdi, qword ptr [rsp]
    lea rsi, [rsp + 96]
    mov ecx, 28
    rep movsq
    mov eax, 224
    jmp .Lstatx_native_cleanup
.Lstatx_native_invalid:
    mov eax, 0xffffffff
    jmp .Lstatx_native_cleanup
.Lstatx_native_short:
    mov eax, 0xfffffffe
    jmp .Lstatx_native_cleanup
.Lstatx_native_resource:
    mov eax, 0xfffffffc
.Lstatx_native_cleanup:
    mov qword ptr [rsp + 48], rax
    test r12, r12
    jz .Lstatx_native_release_work
    mov rdi, r12
    mov rsi, qword ptr [rsp + 32]
    mov eax, 11
    syscall
.Lstatx_native_release_work:
    test r13, r13
    jz .Lstatx_native_return
    mov rdi, r13
    mov rsi, qword ptr [rsp + 40]
    mov eax, 11
    syscall
.Lstatx_native_return:
    mov rax, qword ptr [rsp + 48]
    add rsp, 328
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.size runtime_statx_metadata_native, .-runtime_statx_metadata_native
.section .note.GNU-stack,"",@progbits
