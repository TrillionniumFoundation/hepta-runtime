/* Fixed read-only REA verifier capability. HIA owns path admission, parsing,
 * validation, canonicalization, hashing and all public result text. This
 * boundary owns only the actual callable lifetime and its completed loan.
 * The descriptor's work pointer is the opaque HIA-emitted owner, never a
 * generic work allocation. Its failed destruction stays reachable for retry. */
.intel_syntax noprefix
.section .text
.global runtime_rea_verify_owned
.global runtime_rea_verify_resume
.global runtime_rea_verify_release

runtime_rea_verify_owned:
    xor edx, edx
    jmp rrvb_entry
runtime_rea_verify_resume:
    cmp rdx, 2
    je rrvb_entry
    cmp rdx, 3
    je rrvb_entry
    mov eax, 0xffffffff
    ret
rrvb_entry:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    sub rsp, 352
    mov [rsp], rdi
    mov [rsp + 8], rsi
    mov [rsp + 304], rdx
    mov rbx, [r15 + 8]
    add rbx, 108 * 64
    lea rbp, [r15 + 512 + 108 * 64]
    cmp qword ptr [rbp + 8], 0
    jne rrvb_invalid
    test rdx, rdx
    jnz rrvb_resume
    cmp qword ptr [rbp], 0
    jne rrvb_invalid
    mov qword ptr [rbp], 1
    mov qword ptr [rbx + 48], 0
    mov qword ptr [rbx + 56], 0
    call runtime_rea_verify_release
    test rax, rax
    jnz rrvb_resource_active
    /* Complete fixed function table; caller input selects no executable. */
    mov rax, 0x3130425456525248 /* HRRVTB01 */
    mov [rsp + 32], rax
    mov qword ptr [rsp + 40], 1
    lea rsi, [rip + runtime_rea_verify_images + 16]
    lea rdi, [rsp + 48]
    mov ecx, 11
    cld
    rep movsq
    mov rax, [rip + runtime_rea_verify_images + 8]
    lea rdx, [rax + RRV_DESCRIPTOR_CREATE]
    mov [rsp + 136], rdx
    lea rdx, [rax + RRV_DESCRIPTOR_STEP]
    cmp qword ptr [r15 + RG_REA_COOPERATIVE], 1
    jne rrvb_descriptor_ready
    lea rdx, [rip + runtime_rea_verify_worker_step]
rrvb_descriptor_ready:
    mov [rsp + 144], rdx
    lea rdx, [rax + RRV_DESCRIPTOR_DESTROY]
    mov [rsp + 152], rdx
    mov qword ptr [rsp + 160], 0
    mov rdi, [rsp]
    mov rsi, [rsp + 8]
    lea rdx, [rsp + 32]
    mov rax, [rip + runtime_rea_verify_images]
    add rax, RRV_OWNER_CREATE
    call rax
    test rax, rax
    jle rrvb_resource_active
    mov [rbx + 8], rax
    mov qword ptr [rbx + 16], 0
    mov r12, rax
    cmp qword ptr [r15 + RG_REA_COOPERATIVE], 1
    jne rrvb_step
    mov [r12 + 328], r15
    jmp rrvb_step
rrvb_resume:
    cmp qword ptr [rbp], 1
    jne rrvb_invalid
    mov eax, 0xffffffdf
    cmp [rbx + 48], rax
    jne rrvb_invalid
    cmp qword ptr [rbx + 56], 0
    jne rrvb_invalid
    mov r12, [rbx + 8]
    test r12, r12
    jz rrvb_invalid
    cmp qword ptr [rbx + 16], 0
    jne rrvb_invalid
    mov rax, 0x3130434556525248 /* Actual emitted owner identity. */
    cmp [r12], rax
    jne rrvb_invalid
    mov rax, [rsp + 8]
    cmp [r12 + 224], rax
    jne rrvb_invalid
    mov rcx, rax
    mov rsi, [rsp]
    mov rdi, [r12 + 216]
    cld
    repe cmpsb
    jne rrvb_invalid
    cmp qword ptr [rsp + 304], 3
    jne rrvb_step
    call runtime_rea_verify_release
    test rax, rax
    jnz rrvb_resource_active
    mov eax, 0xfffffff7 /* Actual retained future destruction. */
    jmp rrvb_error
rrvb_step:
    mov rdi, r12
    mov rax, [rip + runtime_rea_verify_images]
    add rax, RRV_OWNER_STEP
    inc qword ptr [r15 + 128]
    call rax
    test rax, rax
    jz rrvb_pending
    cmp rax, 1
    je rrvb_terminal
    cmp rax, 2
    jne rrvb_resource_cleanup
    jmp rrvb_terminal
rrvb_pending:
    cmp qword ptr [r15 + RG_REA_COOPERATIVE], 0
    je rrvb_step /* Private synchronous carrier; ordinary pump always owns it. */
    cmp qword ptr [r15 + RG_REA_COOPERATIVE], 1
    jne rrvb_invalid_cleanup
    /* The original parser/verify/serializer are synchronous after IO. Only
     * an actual unfinished descriptor worker returns control to transport. */
    cmp qword ptr [r12 + 312], 0
    je rrvb_step
    cmp qword ptr [r12 + 312], 1
    jne rrvb_invalid_cleanup
    mov eax, 0xffffffdf
    mov [rbx + 48], rax
    mov qword ptr [rbx + 56], 0
    jmp rrvb_done /* Busy and the actual incomplete owner remain retained. */
rrvb_terminal:
    dec rax
    mov [rsp + 16], rax
    mov rdi, r12
    lea rsi, [rsp + 176]
    mov edx, 128
    mov rax, [rip + runtime_rea_verify_images]
    add rax, RRV_OWNER_RESULT
    call rax
    cmp rax, 128
    jne rrvb_invalid_cleanup
    mov rax, 0x3130524656525248 /* HRRVFR01 */
    cmp [rsp + 176], rax
    jne rrvb_invalid_cleanup
    mov rax, [rsp + 16]
    shl rax, 1
    cmp [rsp + 192], rax
    jne rrvb_invalid_cleanup
    mov r13, [rsp + 288] /* Complete owned text extent, result word14. */
    test r13, r13
    jz rrvb_invalid_cleanup
    lea r14, [r13 + 32]
    cmp r14, r13
    jb rrvb_resource_cleanup
    mov eax, 0xffff0000
    cmp r14, rax
    jae rrvb_resource_cleanup
    cmp qword ptr [rbx + 32], 0
    jne rrvb_output_existing
    lea rdi, [r14 + 4095]
    and rdi, -4096
    mov [rsp + 24], rdi
    call view_allocate
    cmp rax, -4095
    jae rrvb_resource_cleanup
    mov [rbx + 32], rax
    mov rax, [rsp + 24]
    mov [rbx + 40], rax
    bts qword ptr [r15 + RG_OUTPUT_HIGH], 44 /* Fixed slot108. */
    jmp rrvb_copy
rrvb_output_existing:
    cmp r14, [rbx + 40]
    jbe rrvb_copy
    mov rdi, rbx
    mov esi, 2
    mov rdx, r14
    call runtime_grow_resize_borrow
    test eax, eax
    jnz rrvb_resource_cleanup
rrvb_copy:
    mov rdi, r12
    xor esi, esi
    mov rdx, [rbx + 32]
    add rdx, 32
    mov rcx, r13
    mov rax, [rip + runtime_rea_verify_images]
    add rax, RRV_OWNER_READ_TEXT
    call rax
    cmp rax, r13
    jne rrvb_invalid_cleanup
    /* All private file/parser/arena mappings must retire before publication. */
    call runtime_rea_verify_release
    test rax, rax
    jnz rrvb_resource_active
    mov rdi, [rbx + 32]
    mov rax, 0x31304d4746435248 /* HRCFGM01 */
    mov [rdi], rax
    mov rax, [rsp + 16]
    mov [rdi + 8], rax
    mov qword ptr [rdi + 16], 0
    mov [rdi + 24], r13
    mov rax, r14
    mov [rbx + 48], rax
    mov [rbx + 56], rax
    jmp rrvb_complete
rrvb_invalid_cleanup:
    mov r14d, 0xffffffff
    jmp rrvb_error_cleanup
rrvb_resource_cleanup:
    mov r14d, 0xfffffffc
rrvb_error_cleanup:
    call runtime_rea_verify_release
    test rax, rax
    jnz rrvb_resource_active
    mov rax, r14
    jmp rrvb_error
rrvb_resource_active:
    mov eax, 0xfffffffc
rrvb_error:
    mov [rbx + 48], rax
    mov qword ptr [rbx + 56], 0
rrvb_complete:
    mov qword ptr [rbp], 0
    jmp rrvb_done
rrvb_invalid:
    mov eax, 0xffffffff
rrvb_done:
    add rsp, 352
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

/* r15 is the engine. The owner clears only after its real destructor succeeds.
 * No generic work bit is set for this opaque independently allocated lifetime. */
runtime_rea_verify_release:
    push rbx
    push rbp
    sub rsp,8
    mov rbx, [r15 + 8]
    add rbx, 108 * 64
    mov rdi, [rbx + 8]
    test rdi, rdi
    jz rrvb_release_success
    mov rbp,rdi
    call runtime_rea_verify_worker_release
    cmp rax,1
    je rrvb_release_transferred
    test rax,rax
    jnz rrvb_release_done
    mov rdi,rbp
    mov rax, [rip + runtime_rea_verify_images]
    add rax, RRV_OWNER_DESTROY
    call rax
    test rax, rax
    jnz rrvb_release_done
rrvb_release_transferred:
    mov qword ptr [rbx + 8], 0
    mov qword ptr [rbx + 16], 0
rrvb_release_success:
    xor eax, eax
rrvb_release_done:
    add rsp,8
    pop rbp
    pop rbx
    ret

.balign 8
runtime_rea_verify_images:
    .zero 104 /* Owner, descriptor, and eleven actual HIA function images. */
