/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Fixed pure HIA leaves only. No parent/child/effect dispatch occurs here.
 * r15=engine, rdi/rsi=immutable request, r8=137/138, r9=0.
 * Returns the leaf's exact u32; descriptor+56 is zero on refusal or the
 * complete successful byte length. Owned buffers use existing engine cleanup.
 * HPL_* geometry and image authority are supplied by the source-bound author. */
.intel_syntax noprefix
.section .text
.global runtime_processes_pure_owned
runtime_processes_pure_owned:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    sub rsp,32
    mov rbp,r8
    mov r13,rdi
    mov r14,rsi
    test r9,r9
    jnz .Lhpl_invalid_early
    cmp rbp,HPL_CANONICAL_SLOT
    je .Lhpl_role
    cmp rbp,HPL_DIAGNOSTIC_SLOT
    jne .Lhpl_invalid_early
.Lhpl_role:
    test r15,r15
    jz .Lhpl_invalid_early
    mov rax,0x3230474e45475248 /* HRGENG02 */
    cmp [r15+40],rax
    jne .Lhpl_invalid_early
    lea rax,[r15+HPL_TABLE]
    cmp [r15+8],rax
    jne .Lhpl_invalid_early
    mov rdx,rbp
    shl rdx,6
    lea rbx,[rax+rdx]
    lea r12,[r15+rdx+512]
    cmp qword ptr [r12],0
    jne .Lhpl_invalid_early
    cmp qword ptr [r12+8],0
    jne .Lhpl_invalid_early
    mov rax,[r15]
    test rax,rax
    jz .Lhpl_invalid_early
    mov rax,[rax+rbp*8]
    test rax,rax
    jz .Lhpl_invalid_early
    cmp [rbx],rax
    jne .Lhpl_invalid_early
    mov qword ptr [r12],1
    mov qword ptr [rbx+48],0
    mov qword ptr [rbx+56],0
    /* This private result graph uses only operation1 of each fixed owner. */
    test r13,r13
    jz .Lhpl_invalid
    cmp r14,24
    jb .Lhpl_invalid
    cmp r14,8388632
    ja .Lhpl_invalid
    mov rax,r13
    add rax,r14
    jc .Lhpl_invalid
    mov [rsp],rax
    lea rdx,[r15+HPL_ENGINE_BYTES+4096]
    cmp r13,rdx
    jae .Lhpl_request_disjoint
    cmp rax,r15
    ja .Lhpl_invalid
.Lhpl_request_disjoint:
    mov rax,HPL_CANONICAL_MAGIC
    cmp rbp,HPL_CANONICAL_SLOT
    je .Lhpl_magic
    mov rax,HPL_DIAGNOSTIC_MAGIC
.Lhpl_magic:
    cmp [r13],rax
    jne .Lhpl_invalid
    cmp qword ptr [r13+8],1
    jne .Lhpl_invalid
    lea rax,[r14-24]
    cmp [r13+16],rax
    jne .Lhpl_invalid
    mov rcx,rbp
    sub rcx,HPL_WORD_FIRST_SLOT
    mov rdi,[rbx+8]
    test rdi,rdi
    jz .Lhpl_no_work
    bt qword ptr [r15+HPL_WORK_WORD],rcx
    jnc .Lhpl_invalid
    mov rsi,[rbx+16]
    mov edx,HPL_WORK_LIMIT
    call .Lhpl_admit_mapping
    test eax,eax
    jnz .Lhpl_invalid
    jmp .Lhpl_check_output
.Lhpl_no_work:
    cmp qword ptr [rbx+16],0
    jne .Lhpl_invalid
    bt qword ptr [r15+HPL_WORK_WORD],rcx
    jc .Lhpl_invalid
.Lhpl_check_output:
    mov rcx,rbp
    sub rcx,HPL_WORD_FIRST_SLOT
    mov rdi,[rbx+32]
    test rdi,rdi
    jz .Lhpl_no_output
    bt qword ptr [r15+HPL_OUTPUT_WORD],rcx
    jnc .Lhpl_invalid
    mov rsi,[rbx+40]
    mov edx,HPL_OUTPUT_LIMIT
    call .Lhpl_admit_mapping
    test eax,eax
    jnz .Lhpl_invalid
    mov rax,[rbx+8]
    test rax,rax
    jz .Lhpl_mappings_ready
    mov rdx,[rbx+16]
    add rdx,4096
    add rdx,rax /* Each complete guarded span was checked above. */
    mov rcx,[rbx+32]
    cmp rcx,rdx
    jae .Lhpl_mappings_ready
    mov rdx,[rbx+40]
    add rdx,4096
    add rdx,rcx
    cmp rax,rdx
    jb .Lhpl_invalid
    jmp .Lhpl_mappings_ready
.Lhpl_no_output:
    cmp qword ptr [rbx+40],0
    jne .Lhpl_invalid
    bt qword ptr [r15+HPL_OUTPUT_WORD],rcx
    jc .Lhpl_invalid
.Lhpl_mappings_ready:
    cmp qword ptr [rbx+8],0
    jne .Lhpl_existing_work
    mov edi,HPL_WORK_LIMIT
    call view_allocate_flat
    cmp rax,-4095
    jae .Lhpl_resource
    mov [rbx+8],rax
    mov qword ptr [rbx+16],HPL_WORK_LIMIT
    mov rcx,rbp
    sub rcx,HPL_WORD_FIRST_SLOT
    bts qword ptr [r15+HPL_WORK_WORD],rcx
    jmp .Lhpl_output_hint
.Lhpl_existing_work:
    cmp qword ptr [rbx+16],HPL_WORK_LIMIT
    je .Lhpl_output_hint
    mov rdi,[rbx+8]
    mov rsi,[rbx+16]
    mov edx,HPL_WORK_LIMIT
    call view_resize_flat
    cmp rax,-4095
    jae .Lhpl_resource
    mov [rbx+8],rax
    mov qword ptr [rbx+16],HPL_WORK_LIMIT
    inc qword ptr [r15+136]
.Lhpl_output_hint:
    mov edx,4096
    cmp rbp,HPL_CANONICAL_SLOT
    jne .Lhpl_hint_ready
    lea rax,[r14+64+4095]
    and rax,-4096
    cmp rdx,rax
    cmovb rdx,rax
.Lhpl_hint_ready:
    cmp qword ptr [rbx+32],0
    jne .Lhpl_existing_output
    mov [rsp+8],rdx
    mov rdi,rdx
    call view_allocate_flat
    cmp rax,-4095
    jae .Lhpl_resource
    mov [rbx+32],rax
    mov rax,[rsp+8]
    mov [rbx+40],rax
    mov rcx,rbp
    sub rcx,HPL_WORD_FIRST_SLOT
    bts qword ptr [r15+HPL_OUTPUT_WORD],rcx
    jmp .Lhpl_call
.Lhpl_existing_output:
    cmp rdx,[rbx+40]
    jbe .Lhpl_call
    /* Initial hint and refusal growth both retain a strict64MiB ceiling. */
    mov rax,[rbx+40]
    add rax,rax
    cmp rdx,rax
    cmovb rdx,rax
    jmp .Lhpl_resize_output
.Lhpl_call:
    mov rdi,r13
    mov rsi,r14
    mov rdx,[rbx+32]
    mov rcx,[rbx+40]
    mov r8,[rbx+8]
    mov r9,[rbx+16]
    inc qword ptr [r15+128]
    call qword ptr [rbx]
    mov edx,eax
    cmp rax,rdx
    jne .Lhpl_invalid
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
    cmp eax,0xfffffffe
    je .Lhpl_capacity
    cmp eax,0xffffffff
    je .Lhpl_finish
    cmp eax,0xffff0000
    jae .Lhpl_finish /* Terminal raw code; never interpret a child/effect protocol. */
    cmp rax,[rbx+40]
    ja .Lhpl_invalid
    mov [rbx+56],rax
    jmp .Lhpl_finish
.Lhpl_capacity:
    cmp qword ptr [rbx+40],HPL_OUTPUT_LIMIT
    je .Lhpl_finish /* Preserve the exact original CAPACITY; never call a parent. */
    mov rdx,[rbx+40]
    add rdx,rdx
.Lhpl_resize_output:
    cmp rdx,HPL_OUTPUT_LIMIT
    jbe .Lhpl_resize_bounded
    mov edx,HPL_OUTPUT_LIMIT
.Lhpl_resize_bounded:
    cmp rdx,[rbx+40]
    jbe .Lhpl_invalid
    mov [rsp+8],rdx
    mov rdi,[rbx+32]
    mov rsi,[rbx+40]
    call view_resize_flat
    cmp rax,-4095
    jae .Lhpl_resource
    mov [rbx+32],rax
    mov rax,[rsp+8]
    mov [rbx+40],rax
    inc qword ptr [r15+144]
    jmp .Lhpl_call
.Lhpl_resource:
    mov eax,0xfffffffc
    jmp .Lhpl_error
.Lhpl_invalid:
    mov eax,0xffffffff
.Lhpl_error:
    mov [rbx+48],rax
    mov qword ptr [rbx+56],0
.Lhpl_finish:
    mov qword ptr [r12],0
    mov qword ptr [r12+8],0
    jmp .Lhpl_return
.Lhpl_invalid_early:
    mov eax,0xffffffff
.Lhpl_return:
    add rsp,32
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

/* rdi/rsi guarded mapping, rdx admitted capacity limit. This is mechanical
 * interval admission only. Caller input and engine metadata cannot alias a
 * mutable leaf arena, including its guard. Callee-saved registers are untouched. */
.Lhpl_admit_mapping:
    test rdi,4095
    jnz .Lhpl_mapping_invalid
    test rsi,rsi
    jz .Lhpl_mapping_invalid
    test rsi,4095
    jnz .Lhpl_mapping_invalid
    cmp rsi,rdx
    ja .Lhpl_mapping_invalid
    mov rax,rdi
    add rax,rsi
    jc .Lhpl_mapping_invalid
    add rax,4096
    jc .Lhpl_mapping_invalid
    lea rcx,[r13+r14] /* The immutable input interval was checked before entry. */
    cmp rdi,rcx
    jae .Lhpl_mapping_request_disjoint
    cmp rax,r13
    ja .Lhpl_mapping_invalid
.Lhpl_mapping_request_disjoint:
    lea rcx,[r15+HPL_ENGINE_BYTES+4096]
    cmp rdi,rcx
    jae .Lhpl_mapping_valid
    cmp rax,r15
    ja .Lhpl_mapping_invalid
.Lhpl_mapping_valid:
    xor eax,eax
    ret
.Lhpl_mapping_invalid:
    mov eax,0xffffffff
    ret
.section .note.GNU-stack,"",@progbits
