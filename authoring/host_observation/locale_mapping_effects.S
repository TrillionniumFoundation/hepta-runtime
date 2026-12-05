/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Explicit read-only file mappings and a fixed pure read-buffer entry.
 * No locale lookup, retry, file-format or codec policy is implemented here. */
.section .text
.equ LM_READER,13040
.equ LM_TABLE_TAG,13048
.equ LM_HEAD,13200
.equ LM_NEXT,13208
.equ LM_WORK,13216
.equ LM_SCOPE,13232

lm_scope:
    mov rax,0x313054534d4f4c48 /* HLOMST01 */
    cmp [r15 + LM_SCOPE],rax
    jne ja_invoke_bad
    mov rax,0x313043564d4f4c48 /* HLOMVC01 */
    cmp [r15 + LM_TABLE_TAG],rax
    jne ja_invoke_bad
    cmp qword ptr [r15 + LM_READER],0
    je ja_invoke_bad
    ret

/* rdi is a token; rax is its owned record, rdx its incoming link. */
lm_find:
    test rdi,rdi
    jz ja_invoke_bad
    lea rdx,[r15 + LM_HEAD]
lm_find_next:
    mov rax,[rdx]
    test rax,rax
    jz ja_invoke_bad
    cmp [rax + 8],rdi
    je lm_find_done
    mov rdx,rax
    jmp lm_find_next
lm_find_done:
    cmp qword ptr [rax + 24],0
    je ja_invoke_bad
    ret

/* Release only record storage. Unlink after successful munmap, never before. */
lm_free_record:
    JA_SAVE
    mov r12,rdi
    mov r13,rsi
    mov rbp,[r12]
    mov rdi,r12
    mov esi,8192
    mov eax,11
    syscall
    test rax,rax
    jnz lm_free_record_done
    mov [r13],rbp
lm_free_record_done:
    JA_RETURN

/* Effect43: a=1 map owned FD b, extent c, offset d, e=0;
 * a=2 unmap token b, c=d=e=0. The HIA owner decides all retries. */
lm_mapping_effect:
    call lm_scope
    cmp qword ptr [r14 + 24],1
    je lm_map_file
    cmp qword ptr [r14 + 24],2
    je lm_unmap_file
    jmp ja_invoke_bad
lm_map_file:
    JA_ZEROS 56,1
    mov rdi,[r14 + 32]
    call ja_handle
    mov rbp,rax
    mov r13,[r15 + LM_NEXT]
    inc r13
    jz ja_invoke_registry_full
    mov edi,4096
    call host_service_timed_retained_base_map
    cmp rax,-4095
    jae ja_invoke_resource
    mov r12,rax
    mov rax,[r15 + LM_HEAD]
    mov [r12],rax
    mov [r15 + LM_HEAD],r12
    xor edi,edi
    mov rsi,[r14 + 40]
    mov edx,1 /* PROT_READ */
    mov r10d,2 /* MAP_PRIVATE */
    mov r8,rbp
    mov r9,[r14 + 48]
    mov eax,9
    syscall
    cmp rax,-4095
    jae lm_map_file_failed
    mov [r12 + 8],r13
    mov [r12 + 16],rax
    mov rax,[r14 + 40]
    mov [r12 + 24],rax
    mov [r15 + LM_NEXT],r13
    mov rax,r13
    jmp ja_acknowledge_success
lm_map_file_failed:
    mov rbp,rax
    mov rdi,r12
    lea rsi,[r15 + LM_HEAD]
    call lm_free_record
    /* If record-storage munmap fails, the empty record remains owned. */
    mov rax,rbp
    jmp ja_kernel_return
lm_unmap_file:
    JA_ZEROS 40,3
    mov rdi,[r14 + 32]
    call lm_find
    mov r12,rax
    mov r13,rdx
    mov rdi,[r12 + 16]
    mov rsi,[r12 + 24]
    mov eax,11
    syscall
    test rax,rax
    jnz ja_kernel_return
    mov qword ptr [r12 + 8],0
    mov qword ptr [r12 + 16],0
    mov qword ptr [r12 + 24],0
    mov rdi,r12
    mov rsi,r13
    call lm_free_record
    /* The requested file mapping is already retired; any empty cell is owned
     * until destroy retries its storage release. */
    xor eax,eax
    jmp ja_acknowledge_success

/* Effect44: token, control offset/length, reply offset/capacity.
 * The complete control is copied to private workspace, including all names.
 * The input of the fixed HIA reader is the exact read-only mapping.
 * ACK72 is the complete reply extent, or the original INVALID/SHORT value.
 * No implicit file read, parser fallback or effect retry occurs. */
lm_reader_effect:
    call lm_scope
    mov rdi,[r14 + 24]
    call lm_find
    mov r12,rax
    mov rdi,[r14 + 32]
    mov rsi,[r14 + 40]
    call ja_span
    mov rbp,rax
    mov rdi,[r14 + 48]
    mov rsi,[r14 + 56]
    call ja_span
    mov r13,rax
    mov rsi,[r14 + 40]
    shl rsi,1
    jc ja_invoke_registry_full
    add rsi,4099
    jc ja_invoke_registry_full
    cmp rsi,8192
    jae lm_reader_work_size
    mov esi,8192
lm_reader_work_size:
    lea rdi,[r15 + LM_WORK]
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    mov r8,[r15 + LM_WORK]
    mov rcx,[r14 + 40]
    mov [r8 + 4088],rcx
    lea rdi,[r8 + 4096]
    mov rsi,rbp
    cld
    rep movsb
    mov rdi,[r12 + 16]
    mov rsi,[r12 + 24]
    mov rdx,r13
    mov rcx,[r14 + 56]
    mov r8,[r15 + LM_WORK]
    mov r9,[r15 + LM_WORK + 8]
    call qword ptr [r15 + LM_READER]
    mov edx,eax
    cmp rax,rdx
    jne ja_invoke_bad
    cmp eax,0xffffffff
    je ja_acknowledge_success
    cmp eax,0xfffffffe
    je ja_acknowledge_success
    cmp eax,64
    jne ja_invoke_bad
    cmp qword ptr [r14 + 56],64
    jb ja_invoke_bad
    mov rax,0x31305352564d4c48 /* HLMVRS01 */
    cmp [r13],rax
    jne ja_invoke_bad
    cmp qword ptr [r13 + 48],0
    jne ja_invoke_bad
    cmp qword ptr [r13 + 56],0
    jne ja_invoke_bad
    mov rax,[r14 + 56]
    sub rax,64
    cmp [r13 + 16],rax
    ja ja_invoke_bad
    mov rax,[r13 + 16]
    add rax,64
    jmp ja_acknowledge_success

/* All remaining mappings and record cells stay owned on any munmap failure. */
lm_cleanup_mappings:
    JA_SAVE
    xor ebp,ebp
    lea r12,[r15 + LM_HEAD]
lm_cleanup_next:
    mov r13,[r12]
    test r13,r13
    jz lm_cleanup_done
    mov rsi,[r13 + 24]
    test rsi,rsi
    jz lm_cleanup_record
    mov rdi,[r13 + 16]
    mov eax,11
    syscall
    test rax,rax
    jnz lm_cleanup_failed
    mov qword ptr [r13 + 8],0
    mov qword ptr [r13 + 16],0
    mov qword ptr [r13 + 24],0
lm_cleanup_record:
    mov rdi,r13
    mov rsi,r12
    call lm_free_record
    test rax,rax
    jz lm_cleanup_next
lm_cleanup_failed:
    test rbp,rbp
    cmovz rbp,rax
    mov r12,r13
    jmp lm_cleanup_next
lm_cleanup_done:
    mov rax,rbp
    JA_RETURN

/* The original complete 208-byte factory remains the implementation of the
 * prefix. Six fixed entries add no new public tool or dynamic dispatch. */
.global host_observation_locale_mapping_create
host_observation_locale_mapping_create:
    JA_SAVE
    sub rsp,224
    test rdi,rdi
    jz lm_create_invalid
    cmp rsi,256
    jne lm_create_invalid
    mov rax,0x313043564d4f4c48 /* HLOMVC01 */
    cmp [rdi],rax
    jne lm_create_invalid
    cmp qword ptr [rdi + 8],1
    jne lm_create_invalid
    mov ecx,208
lm_create_pointer:
    cmp qword ptr [rdi + rcx],0
    je lm_create_invalid
    add ecx,8
    cmp ecx,248
    jbe lm_create_pointer
    mov r12,rdi
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,26
    cld
    rep movsq
    mov rax,0x31304356534c4f48 /* HOLSVC01 */
    mov [rsp],rax
    mov rdi,rsp
    mov esi,208
    call host_observation_locale_service_create
    test rax,rax
    js lm_create_done
    mov r15,rax
    lea rdi,[r15 + 13000]
    lea rsi,[r12 + 208]
    mov ecx,6
    cld
    rep movsq
    mov rax,0x313043564d4f4c48 /* HLOMVC01 */
    mov [r15 + LM_TABLE_TAG],rax
    mov rax,0x313054534d4f4c48 /* HLOMST01 */
    mov [r15 + LM_SCOPE],rax
    mov rax,r15
    jmp lm_create_done
lm_create_invalid:
    mov rax,-22
lm_create_done:
    add rsp,224
    JA_RETURN
.global host_observation_locale_mapping_invoke
host_observation_locale_mapping_invoke:
    jmp host_observation_locale_service_invoke
.global host_observation_locale_mapping_output
host_observation_locale_mapping_output:
    jmp host_observation_locale_service_output
.global host_observation_locale_mapping_release
host_observation_locale_mapping_release:
    jmp host_observation_locale_service_release
.global host_observation_locale_mapping_destroy
host_observation_locale_mapping_destroy:
    jmp host_observation_locale_service_destroy
