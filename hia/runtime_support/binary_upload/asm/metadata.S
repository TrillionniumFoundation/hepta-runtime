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
.equ UM_MAGIC, 0x313049434d554248 /* HBUMCI01 */
.equ UM_INVALID, 0xffffffff
.equ UM_BUSY, 0xfffffffd
.equ UM_RESOURCE, 0xfffffffc
.equ UM_MAX_WORK, 268435456
.equ UM_MAX_OUT, 134217728
.equ UM_MAX_INPUT, 134217728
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
    mov esi, 20480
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
    call binary_upload_json_create
    cmp rax, -4095
    jae .Lbm_create_fail
    mov [r12+384], rax
    mov rdi, r13
    mov rsi, r14
    mov rdx, r15
    call binary_upload_receipt_create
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
    call binary_upload_meta_destroy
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
    call binary_upload_graph_destroy
    test rax, rax
    jnz .Lbm_destroy_resource
    mov qword ptr [r12+384], 0
.Lbm_destroy_publish:
    mov rdi, [r12+392]
    test rdi, rdi
    jz .Lbm_destroy_owned
    call binary_upload_graph_destroy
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
    cmp rdx, 16385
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
    call hia_process_orphans_append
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
    mov ecx, 84
    cmp rbx, 1
    je .Lbm_cap_open_name
    lea rsi, [rax+640]
    mov ecx, 45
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
    cmp qword ptr [rbp+56], 45
    jne .Lbm_cap_bad
    mov rsi, [r12+88]
    add rsi, 640
    lea rdi, [rbp+64]
    mov ecx, 45
    repe cmpsb
    jne .Lbm_cap_bad
    lea rdi, [rbp+64]
    mov esi, 45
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
    cmp qword ptr [rbp+56], 129
    jne .Lbm_cap_bad
    mov rsi, [r12+88]
    add rsi, 640
    lea rdi, [rbp+64]
    mov ecx, 45
    repe cmpsb
    jne .Lbm_cap_bad
    mov rsi, [r12+88]
    add rsi, 8192
    mov ecx, 84
    repe cmpsb
    jne .Lbm_cap_bad
    lea rdi, [rbp+64]
    mov esi, 45
    call .Lbm_name
    test eax, eax
    jnz .Lbm_cap_bad
    lea rdi, [rbp+109]
    mov esi, 84
    call .Lbm_name
    test eax, eax
    jnz .Lbm_cap_bad
    mov rdi, [r12+344]
    lea rsi, [rbp+64]
    mov rdx, rdi
    lea r10, [rbp+109]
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
    cmp qword ptr [rbp+40], 16385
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
    cmp r14, 179
    jb .Lbm_invoke_reject
    cmp r14, UM_MAX_INPUT
    ja .Lbm_invoke_reject
    test r13, r13
    jz .Lbm_invoke_reject
    mov rax, 0x313030514d554248
    cmp [r13], rax
    jne .Lbm_invoke_reject
    cmp qword ptr [r13+8], 1
    jne .Lbm_invoke_reject
    mov rax, [r13+24]
    cmp rax, 1
    jb .Lbm_invoke_reject
    cmp rax, 2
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
    cmp qword ptr [r13+40], 83
    jne .Lbm_invoke_reject
    lea rax, [r14-96]
    cmp [r13+88], rax
    jne .Lbm_invoke_reject
    sub rax, 83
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
    mov rax, 0x313030524d554248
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
    cmp qword ptr [rbp+88], 1
    jne .Lbm_invoke_failed
    cmp qword ptr [rbp+112], 20000
    jne .Lbm_invoke_failed
    mov rax, [r12+384]
.Lbm_child_graph:
    mov [r12+360], rax
    mov [r12+368], rbx
    mov rdi, rax
    lea rsi, [rbp+64]
    mov rdx, [rbp+56]
    call binary_upload_graph_invoke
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
    call binary_entropy_invoke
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
    mov rax, 0x313030514d554248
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
    cmp qword ptr [rbp+56], 16384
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
    jmp binary_entropy_release
.Lbm_release_graph:
    jmp binary_upload_graph_release

.global binary_upload_meta_output
binary_upload_meta_output:
    cmp qword ptr [rdi+56], 2
    jne .Lbm_output_bad
    mov rax, [rdi+104]
    ret
.global binary_upload_meta_output_length
binary_upload_meta_output_length:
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
    .long 0
.section .note.GNU-stack,"",@progbits
