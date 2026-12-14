/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Capture the original successful config FS child bytes before reuse. No
 * path is reread and no typed serialization reconstructs unknown fields.
 * HIA still admits the complete installed config and computes its raw SHA. */
.intel_syntax noprefix
.section .text
.equ CG_HIA_CAPTURE,1280
.equ CG_HIA_OPTIONS,1288
.equ CG_HIA_LOCK_COUNT,1296
.equ CG_HIA_OWNER_HANDLE,1304
.equ CG_HIA_OWNER_FD,1312
.equ CG_HIA_LEGACY_HANDLE,1320
.equ CG_HIA_LEGACY_FD,1328

/* Original argv stack is rbx. Keep the original 1/3-argument CLI unchanged.
 * New closed form: --runtime-config P --hia-controller-manifest P
 *                  --hia-controller-sha256 64lowerhex. */
hia_startup_options:
    mov qword ptr [r15+CG_HIA_FD],-1
    cmp qword ptr [rbx],7
    jne hia_options_done
    mov rdi,[rbx+32]
    lea rsi,[rip+hia_manifest_option]
    call cstr_equal
    test eax,eax
    jz argv_fatal
    mov rdi,[rbx+48]
    lea rsi,[rip+hia_manifest_sha_option]
    call cstr_equal
    test eax,eax
    jz argv_fatal
    mov rdi,[rbx+40]
    call cstr_length
    test rax,rax
    jz argv_fatal
    cmp rax,4095
    ja argv_fatal
    mov rax,[rbx+40]
    mov [r15+CG_HIA_CONTROLLER],rax
    mov rax,[rbx+56]
    mov [r15+CG_HIA_CONTROLLER_SHA],rax
    /* Byte syntax only; the complete content and source digest are admitted
     * by the already-fixed HIA service bootstrap. */
    xor ecx,ecx
hia_options_sha:
    movzx edx,byte ptr [rax+rcx]
    cmp edx,48
    jb argv_fatal
    cmp edx,57
    jbe hia_options_sha_next
    cmp edx,97
    jb argv_fatal
    cmp edx,102
    ja argv_fatal
hia_options_sha_next:
    inc ecx
    cmp ecx,64
    jb hia_options_sha
    cmp byte ptr [rax+64],0
    jne argv_fatal
    mov qword ptr [r15+CG_HIA_OPTIONS],1
hia_options_done:
    ret

/* Called exactly at the original fresh FS-child launch, before any effect.
 * Config operation3 is selected only by the retained HIA installed owner. */
hia_snapshot_fs_start:
    mov qword ptr [r15+CG_HIA_CAPTURE],0
    cmp qword ptr [r15+CG_HIA_OPTIONS],1
    jne hia_snapshot_start_done
    cmp qword ptr [r15+784],0
    jne hia_snapshot_start_done
    cmp qword ptr [r15+CG_HIA_RAW],0
    jne hia_snapshot_start_done
    cmp qword ptr [r15+96],24
    jb hia_snapshot_start_done
    mov rax,0x3130515346435248 /* HRCFSQ01 */
    cmp [r13],rax
    jne hia_snapshot_start_done
    cmp qword ptr [r13+8],3
    jne hia_snapshot_start_done
    mov rax,[r15+96]
    sub rax,24
    cmp [r13+16],rax
    jne fatal
    cmp rax,[r15+712]
    jne fatal
    push rsi
    push rdi
    push rcx
    lea rsi,[r13+24]
    mov rdi,[r15+704]
    mov rcx,rax
    repe cmpsb
    pop rcx
    pop rdi
    pop rsi
    jne fatal
    mov qword ptr [r15+CG_HIA_CAPTURE],1
hia_snapshot_start_done:
    ret

/* rax=actual child return,rcx=actual child extent; preserve both exactly. */
hia_snapshot_fs_complete:
    cmp qword ptr [r15+CG_HIA_CAPTURE],1
    jne hia_snapshot_complete_done
    cmp qword ptr [r15+80],1
    jne fatal
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    sub rsp,8
    mov qword ptr [r15+CG_HIA_CAPTURE],0
    cmp rcx,64
    jb hia_snapshot_complete_return
    mov r12,[r15+CG_CHILDOUT]
    mov rax,0x3130525346435248 /* HRCFSR01 */
    cmp [r12],rax
    jne fatal
    cmp qword ptr [r12+8],0
    jne hia_snapshot_complete_return
    mov rax,[r12+16]
    or rax,[r12+24]
    or rax,[r12+32]
    or rax,[r12+48]
    or rax,[r12+56]
    jnz fatal
    sub rcx,64
    cmp [r12+40],rcx
    jne fatal
    test rcx,rcx
    jz fatal
    cmp rcx,8388608
    ja fatal
    mov [r15+CG_HIA_LENGTH],rcx
    lea rdi,[rip+hia_config_memfd_name]
    mov esi,3
    mov eax,319
    syscall
    cmp rax,-4095
    jae cfg_resource
    mov [r15+CG_HIA_FD],rax
    xor r14d,r14d
hia_snapshot_write:
    mov rdi,[r15+CG_HIA_FD]
    lea rsi,[r12+r14+64]
    mov rdx,[r15+CG_HIA_LENGTH]
    sub rdx,r14
    mov eax,1
    syscall
    cmp rax,-4
    je hia_snapshot_write
    cmp rax,-4095
    jae cfg_resource
    test rax,rax
    jz cfg_resource
    add r14,rax
    cmp r14,[r15+CG_HIA_LENGTH]
    jb hia_snapshot_write
    jne fatal
    mov rdi,[r15+CG_HIA_FD]
    mov esi,384
    mov eax,91
    syscall
    test rax,rax
    jnz cfg_resource
    mov rdi,[r15+CG_HIA_FD]
    mov esi,1033
    mov edx,15
    mov eax,72
    syscall
    test rax,rax
    jnz cfg_resource
    xor edi,edi
    mov rsi,[r15+CG_HIA_LENGTH]
    mov edx,1
    mov r10d,2
    mov r8,[r15+CG_HIA_FD]
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae cfg_resource
    mov [r15+CG_HIA_RAW],rax
hia_snapshot_complete_return:
    add rsp,8
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
hia_snapshot_complete_done:
    ret

/* Only the actual successful original installed owner enables this profile. */
hia_snapshot_startup_complete:
    cmp qword ptr [r15+CG_HIA_OPTIONS],0
    je hia_snapshot_ready_done
    cmp qword ptr [r15+CG_HIA_LOCK_COUNT],2
    jne fatal
    mov rdi,[r15+CG_HIA_OWNER_HANDLE]
    call lookup
    cmp rdx,[r15+CG_HIA_OWNER_FD]
    jne fatal
    mov rdi,[r15+CG_HIA_LEGACY_HANDLE]
    call lookup
    cmp rdx,[r15+CG_HIA_LEGACY_FD]
    jne fatal
    mov rdi,[r15+CG_HIA_RAW]
    test rdi,rdi
    jz fatal
    mov rsi,[r15+CG_HIA_LENGTH]
    lea rdx,[r15+CG_HIA_SHA]
    mov ecx,64
    lea r8,[r15+SHA_WORK]
    mov r9d,1184
    .byte 0xe8
.global hia_config_digest_call_displacement
hia_config_digest_call_displacement:
    .long 0
    cmp eax,64
    jne fatal
    mov byte ptr [r15+CG_HIA_SHA+64],0
    mov qword ptr [r15+CG_HIA_READY],1
hia_snapshot_ready_done:
    ret

/* Original successful startup flock acknowledgement only. Capture registry
 * capabilities rather than guessing descriptor numbers or reopening paths.
 * HIA validates both canonical inode identities again in the child profile. */
hia_snapshot_lock_acquired:
    test rax,rax
    jnz hia_snapshot_lock_done
    cmp qword ptr [r15+CG_HIA_OPTIONS],1
    jne hia_snapshot_lock_done
    cmp qword ptr [r15+CG_HIA_READY],0
    jne hia_snapshot_lock_done
    mov rcx,[r15+CG_HIA_LOCK_COUNT]
    cmp rcx,2
    jae fatal
    shl rcx,4
    mov rdx,[r14+ACTION+24]
    mov [r15+rcx+CG_HIA_OWNER_HANDLE],rdx
    mov [r15+rcx+CG_HIA_OWNER_FD],rdi
    inc qword ptr [r15+CG_HIA_LOCK_COUNT]
hia_snapshot_lock_done:
    ret

hia_snapshot_release:
    push rdi
    push rsi
    mov rdi,[r15+CG_HIA_RAW]
    test rdi,rdi
    jz hia_snapshot_release_fd
    mov rsi,[r15+CG_HIA_LENGTH]
    mov eax,11
    syscall
    mov qword ptr [r15+CG_HIA_RAW],0
hia_snapshot_release_fd:
    mov rdi,[r15+CG_HIA_FD]
    test rdi,rdi
    js hia_snapshot_released
    mov eax,3
    syscall
    mov qword ptr [r15+CG_HIA_FD],-1
hia_snapshot_released:
    pop rsi
    pop rdi
    ret

hia_manifest_option: .asciz "--hia-controller-manifest"
hia_manifest_sha_option: .asciz "--hia-controller-sha256"
hia_config_memfd_name: .asciz "hepta-runtime-hia-config"
