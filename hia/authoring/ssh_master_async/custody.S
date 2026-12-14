# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# An explicit, immutable HIA recipient for an original retained root.
# This object never retries, removes or resets the old root. Only the original
# wrapper tag changes after the complete HIA receipt has accepted custody.
.intel_syntax noprefix
.equ RC_BYTES,1048576
.equ RC_MAGIC,0x313030304e435248
.equ RC_SELF,8
.equ RC_CODE,16
.equ RC_LOCK,24
.equ RC_STATUS,32
.equ RC_ROOT,40
.equ RC_WORKER,48
.equ RC_PARENT,56
.equ RC_PARENT_SPAN,64
.equ RC_CALLS,72
.equ RC_OBSERVER,80
.equ RC_OPAQUE,88
.equ RC_SERIAL,96
.equ RC_LAST_RESULT,104
.equ RC_KIND,112
.equ RC_WORK,512
.equ RC_INPUT,147968
.equ RC_OUTPUT,288640
.equ RC_RECORD,288896
.equ RC_INPUT_BYTES,140672
.equ RC_WORK_BYTES,147456
.equ RC_OUTPUT_BYTES,256
.equ RC_RECORD_BYTES,576896
.equ RC_ROOT_BYTES,57344
.equ RC_PARENT_BYTES,1179648
.equ RC_PARENT_OUTPUT,65920
.equ RC_PARENT_OUTPUT_BYTES,83200
.equ RC_ROOT_TRANSFERRED,0x3130305443415248
.section .text
.macro RC_SAVE
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
.endm
rc_return:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
rc_unlock:
    mov qword ptr [rbp+RC_LOCK],0
    jmp rc_return
rc_root_unlock:
    mov qword ptr [r12+24],0
    jmp rc_unlock
rc_bad:
    mov rax,-22
    jmp rc_return
rc_bad_locked:
    mov rax,-22
    jmp rc_unlock
rc_bad_root_locked:
    mov rax,-22
    jmp rc_root_unlock
rc_busy:
    mov rax,-16
    jmp rc_return
rc_busy_locked:
    mov rax,-16
    jmp rc_unlock
rc_identity:
    test rbp,rbp
    jz .Lrc_identity_bad
    cmp rsi,RC_BYTES
    jne .Lrc_identity_bad
    mov rax,RC_MAGIC
    cmp [rbp],rax
    jne .Lrc_identity_bad
    cmp [rbp+RC_SELF],rbp
    jne .Lrc_identity_bad
    cmp qword ptr [rbp+RC_CODE],0
    je .Lrc_identity_bad
    xor eax,eax
    ret
.Lrc_identity_bad:
    mov rax,-22
    ret
rc_claim:
    xor eax,eax
    mov edx,1
    lock cmpxchg [rbp+RC_LOCK],rdx
    ret
# rdi/size must describe a disjoint live trusted owner allocation.
rc_disjoint:
    test rdi,rdi
    jz .Lrc_disjoint_bad
    mov rax,rbp
    add rax,RC_BYTES
    jc .Lrc_disjoint_bad
    mov rdx,rdi
    add rdx,rsi
    jc .Lrc_disjoint_bad
    cmp rax,rdi
    jbe .Lrc_disjoint_good
    cmp rdx,rbp
    ja .Lrc_disjoint_bad
.Lrc_disjoint_good:
    xor eax,eax
    ret
.Lrc_disjoint_bad:
    mov rax,-22
    ret
.global ssh_root_custody_init
.type ssh_root_custody_init,@function
ssh_root_custody_init:
    RC_SAVE
    mov rbp,rdi
    test rbp,rbp
    jz rc_bad
    cmp rsi,RC_BYTES
    jne rc_bad
    test rdx,rdx
    jz rc_bad
    mov r12,rdx
    mov r13,rcx
    mov rax,rbp
    add rax,RC_BYTES
    jc rc_bad
    xor ecx,ecx
.Lrc_zero:
    cmp qword ptr [rbp+rcx],0
    jne rc_bad
    add ecx,8
    cmp ecx,RC_BYTES
    jb .Lrc_zero
    call rc_claim
    jne rc_busy
    mov rax,RC_MAGIC
    mov [rbp],rax
    mov [rbp+RC_SELF],rbp
    mov [rbp+RC_CODE],r12
    test r13,r13
    jz .Lrc_initialized
    mov rax,[r13]
    mov [rbp+RC_OBSERVER],rax
    mov rax,[r13+8]
    mov [rbp+RC_OPAQUE],rax
.Lrc_initialized:
    xor eax,eax
    jmp rc_unlock

# recipient, extent, original root, root extent, original parent, result span.
# Both the parent lock and original worker claim must already be owned by the
# native parent transfer path. No public request can supply these addresses.
.global ssh_root_custody_accept
.type ssh_root_custody_accept,@function
ssh_root_custody_accept:
    xor r10d,r10d
    jmp rc_operation
.global ssh_root_custody_verify
.type ssh_root_custody_verify,@function
ssh_root_custody_verify:
    mov r10d,1
rc_operation:
    RC_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,r8
    mov r14,r9
    mov r15,r10
    cmp rcx,RC_ROOT_BYTES
    jne rc_bad
    call rc_identity
    test rax,rax
    jnz rc_return
    cmp r14,256
    jb rc_bad
    cmp r14,512
    ja rc_bad
    mov rdi,r12
    mov esi,RC_ROOT_BYTES
    call rc_disjoint
    test rax,rax
    jnz rc_return
    mov rdi,r13
    mov esi,RC_PARENT_BYTES
    call rc_disjoint
    test rax,rax
    jnz rc_return
    mov rax,0x3130303050524d48
    cmp [r13],rax
    jne rc_bad
    cmp [r13+8],r13
    jne rc_bad
    cmp [r13+32],r12
    jne rc_bad
    cmp qword ptr [r13+40],1
    jne rc_busy
    cmp qword ptr [r13+48],0
    jne rc_busy
    cmp qword ptr [r13+112],0
    jne rc_busy
    cmp [r13+56],r14
    jne rc_bad
    cmp [r13+104],r14
    jne rc_bad
    mov rdi,[r13+24]
    mov esi,16384
    call rc_disjoint
    test rax,rax
    jnz rc_return
    mov rbx,[r13+24]
    mov rax,0x31303030574b5248
    cmp [rbx],rax
    jne rc_bad
    cmp [rbx+8],rbx
    jne rc_bad
    cmp [rbx+16],r12
    jne rc_bad
    cmp [rbx+200],r13
    jne rc_bad
    test r15,r15
    jnz .Lrc_verify_links
    cmp qword ptr [rbx+168],1
    jne rc_busy
    cmp qword ptr [rbx+232],0
    jne rc_busy
    jmp .Lrc_take_lock
.Lrc_verify_links:
    cmp [rbx+232],rbp
    jne rc_bad
    cmp qword ptr [rbx+240],RC_BYTES
    jne rc_bad
    cmp [r13+208],rbp
    jne rc_bad
    cmp qword ptr [r13+216],RC_BYTES
    jne rc_bad
.Lrc_take_lock:
    call rc_claim
    jne rc_busy
    cmp [rbp+RC_STATUS],r15
    jne rc_busy_locked
    test r15,r15
    jz .Lrc_take_root
    cmp [rbp+RC_ROOT],r12
    jne rc_bad_locked
    cmp [rbp+RC_PARENT],r13
    jne rc_bad_locked
    cmp [rbp+RC_WORKER],rbx
    jne rc_bad_locked
    cmp [rbp+RC_PARENT_SPAN],r14
    jne rc_bad_locked
.Lrc_take_root:
    xor eax,eax
    mov edx,1
    lock cmpxchg [r12+24],rdx
    jne rc_busy_locked
    mov [rbp+RC_ROOT],r12
    mov [rbp+RC_PARENT],r13
    mov [rbp+RC_WORKER],rbx
    mov [rbp+RC_PARENT_SPAN],r14
    mov [rbp+RC_KIND],r15
    lea rdi,[rbp+RC_INPUT]
    mov ecx,128/8
    xor eax,eax
    cld
    rep stosq
    mov rax,0x3130305155435248
    mov [rbp+RC_INPUT],rax
    mov [rbp+RC_INPUT+8],r15
    mov [rbp+RC_INPUT+16],rbp
    mov [rbp+RC_INPUT+24],r12
    mov [rbp+RC_INPUT+32],rbx
    mov [rbp+RC_INPUT+40],r13
    mov rax,[r12+16]
    mov [rbp+RC_INPUT+48],rax
    mov qword ptr [rbp+RC_INPUT+56],RC_ROOT_BYTES
    mov qword ptr [rbp+RC_INPUT+64],RC_PARENT_OUTPUT_BYTES
    mov [rbp+RC_INPUT+72],r14
    mov qword ptr [rbp+RC_INPUT+88],1
    lea rdi,[rbp+RC_INPUT+128]
    mov rsi,r12
    mov ecx,RC_ROOT_BYTES/8
    rep movsq
    lea rsi,[r13+RC_PARENT_OUTPUT]
    mov ecx,RC_PARENT_OUTPUT_BYTES/8
    rep movsq
    call rc_invoke
    cmp rax,256
    jne rc_bad_root_locked
    mov rax,0x3130305255435248
    cmp [rbp+RC_OUTPUT],rax
    jne rc_bad_root_locked
    cmp qword ptr [rbp+RC_OUTPUT+8],1
    jne rc_bad_root_locked
    cmp [rbp+RC_OUTPUT+16],rbp
    jne rc_bad_root_locked
    cmp [rbp+RC_OUTPUT+24],r12
    jne rc_bad_root_locked
    cmp [rbp+RC_OUTPUT+32],rbx
    jne rc_bad_root_locked
    cmp [rbp+RC_OUTPUT+40],r13
    jne rc_bad_root_locked
    test r15,r15
    jnz .Lrc_operation_done
    # The unchanged HIA workspace and result remain owned in both snapshots.
    # This new native wrapper tag invalidates every old direct root API.
    mov [r12+168],rbp
    mov qword ptr [r12+176],RC_BYTES
    mov rax,RC_ROOT_TRANSFERRED
    mov [r12],rax
    mov qword ptr [rbp+RC_STATUS],1
.Lrc_operation_done:
    xor eax,eax
    jmp rc_root_unlock

rc_invoke:
    push rbx
    push r12
    push r13
    sub rsp,8
    inc qword ptr [rbp+RC_CALLS]
    cmp qword ptr [rbp+RC_OBSERVER],0
    je .Lrc_hia
    lea rdi,[rbp+RC_RECORD]
    mov ecx,16
    xor eax,eax
    cld
    rep stosq
    mov rax,0x313030304a435248
    mov [rbp+RC_RECORD],rax
    mov qword ptr [rbp+RC_RECORD+8],RC_RECORD_BYTES
    mov [rbp+RC_RECORD+16],rbp
    inc qword ptr [rbp+RC_SERIAL]
    mov rax,[rbp+RC_SERIAL]
    mov [rbp+RC_RECORD+24],rax
    mov qword ptr [rbp+RC_RECORD+32],RC_INPUT_BYTES
    mov qword ptr [rbp+RC_RECORD+40],RC_WORK_BYTES
    mov qword ptr [rbp+RC_RECORD+48],RC_OUTPUT_BYTES
    mov rax,[rbp+RC_KIND]
    mov [rbp+RC_RECORD+64],rax
    mov rax,[rbp+RC_WORKER]
    mov [rbp+RC_RECORD+72],rax
    mov rax,[rbp+RC_PARENT]
    mov [rbp+RC_RECORD+80],rax
    mov eax,186
    syscall
    mov [rbp+RC_RECORD+88],rax
    mov rax,[rbp+RC_ROOT]
    mov [rbp+RC_RECORD+96],rax
    lea rdi,[rbp+RC_RECORD+128]
    call rc_snapshot
.Lrc_hia:
    lea rdi,[rbp+RC_INPUT]
    mov esi,RC_INPUT_BYTES
    lea rdx,[rbp+RC_OUTPUT]
    mov ecx,RC_OUTPUT_BYTES
    lea r8,[rbp+RC_WORK]
    mov r9d,RC_WORK_BYTES
    call [rbp+RC_CODE]
    mov r13,rax
    mov [rbp+RC_LAST_RESULT],rax
    cmp qword ptr [rbp+RC_OBSERVER],0
    je .Lrc_hia_done
    mov [rbp+RC_RECORD+56],rax
    lea rdi,[rbp+RC_RECORD+128+RC_INPUT_BYTES+RC_WORK_BYTES+RC_OUTPUT_BYTES]
    call rc_snapshot
    mov rdi,[rbp+RC_OPAQUE]
    lea rsi,[rbp+RC_RECORD]
    mov edx,RC_RECORD_BYTES
    call [rbp+RC_OBSERVER]
.Lrc_hia_done:
    mov rax,r13
    add rsp,8
    pop r13
    pop r12
    pop rbx
    ret
rc_snapshot:
    lea rsi,[rbp+RC_INPUT]
    mov ecx,RC_INPUT_BYTES/8
    cld
    rep movsq
    lea rsi,[rbp+RC_WORK]
    mov ecx,RC_WORK_BYTES/8
    rep movsq
    lea rsi,[rbp+RC_OUTPUT]
    mov ecx,RC_OUTPUT_BYTES/8
    rep movsq
    ret
# A view is immutable evidence, not a new root or a reclamation permission.
.global ssh_root_custody_view
.type ssh_root_custody_view,@function
ssh_root_custody_view:
    RC_SAVE
    mov rbp,rdi
    mov r12,rdx
    mov r13,rcx
    call rc_identity
    test rax,rax
    jnz rc_return
    cmp r13,147840
    jne rc_bad
    mov rdi,r12
    mov rsi,r13
    call rc_disjoint
    test rax,rax
    jnz rc_return
    call rc_claim
    jne rc_busy
    cmp qword ptr [rbp+RC_STATUS],1
    jne rc_busy_locked
    mov rdi,r12
    xor eax,eax
    mov ecx,128/8
    cld
    rep stosq
    mov rax,0x3130303056435248
    mov [r12],rax
    mov [r12+8],rbp
    mov qword ptr [r12+16],1
    mov rax,[rbp+RC_ROOT]
    mov [r12+24],rax
    mov rax,[rbp+RC_WORKER]
    mov [r12+32],rax
    mov rax,[rbp+RC_PARENT]
    mov [r12+40],rax
    mov rax,[rbp+RC_CALLS]
    mov [r12+48],rax
    mov rax,[rbp+RC_CODE]
    mov [r12+56],rax
    mov rax,[rbp+RC_PARENT_SPAN]
    mov [r12+64],rax
    mov qword ptr [r12+72],RC_WORK_BYTES
    mov qword ptr [r12+80],RC_OUTPUT_BYTES
    lea rdi,[r12+128]
    lea rsi,[rbp+RC_OUTPUT]
    mov ecx,RC_OUTPUT_BYTES/8
    rep movsq
    lea rsi,[rbp+RC_WORK]
    mov ecx,RC_WORK_BYTES/8
    rep movsq
    xor eax,eax
    jmp rc_unlock
.section .note.GNU-stack,"",@progbits
