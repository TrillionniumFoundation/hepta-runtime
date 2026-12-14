/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Native mechanical custody for the original HIA startup transaction. HIA
 * selects every role, path, diagnostic, close and publication. The complete
 * role FD ledger and rollback rules follow controller_startup_carrier.c. */
.intel_syntax noprefix
.section .text
.equ SC_INVALID,0xffffffff
.equ SC_SHORT,0xfffffffe
.equ SC_CALL,0xfffffff0
.equ SC_GROW,0xffffffd0
.macro SC_SAVE size
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,\size
.endm
.macro SC_RESTORE size
    add rsp,\size
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro SC_EXPORT symbol
    .global \symbol
    .hidden \symbol
    .type \symbol,@function
\symbol:
.endm

SC_EXPORT runtime_controller_startup_unmap_text
    push rbx
    mov rbx,rdi
    mov rdi,[rbx]
    test rdi,rdi
    jz .Lsc_unmap_zero
    mov rsi,[rbx+8]
    mov eax,11
    syscall
.Lsc_unmap_zero:
    mov qword ptr [rbx],0
    mov qword ptr [rbx+8],0
    mov qword ptr [rbx+16],0
    mov qword ptr [rbx+24],0
    pop rbx
    ret

/* Linux x86-64 has the admitted 4096-byte page. Preserve the original
 * eight-byte rounded extent and end-aligned bytes between two guards. */
.Lsc_mapping:
    SC_SAVE 8
    mov r12,rdi
    mov r13,rsi
    test rdi,rdi
    jz .Lsc_mapping_bad
    mov rax,-16385
    cmp rdi,rax
    ja .Lsc_mapping_bad
    add r12,7
    and r12,-8
    lea r14,[r12+4095]
    and r14,-4096
    lea r15,[r14+8192]
    xor edi,edi
    mov rsi,r15
    xor edx,edx
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lsc_mapping_bad
    mov rbx,rax
    lea rdi,[rax+4096]
    mov rsi,r14
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz .Lsc_mapping_unmap
    mov [r13],rbx
    mov [r13+8],r15
    lea rax,[rbx+r14+4096]
    sub rax,r12
    mov [r13+16],rax
    mov [r13+24],r12
    xor eax,eax
    jmp .Lsc_mapping_return
.Lsc_mapping_unmap:
    mov rdi,rbx
    mov rsi,r15
    mov eax,11
    syscall
.Lsc_mapping_bad:
    mov eax,-1
.Lsc_mapping_return:
    SC_RESTORE 8

/* map, offset, extent -> borrowed pointer or NULL. */
.Lsc_window:
    mov rax,[rdi+24]
    cmp rsi,rax
    ja .Lsc_window_bad
    sub rax,rsi
    cmp rdx,rax
    ja .Lsc_window_bad
    mov rax,[rdi+16]
    add rax,rsi
    ret
.Lsc_window_bad:
    xor eax,eax
    ret

/* image,input,n,result,capacity,map. */
.Lsc_initial:
    SC_SAVE 24
    mov r12,rdi
    mov r13,rcx
    mov r14,r9
    mov qword ptr [rsp],0
    mov rdi,rsi
    mov rsi,rdx
    mov rdx,rcx
    mov rcx,r8
    mov r8,rsp
    mov r9d,8
    call r12
    mov edx,SC_GROW
    cmp rax,rdx
    jne .Lsc_initial_bad
    mov rax,0x3230305357524748
    cmp [r13],rax
    jne .Lsc_initial_bad
    cmp qword ptr [r13+8],1
    jne .Lsc_initial_bad
    cmp qword ptr [r13+24],0
    jne .Lsc_initial_bad
    mov rdi,[r13+16]
    cmp rdi,8
    jbe .Lsc_initial_bad
    mov rsi,r14
    call .Lsc_mapping
    jmp .Lsc_initial_return
.Lsc_initial_bad:
    mov eax,-1
.Lsc_initial_return:
    SC_RESTORE 24

/* held contains twenty int descriptors and a size_t count at +80. */
.Lsc_forget:
    mov rcx,[rdi+80]
    xor eax,eax
.Lsc_forget_loop:
    cmp rax,rcx
    jae .Lsc_forget_return
    cmp [rdi+rax*4],esi
    je .Lsc_forget_found
    inc rax
    jmp .Lsc_forget_loop
.Lsc_forget_found:
    dec rcx
    mov edx,[rdi+rcx*4]
    mov [rdi+rax*4],edx
    mov [rdi+80],rcx
.Lsc_forget_return:
    ret
.Lsc_close_remaining:
    push r12
    push r13
    mov r12,rdi
    xor r13d,r13d
.Lsc_close_loop:
    cmp r13,[r12+80]
    jae .Lsc_close_return
    mov edi,[r12+r13*4]
    mov eax,3
    syscall
    inc r13
    jmp .Lsc_close_loop
.Lsc_close_return:
    pop r13
    pop r12
    ret

/* images,input,n,path,result,capacity,held,process. Only role HIA transfers a
 * retained descriptor into the startup ledger, after all result bounds pass. */
.Lsc_role:
    SC_SAVE 120
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    mov rbx,r9
    mov rax,[rsp+176]
    mov [rsp+96],rax
    mov rax,[rsp+184]
    mov [rsp+104],rax
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov qword ptr [rsp+24],0
    mov qword ptr [rsp+72],-1
    mov qword ptr [rsp+80],0
    cmp rbx,40
    jb .Lsc_role_done
    test r15,r15
    jz .Lsc_role_done
    mov rdi,[r12+8]
    mov rsi,r13
    mov rdx,r14
    lea rcx,[rsp+32]
    mov r8d,40
    mov r9,rsp
    call .Lsc_initial
    test eax,eax
    jnz .Lsc_role_done
.Lsc_role_invoke:
    mov rdi,r13
    mov rsi,r14
    lea rdx,[rsp+32]
    mov ecx,40
    mov r8,[rsp+16]
    mov r9,[rsp+24]
    call qword ptr [r12+8]
    mov edx,SC_CALL
    cmp rax,rdx
    jne .Lsc_role_completed
    mov rdi,rsp
    mov esi,256
    mov edx,88
    call .Lsc_window
    test rax,rax
    jz .Lsc_role_done
    mov [rsp+88],rax
    mov rdi,[rsp+16]
    mov rsi,[rsp+24]
    mov rdx,r15
    mov rcx,[r12+24]
    mov r8,[r12+48]
    mov rax,[rsp+104]
    mov r9,[rax+16]
    call runtime_controller_role_file_effect_text
    test eax,eax
    jnz .Lsc_role_done
    mov r10,[rsp+88]
    mov rax,[r10+16]
    cmp rax,1
    je .Lsc_role_acquired
    cmp rax,7
    je .Lsc_role_acquired
    cmp rax,5
    je .Lsc_role_closed
    cmp rax,12
    jne .Lsc_role_invoke
.Lsc_role_closed:
    mov rax,[rsp+72]
    cmp [r10+24],rax
    jne .Lsc_role_invoke
    mov qword ptr [rsp+72],-1
    jmp .Lsc_role_invoke
.Lsc_role_acquired:
    mov rax,[r10+64]
    cmp rax,2147483647
    ja .Lsc_role_invoke
    cmp qword ptr [rsp+72],0
    jl .Lsc_role_retain
    mov edi,eax
    mov eax,3
    syscall
    jmp .Lsc_role_done
.Lsc_role_retain:
    mov [rsp+72],rax
    jmp .Lsc_role_invoke
.Lsc_role_completed:
    cmp rax,40
    jne .Lsc_role_done
    mov rax,0x3130305246524348
    cmp [rsp+32],rax
    jne .Lsc_role_done
    mov rdi,rsp
    mov esi,8192
    mov rdx,[rsp+64]
    call .Lsc_window
    mov [rsp+88],rax
    mov rcx,[rsp+56]
    cmp rcx,-1
    je .Lsc_role_copy
    cmp rcx,2147483647
    ja .Lsc_role_done
    cmp rcx,[rsp+72]
    jne .Lsc_role_done
    test rax,rax
    jz .Lsc_role_done
    lea rax,[rbx-40]
    cmp [rsp+64],rax
    ja .Lsc_role_done
    mov rdi,[rsp+96]
    mov rax,[rdi+80]
    cmp rax,20
    je .Lsc_role_done
    mov edx,[rsp+72]
    mov [rdi+rax*4],edx
    inc rax
    mov [rdi+80],rax
    mov qword ptr [rsp+72],-1
.Lsc_role_copy:
    cmp qword ptr [rsp+88],0
    je .Lsc_role_done
    lea rax,[rbx-40]
    cmp [rsp+64],rax
    ja .Lsc_role_done
    mov rdi,rbp
    lea rsi,[rsp+32]
    mov ecx,40
    cld
    rep movsb
    mov rsi,[rsp+88]
    mov rcx,[rsp+64]
    rep movsb
    mov rax,[rsp+64]
    add rax,40
    mov [rsp+80],rax
.Lsc_role_done:
    mov rdi,[rsp+72]
    test rdi,rdi
    js .Lsc_role_unmap
    mov eax,3
    syscall
.Lsc_role_unmap:
    mov rdi,rsp
    call runtime_controller_startup_unmap_text
    mov rax,[rsp+80]
    SC_RESTORE 120

/* images,map,effect,held,process. No policy interpretation is done here. */
.Lsc_child:
    SC_SAVE 72
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    mov qword ptr [rsp+24],0
    mov eax,SC_SHORT
    mov [r14+80],rax
    mov qword ptr [r14+88],0
    mov rdi,r13
    mov rsi,[r14+32]
    mov rdx,[r14+40]
    call .Lsc_window
    mov [rsp+32],rax
    mov rdi,r13
    mov rsi,[r14+48]
    mov rdx,[r14+56]
    call .Lsc_window
    mov [rsp+40],rax
    test rax,rax
    jz .Lsc_child_ack
    cmp qword ptr [rsp+32],0
    je .Lsc_child_ack
    cmp qword ptr [r14+16],3
    jne .Lsc_child_manifest
    mov rdx,[r14+72]
    cmp rdx,-1
    je .Lsc_child_ack
    inc rdx
    mov rdi,r13
    mov rsi,[r14+64]
    call .Lsc_window
    test rax,rax
    jz .Lsc_child_ack
    mov rdx,[r14+72]
    cmp byte ptr [rax+rdx],0
    jne .Lsc_child_ack
    mov rdi,r12
    mov rsi,[rsp+32]
    mov rdx,[r14+40]
    mov rcx,rax
    mov r8,[rsp+40]
    mov r9,[r14+56]
    sub rsp,16
    mov [rsp],r15
    mov [rsp+8],rbp
    call .Lsc_role
    add rsp,16
    test rax,rax
    jz .Lsc_child_ack
    mov qword ptr [r14+80],0
    mov [r14+88],rax
    jmp .Lsc_child_ack
.Lsc_child_manifest:
    mov edi,1048576
    mov rbx,[r12+16]
    cmp qword ptr [r14+16],8
    jne .Lsc_child_allocate
    mov edi,1081352
    mov rbx,[r12+32]
.Lsc_child_allocate:
    mov rsi,rsp
    call .Lsc_mapping
    test eax,eax
    jnz .Lsc_child_ack
    mov rdi,[rsp+32]
    mov rsi,[r14+40]
    mov rdx,[rsp+40]
    mov rcx,[r14+56]
    mov r8,[rsp+16]
    mov r9,[rsp+24]
    call rbx
    mov [r14+80],rax
    cmp rax,[r14+56]
    ja .Lsc_child_unmap
    mov [r14+88],rax
.Lsc_child_unmap:
    mov rdi,rsp
    call runtime_controller_startup_unmap_text
.Lsc_child_ack:
    mov rax,0x3130304152534348
    mov [r14],rax
    SC_RESTORE 72

SC_EXPORT runtime_controller_startup_text
    SC_SAVE 344
    mov [rsp+224],rdi
    mov [rsp+208],rsi
    mov [rsp+216],rdx
    mov [rsp+144],rcx
    mov [rsp+152],r8
    mov [rsp+160],r9
    mov rax,[rsp+400]
    mov [rsp+168],rax
    mov rax,[rsp+408]
    mov [rsp+176],rax
    mov rax,[rsp+416]
    mov [rsp+184],rax
    mov rax,[rsp+424]
    mov [rsp+192],rax
    mov rax,[rsp+432]
    mov [rsp+200],rax
    mov rdi,rsp
    xor eax,eax
    mov ecx,18
    cld
    rep stosq
    mov eax,SC_INVALID
    mov [rsp+128],rax
    cmp qword ptr [rsp+168],0
    je .Lsc_return_invalid
    cmp qword ptr [rsp+192],0
    je .Lsc_return_invalid
    mov rdi,[rsp+168]
    xor eax,eax
    mov ecx,4
    rep stosq
    mov rax,[rsp+192]
    mov qword ptr [rax],0
    mov r12,[rsp+224]
    test r12,r12
    jz .Lsc_return_invalid
    mov rax,r12
    mov ecx,7
.Lsc_images:
    cmp qword ptr [rax],0
    je .Lsc_return_invalid
    add rax,8
    dec ecx
    jnz .Lsc_images
    cmp qword ptr [rsp+160],0
    je .Lsc_return_invalid
    cmp qword ptr [rsp+208],0
    je .Lsc_return_invalid
    cmp qword ptr [rsp+144],0
    je .Lsc_return_invalid
    cmp qword ptr [rsp+152],80
    jb .Lsc_return_invalid
    mov rax,[rsp+200]
    test rax,rax
    jz .Lsc_return_invalid
    cmp qword ptr [rax],0
    je .Lsc_return_invalid
    cmp qword ptr [rax+8],1
    ja .Lsc_return_invalid
    mov rdi,[rax+16]
    call hia_runtime_statx_native_validate
    test eax,eax
    jnz .Lsc_return_invalid
    mov rdi,[r12]
    mov rsi,[rsp+208]
    mov rdx,[rsp+216]
    lea rcx,[rsp+232]
    mov r8d,80
    mov r9,rsp
    call .Lsc_initial
    test eax,eax
    jnz .Lsc_return_invalid
.Lsc_invoke:
    mov rdi,[rsp+208]
    mov rsi,[rsp+216]
    mov rdx,[rsp+144]
    mov rcx,[rsp+152]
    mov r8,[rsp+16]
    mov r9,[rsp+24]
    call qword ptr [r12]
    mov [rsp+128],rax
    mov edx,SC_CALL
    cmp rax,rdx
    jne .Lsc_completed
    mov rdi,rsp
    mov esi,256
    mov edx,96
    call .Lsc_window
    test rax,rax
    jz .Lsc_completed
    mov r14,rax
    mov rax,0x3130305852534348
    cmp [r14],rax
    jne .Lsc_completed
    mov rax,[rsp+120]
    inc rax
    cmp [r14+8],rax
    jne .Lsc_completed
    mov rax,[r14+16]
    cmp rax,8
    je .Lsc_call_child
    cmp rax,3
    jb .Lsc_effect
    cmp rax,5
    ja .Lsc_effect
.Lsc_call_child:
    mov rdi,r12
    mov rsi,rsp
    mov rdx,r14
    lea rcx,[rsp+32]
    mov r8,[rsp+200]
    call .Lsc_child
    jmp .Lsc_trace
.Lsc_effect:
    mov rdi,[rsp+16]
    mov rsi,[rsp+24]
    mov rdx,[rsp+160]
    mov rcx,r12
    mov r8,[rsp+200]
    call runtime_controller_startup_effect_text
    test eax,eax
    jnz .Lsc_completed
    cmp qword ptr [r14+16],6
    jne .Lsc_publication
    lea rdi,[rsp+32]
    mov esi,[r14+64]
    call .Lsc_forget
.Lsc_publication:
    cmp qword ptr [r14+16],7
    jne .Lsc_trace
    cmp qword ptr [r14+80],0
    jne .Lsc_trace
    mov qword ptr [rsp+136],1
    mov rdi,[rsp+168]
    mov rsi,rsp
    mov ecx,4
    cld
    rep movsq
.Lsc_trace:
    mov rdi,[rsp+176]
    test rdi,rdi
    jz .Lsc_next
    mov rax,[rsp+120]
    cmp rax,[rsp+184]
    jae .Lsc_next
    shl rax,5
    add rdi,rax
    mov rax,[r14+16]
    mov [rdi],rax
    mov rax,[r14+24]
    mov [rdi+8],rax
    mov rax,[r14+80]
    mov [rdi+16],rax
    mov rax,[r14+88]
    mov [rdi+24],rax
.Lsc_next:
    inc qword ptr [rsp+120]
    jmp .Lsc_invoke
.Lsc_completed:
    mov rdi,[rsp+192]
    mov rax,[rsp+120]
    mov [rdi],rax
    mov rdi,[rsp+144]
    mov rax,[rdi]
    mov [rsp+312],rax
    mov rax,[rdi+8]
    mov [rsp+320],rax
    cmp qword ptr [rsp+136],0
    jne .Lsc_check_result
    lea rdi,[rsp+32]
    call .Lsc_close_remaining
    mov rdi,rsp
    call runtime_controller_startup_unmap_text
    mov eax,SC_SHORT
    cmp [rsp+128],rax
    je .Lsc_return
.Lsc_check_result:
    mov rax,[rsp+128]
    cmp rax,80
    jb .Lsc_return_invalid
    cmp rax,[rsp+152]
    ja .Lsc_return_invalid
    mov rdx,0x3130305252534348
    cmp [rsp+312],rdx
    jne .Lsc_return_invalid
    xor edx,edx
    cmp qword ptr [rsp+320],0
    sete dl
    cmp rdx,[rsp+136]
    jne .Lsc_return_invalid
    test rdx,rdx
    jz .Lsc_return
    cmp rax,80
    jne .Lsc_return_invalid
    jmp .Lsc_return
.Lsc_return_invalid:
    mov eax,SC_INVALID
.Lsc_return:
    SC_RESTORE 344
.section .note.GNU-stack,"",@progbits
