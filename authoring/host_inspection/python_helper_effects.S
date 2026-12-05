/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Fixed native child composition. All command, text, JSON, exception and glob
 * decisions remain in HIA. This successor preserves every older scope. */
.section .text
.equ PH_TABLE,13000
.equ PH_GLOB_ENTRY,13032
.equ PH_GLOB_CHILD,13056
.equ PH_SCOPE,13064

ph_scope:
    mov rax,0x313043564d435048 /* HPCMVC01 */
    cmp [r15 + PH_SCOPE],rax
    jne ja_invoke_bad
    call lm_scope
    ret

.global host_python_helper_create
host_python_helper_create:
    JA_SAVE
    sub rsp,256
    test rdi,rdi
    jz ph_create_invalid
    cmp rsi,256
    jne ph_create_invalid
    mov rax,0x313043564d435048 /* HPCMVC01 */
    cmp [rdi],rax
    jne ph_create_invalid
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,32
    cld
    rep movsq
    mov rax,0x313043564d4f4c48 /* complete original HLOMVC01 descriptor */
    mov [rsp],rax
    mov rdi,rsp
    mov esi,256
    call host_observation_locale_mapping_create
    test rax,rax
    js ph_create_done
    mov r15,rax
    mov rdx,0x313043564d435048
    mov [r15 + PH_SCOPE],rdx
    jmp ph_create_done
ph_create_invalid:
    mov rax,-22
ph_create_done:
    add rsp,256
    JA_RETURN
.global host_python_helper_invoke
host_python_helper_invoke:
    jmp host_service_timed_retained_base_invoke
.global host_python_helper_output
host_python_helper_output:
    jmp host_service_timed_retained_base_output
.global host_python_helper_release
host_python_helper_release:
    jmp host_service_timed_retained_base_release
.global host_python_helper_destroy
host_python_helper_destroy:
    jmp host_service_timed_retained_base_destroy

/* New roles 13..16 require the explicit new factory. */
ph_role_admit:
    cmp rax,15
    ja ja_invoke_bad
    call ph_scope
    jmp la_role_admitted
ph_pure_selected:
    sub rax,13
    mov rax,[r15 + PH_TABLE + rax * 8]
    jmp la_pure_address

/* The unchanged HGRWS002 ABI carries explicit buffer extents, never policy. */
ph_pure_hgrws:
    mov rdx,[r15 + BA_RESULT]
    mov rax,0x3230305357524748 /* HGRWS002 */
    cmp [rdx],rax
    jne ja_invoke_bad
    cmp qword ptr [rdx + 24],0
    jne ja_invoke_bad
    mov rsi,[rdx + 16]
    cmp qword ptr [rdx + 8],1
    je ph_pure_hgrws_work
    cmp qword ptr [rdx + 8],2
    jne ja_invoke_bad
    cmp rsi,1073741824
    ja ja_invoke_bad
    cmp rsi,[r15 + BA_RESULT + 8]
    jbe ja_invoke_bad
    lea rdi,[r15 + BA_RESULT]
    jmp ph_pure_hgrws_grow
ph_pure_hgrws_work:
    cmp rsi,1207959552
    ja ja_invoke_bad
    cmp rsi,[r15 + BA_PURE_WORK + 8]
    jbe ja_invoke_bad
    lea rdi,[r15 + BA_PURE_WORK]
ph_pure_hgrws_grow:
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke
ph_pure_short:
    cmp qword ptr [r15 + BA_PENDING],16
    jne la_pure_short
    cmp qword ptr [r15 + BA_PURE_WORK + 8],8960
    jae ba_pure_grow
    lea rdi,[r15 + BA_PURE_WORK]
    mov esi,8960
    call host_service_timed_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke

/* Effect42 selects only the fixed effectful glob root, never pure role37. */
ph_glob_call:
    call ph_scope
    cmp qword ptr [r14 + 24],17
    jne ja_invoke_bad
    jmp la_role_admitted
ph_glob_selected:
    mov rdi,[r15 + PH_GLOB_CHILD]
    test rdi,rdi
    jnz ba_effectful_selected
    call ph_create_glob
    test rax,rax
    js ja_invoke_resource
    mov [r15 + PH_GLOB_CHILD],rax
    mov rdi,rax
    jmp ba_effectful_selected

/* Own the nested context until destroy succeeds; a failed release is retained. */
ph_cleanup_glob:
    JA_SAVE
    mov r12,[r15 + PH_GLOB_CHILD]
    test r12,r12
    jz ph_cleanup_empty
    cmp qword ptr [r12 + JA_LOCK],2
    jne ph_cleanup_destroy
    mov rdi,r12
    call host_service_timed_retained_base_release
    test rax,rax
    jnz ph_cleanup_done
ph_cleanup_destroy:
    mov rdi,r12
    call host_service_timed_retained_base_destroy
    test rax,rax
    jnz ph_cleanup_done
    mov qword ptr [r15 + PH_GLOB_CHILD],0
ph_cleanup_empty:
    xor eax,eax
ph_cleanup_done:
    JA_RETURN

ph_helper_result:
    mov rbp,rax
    call ph_scope
    mov rax,rbp
    cmp qword ptr [r15 + JA_INPUT_LENGTH],128
    jb ja_invoke_bad
    mov rsi,[r15 + JA_INPUT]
    mov rcx,0x313051524d435048 /* HPCMRQ01 */
    cmp [rsi],rcx
    jne ja_invoke_bad
    cmp qword ptr [rsi + 8],1
    jne ja_invoke_bad
    cmp qword ptr [rdx + 8],1
    jne ja_invoke_bad
    lea rcx,[rax - 32]
    cmp [rdx + 16],rcx
    jne ja_invoke_bad
    cmp qword ptr [rdx + 24],0
    je ph_helper_extent
    cmp qword ptr [rdx + 24],2
    jne ja_invoke_bad
    cmp eax,32
    jne ja_invoke_bad
ph_helper_extent:
    cmp qword ptr [r15 + BA_PENDING],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_LIVE],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_TOKEN],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_MODE],0
    jne ja_invoke_bad
    jmp ja_result_ready

/* Reconstruct the original complete fixed locale descriptor from this parent's
 * retained child entries. The nested HIA glob uses its original codec role12. */
ph_create_glob:
    JA_SAVE
    sub rsp,192
    mov rax,0x323046434c424f48 /* HOBLCF02 */
    mov [rsp],rax
    mov qword ptr [rsp + 8],2
    mov rax,[r15 + PH_GLOB_ENTRY]
    mov [rsp + 16],rax
    mov rax,[r15 + BA_IO]
    mov rax,[rax + JA_OWNER]
    mov [rsp + 24],rax
    mov rax,[r15 + BA_COMMAND]
    mov rax,[rax + JA_OWNER]
    mov [rsp + 32],rax
    lea rdi,[rsp + 40]
    lea rsi,[r15 + BA_TEXT]
    mov ecx,4
    cld
    rep movsq
    lea rdi,[rsp + 72]
    lea rsi,[r15 + JA_CANONICAL]
    mov ecx,5
    cld
    rep movsq
    mov qword ptr [rsp + 112],0
    mov qword ptr [rsp + 120],0
    lea rdi,[rsp + 128]
    lea rsi,[r15 + LA_ENTRIES]
    mov ecx,6
    cld
    rep movsq
    mov qword ptr [rsp + 176],0
    mov qword ptr [rsp + 184],0
    mov rdi,rsp
    mov esi,192
    call host_observation_locale_bundle_create
    add rsp,192
    JA_RETURN
