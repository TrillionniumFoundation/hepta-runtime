/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Explicit GNU mapping profile. File-policy decisions remain in native HIA.
 * Linux x86_64 read-only mappings expose their complete final mapped page. */
.section .text
.equ GL_SCOPE,13240

.global host_observation_gnu_locale_mapping_create
host_observation_gnu_locale_mapping_create:
    JA_SAVE
    sub rsp,256
    test rdi,rdi
    jz gl_create_invalid
    cmp rsi,256
    jne gl_create_invalid
    mov rax,0x313043564d4c4748 /* HGLMVC01 */
    cmp [rdi],rax
    jne gl_create_invalid
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,32
    cld
    rep movsq
    mov rax,0x313043564d435048 /* complete original HPCMVC01 */
    mov [rsp],rax
    mov rdi,rsp
    mov esi,256
    call host_python_helper_create
    test rax,rax
    js gl_create_done
    mov r15,rax
    mov rdx,0x313043564d4c4748
    mov [r15 + GL_SCOPE],rdx
    jmp gl_create_done
gl_create_invalid:
    mov rax,-22
gl_create_done:
    add rsp,256
    JA_RETURN
.global host_observation_gnu_locale_mapping_invoke
host_observation_gnu_locale_mapping_invoke:
    jmp host_python_helper_invoke
.global host_observation_gnu_locale_mapping_output
host_observation_gnu_locale_mapping_output:
    jmp host_python_helper_output
.global host_observation_gnu_locale_mapping_release
host_observation_gnu_locale_mapping_release:
    jmp host_python_helper_release
.global host_observation_gnu_locale_mapping_destroy
host_observation_gnu_locale_mapping_destroy:
    jmp host_python_helper_destroy
