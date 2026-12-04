/* Combined immutable entry descriptor. No locale or service policy is in ASM. */
.global host_observation_locale_service_create
host_observation_locale_service_create:
    JA_SAVE
    sub rsp,224
    test rdi,rdi
    jz ls_create_invalid
    cmp rsi,208
    jne ls_create_invalid
    mov rax,0x31304356534c4f48 /* HOLSVC01 */
    cmp [rdi],rax
    jne ls_create_invalid
    cmp qword ptr [rdi + 8],1
    jne ls_create_invalid
    cmp qword ptr [rdi + 192],0
    je ls_create_invalid
    cmp qword ptr [rdi + 200],0
    je ls_create_invalid
    mov r12,rdi
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,26
    cld
    rep movsq
    mov rax,0x323046434c424f48 /* HOBLCF02 */
    mov [rsp],rax
    mov qword ptr [rsp + 8],2
    mov rdi,rsp
    mov esi,192
    call host_observation_locale_bundle_create
    test rax,rax
    js ls_create_done
    mov rdx,[r12 + 192]
    mov [rax + SC_LINUX],rdx
    mov rdx,[r12 + 200]
    mov [rax + SC_MAC],rdx
    jmp ls_create_done
ls_create_invalid:
    mov rax,-22
ls_create_done:
    add rsp,224
    JA_RETURN
.global host_observation_locale_service_invoke
host_observation_locale_service_invoke:
    jmp host_observation_locale_bundle_invoke
.global host_observation_locale_service_output
host_observation_locale_service_output:
    jmp host_observation_locale_bundle_output
.global host_observation_locale_service_release
host_observation_locale_service_release:
    jmp host_observation_locale_bundle_release
.global host_observation_locale_service_destroy
host_observation_locale_service_destroy:
    jmp host_observation_locale_bundle_destroy

/* Original fixed-six entry names retain the complete original constructor. */
.global host_observation_bundle_create
host_observation_bundle_create:
    jmp host_service_timed_retained_create
.global host_observation_bundle_invoke
host_observation_bundle_invoke:
    jmp host_service_timed_retained_invoke
.global host_observation_bundle_output
host_observation_bundle_output:
    jmp host_service_timed_retained_output
.global host_observation_bundle_release
host_observation_bundle_release:
    jmp host_service_timed_retained_release
.global host_observation_bundle_destroy
host_observation_bundle_destroy:
    jmp host_service_timed_retained_destroy
