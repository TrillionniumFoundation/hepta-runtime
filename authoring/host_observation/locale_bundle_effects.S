/* Explicit locale child profile. All file, locale and encoding policy is HIA.
 * The fixed entry addresses are admitted by the source-bound constructor.
 * Legacy 128-byte descriptors retain their original role domain. */
.equ LA_MAGIC,12792
.equ LA_ENTRIES,12800

.global host_observation_locale_bundle_create
host_observation_locale_bundle_create:
    JA_SAVE
    sub rsp,128
    test rdi,rdi
    jz la_create_invalid
    cmp rsi,192
    jne la_create_invalid
    mov rax,0x323046434c424f48 /* HOBLCF02 */
    cmp [rdi],rax
    jne la_create_invalid
    cmp qword ptr [rdi + 8],2
    jne la_create_invalid
    cmp qword ptr [rdi + 176],0
    jne la_create_invalid
    cmp qword ptr [rdi + 184],0
    jne la_create_invalid
    mov ecx,128
la_create_pointer:
    cmp qword ptr [rdi + rcx],0
    je la_create_invalid
    add ecx,8
    cmp ecx,168
    jbe la_create_pointer
    mov r12,rdi
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,16
    cld
    rep movsq
    mov rax,0x313046434c424f48 /* HOBLCF01 */
    mov [rsp],rax
    mov qword ptr [rsp + 8],1
    mov rdi,rsp
    mov esi,128
    call host_observation_bundle_create
    test rax,rax
    js la_create_done
    mov r15,rax
    mov rax,0x323054534c424f48 /* HOBLST02 */
    mov [r15 + LA_MAGIC],rax
    lea rdi,[r15 + LA_ENTRIES]
    lea rsi,[r12 + 128]
    mov ecx,6
    cld
    rep movsq
    mov rax,r15
    jmp la_create_done
la_create_invalid:
    mov rax,-22
la_create_done:
    add rsp,128
    JA_RETURN
.global host_observation_locale_bundle_invoke
host_observation_locale_bundle_invoke:
    jmp host_observation_bundle_invoke
.global host_observation_locale_bundle_output
host_observation_locale_bundle_output:
    jmp host_observation_bundle_output
.global host_observation_locale_bundle_release
host_observation_locale_bundle_release:
    jmp host_observation_bundle_release
.global host_observation_locale_bundle_destroy
host_observation_locale_bundle_destroy:
    jmp host_observation_bundle_destroy

la_pure_short:
    cmp qword ptr [r15 + BA_PENDING],7
    jb ba_pure_grow
    mov rsi,[r15 + BA_PURE_WORK + 8]
    shl rsi,1
    jc ja_invoke_registry_full
    lea rdi,[r15 + BA_PURE_WORK]
    call host_observation_bundle_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_grow

la_pure_grow_work:
    mov rax,[r15 + BA_PURE_WORK]
    mov rsi,[rax + 208]
    cmp rsi,[r15 + BA_PURE_WORK + 8]
    jbe ja_invoke_bad
    lea rdi,[r15 + BA_PURE_WORK]
    call host_observation_bundle_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke

la_pure_grow_output:
    mov rax,[r15 + BA_PURE_WORK]
    mov rsi,[rax + 216]
    cmp rsi,[r15 + BA_RESULT + 8]
    jbe ja_invoke_bad
    lea rdi,[r15 + BA_RESULT]
    call host_observation_bundle_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke
