
/* Fixed service result children. The HIA coordinator owns all service
 * arguments, environment values, deadlines, output selection and JSON. */
.equ SC_LINUX,12440
.equ SC_MAC,12448

.global host_service_collector_create
host_service_collector_create:
    JA_SAVE
    sub rsp,160
    test rdi,rdi
    jz sc_create_invalid
    cmp rsi,144
    jne sc_create_invalid
    mov rax,0x3130304346435348 /* HSCFC001 */
    cmp [rdi],rax
    jne sc_create_invalid
    cmp qword ptr [rdi + 128],0
    je sc_create_invalid
    cmp qword ptr [rdi + 136],0
    je sc_create_invalid
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,18
    cld
    rep movsq
    mov rax,0x313046434c424f48 /* HOBLCF01 */
    mov [rsp],rax
    mov rdi,rsp
    mov esi,128
    call host_service_retained_create
    test rax,rax
    js sc_create_done
    mov rdx,[rsp + 128]
    mov [rax + SC_LINUX],rdx
    mov rdx,[rsp + 136]
    mov [rax + SC_MAC],rdx
    jmp sc_create_done
sc_create_invalid:
    mov rax,-22
sc_create_done:
    add rsp,160
    JA_RETURN

.global host_service_collector_invoke
host_service_collector_invoke:
    jmp host_service_retained_invoke
.global host_service_collector_output
host_service_collector_output:
    jmp host_service_retained_output
.global host_service_collector_release
host_service_collector_release:
    jmp host_service_retained_release
.global host_service_collector_destroy
host_service_collector_destroy:
    jmp host_service_retained_destroy

sc_service_child:
    mov rax,0x313054534c424f48 /* HOBLST01 */
    cmp [r15 + BA_MAGIC],rax
    jne ja_invoke_bad
    JA_ZEROS 24,1
    mov rdi,[r14 + 32]
    mov rsi,[r14 + 40]
    call ja_span
    mov r12,rax
    mov rdi,[r14 + 48]
    mov rsi,[r14 + 56]
    call ja_span
    cmp qword ptr [r15 + BA_PENDING],0
    jne sc_retry
    lea rdi,[r15 + BA_REQUEST]
    mov rsi,[r14 + 40]
    test rsi,rsi
    jnz sc_request_size
    mov esi,1
sc_request_size:
    call host_service_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,[r15 + BA_REQUEST + 8]
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz ja_invoke_resource
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,r12
    mov rcx,[r14 + 40]
    cld
    rep movsb
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,[r15 + BA_REQUEST + 8]
    mov edx,1
    mov eax,10
    syscall
    test rax,rax
    jnz ja_invoke_resource
    mov rax,[r14 + 40]
    mov [r15 + BA_REQUEST_LENGTH],rax
    mov rax,[r14 + 16]
    mov [r15 + BA_PENDING],rax
    mov rdx,[r15 + SC_LINUX]
    cmp eax,38
    je sc_entry_selected
    mov rdx,[r15 + SC_MAC]
sc_entry_selected:
    test rdx,rdx
    jz ja_invoke_bad
    mov [r15 + BA_ENTRY],rdx
    lea rdi,[r15 + BA_PURE_WORK]
    mov rsi,[r15 + BA_REQUEST_LENGTH]
    add rsi,2048
    jc ja_invoke_bad
    call host_service_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    lea rdi,[r15 + BA_RESULT]
    mov esi,16384
    call host_service_retained_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke
sc_retry:
    mov rax,[r14 + 16]
    cmp [r15 + BA_PENDING],rax
    jne ja_invoke_bad
    mov rcx,[r14 + 40]
    cmp [r15 + BA_REQUEST_LENGTH],rcx
    jne ja_invoke_bad
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,r12
    cld
    repe cmpsb
    jne ja_invoke_bad
    jmp ba_deliver
