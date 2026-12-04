
/* Fixed child table for native observation collectors. The HIA root chooses
 * every operation; this boundary only holds complete child results across
 * caller growth and relocates explicitly admitted raw-buffer spans. */
.equ BA_MAGIC,12288
.equ BA_IO,12296
.equ BA_COMMAND,12304
.equ BA_TEXT,12312
.equ BA_FIELDS,12320
.equ BA_LEX,12328
.equ BA_VALUE,12336
.equ BA_PENDING,12344
.equ BA_REQUEST,12352
.equ BA_REQUEST_LENGTH,12368
.equ BA_RESULT,12376
.equ BA_EXTENT,12392
.equ BA_PURE_WORK,12400
.equ BA_PENDING_CHILD,12416
.equ BA_ENTRY,12424
.equ BA_DESTINATION,12432

.global host_observation_bundle_create
host_observation_bundle_create:
    JA_SAVE
    sub rsp,128
    test rdi,rdi
    jz ba_create_invalid
    cmp rsi,128
    jne ba_create_invalid
    mov rax,0x313046434c424f48 /* HOBLCF01 */
    cmp [rdi],rax
    jne ba_create_invalid
    cmp qword ptr [rdi + 8],1
    jne ba_create_invalid
    cmp qword ptr [rdi + 104],1
    ja ba_create_invalid
    cmp qword ptr [rdi + 112],0
    jne ba_create_invalid
    cmp qword ptr [rdi + 120],0
    jne ba_create_invalid
    mov ecx,16
ba_create_pointer:
    cmp qword ptr [rdi + rcx],0
    je ba_create_invalid
    add ecx,8
    cmp ecx,96
    jbe ba_create_pointer
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,16
    cld
    rep movsq
    mov rdi,[rsp + 16]
    mov rsi,[rsp + 72]
    mov rdx,[rsp + 80]
    mov rcx,[rsp + 88]
    mov r8,[rsp + 96]
    mov r9,[rsp + 104]
    call host_observation_bundle_base_create
    test rax,rax
    js ba_create_done
    mov r15,rax
    mov rax,0x313054534c424f48 /* HOBLST01 */
    mov [r15 + BA_MAGIC],rax
    lea rdi,[r15 + BA_TEXT]
    lea rsi,[rsp + 40]
    mov ecx,4
    rep movsq
    mov rdi,[rsp + 24]
    mov rsi,[rsp + 72]
    mov rdx,[rsp + 80]
    mov rcx,[rsp + 88]
    mov r8,[rsp + 96]
    mov r9,[rsp + 104]
    call host_observation_bundle_base_create
    test rax,rax
    js ba_create_child_failed
    mov [r15 + BA_IO],rax
    mov rdi,[rsp + 32]
    mov rsi,[rsp + 72]
    mov rdx,[rsp + 80]
    mov rcx,[rsp + 88]
    mov r8,[rsp + 96]
    mov r9,[rsp + 104]
    call host_observation_bundle_base_create
    test rax,rax
    js ba_create_child_failed
    mov [r15 + BA_COMMAND],rax
    mov rax,r15
    jmp ba_create_done
ba_create_child_failed:
    mov r12,rax
    mov rdi,r15
    call host_observation_bundle_base_destroy
    mov rax,r12
    jmp ba_create_done
ba_create_invalid:
    mov rax,-22
ba_create_done:
    add rsp,128
    JA_RETURN
.global host_observation_bundle_invoke
host_observation_bundle_invoke:
    jmp host_observation_bundle_base_invoke
.global host_observation_bundle_output
host_observation_bundle_output:
    jmp host_observation_bundle_base_output
.global host_observation_bundle_release
host_observation_bundle_release:
    jmp host_observation_bundle_base_release
.global host_observation_bundle_destroy
host_observation_bundle_destroy:
    jmp host_observation_bundle_base_destroy

ba_child_call:
    mov rax,0x313054534c424f48
    cmp [r15 + BA_MAGIC],rax
    jne ja_invoke_bad
    mov rax,[r14 + 24]
    dec rax
    cmp rax,5
    ja ja_invoke_bad
    mov rdi,[r14 + 32]
    mov rsi,[r14 + 40]
    call ja_span
    mov r12,rax
    mov rdi,[r14 + 48]
    mov rsi,[r14 + 56]
    call ja_span
    cmp qword ptr [r15 + BA_PENDING],0
    jne ba_retry
    /* Copy and protect the complete child request once. */
    lea rdi,[r15 + BA_REQUEST]
    mov rsi,[r14 + 40]
    test rsi,rsi
    jnz ba_request_size
    mov esi,1
ba_request_size:
    call host_observation_bundle_base_grow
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
    mov rax,[r14 + 24]
    mov [r15 + BA_PENDING],rax
    cmp rax,2
    ja ba_pure_begin
    mov rdi,[r15 + BA_IO]
    cmp rax,1
    je ba_effectful_selected
    mov rdi,[r15 + BA_COMMAND]
ba_effectful_selected:
    test rdi,rdi
    jz ja_invoke_bad
    mov [r15 + BA_PENDING_CHILD],rdi
    mov rsi,[r15 + BA_REQUEST]
    mov rdx,[r15 + BA_REQUEST_LENGTH]
    call host_observation_bundle_base_invoke
    mov edx,eax
    cmp rax,rdx
    jne ja_invoke_bad
    cmp eax,0xffff0000
    jae ja_invoke_abort
    mov r12,[r15 + BA_PENDING_CHILD]
    cmp [r12 + JA_EXTENT],rax
    jne ja_invoke_bad
    cmp rax,[r12 + JA_OUTPUT_CAP]
    ja ja_invoke_bad
    cmp qword ptr [r12 + JA_LOCK],2
    jne ja_invoke_bad
    cmp qword ptr [r15 + BA_PENDING],1
    je ba_effectful_extent
    cmp eax,128
    jne ja_invoke_bad
    mov rdx,[r12 + JA_OUTPUT]
    mov rcx,0x3130535243424f48 /* HOBCRS01 */
    cmp [rdx],rcx
    jne ja_invoke_bad
    mov rax,[rdx + 48]
    add rax,[rdx + 64]
    jc ja_invoke_bad
    add rax,128
    jc ja_invoke_bad
ba_effectful_extent:
    mov [r15 + BA_EXTENT],rax
    jmp ba_deliver

ba_pure_begin:
    sub rax,3
    mov rax,[r15 + BA_TEXT + rax * 8]
    test rax,rax
    jz ja_invoke_bad
    mov [r15 + BA_ENTRY],rax
    lea rdi,[r15 + BA_PURE_WORK]
    mov esi,8192
    call host_observation_bundle_base_grow
    test rax,rax
    jnz ja_invoke_resource
    lea rdi,[r15 + BA_RESULT]
    mov esi,16384
    call host_observation_bundle_base_grow
    test rax,rax
    jnz ja_invoke_resource
ba_pure_invoke:
    mov rdi,[r15 + BA_REQUEST]
    mov rsi,[r15 + BA_REQUEST_LENGTH]
    mov rdx,[r15 + BA_RESULT]
    mov rcx,[r15 + BA_RESULT + 8]
    mov r8,[r15 + BA_PURE_WORK]
    mov r9,[r15 + BA_PURE_WORK + 8]
    call qword ptr [r15 + BA_ENTRY]
    mov edx,eax
    cmp rax,rdx
    jne ja_invoke_bad
    cmp eax,0xfffffffe
    je ba_pure_grow
    cmp eax,0xffff0000
    jae ja_invoke_abort
    cmp rax,[r15 + BA_RESULT + 8]
    ja ja_invoke_bad
    mov [r15 + BA_EXTENT],rax
    jmp ba_deliver
ba_pure_grow:
    mov rsi,[r15 + BA_RESULT + 8]
    shl rsi,1
    jc ja_invoke_registry_full
    lea rdi,[r15 + BA_RESULT]
    call host_observation_bundle_base_grow
    test rax,rax
    jnz ja_invoke_resource
    jmp ba_pure_invoke

ba_retry:
    mov rax,[r14 + 24]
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
ba_deliver:
    mov rax,[r15 + BA_EXTENT]
    cmp rax,[r14 + 56]
    ja ja_acknowledge_success
    mov rdi,[r15 + JA_WORK]
    add rdi,[r14 + 48]
    mov [r15 + BA_DESTINATION],rdi
    mov r12,[r15 + BA_PENDING_CHILD]
    test r12,r12
    jz ba_deliver_pure
    cmp qword ptr [r15 + BA_PENDING],2
    je ba_deliver_command
    mov rsi,[r12 + JA_OUTPUT]
    mov rcx,[r15 + BA_EXTENT]
    cld
    rep movsb
    jmp ba_delivered_child
ba_deliver_pure:
    mov rsi,[r15 + BA_RESULT]
    mov rcx,[r15 + BA_EXTENT]
    cld
    rep movsb
    jmp ba_delivered
ba_deliver_command:
    mov rsi,[r12 + JA_OUTPUT]
    mov r13,rsi
    mov ecx,128
    cld
    rep movsb
    mov rdx,[r15 + BA_DESTINATION]
    mov rax,0x3130505243424f48 /* HOBCRP01: packed raw buffers */
    mov [rdx],rax
    mov qword ptr [rdx + 40],128
    mov rax,[r13 + 48]
    add rax,128
    mov [rdx + 56],rax
    mov rsi,[r12 + JA_WORK]
    add rsi,[r13 + 40]
    mov rcx,[r13 + 48]
    rep movsb
    mov rsi,[r12 + JA_WORK]
    add rsi,[r13 + 56]
    mov rcx,[r13 + 64]
    rep movsb
ba_delivered_child:
    mov rdi,r12
    call host_observation_bundle_base_release
    test rax,rax
    jnz ja_invoke_bad
ba_delivered:
    mov qword ptr [r15 + BA_PENDING_CHILD],0
    mov qword ptr [r15 + BA_PENDING],0
    mov qword ptr [r15 + BA_REQUEST_LENGTH],0
    mov rax,[r15 + BA_EXTENT]
    jmp ja_acknowledge_success

ba_cleanup_children:
    JA_SAVE
    xor ebp,ebp
    mov rax,0x313054534c424f48
    cmp [r15 + BA_MAGIC],rax
    jne ba_cleanup_done
    mov r12,[r15 + BA_PENDING_CHILD]
    test r12,r12
    jz ba_cleanup_owned
    cmp qword ptr [r12 + JA_LOCK],2
    jne ba_cleanup_owned
    mov rdi,r12
    call host_observation_bundle_base_release
    test rax,rax
    jz ba_cleanup_owned
    mov rbp,rax
ba_cleanup_owned:
    lea r13,[r15 + BA_IO]
    mov ebx,2
ba_cleanup_next:
    mov rdi,[r13]
    test rdi,rdi
    jz ba_cleanup_advance
    call host_observation_bundle_base_destroy
    test rax,rax
    jnz ba_cleanup_failed
    mov qword ptr [r13],0
    jmp ba_cleanup_advance
ba_cleanup_failed:
    test rbp,rbp
    cmovz rbp,rax
ba_cleanup_advance:
    add r13,8
    dec ebx
    jnz ba_cleanup_next
    test rbp,rbp
    jnz ba_cleanup_done
    mov qword ptr [r15 + BA_MAGIC],0
    mov qword ptr [r15 + BA_PENDING_CHILD],0
    mov qword ptr [r15 + BA_PENDING],0
ba_cleanup_done:
    mov rax,rbp
    JA_RETURN

ba_result:
    cmp eax,32
    jb ja_invoke_bad
    cmp qword ptr [rdx + 8],1
    jne ja_invoke_bad
    lea rcx,[rax - 32]
    cmp [rdx + 16],rcx
    jne ja_invoke_bad
    cmp qword ptr [rdx + 24],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + BA_PENDING],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + JA_LIVE],0
    jne ja_invoke_bad
    cmp qword ptr [r15 + CA_CHILD_PID],0
    jne ja_invoke_bad
    jmp ja_result_ready
