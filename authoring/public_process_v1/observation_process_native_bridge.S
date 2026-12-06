/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Fixed mechanical composition of the actual installed process and exclusive
 * observation requests. All schema, routing, status, audit and file policy is
 * executed by the original HIA owners. No libc/TLS/static writable storage. */
.intel_syntax noprefix
.section .text
.equ OPF_BYTES,8192
.equ OPF_BUNDLE_BYTES,4096
.equ OPF_ENGINE_CELL,28712
.equ OPF_MAGIC,0
.equ OPF_CELL,8
.equ OPF_ENGINE,16
.equ OPF_ENV,24
.equ OPF_TID,32
.equ OPF_PHASE,40
.equ OPF_REQUESTS,48
.equ OPF_COUNT,56
.equ OPF_READY,64
.equ OPF_POOL_REQUESTED,72
.equ OPF_INSTALLED,80
.equ OPF_MAPPING,88
.equ OPF_ANCHOR,128
.equ OPF_RELEASE,160
.equ OPF_STATUS5,168
.equ OPF_HELPERS,176
.equ OPF_APPEND,184
.equ OPF_AUDIT,192
.equ OPF_READ_HUB,200
.equ OPF_INPUT,208
.equ OPF_INPUT_BYTES,216
.equ OPF_OUTPUT,224
.equ OPF_OUTPUT_BYTES,232
.equ OPF_TRACE_USED,240
.equ OPF_SECURE,248
.equ OPF_START_PROCESS,256
.equ OPF_CLOSE_ORDINAL,280
.equ OPF_CLOSE_HELPER,288
.equ OPF_SEQUENCE,296
.equ OPF_CATALOG,304
.equ OPF_CATALOG_BYTES,312
.equ OPF_CLOSE_ERROR,320
.equ OPF_LEGACY_HELPERS,328
.equ OPF_STARTUP_IMAGES,512
.equ OPF_PREFLIGHT_IMAGES,568
.equ OPF_OPERATION_IMAGES,656
.equ OPF_FINISH_IMAGES,760
.equ OPF_AUDIT_IMAGES,784
.equ OPF_HELPER_IMAGES,816
.equ OPF_APPEND_IMAGES,848
.equ OPF_STATUS_IMAGES,888
.equ OPF_BODY_IMAGE,944
.equ OPF_EXECUTION_IMAGE,952
.equ OPF_STATUS5_IMAGE,960
.equ OPF_LEGACY_READ_IMAGES,968
.equ OPF_LEGACY_HELPER_IMAGES,1024
.equ OPF_LEGACY_OPERATION_IMAGES,1048
.equ OPF_LEGACY_STATUS_IMAGES,1112
.equ OPF_IMAGE_COUNT,82
.equ OPF_SHUTDOWN_OUTPUT,1280
.equ OPF_SHUTDOWN_USED,2304
.equ OPF_STARTUP_TRACE,2336
.equ OPF_STARTUP_TRACE_COUNT,128
.equ OPF_STARTUP_OUTPUT_CAPACITY,131152
.equ OPB_BODY,0
.equ OPB_PREFLIGHT,8
.equ OPB_EXECUTION,16
.equ OPB_FINISH,24
.equ OPB_READ,32
.equ OPB_SNAPSHOT,40
.equ OPB_STATUS,48
.equ OPB_PROCESS,56
.equ OPB_NEXT,64
.equ OPB_MAGIC,72
.equ OPB_ATTACHED,80
.equ OPB_SEQUENCE,88
.equ OPB_SYSTEM_READ,96
.equ OPB_PYTHON_READ,104
.equ OPB_SYSTEM_STATUS,112
.equ OPB_PYTHON_STATUS,120
.equ OPB_CHILDREN,128
.equ OPB_EXECUTION_BINDING,448
.equ OPB_SYSTEM_STATUS_OPERATION,512
.equ OPB_PYTHON_STATUS_OPERATION,520
.macro OPF_ENTER bytes
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,\bytes
.endm
.macro OPF_LEAVE bytes
    add rsp,\bytes
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.endm
.macro OPF_EXPORT name
    .global \name
    .hidden \name
    .type \name,@function
\name:
.endm

/* Exclusive anonymous zeroed bytes, followed by one inaccessible guard page.
 * rdi is the original logical size. Return zero on allocation failure. */
.Lopf_map:
    test rdi,rdi
    jz .Lopf_map_zero
    push rbx
    push r12
    sub rsp,8
    lea rbx,[rdi+4095]
    cmp rbx,rdi
    jb .Lopf_map_fail
    and rbx,-4096
    mov rsi,rbx
    add rsi,4096
    jc .Lopf_map_fail
    xor edi,edi
    xor edx,edx
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lopf_map_fail
    mov r12,rax
    mov rdi,rax
    mov rsi,rbx
    mov edx,3
    mov eax,10
    syscall
    test rax,rax
    jnz .Lopf_map_protect_fail
    mov rax,r12
    jmp .Lopf_map_done
.Lopf_map_protect_fail:
    mov rdi,r12
    lea rsi,[rbx+4096]
    mov eax,11
    syscall
.Lopf_map_fail:
    xor eax,eax
.Lopf_map_done:
    add rsp,8
    pop r12
    pop rbx
    ret
.Lopf_map_zero:
    xor eax,eax
    ret

/* Unmap only a complete owned mapping. Preserve its owner on any failure. */
.Lopf_unmap:
    test rdi,rdi
    jz .Lopf_zero
    test rsi,rsi
    jz .Lopf_invalid
    mov rax,rsi
    add rsi,4095
    jc .Lopf_invalid
    and rsi,-4096
    add rsi,4096
    jc .Lopf_invalid
    mov eax,11
    syscall
    ret

/* Actual entry-point CString; no public byte span is passed here. */
.Lopf_strlen:
    test rdi,rdi
    jz .Lopf_invalid
    xor eax,eax
.Lopf_strlen_next:
    cmp byte ptr [rdi+rax],0
    je .Lopf_strlen_done
    inc rax
    jnz .Lopf_strlen_next
    mov rax,-75
.Lopf_strlen_done:
    ret

/* The original kernel envp is followed by the original auxv. AT_SECURE must
 * occur once, and is retained verbatim rather than inferred from uid. */
.Lopf_secure:
    test rdi,rdi
    jz .Lopf_invalid
.Lopf_secure_environment:
    cmp qword ptr [rdi],0
    je .Lopf_secure_aux
    add rdi,8
    jc .Lopf_invalid
    jmp .Lopf_secure_environment
.Lopf_secure_aux:
    add rdi,8
    jc .Lopf_invalid
    xor edx,edx
    xor eax,eax
.Lopf_secure_next:
    mov rcx,[rdi]
    test rcx,rcx
    jz .Lopf_secure_end
    cmp rcx,23
    jne .Lopf_secure_advance
    test edx,edx
    jnz .Lopf_invalid
    mov rax,[rdi+8]
    cmp rax,1
    ja .Lopf_invalid
    mov edx,1
.Lopf_secure_advance:
    add rdi,16
    jc .Lopf_invalid
    jmp .Lopf_secure_next
.Lopf_secure_end:
    test edx,edx
    jz .Lopf_invalid
    ret

/* Validate the live private tuple and original owner TID. This does not read
 * or alter the availability byte; only the metadata owner may do that. */
.Lopf_check:
    test rdi,rdi
    jz .Lopf_invalid
    mov rax,0x313050434f504a50 /* PJPOCP01 */
    cmp [rdi+OPF_MAGIC],rax
    jne .Lopf_invalid
    mov rax,[rdi+OPF_CELL]
    test rax,rax
    jz .Lopf_invalid
    cmp [rax],rdi
    jne .Lopf_invalid
    mov rax,[rdi+OPF_ENGINE]
    test rax,rax
    jz .Lopf_invalid
    mov rax,[rdi+OPF_TID]
    mov rdx,rdi
    mov r8,rax
    mov eax,186
    syscall
    cmp rax,r8
    jne .Lopf_invalid
    xor eax,eax
    ret

OPF_EXPORT runtime_observation_process_bind
    test rdi,rdi
    jz .Lopf_invalid
    test rsi,rsi
    jz .Lopf_invalid
    test rdx,rdx
    jz .Lopf_invalid
    OPF_ENTER 88
    mov r13,rdi
    mov r14,rsi
    mov r15,rdx
    mov r12,[r13]
    test r12,r12
    jz .Lopf_bind_allocate
    mov rdi,r12
    call .Lopf_check
    test rax,rax
    jnz .Lopf_bind_done
    cmp [r12+OPF_CELL],r13
    jne .Lopf_bind_invalid
    cmp [r12+OPF_ENGINE],r14
    jne .Lopf_bind_invalid
    cmp [r12+OPF_ENV],r15
    jne .Lopf_bind_invalid
    cmp qword ptr [r12+OPF_PHASE],1
    jne .Lopf_bind_invalid
    cmp qword ptr [r12+OPF_READY],1
    jne .Lopf_bind_invalid
    xor eax,eax
    jmp .Lopf_bind_done
.Lopf_bind_allocate:
    mov edi,OPF_BYTES
    call .Lopf_map
    test rax,rax
    jz .Lopf_bind_resource
    mov r12,rax
    mov rax,0x313050434f504a50
    mov [r12+OPF_MAGIC],rax
    mov [r12+OPF_CELL],r13
    mov [r12+OPF_ENGINE],r14
    mov [r12+OPF_ENV],r15
    mov eax,186
    syscall
    mov [r12+OPF_TID],rax
    mov qword ptr [r12+OPF_CLOSE_ORDINAL],2
    mov [r13],r12 /* Even partial construction retains an owning cell. */
    lea rdi,[r12+OPF_ANCHOR]
    call hia_runtime_statx_native_init
    test eax,eax
    jnz .Lopf_bind_unwind_invalid
    lea rdi,[r12+OPF_STARTUP_IMAGES]
    mov esi,OPF_IMAGE_COUNT
    call runtime_observation_link_images
    test eax,eax
    jnz .Lopf_bind_unwind_invalid
    xor ecx,ecx
.Lopf_bind_image_check:
    cmp qword ptr [r12+OPF_STARTUP_IMAGES+rcx*8],0
    je .Lopf_bind_unwind_invalid
    inc rcx
    cmp rcx,OPF_IMAGE_COUNT
    jb .Lopf_bind_image_check
    mov rdi,r15
    call .Lopf_secure
    cmp rax,1
    ja .Lopf_bind_unwind_invalid
    mov [r12+OPF_SECURE],rax
    mov [r12+OPF_START_PROCESS],r15
    mov [r12+OPF_START_PROCESS+8],rax
    lea rax,[r12+OPF_ANCHOR]
    mov [r12+OPF_START_PROCESS+16],rax
    lea rdi,[r12+OPF_CATALOG_BYTES]
    call runtime_observation_link_catalog
    test rax,rax
    jz .Lopf_bind_unwind_invalid
    mov [r12+OPF_CATALOG],rax
    mov rcx,[r12+OPF_CATALOG_BYTES]
    test rcx,rcx
    jz .Lopf_bind_unwind_invalid
    add rax,rcx
    jc .Lopf_bind_unwind_invalid
    mov rbx,[r14+24] /* Original installed CG control, never a snapshot. */
    test rbx,rbx
    jz .Lopf_bind_unwind_invalid
    mov rdi,[rbx+1256] /* Original --hia-controller-manifest CString. */
    test rdi,rdi
    jz .Lopf_bind_no_manifest
    cmp qword ptr [rbx+1272],1
    jne .Lopf_bind_unwind_invalid
    mov [rsp],rdi
    call .Lopf_strlen
    cmp rax,-4095
    jae .Lopf_bind_unwind_invalid
    mov [rsp+8],rax
    mov rdi,[rbx+1264]
    mov [rsp+16],rdi
    call .Lopf_strlen
    cmp rax,-4095
    jae .Lopf_bind_unwind_invalid
    mov [rsp+24],rax
    add rax,[rsp+8]
    jc .Lopf_bind_unwind_invalid
    add rax,[r12+OPF_CATALOG_BYTES]
    jc .Lopf_bind_unwind_invalid
    add rax,32
    jc .Lopf_bind_unwind_invalid
    mov [r12+OPF_INPUT_BYTES],rax
    mov rdi,rax
    call .Lopf_map
    test rax,rax
    jz .Lopf_bind_unwind_resource
    mov [r12+OPF_INPUT],rax
    mov rdi,rax
    mov rax,0x3130305152534348 /* HCSRQ001 */
    mov [rdi],rax
    mov rax,[rsp+8]
    mov [rdi+8],rax
    mov rax,[rsp+24]
    mov [rdi+16],rax
    mov rax,[r12+OPF_CATALOG_BYTES]
    mov [rdi+24],rax
    add rdi,32
    mov rsi,[rsp]
    mov rcx,[rsp+8]
    cld
    rep movsb
    mov rsi,[rsp+16]
    mov rcx,[rsp+24]
    rep movsb
    mov rsi,[r12+OPF_CATALOG]
    mov rcx,[r12+OPF_CATALOG_BYTES]
    rep movsb
    mov edi,OPF_STARTUP_OUTPUT_CAPACITY
    call .Lopf_map
    test rax,rax
    jz .Lopf_bind_unwind_resource
    mov [r12+OPF_OUTPUT],rax
    mov qword ptr [r12+OPF_OUTPUT_BYTES],OPF_STARTUP_OUTPUT_CAPACITY
    sub rsp,48
    lea rax,[r12+OPF_MAPPING]
    mov [rsp],rax
    lea rax,[r12+OPF_STARTUP_TRACE]
    mov [rsp+8],rax
    mov qword ptr [rsp+16],OPF_STARTUP_TRACE_COUNT
    lea rax,[r12+OPF_TRACE_USED]
    mov [rsp+24],rax
    lea rax,[r12+OPF_START_PROCESS]
    mov [rsp+32],rax
    lea rdi,[r12+OPF_STARTUP_IMAGES]
    mov rsi,[r12+OPF_INPUT]
    mov rdx,[r12+OPF_INPUT_BYTES]
    mov rcx,[r12+OPF_OUTPUT]
    mov r8,[r12+OPF_OUTPUT_BYTES]
    lea r9,[r12+OPF_INSTALLED]
    call runtime_controller_startup_text
    add rsp,48
    cmp eax,80 /* Declared uint32_t carrier API. */
    jne .Lopf_bind_unwind_invalid
    mov rbx,[r12+OPF_OUTPUT]
    mov rax,0x3130305252534348 /* HCSRR001 */
    cmp [rbx],rax
    jne .Lopf_bind_unwind_invalid
    cmp qword ptr [rbx+8],0
    jne .Lopf_bind_unwind_invalid
    mov rax,[r12+OPF_INSTALLED]
    test rax,rax
    jz .Lopf_bind_unwind_invalid
    cmp rax,[r12+OPF_MAPPING+16]
    jne .Lopf_bind_unwind_invalid
    jmp .Lopf_bind_startup_done
.Lopf_bind_no_manifest:
    cmp qword ptr [rbx+1264],0
    jne .Lopf_bind_unwind_invalid
.Lopf_bind_startup_done:
    /* Both absent and installed releases use the same real one-time cell. */
    lea rdi,[r12+OPF_INSTALLED]
    mov rsi,[r12+OPF_STARTUP_IMAGES+48]
    lea rdx,[r12+OPF_ANCHOR]
    call runtime_controller_release_cache_new_text
    test rax,rax
    jz .Lopf_bind_unwind_resource
    mov [r12+OPF_RELEASE],rax
    mov rdi,[r12+OPF_STATUS5_IMAGE]
    lea rsi,[r12+OPF_INSTALLED]
    call runtime_observation_status_helpers_new
    test rax,rax
    jz .Lopf_bind_unwind_resource
    mov [r12+OPF_STATUS5],rax
    lea rdi,[r12+OPF_LEGACY_HELPER_IMAGES]
    mov rsi,rax
    mov rdx,[r12+OPF_ENV] /* The exact immutable kernel envp admitted above. */
    lea rcx,[r12+OPF_ANCHOR]
    call runtime_observation_legacy_helpers_new_native
    test rax,rax
    jz .Lopf_bind_unwind_resource
    mov [r12+OPF_LEGACY_HELPERS],rax
    lea rdi,[r12+OPF_HELPER_IMAGES]
    call runtime_helper_registry_new_native
    test rax,rax
    jz .Lopf_bind_unwind_resource
    mov [r12+OPF_HELPERS],rax
    mov rdi,[r12+OPF_APPEND_IMAGES]
    mov rsi,[r12+OPF_APPEND_IMAGES+8]
    mov rdx,[r12+OPF_APPEND_IMAGES+16]
    mov rcx,[r12+OPF_APPEND_IMAGES+24]
    mov r8,[r12+OPF_APPEND_IMAGES+32]
    mov r9,[r12+OPF_SECURE]
    call observation_append_jobs_audit_create
    cmp rax,-4095
    jae .Lopf_bind_unwind_resource
    test rax,rax
    jz .Lopf_bind_unwind_invalid
    mov [r12+OPF_APPEND],rax
    lea rdi,[r12+OPF_AUDIT_IMAGES]
    mov rsi,rax
    lea rdx,[r12+OPF_ANCHOR]
    call runtime_observation_audit_service_new_native
    test rax,rax
    jz .Lopf_bind_unwind_resource
    mov [r12+OPF_AUDIT],rax
    /* Borrow the original process singleton; never construct another actor. */
    mov rbx,[r14+472]
    test rbx,rbx
    jz .Lopf_bind_unwind_invalid
    mov rax,[rbx]
    test rax,rax
    jnz .Lopf_bind_hub_ready
    mov rdi,[r14+480]
    cmp rdi,r15
    jne .Lopf_bind_unwind_invalid
    mov rax,[r14]
    test rax,rax
    jz .Lopf_bind_unwind_invalid
    mov rsi,[rax+74*8]
    mov rdx,[rax+79*8]
    mov rcx,[rax+78*8]
    mov r8,[rax+80*8]
    call runtime_read_hub_create
    cmp rax,-4095
    jae .Lopf_bind_unwind_resource
    test rax,rax
    jz .Lopf_bind_unwind_invalid
    mov [rbx],rax
.Lopf_bind_hub_ready:
    mov rdx,0x3142554848535248 /* HRSHHUB1 */
    cmp [rax],rdx
    jne .Lopf_bind_unwind_invalid
    mov [r12+OPF_READ_HUB],rax
    mov qword ptr [r12+OPF_READY],1
    mov qword ptr [r12+OPF_PHASE],1
    xor eax,eax
    jmp .Lopf_bind_done
.Lopf_bind_unwind_invalid:
    mov qword ptr [rsp+80],-22
    jmp .Lopf_bind_unwind
.Lopf_bind_unwind_resource:
    mov qword ptr [rsp+80],-12
.Lopf_bind_unwind:
    mov rdi,r13
    call runtime_observation_process_close
    /* If cleanup refuses, its cell still owns every unresolved capability. */
    mov rax,[rsp+80]
    jmp .Lopf_bind_done
.Lopf_bind_invalid:
    mov rax,-22
    jmp .Lopf_bind_done
.Lopf_bind_resource:
    mov rax,-12
.Lopf_bind_done:
    OPF_LEAVE 88

/* Populate one fixed private child binding. rdi=slot, rsi=request,
 * rdx/rcx/r8/r9=start/poll/drop/reset. */
.Lopf_binding:
    mov [rdi],rsi
    mov [rdi+8],rdx
    mov [rdi+16],rcx
    mov [rdi+24],r8
    mov [rdi+32],r9
    ret

OPF_EXPORT runtime_observation_process_request_new
    test rdi,rdi
    jz .Lopf_null
    OPF_ENTER 24
    mov r14,rdi
    mov rax,[r14+OPF_ENGINE_CELL]
    test rax,rax
    jz .Lopf_new_null
    mov r13,[rax]
    mov rdi,r13
    call .Lopf_check
    test rax,rax
    jnz .Lopf_new_null
    cmp [r13+OPF_ENGINE],r14
    jne .Lopf_new_null
    cmp qword ptr [r13+OPF_READY],1
    jne .Lopf_new_null
    cmp qword ptr [r13+OPF_PHASE],1
    jne .Lopf_new_null
    cmp qword ptr [r13+OPF_COUNT],-1
    je .Lopf_new_null
    cmp qword ptr [r13+OPF_SEQUENCE],-1
    je .Lopf_new_null
    mov edi,OPF_BUNDLE_BYTES
    call .Lopf_map
    test rax,rax
    jz .Lopf_new_null
    mov r12,rax
    mov [r12+OPB_PROCESS],r13
    mov rax,0x3130444e424f4a50 /* PJOBND01 */
    mov [r12+OPB_MAGIC],rax
    inc qword ptr [r13+OPF_SEQUENCE]
    mov rax,[r13+OPF_SEQUENCE]
    mov [r12+OPB_SEQUENCE],rax
    mov rax,[r13+OPF_REQUESTS]
    mov [r12+OPB_NEXT],rax
    mov [r13+OPF_REQUESTS],r12
    inc qword ptr [r13+OPF_COUNT]
    lea rdi,[r13+OPF_PREFLIGHT_IMAGES]
    lea rsi,[rip+runtime_observation_installed_config_query]
    mov rdx,r14
    lea rcx,[r13+OPF_ANCHOR]
    call runtime_observation_preflight_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_PREFLIGHT],rax
    lea rdi,[r13+OPF_OPERATION_IMAGES]
    mov rsi,[r13+OPF_RELEASE]
    mov rdx,[r13+OPF_READ_HUB]
    call runtime_observation_native_operation_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_READ],rax
    lea rdi,[r13+OPF_OPERATION_IMAGES]
    mov rsi,[r13+OPF_RELEASE]
    mov rdx,[r13+OPF_READ_HUB]
    call runtime_observation_native_operation_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_SNAPSHOT],rax
    lea rdi,[r13+OPF_STATUS_IMAGES]
    mov rsi,[r13+OPF_STATUS5]
    mov rdx,[r13+OPF_HELPERS]
    mov rcx,rax
    lea r8,[r13+OPF_INSTALLED]
    call runtime_observation_status_owner_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_STATUS],rax
    lea rdi,[r13+OPF_LEGACY_READ_IMAGES]
    mov rsi,[r13+OPF_READ_HUB]
    call runtime_observation_legacy_read_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_SYSTEM_READ],rax
    lea rdi,[r13+OPF_LEGACY_READ_IMAGES]
    mov rsi,[r13+OPF_READ_HUB]
    call runtime_observation_legacy_read_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_PYTHON_READ],rax
    lea rdi,[r13+OPF_LEGACY_OPERATION_IMAGES]
    mov rsi,[r13+OPF_READ_HUB]
    call runtime_observation_legacy_status_operation_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_SYSTEM_STATUS_OPERATION],rax
    lea rdi,[r13+OPF_LEGACY_STATUS_IMAGES]
    mov rsi,[r13+OPF_LEGACY_HELPERS]
    mov rdx,[r13+OPF_HELPERS]
    mov rcx,rax
    lea r8,[r13+OPF_INSTALLED]
    call runtime_observation_legacy_status_owner_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_SYSTEM_STATUS],rax
    lea rdi,[r13+OPF_LEGACY_OPERATION_IMAGES]
    mov rsi,[r13+OPF_READ_HUB]
    call runtime_observation_legacy_status_operation_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_PYTHON_STATUS_OPERATION],rax
    lea rdi,[r13+OPF_LEGACY_STATUS_IMAGES]
    mov rsi,[r13+OPF_LEGACY_HELPERS]
    mov rdx,[r13+OPF_HELPERS]
    mov rcx,rax
    lea r8,[r13+OPF_INSTALLED]
    call runtime_observation_legacy_status_owner_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_PYTHON_STATUS],rax
    lea rdi,[r13+OPF_FINISH_IMAGES]
    lea rsi,[rip+runtime_observation_installed_config_query]
    mov rdx,r14
    mov rcx,[r13+OPF_AUDIT]
    call runtime_observation_finish_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_FINISH],rax
    lea rdi,[r12+OPB_CHILDREN]
    mov rsi,[r12+OPB_READ]
    lea rdx,[rip+runtime_observation_native_operation_start_native]
    lea rcx,[rip+runtime_observation_native_operation_poll_native]
    lea r8,[rip+runtime_observation_native_operation_drop_native]
    lea r9,[rip+runtime_observation_native_operation_reset_native]
    call .Lopf_binding
    lea rdi,[r12+OPB_CHILDREN+40]
    mov rsi,[r12+OPB_STATUS]
    lea rdx,[rip+runtime_observation_status_owner_start_native]
    lea rcx,[rip+runtime_observation_status_owner_poll_native]
    lea r8,[rip+runtime_observation_status_owner_drop_native]
    lea r9,[rip+runtime_observation_status_owner_reset_native]
    call .Lopf_binding
    lea rdi,[r12+OPB_CHILDREN+160] /* Actual system read owner: slot 4. */
    mov rsi,[r12+OPB_SYSTEM_READ]
    lea rdx,[rip+runtime_observation_legacy_read_start_native]
    lea rcx,[rip+runtime_observation_legacy_read_poll_native]
    lea r8,[rip+runtime_observation_legacy_read_drop_native]
    lea r9,[rip+runtime_observation_legacy_read_reset_native]
    call .Lopf_binding
    lea rdi,[r12+OPB_CHILDREN+240] /* Actual Python read owner: slot 6. */
    mov rsi,[r12+OPB_PYTHON_READ]
    lea rdx,[rip+runtime_observation_legacy_read_start_native]
    lea rcx,[rip+runtime_observation_legacy_read_poll_native]
    lea r8,[rip+runtime_observation_legacy_read_drop_native]
    lea r9,[rip+runtime_observation_legacy_read_reset_native]
    call .Lopf_binding
    lea rdi,[r12+OPB_CHILDREN+200] /* Actual system status owner: slot 5. */
    mov rsi,[r12+OPB_SYSTEM_STATUS]
    lea rdx,[rip+runtime_observation_legacy_status_owner_start_native]
    lea rcx,[rip+runtime_observation_legacy_status_owner_poll_native]
    lea r8,[rip+runtime_observation_legacy_status_owner_drop_native]
    lea r9,[rip+runtime_observation_legacy_status_owner_reset_native]
    call .Lopf_binding
    lea rdi,[r12+OPB_CHILDREN+280] /* Actual python status owner: slot 7. */
    mov rsi,[r12+OPB_PYTHON_STATUS]
    lea rdx,[rip+runtime_observation_legacy_status_owner_start_native]
    lea rcx,[rip+runtime_observation_legacy_status_owner_poll_native]
    lea r8,[rip+runtime_observation_legacy_status_owner_drop_native]
    lea r9,[rip+runtime_observation_legacy_status_owner_reset_native]
    call .Lopf_binding
    /* Opt-in pool routes remain absent. A selected absent pool route
     * is refused by HIA; it is never substituted by any direct owner. */
    mov rdi,[r13+OPF_EXECUTION_IMAGE]
    lea rsi,[r12+OPB_CHILDREN]
    call runtime_observation_execution_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_EXECUTION],rax
    lea rdi,[r12+OPB_EXECUTION_BINDING]
    mov rsi,rax
    lea rdx,[rip+runtime_observation_execution_start_native]
    lea rcx,[rip+runtime_observation_execution_poll_native]
    lea r8,[rip+runtime_observation_execution_drop_native]
    lea r9,[rip+runtime_observation_execution_reset_native]
    call .Lopf_binding
    mov rdi,[r13+OPF_BODY_IMAGE]
    lea rsi,[r13+OPF_POOL_REQUESTED]
    mov rdx,[r12+OPB_PREFLIGHT]
    lea rcx,[r12+OPB_EXECUTION_BINDING]
    mov r8,[r12+OPB_FINISH]
    call runtime_observation_body_new_native
    test rax,rax
    jz .Lopf_new_unwind
    mov [r12+OPB_BODY],rax
    mov qword ptr [r12+OPB_ATTACHED],1
    mov rax,r12
    jmp .Lopf_new_done
.Lopf_new_unwind:
    mov rdi,r12
    call runtime_observation_process_request_free
    /* A failure keeps this unattached bundle on the process list. */
.Lopf_new_null:
    xor eax,eax
.Lopf_new_done:
    OPF_LEAVE 24

OPF_EXPORT runtime_observation_process_request_free
    test rdi,rdi
    jz .Lopf_invalid
    OPF_ENTER 24
    mov r12,rdi
    mov rax,0x3130444e424f4a50
    cmp [r12+OPB_MAGIC],rax
    jne .Lopf_free_invalid
    mov r13,[r12+OPB_PROCESS]
    mov rdi,r13
    call .Lopf_check
    test rax,rax
    jnz .Lopf_free_done
    lea r14,[r13+OPF_REQUESTS]
    xor ebx,ebx
.Lopf_free_find:
    mov rax,[r14]
    test rax,rax
    jz .Lopf_free_invalid
    cmp rax,r12
    je .Lopf_free_found
    inc rbx
    cmp rbx,[r13+OPF_COUNT]
    jae .Lopf_free_invalid
    lea r14,[rax+OPB_NEXT]
    jmp .Lopf_free_find
.Lopf_free_found:
    cmp qword ptr [r13+OPF_COUNT],0
    je .Lopf_free_invalid
    mov rdi,[r12+OPB_BODY]
    test rdi,rdi
    jz .Lopf_free_execution
    call runtime_observation_body_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_BODY],0
.Lopf_free_execution:
    mov rdi,[r12+OPB_EXECUTION]
    test rdi,rdi
    jz .Lopf_free_status
    call runtime_observation_execution_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_EXECUTION],0
.Lopf_free_status:
    mov rdi,[r12+OPB_STATUS]
    test rdi,rdi
    jz .Lopf_free_read
    call runtime_observation_status_owner_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_STATUS],0
.Lopf_free_read:
    mov rdi,[r12+OPB_READ]
    test rdi,rdi
    jz .Lopf_free_snapshot
    call runtime_observation_native_operation_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_READ],0
.Lopf_free_snapshot:
    mov rdi,[r12+OPB_SNAPSHOT]
    test rdi,rdi
    jz .Lopf_free_system_read
    call runtime_observation_native_operation_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_SNAPSHOT],0
.Lopf_free_system_read:
    mov rdi,[r12+OPB_SYSTEM_READ]
    test rdi,rdi
    jz .Lopf_free_python_read
    call runtime_observation_legacy_read_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_SYSTEM_READ],0
.Lopf_free_python_read:
    mov rdi,[r12+OPB_PYTHON_READ]
    test rdi,rdi
    jz .Lopf_free_system_status
    call runtime_observation_legacy_read_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_PYTHON_READ],0
.Lopf_free_system_status:
    mov rdi,[r12+OPB_SYSTEM_STATUS]
    test rdi,rdi
    jz .Lopf_free_system_status_operation
    call runtime_observation_legacy_status_owner_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_SYSTEM_STATUS],0
.Lopf_free_system_status_operation:
    mov rdi,[r12+OPB_SYSTEM_STATUS_OPERATION]
    test rdi,rdi
    jz .Lopf_free_python_status
    call runtime_observation_legacy_status_operation_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_SYSTEM_STATUS_OPERATION],0
.Lopf_free_python_status:
    mov rdi,[r12+OPB_PYTHON_STATUS]
    test rdi,rdi
    jz .Lopf_free_python_status_operation
    call runtime_observation_legacy_status_owner_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_PYTHON_STATUS],0
.Lopf_free_python_status_operation:
    mov rdi,[r12+OPB_PYTHON_STATUS_OPERATION]
    test rdi,rdi
    jz .Lopf_free_finish
    call runtime_observation_legacy_status_operation_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_PYTHON_STATUS_OPERATION],0
.Lopf_free_finish:
    mov rdi,[r12+OPB_FINISH]
    test rdi,rdi
    jz .Lopf_free_preflight
    call runtime_observation_finish_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_FINISH],0
.Lopf_free_preflight:
    mov rdi,[r12+OPB_PREFLIGHT]
    test rdi,rdi
    jz .Lopf_free_mapping
    call runtime_observation_preflight_free_native
    test eax,eax
    jnz .Lopf_free_child_error
    mov qword ptr [r12+OPB_PREFLIGHT],0
.Lopf_free_mapping:
    mov rbx,[r12+OPB_NEXT]
    mov rdi,r12
    mov esi,OPF_BUNDLE_BYTES
    call .Lopf_unmap
    test rax,rax
    jnz .Lopf_free_done
    mov [r14],rbx
    dec qword ptr [r13+OPF_COUNT]
    xor eax,eax
    jmp .Lopf_free_done
.Lopf_free_child_error:
    mov eax,eax
    jmp .Lopf_free_done
.Lopf_free_invalid:
    mov rax,-22
.Lopf_free_done:
    OPF_LEAVE 24

OPF_EXPORT runtime_observation_process_close
    test rdi,rdi
    jz .Lopf_invalid
    mov rax,[rdi]
    test rax,rax
    jz .Lopf_zero
    OPF_ENTER 40
    mov r13,rdi
    mov r12,rax
    mov rdi,rax
    call .Lopf_check
    test rax,rax
    jnz .Lopf_close_done
    cmp [r12+OPF_CELL],r13
    jne .Lopf_close_invalid
    mov qword ptr [r12+OPF_PHASE],2
    mov rax,[r12+OPF_CLOSE_ERROR]
    test rax,rax
    jnz .Lopf_close_done
.Lopf_close_requests:
    mov rdi,[r12+OPF_REQUESTS]
    test rdi,rdi
    jz .Lopf_close_requests_done
    cmp qword ptr [rdi+OPB_ATTACHED],0
    jne .Lopf_close_pending
    call runtime_observation_process_request_free
    test rax,rax
    jnz .Lopf_close_done
    jmp .Lopf_close_requests
.Lopf_close_requests_done:
    cmp qword ptr [r12+OPF_COUNT],0
    jne .Lopf_close_invalid
    mov rdi,[r12+OPF_HELPERS]
    test rdi,rdi
    jz .Lopf_close_audit
    cmp qword ptr [r12+OPF_CLOSE_HELPER],0
    jne .Lopf_close_helper_free
    /* This is the shutdown owner, outside executor polling. Its original
     * three-second freeze/drain budget is started once and never extended. */
    mov qword ptr [r12+OPF_CLOSE_HELPER],1
    lea rsi,[r12+OPF_SHUTDOWN_OUTPUT]
    mov edx,1024
    lea rcx,[r12+OPF_SHUTDOWN_USED]
    call runtime_helper_shutdown_native
    cmp eax,64
    jne .Lopf_close_helper_failed
    cmp qword ptr [r12+OPF_SHUTDOWN_USED],64
    jne .Lopf_close_helper_failed
    lea rbx,[r12+OPF_SHUTDOWN_OUTPUT]
    mov rax,0x3130305352504850 /* PHPRS001 */
    cmp [rbx],rax
    jne .Lopf_close_helper_failed
    mov rax,[rbx+8]
    or rax,[rbx+16]
    or rax,[rbx+24]
    or rax,[rbx+32]
    or rax,[rbx+40]
    or rax,[rbx+48]
    jnz .Lopf_close_helper_failed
    cmp qword ptr [rbx+56],1
    jne .Lopf_close_helper_failed
.Lopf_close_helper_free:
    mov rdi,[r12+OPF_HELPERS]
    call runtime_helper_registry_free_native
    test eax,eax
    jz .Lopf_close_helper_freed
    cmp eax,0xffffffdf
    je .Lopf_close_pending
    mov eax,eax
    jmp .Lopf_close_done
.Lopf_close_helper_freed:
    mov qword ptr [r12+OPF_HELPERS],0
.Lopf_close_audit:
    mov rdi,[r12+OPF_AUDIT]
    test rdi,rdi
    jz .Lopf_close_status5
    call runtime_observation_audit_service_free_native
    test eax,eax
    jz .Lopf_close_audit_freed
    cmp eax,16
    je .Lopf_close_pending
    movsxd rax,eax
    jmp .Lopf_close_done
.Lopf_close_audit_freed:
    mov qword ptr [r12+OPF_AUDIT],0
.Lopf_close_status5:
    mov rdi,[r12+OPF_LEGACY_HELPERS]
    test rdi,rdi
    jz .Lopf_close_installed_status5
    call runtime_observation_legacy_helpers_free_native
    test rax,rax /* This capability returns the complete uint64_t status. */
    jnz .Lopf_close_done
    mov qword ptr [r12+OPF_LEGACY_HELPERS],0
.Lopf_close_installed_status5:
    mov rdi,[r12+OPF_STATUS5]
    test rdi,rdi
    jz .Lopf_close_release
    call runtime_observation_status_helpers_free
    test rax,rax
    jnz .Lopf_close_done
    mov qword ptr [r12+OPF_STATUS5],0
.Lopf_close_release:
    mov rdi,[r12+OPF_RELEASE]
    test rdi,rdi
    jz .Lopf_close_append
    call runtime_controller_release_cache_free_text
    /* Original cache retirement has a void return; do not invent a status. */
    mov qword ptr [r12+OPF_RELEASE],0
.Lopf_close_append:
    mov rdi,[r12+OPF_APPEND]
    test rdi,rdi
    jz .Lopf_close_roles
    call observation_append_jobs_audit_destroy
    test rax,rax
    jz .Lopf_close_append_freed
    cmp rax,-16
    je .Lopf_close_pending
    jmp .Lopf_close_done
.Lopf_close_append_freed:
    mov qword ptr [r12+OPF_APPEND],0
.Lopf_close_roles:
    /* Startup transfers exactly the complete role rows 2..19. No borrowed
     * FD is closed until caches and retained workers have all retired. Like
     * the original File drop, close itself is never retried after EINTR. */
    mov rbx,[r12+OPF_INSTALLED]
    test rbx,rbx
    jz .Lopf_close_startup_mapping
    cmp rbx,[r12+OPF_MAPPING+16]
    jne .Lopf_close_invalid
.Lopf_close_role_next:
    mov rbp,[r12+OPF_CLOSE_ORDINAL]
    cmp rbp,20
    ja .Lopf_close_invalid
    je .Lopf_close_roles_done
    inc qword ptr [r12+OPF_CLOSE_ORDINAL]
    imul rbp,80
    add rbp,512
    cmp qword ptr [rbx+rbp+8],0
    je .Lopf_close_role_next
    mov rdi,[rbx+rbp]
    cmp rdi,0x7fffffff
    ja .Lopf_close_invalid
    mov eax,3
    syscall
    jmp .Lopf_close_role_next
.Lopf_close_roles_done:
    mov qword ptr [r12+OPF_INSTALLED],0
.Lopf_close_startup_mapping:
    mov rdi,[r12+OPF_MAPPING]
    test rdi,rdi
    jz .Lopf_close_input
    mov rsi,[r12+OPF_MAPPING+8]
    test rsi,rsi
    jz .Lopf_close_invalid
    mov eax,11
    syscall
    test rax,rax
    jnz .Lopf_close_done
    lea rdi,[r12+OPF_MAPPING]
    xor eax,eax
    mov ecx,4
    cld
    rep stosq
.Lopf_close_input:
    mov rdi,[r12+OPF_INPUT]
    mov rsi,[r12+OPF_INPUT_BYTES]
    call .Lopf_unmap
    test rax,rax
    jnz .Lopf_close_done
    mov qword ptr [r12+OPF_INPUT],0
    mov qword ptr [r12+OPF_INPUT_BYTES],0
    mov rdi,[r12+OPF_OUTPUT]
    mov rsi,[r12+OPF_OUTPUT_BYTES]
    call .Lopf_unmap
    test rax,rax
    jnz .Lopf_close_done
    mov qword ptr [r12+OPF_OUTPUT],0
    mov qword ptr [r12+OPF_OUTPUT_BYTES],0
    mov rdi,r12
    mov esi,OPF_BYTES
    call .Lopf_unmap
    test rax,rax
    jnz .Lopf_close_done
    mov qword ptr [r13],0
    xor eax,eax
    jmp .Lopf_close_done
.Lopf_close_helper_failed:
    mov qword ptr [r12+OPF_CLOSE_ERROR],-22
.Lopf_close_invalid:
    mov rax,-22
    jmp .Lopf_close_done
.Lopf_close_u32_error:
    mov eax,eax
    jmp .Lopf_close_done
.Lopf_close_pending:
    mov eax,1
.Lopf_close_done:
    OPF_LEAVE 40
.Lopf_invalid:
    mov rax,-22
    ret
.Lopf_zero:
    xor eax,eax
    ret
.Lopf_null:
    xor eax,eax
    ret
.section .note.GNU-stack,"",@progbits
