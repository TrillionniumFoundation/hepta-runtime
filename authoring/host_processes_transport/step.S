/* Private callable driver. No public selector or process-global slot is used.
 * (context4096, hub, borrowed_request, extent, mode, descriptor32).
 * mode0 starts, mode2 resumes, mode3 drops exactly this caller future.
 * Descriptor: return_code, owned_output, output_extent, output_capacity.
 * The request bytes and address remain borrowed until final return or drop.
 */
.global host_processes_capture_step
host_processes_capture_step:
    HPS_SAVE
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    mov rbx,r9
    mov qword ptr [rbx],0
    mov qword ptr [rbx+8],0
    mov qword ptr [rbx+16],0
    mov qword ptr [rbx+24],0
    test rbp,rbp
    jz .Lhps_step_start
    cmp rbp,2
    je .Lhps_step_resume
    cmp rbp,3
    jne .Lhps_step_invalid
.Lhps_step_resume:
    cmp qword ptr [r12+8],1
    jne .Lhps_step_invalid
    cmp [r12+16],r13
    jne .Lhps_step_invalid
    cmp [r12+48],r14
    jne .Lhps_step_invalid
    cmp [r12+56],r15
    jne .Lhps_step_invalid
    cmp rbp,3
    je .Lhps_step_drop
    jmp .Lhps_step_poll
.Lhps_step_start:
    cmp qword ptr [r12],0
    jne .Lhps_step_invalid
    mov rdi,r12
    mov rsi,r13
    mov rdx,r14
    mov rcx,r15
    call host_processes_request_start
    test rax,rax
    jnz .Lhps_step_resource
.Lhps_step_poll:
    mov rdi,r12
    call host_processes_request_poll
    cmp rax,1
    je .Lhps_step_wait
    test rax,rax
    jnz .Lhps_step_resource
    cmp qword ptr [r12+8],2
    jne .Lhps_step_invalid
    mov rax,[r12+224]
    mov [rbx+8],rax
    mov rax,[r12+448]
    mov [rbx+16],rax
    mov rax,[r12+232]
    mov [rbx+24],rax
    mov eax,64
    jmp .Lhps_step_done
.Lhps_step_drop:
    mov rdi,r12
    call host_processes_request_drop
    test rax,rax
    jnz .Lhps_step_resource
    mov eax,0xfffffff7
    jmp .Lhps_step_done
.Lhps_step_wait:
    mov eax,0xffffffdf
    jmp .Lhps_step_done
.Lhps_step_resource:
    mov eax,0xfffffffc
    jmp .Lhps_step_done
.Lhps_step_invalid:
    mov eax,0xffffffff
.Lhps_step_done:
    mov [rbx],rax
    HPS_RETURN
