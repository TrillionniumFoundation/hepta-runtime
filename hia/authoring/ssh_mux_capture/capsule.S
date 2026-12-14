# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Private composition driver. All lifecycle decisions remain in HIA. The
# original isolated passenger owns its independent thread/queue/child/guard.
# This capsule retains the master while the original passenger is pending.
# FD 3 is an append-only private qualification observer, never an SSH fd.
# The synchronous root/group syscall drivers are not the public async hub.
.intel_syntax noprefix
.section .text
mx_initialize:
    push r12
    mov edi,3
    mov esi,2
    mov edx,1
    mov eax,72
    syscall
    test rax,rax
    jnz mo_failed
    lea rdi,[rip+mx_observe]
    xor esi,esi
    call ssh_direct_start
    test rax,rax
    jle mo_failed
    mov [rip+mx_context],rax
    lea r12,[rip+mx_modules]
mx_initialize_module:
    mov rdi,[r12]
    test rdi,rdi
    jz mx_initialized
    mov rsi,[r12+8]
    mov rdx,[r12+16]
    mov rcx,[r12+24]
    mov r8,[r12+32]
    mov r9,[r12+40]
    mov r10,[r12+48]
    call ssh_policy_init
    add r12,56
    jmp mx_initialize_module
mx_initialized:
    pop r12
    ret

# The same observer format records all complete HIA input/work/output bytes.
mx_observe:
    push r12
    push r13
    sub rsp,8
    mov r12,rsi
    mov r13,rdx
    mov [rsp],rdx
    lea rdi,[rip+mx_journal_lock]
    call ssh_lock
    mov rsi,rsp
    mov edx,8
    call mx_journal_write
    mov rsi,r12
    mov rdx,r13
    call mx_journal_write
    lea rdi,[rip+mx_journal_lock]
    call ssh_unlock
    add rsp,8
    pop r13
    pop r12
    ret
mx_journal_write:
    mov r8,rsi
    mov r9,rdx
mx_journal_more:
    mov edi,3
    mov rsi,r8
    mov rdx,r9
    mov eax,1
    syscall
    cmp rax,-4
    je mx_journal_more
    test rax,rax
    jle mo_failed
    add r8,rax
    sub r9,rax
    jnz mx_journal_more
    ret

.macro MX_CALL name, metadata
mx_\name\()_call:
    mov rdx,rdi
    mov rcx,rsi
    mov rdi,[rip+mx_context]
    lea rsi,[rip+\metadata]
    xor r8d,r8d
    jmp ssh_invoke
.endm
MX_CALL master,mx_master_metadata
MX_CALL root,mx_root_metadata
MX_CALL wire,mx_wire_metadata
MX_CALL control,mx_control_metadata
MX_CALL group,mx_group_metadata
MX_CALL passenger_wire,mx_passenger_wire_metadata
MX_CALL parent,mx_parent_metadata

mx_master_complete:
    cmp eax,256
    jb mo_failed
    cmp eax,512
    ja mo_failed
    mov [rip+mx_ready_length],rax
    lea rsi,[rip+mo_output]
    lea rdi,[rip+mx_ready]
    mov rcx,rax
    rep movsb
    lea rsi,[rip+mo_output]
    mov rdx,[rip+mx_ready_length]
    call mx_frame
    cmp qword ptr [rip+mo_output+8],2
    je mo_eof_terminal
    cmp qword ptr [rip+mo_output+8],0
    jne mo_failed
    cmp qword ptr [rip+mo_output+16],0
    jne mo_failed
    mov qword ptr [rip+mx_mode],1

# HSPIN001: op=0, original generation, command bytes, input bytes; reserved.
# Target, environment, socket, UID and deadline come from the original master.
mx_read_passenger:
    lea rsi,[rip+mx_input_length]
    mov edx,8
    call mo_read_exact
    test rax,rax
    jz mx_no_passenger
    cmp rax,8
    jne mo_invalid
    mov r12,[rip+mx_input_length]
    cmp r12,128
    jb mo_invalid
    cmp r12,1114240
    ja mo_invalid
    lea rsi,[rip+mx_input]
    mov rdx,r12
    call mo_read_exact
    cmp rax,r12
    jne mo_invalid
    mov rax,0x3130304e49505348
    cmp [rip+mx_input],rax
    jne mo_invalid
    cmp qword ptr [rip+mx_input+8],0
    jne mo_invalid
    mov rax,[rip+mx_input+16]
    cmp rax,[rip+mo_input+16]
    jne mo_invalid
    mov rax,[rip+mx_input+24]
    cmp rax,65536
    ja mo_invalid
    mov rcx,[rip+mx_input+32]
    cmp rcx,1048576
    ja mo_invalid
    add rax,rcx
    add rax,128
    cmp rax,r12
    jne mo_invalid
    mov ecx,40
mx_reserved:
    lea rax,[rip+mx_input]
    cmp qword ptr [rax+rcx],0
    jne mo_invalid
    add rcx,8
    cmp rcx,128
    jb mx_reserved
    lea rdi,[rip+mx_wire_input]
    mov rax,0x31303051584d5348
    mov [rdi],rax
    mov qword ptr [rdi+8],0
    mov rax,[rip+mo_input+96]
    mov [rdi+16],rax
    mov rax,[rip+mx_input+24]
    mov [rdi+24],rax
    mov rax,[rip+mx_ready+216]
    mov [rdi+32],rax
    mov rax,[rip+mx_input+32]
    mov [rdi+40],rax
    mov rax,[rip+mo_input+104]
    mov [rdi+48],rax
    mov rax,[rip+mo_input+112]
    mov [rdi+56],rax
    add rdi,64
    lea rsi,[rip+mo_input+128]
    add rsi,[rip+mo_input+88]
    mov rcx,[rip+mo_input+96]
    rep movsb
    lea rsi,[rip+mx_input+128]
    mov rcx,[rip+mx_input+24]
    rep movsb
    lea rsi,[rip+mx_ready+256]
    add rsi,[rip+mx_ready+208]
    mov rcx,[rip+mx_ready+216]
    rep movsb
    lea rsi,[rip+mx_input+128]
    add rsi,[rip+mx_input+24]
    mov rcx,[rip+mx_input+32]
    rep movsb
    lea rsi,[rip+mo_input+128]
    add rsi,[rip+mo_input+88]
    add rsi,[rip+mo_input+96]
    mov rcx,[rip+mo_input+104]
    rep movsb
    lea rax,[rip+mx_wire_input]
    sub rdi,rax
    mov rsi,rdi
    mov rdi,rax
    call mx_passenger_wire_call
    cmp eax,128
    jb mo_failed
    cmp eax,1310720
    ja mo_failed
    mov rdx,[rip+mx_wire_output+16]
    mov rcx,[rip+mx_wire_output+24]
    lea r8,[rdx+rcx+64]
    cmp rax,r8
    jne mo_failed
    mov rax,0x31303052584d5348
    cmp [rip+mx_wire_output],rax
    jne mo_failed
    cmp qword ptr [rip+mx_wire_output+8],0
    jne mo_failed
    cmp qword ptr [rip+mx_wire_output+32],28
    jne mo_failed
    cmp qword ptr [rip+mx_wire_output+40],7
    jne mo_failed
    # Keep the original absolute u128 nanosecond deadline for the passenger.
    mov rax,[rip+mo_input+56]
    mov ecx,1000000000
    mul rcx
    add rax,[rip+mo_input+64]
    adc rdx,0
    mov [rip+mx_options],rax
    mov [rip+mx_options+8],rdx
    lea rax,[rip+mx_enter]
    mov [rip+mx_options+16],rax
    lea rax,[rip+mx_entry]
    mov [rip+mx_options+24],rax
    lea rax,[rip+mx_release_guard]
    mov [rip+mx_options+32],rax
    lea rax,[rip+mx_drop_entry]
    mov [rip+mx_options+40],rax
    mov rdi,[rip+mx_context]
    lea rsi,[rip+mx_wire_output+64]
    mov rdx,[rip+mx_wire_output+16]
    lea rcx,[rsi+rdx]
    mov r8,[rip+mx_wire_output+24]
    lea r9,[rip+mx_options]
    call ssh_direct_submit
    test rax,rax
    jle mx_submit_failed
    mov [rip+mx_passenger],rax
    mov rax,[rax+R_GENERATION]
    mov [rip+mx_passenger_generation],rax
    lea rdi,[rip+mx_request]
    mov rax,0x313030514d505348
    mov [rdi],rax
    mov qword ptr [rdi+8],0
    lea rsi,[rip+mo_input+16]
    lea rdi,[rip+mx_request+16]
    mov ecx,7
    rep movsq
    call mo_clock_now
    mov rax,[rip+mo_clock]
    mov [rip+mx_request+72],rax
    mov rax,[rip+mo_clock+8]
    mov [rip+mx_request+80],rax
    mov rax,[rip+mx_passenger]
    mov [rip+mx_request+88],rax
    mov rax,[rip+mx_passenger_generation]
    mov [rip+mx_request+96],rax
    mov rax,[rip+mx_ready_length]
    mov [rip+mx_request+104],rax
    mov rax,[rip+mo_flags]
    mov [rip+mx_request+112],rax
    lea rdi,[rip+mx_request+128]
    lea rsi,[rip+mx_ready]
    mov rcx,[rip+mx_ready_length]
    rep movsb
    mov qword ptr [rip+mx_mode],2
    lea rdi,[rip+mx_request]
    mov rsi,[rip+mx_ready_length]
    add rsi,128
    jmp mx_invoke
mx_no_passenger:
    mov qword ptr [rip+mx_mode],0
    jmp mo_eof
mx_submit_failed:
    mov [rip+mx_submit_error],rax
    jmp mx_no_passenger

mx_enter:
    lock inc qword ptr [rdi]
    mov [rsi],rdi
    mov eax,186
    syscall
    mov [rdi+24],rax
    xor eax,eax
    ret
mx_release_guard:
    lock inc qword ptr [rdi+8]
    ret
mx_drop_entry:
    lock inc qword ptr [rdi+16]
    ret

mx_invoke:
    call mx_parent_call
    cmp eax,0xffffffdf
    jne mx_complete
    mov rax,0x313030454d505348
    cmp [rip+mx_output],rax
    jne mo_failed
    mov rax,[rip+mx_output+8]
    mov [rip+mx_effect],rax
    mov rax,[rip+mx_output+16]
    mov [rip+mx_sequence],rax
    cmp qword ptr [rip+mx_output+24],8320
    ja mo_failed
    lea rdi,[rip+mx_ack]
    xor eax,eax
    mov ecx,16
    rep stosq
    mov rax,[rip+mx_effect]
    cmp rax,1
    je mx_poll
    cmp rax,2
    je mx_master
    cmp rax,3
    je mx_physical
    cmp rax,4
    je mx_cancel
    cmp rax,5
    je mx_yield
    cmp rax,6
    je mx_release
    cmp rax,7
    je mx_freeze
    jmp mo_failed
mx_original_passenger:
    mov rdi,[rip+mx_output+32]
    cmp rdi,[rip+mx_passenger]
    jne mo_failed
    mov rax,[rip+mx_output+40]
    cmp rax,[rip+mx_passenger_generation]
    jne mo_failed
    ret
mx_poll:
    call mx_original_passenger
    lea rsi,[rip+mx_ack+128]
    call ssh_direct_result
    mov r14,rax
    xor r15d,r15d
    test rax,rax
    jnz mx_acknowledge
    mov r15d,96
    jmp mx_acknowledge
mx_master:
    lea rdi,[rip+mx_output+64]
    mov rsi,[rip+mx_output+24]
    jmp mo_invoke
mx_master_return:
    mov r14,rax
    mov r15,rax
    cmp eax,0xffffffdf
    jne mx_master_result
    mov r15,[rip+mo_output+24]
    add r15,64
mx_master_result:
    cmp r15,512
    ja mo_failed
    lea rsi,[rip+mo_output]
    jmp mx_copy_payload
mx_physical:
    mov rax,[rip+mx_output+32]
    lea rdx,[rip+mo_child]
    cmp rax,rdx
    jne mo_failed
    mov rax,[rip+mx_output+40]
    cmp rax,[rip+mo_child]
    jne mo_failed
    lea rsi,[rip+mx_output+64]
    lea rdi,[rip+mo_output]
    mov rcx,[rip+mx_output+24]
    cmp rcx,320
    ja mo_failed
    rep movsb
    jmp mo_dispatch_effect
mx_physical_return:
    add r15,128
    xor r14d,r14d
    lea rsi,[rip+mo_ack]
    jmp mx_copy_payload
mx_cancel:
    call mx_original_passenger
    call ssh_direct_cancel
    mov r14,rax
    xor r15d,r15d
    jmp mx_acknowledge
mx_yield:
    cmp qword ptr [rip+mx_output+32],1000000
    jne mo_failed
    cmp qword ptr [rip+mx_output+40],0
    jne mo_failed
    mov qword ptr [rip+mx_delay],0
    mov qword ptr [rip+mx_delay+8],1000000
    lea rdi,[rip+mx_delay]
    xor esi,esi
    mov eax,35
    syscall
    mov r14,rax
    xor r15d,r15d
    jmp mx_acknowledge
mx_release:
    call mx_original_passenger
    call ssh_direct_request_release
    mov qword ptr [rip+mx_passenger],0
    xor r14d,r14d
    xor r15d,r15d
    jmp mx_acknowledge
mx_freeze:
    mov rax,[rip+mx_output+32]
    cmp rax,[rip+mo_input+24]
    jne mo_failed
    call ssh_direct_freeze
    mov r14,rax
    xor r15d,r15d
    jmp mx_acknowledge
mx_copy_payload:
    cmp r15,8320
    ja mo_failed
    lea rdi,[rip+mx_ack+128]
    mov rcx,r15
    rep movsb
mx_acknowledge:
    mov rax,0x313030414d505348
    mov [rip+mx_ack],rax
    mov rax,[rip+mo_input+16]
    mov [rip+mx_ack+8],rax
    mov rax,[rip+mx_sequence]
    mov [rip+mx_ack+16],rax
    mov rax,[rip+mx_effect]
    mov [rip+mx_ack+24],rax
    mov [rip+mx_ack+32],r14
    mov [rip+mx_ack+40],r15
    call mo_clock_now
    mov rax,[rip+mo_clock]
    mov [rip+mx_ack+48],rax
    mov rax,[rip+mo_clock+8]
    mov [rip+mx_ack+56],rax
    mov rax,[rip+mo_flags]
    mov [rip+mx_ack+64],rax
    lea rdi,[rip+mx_ack]
    lea rsi,[r15+128]
    jmp mx_invoke

mx_complete:
    cmp eax,480
    jb mo_failed
    cmp eax,736
    ja mo_failed
    mov [rip+mx_final_length],rax
    lea rsi,[rip+mx_output]
    mov rdx,rax
    call mx_frame
    cmp qword ptr [rip+mx_output+8],1
    je mx_shutdown
    cmp qword ptr [rip+mx_output+8],0
    jne mo_failed
    # Complete raw owner views are copied while the original request is held.
    mov rsi,[rip+mx_output+176]
    mov rdx,[rip+mx_output+184]
    call mx_frame
    mov rsi,[rip+mx_output+192]
    mov rdx,[rip+mx_output+200]
    call mx_frame
    mov qword ptr [rip+mx_request+8],1
    mov qword ptr [rip+mx_request+56],0
    mov qword ptr [rip+mx_request+64],0
    mov qword ptr [rip+mx_request+104],0
    call mo_clock_now
    mov rax,[rip+mo_clock]
    mov [rip+mx_request+72],rax
    mov rax,[rip+mo_clock+8]
    mov [rip+mx_request+80],rax
    mov rax,[rip+mo_flags]
    mov [rip+mx_request+112],rax
    lea rdi,[rip+mx_request]
    mov esi,128
    jmp mx_invoke

mx_frame:
    push r12
    push r13
    sub rsp,8
    mov r12,rsi
    mov r13,rdx
    mov [rsp],rdx
    mov rsi,rsp
    mov edx,8
    call mo_write_exact
    test r13,r13
    jz mx_frame_done
    mov rsi,r12
    mov rdx,r13
    call mo_write_exact
mx_frame_done:
    add rsp,8
    pop r13
    pop r12
    ret

mx_shutdown:
    mov rdi,[rip+mx_context]
    call ssh_direct_shutdown
mx_join:
    mov rdi,[rip+mx_context]
    call ssh_direct_join_result
    cmp rax,1
    jne mx_joined
    mov qword ptr [rip+mx_delay],0
    mov qword ptr [rip+mx_delay+8],1000000
    lea rdi,[rip+mx_delay]
    xor esi,esi
    mov eax,35
    syscall
    jmp mx_join
mx_joined:
    test rax,rax
    jnz mo_failed
    cmp qword ptr [rip+mo_child],0
    je mx_join_master_clean
    cmp qword ptr [rip+mo_child+24],1
    jne mo_retained_custody
mx_join_master_clean:
    mov r12,[rip+mx_context]
    cmp qword ptr [r12+C_ERROR],0
    jne mo_failed
    cmp dword ptr [r12+C_TID],0
    jne mo_failed
    cmp dword ptr [r12+C_JOIN_TID],0
    jne mx_join
    mov rax,0x3130304a584d5348
    mov [rip+mx_summary],rax
    lea rdi,[rip+mx_summary+8]
    mov rax,[r12+C_ALLOCATED]
    mov [rdi],rax
    cmp rax,[r12+C_FREED]
    jne mo_failed
    mov rax,[r12+C_FREED]
    mov [rdi+8],rax
    mov rax,[r12+C_SPAWNED]
    mov [rdi+16],rax
    mov rax,[r12+C_REAPED]
    mov [rdi+24],rax
    mov rax,[r12+C_JOIN_DONE]
    mov [rdi+32],rax
    mov rax,[r12+C_OWNER_DONE]
    mov [rdi+40],rax
    mov rax,[rip+mx_entry]
    mov [rdi+48],rax
    mov rax,[rip+mx_entry+8]
    mov [rdi+56],rax
    mov rax,[rip+mx_entry+16]
    mov [rdi+64],rax
    mov rax,[rip+mx_entry+24]
    mov [rdi+72],rax
    mov rax,[rip+mx_submit_error]
    mov [rdi+80],rax
    lea rsi,[rip+mx_summary]
    mov edx,128
    call mx_frame
    xor edi,edi
    jmp mo_exit

.section .rodata
.balign 8
mx_modules:
    .quad mx_parent_metadata,6,mx_parent_hia,mx_workspace,2048,mx_output,16384
    .quad mx_master_metadata,7,mo_owner_hia,mo_workspace,196608,mo_output,83200
    .quad mx_root_metadata,8,mo_root_hia,mr_workspace,8192,mr_output,4224
    .quad mx_wire_metadata,9,mo_wire_hia,mo_wire_work,8,mo_wire_output,83200
    .quad mx_control_metadata,10,mo_control_hia,sm_work,1024,sm_output,256
    .quad mx_group_metadata,11,mo_group_hia,sg_workspace,256,sg_output,160
    .quad mx_passenger_wire_metadata,12,mo_wire_hia,mx_wire_work,8,mx_wire_output,1310720
    .quad 0
.section .bss
.balign 16
mx_parent_metadata: .zero 96
mx_master_metadata: .zero 96
mx_root_metadata: .zero 96
mx_wire_metadata: .zero 96
mx_control_metadata: .zero 96
mx_group_metadata: .zero 96
mx_passenger_wire_metadata: .zero 96
mx_context: .zero 8
mx_mode: .zero 8
mx_journal_lock: .zero 8
mx_ready_length: .zero 8
mx_ready: .zero 512
mx_input_length: .zero 8
mx_input: .zero 1114240
mx_wire_input: .zero 1310720
mx_wire_output: .zero 1310720
mx_wire_work: .zero 8
mx_options: .zero 64
mx_entry: .zero 32
mx_passenger: .zero 8
mx_passenger_generation: .zero 8
mx_submit_error: .zero 8
mx_request: .zero 640
mx_ack: .zero 8448
mx_output: .zero 16384
mx_workspace: .zero 2048
mx_effect: .zero 8
mx_sequence: .zero 8
mx_delay: .zero 16
mx_final_length: .zero 8
mx_summary: .zero 128
.section .note.GNU-stack,"",@progbits
