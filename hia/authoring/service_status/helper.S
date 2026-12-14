# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Linux x86-64 custody boundary for the closed service HIA policies.
# HIA selects names, scope order, fixed argv, environment, deadlines, capture
# meaning, resolution and JSON. This file transports spans and actual syscalls.
.intel_syntax noprefix
.section .text
.global _start
.equ ENV_CAP, 8388608
.equ REQUEST_CAP, 8720

.macro CHECK_CANCEL
    call svc_check_output_owner
    cmp qword ptr [rip+svc_cancelled], 0
    jne svc_cancel
.endm
.macro HIA target, input, count, output, capacity, work, workcap
    lea rdi, [rip+\input]
    mov rsi, \count
    lea rdx, [rip+\output]
    mov rcx, \capacity
    lea r8, [rip+\work]
    mov r9, \workcap
    call \target
.endm

_start:
    mov r12, rsp
    and rsp, -16
    mov rax, [r12]
    lea r13, [r12+rax*8+16]
    mov eax, 110
    syscall
    mov r14, rax
    mov edi, 1
    mov esi, 15
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    mov eax, 157
    syscall
    test rax, rax
    js svc_fail
    lea rax, [rip+svc_signal]
    mov [rip+svc_action], rax
    mov qword ptr [rip+svc_action+8], 0x04000000
    lea rax, [rip+svc_restorer]
    mov [rip+svc_action+16], rax
    mov edi, 2
    call svc_install_signal
    mov edi, 15
    call svc_install_signal
    mov edi, 1
    call svc_install_signal
    mov edi, 13
    call svc_install_signal
    mov eax, 110
    syscall
    cmp rax, r14
    jne svc_cancel
    mov eax, 102
    syscall
    mov [rip+svc_uid], rax
    xor r14d, r14d
    xor r15d, r15d
svc_env_next:
    mov rsi, [r13]
    test rsi, rsi
    jz svc_env_done
    xor edx, edx
svc_env_length:
    cmp rdx, ENV_CAP
    jae svc_fail
    cmp byte ptr [rsi+rdx], 0
    je svc_env_copy
    inc rdx
    jmp svc_env_length
svc_env_copy:
    lea rax, [r14+rdx+9]
    cmp rax, ENV_CAP
    ja svc_fail
    lea rdi, [rip+svc_environment]
    add rdi, r14
    mov [rdi], rdx
    add rdi, 8
    mov rcx, rdx
    inc rcx
    rep movsb
    mov r14, rax
    inc r15
    add r13, 8
    jmp svc_env_next
svc_env_done:
    mov [rip+svc_environment_size], r14
    mov [rip+svc_environment_count], r15
    xor r12d, r12d
svc_read:
    CHECK_CANCEL
    xor edi, edi
    lea rsi, [rip+svc_request]
    add rsi, r12
    mov edx, REQUEST_CAP+1
    sub rdx, r12
    xor eax, eax
    syscall
    cmp rax, -4
    je svc_read
    test rax, rax
    js svc_fail
    jz svc_admit
    add r12, rax
    cmp r12, REQUEST_CAP
    ja svc_invalid
    jmp svc_read
svc_admit:
    HIA service_hia_controller, svc_request, r12, svc_plan, 1040, svc_scratch, 1024
    cmp eax, 0xffff0000
    jae svc_invalid
    cmp rax, 32
    jb svc_invalid
    mov rax, [rip+svc_plan+8]
    mov [rip+svc_count], rax
    mov rax, 0x3130304741435653 # SVCAG001
    mov [rip+svc_control_input], rax
    mov qword ptr [rip+svc_control_input+8], 0
    mov rax, [rip+svc_count]
    mov [rip+svc_control_input+16], rax
    lea rdi, [rip+svc_aggregate_work]
    mov esi, 4096
    xor edx, edx
    call svc_reserve
    lea rdi, [rip+svc_final]
    mov esi, 4096
    xor edx, edx
    call svc_reserve
    lea rdi, [rip+svc_control_input]
    mov esi, 24
    call svc_aggregate_call
    test rax, rax
    jnz svc_fail
    mov rax, 0x3130305153435653 # SVCSQ001
    mov [rip+svc_control_input], rax
    HIA service_hia_controller, svc_control_input, 24, svc_sequence_result, 32, svc_sequence_work, 64
    cmp rax, 32
    jne svc_fail
    call svc_now
    mov [rip+svc_started], rax
    xor edi, edi
    xor esi, esi
    call ssh_direct_start
    test rax, rax
    js svc_fail
    mov [rip+svc_owner], rax

svc_next_action:
    CHECK_CANCEL
    mov rax, [rip+svc_sequence_result+8]
    cmp rax, 1
    je svc_prepare_probe
    cmp rax, 2
    je svc_observe
    cmp rax, 3
    je svc_finish
    jmp svc_fail
svc_prepare_probe:
    mov rax, [rip+svc_sequence_result+16]
    cmp rax, [rip+svc_count]
    jae svc_fail
    shl rax, 4
    lea rdx, [rip+svc_plan+16]
    mov rcx, [rdx+rax]
    lea rdx, [rip+svc_request]
    add rcx, rdx
    mov [rip+svc_name], rcx
    lea rdx, [rip+svc_plan+24]
    mov rax, [rdx+rax]
    mov [rip+svc_name_size], rax
    cmp qword ptr [rip+svc_sequence_result+24], 0
    jne svc_probe_budget
    lea rdi, [rip+svc_pair]
    mov rsi, [rip+svc_name_size]
    add rsi, 80
    xor edx, edx
    call svc_reserve
    mov rdi, [rip+svc_pair]
    xor eax, eax
    mov ecx, 80
    rep stosb
    mov rax, 0x313053424f435653 # SVCOBS01
    mov rdx, [rip+svc_pair]
    mov [rdx], rax
    mov rcx, [rip+svc_name_size]
    mov [rdx+8], rcx
    lea rax, [rcx+80]
    mov [rip+svc_pair_size], rax
    lea rdi, [rdx+80]
    mov rsi, [rip+svc_name]
    rep movsb
svc_probe_budget:
    call svc_now
    mov [rip+svc_control_input+16], rax
    mov rax, [rip+svc_started]
    mov [rip+svc_control_input+8], rax
    mov rax, 0x3130304742435653 # SVCBG001
    mov [rip+svc_control_input], rax
    HIA service_hia_controller, svc_control_input, 24, svc_control_output, 64, svc_scratch, 1024
    cmp rax, 32
    jne svc_fail
    cmp qword ptr [rip+svc_control_output+8], 1
    je svc_budget_exhausted
    cmp qword ptr [rip+svc_control_output+8], 0
    jne svc_fail
    mov rax, [rip+svc_control_output+16]
    mov [rip+svc_options+48], rax
    lea rdi, [rip+svc_command_input]
    xor eax, eax
    mov ecx, 80
    rep stosb
    mov rax, 0x313030444d435653 # SVCMD001
    mov [rip+svc_command_input], rax
    mov rcx, [rip+svc_name_size]
    mov [rip+svc_command_input+8], rcx
    mov rax, [rip+svc_sequence_result+24]
    mov [rip+svc_command_input+16], rax
    mov rax, [rip+svc_uid]
    mov [rip+svc_command_input+24], rax
    mov rax, [rip+svc_environment_size]
    mov [rip+svc_command_input+32], rax
    mov rax, [rip+svc_environment_count]
    mov [rip+svc_command_input+40], rax
    lea rdi, [rip+svc_command_input+80]
    mov rsi, [rip+svc_name]
    rep movsb
    lea rsi, [rip+svc_environment]
    mov rcx, [rip+svc_environment_size]
    rep movsb
    lea rax, [rip+svc_command_input]
    sub rdi, rax
    mov [rip+svc_command_size], rdi
svc_command:
    CHECK_CANCEL
    mov rsi, [rip+svc_command_size]
    HIA service_hia_command, svc_command_input, rsi, svc_command_output, ENV_CAP+1024, svc_scratch, 1024
    cmp rax, 64
    jne svc_fail
    mov rax, [rip+svc_command_output+8]
    cmp rax, 4
    je svc_stat
    cmp rax, 3
    je svc_unavailable
    test rax, rax
    jne svc_fail
    mov rdi, [rip+svc_owner]
    lea rsi, [rip+svc_command_output+64]
    mov rdx, [rip+svc_command_output+16]
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip+svc_options]
    call ssh_direct_submit
    test rax, rax
    js svc_unavailable
    mov [rip+svc_active], rax
svc_probe_wait:
    CHECK_CANCEL
    mov rdi, [rip+svc_active]
    lea rsi, [rip+svc_raw_result]
    call ssh_direct_capture_result
    test rax, rax
    js svc_fail
    jz svc_capture
    call svc_tick
    jmp svc_probe_wait
svc_stat:
    cmp qword ptr [rip+svc_command_input+72], 0
    jne svc_fail
    mov edi, -100
    lea rsi, [rip+svc_command_output+64]
    lea rdx, [rip+svc_stat_result]
    mov r10d, 256
    mov eax, 262
    syscall
    mov qword ptr [rip+svc_command_input+72], 1
    test rax, rax
    js svc_stat_error
    mov eax, dword ptr [rip+svc_stat_result+24]
    mov [rip+svc_command_input+56], rax
    mov eax, dword ptr [rip+svc_stat_result+28]
    mov [rip+svc_command_input+64], rax
    jmp svc_command
svc_stat_error:
    neg rax
    mov [rip+svc_command_input+48], rax
    jmp svc_command

svc_capture:
    mov r12, [rip+svc_raw_result+56]
    mov r13, [rip+svc_raw_result+72]
    mov r14, r12
    add r14, r13
    jc svc_fail
    add r14, 64
    jc svc_fail
    lea rdi, [rip+svc_capture_input]
    mov rsi, r14
    xor edx, edx
    call svc_reserve
    lea rdi, [rip+svc_capture_output]
    mov rsi, r14
    xor edx, edx
    call svc_reserve
    mov rdi, [rip+svc_capture_input]
    mov rax, 0x3130305043435653 # SVCCP001
    mov [rdi], rax
    add rdi, 8
    lea rsi, [rip+svc_raw_result+16]
    mov ecx, 32
    rep movsb
    mov [rdi], r12
    mov [rdi+8], r13
    mov qword ptr [rdi+16], 0
    add rdi, 24
    mov rsi, [rip+svc_raw_result+48]
    mov rcx, r12
    rep movsb
    mov rsi, [rip+svc_raw_result+64]
    mov rcx, r13
    rep movsb
    mov rdi, [rip+svc_capture_input]
    mov rsi, r14
    mov rdx, [rip+svc_capture_output]
    mov rcx, [rip+svc_capture_output+8]
    lea r8, [rip+svc_scratch]
    mov r9d, 1024
    call service_hia_controller
    cmp rax, 40
    jne svc_fail
    mov rsi, [rip+svc_capture_output]
    lea rdi, [rip+svc_control_output]
    mov ecx, 40
    rep movsb
    mov rax, [rip+svc_capture_output]
    add rax, 64
    mov [rip+svc_data], rax
    mov rdi, [rip+svc_active]
    call ssh_direct_request_release
    mov qword ptr [rip+svc_active], 0
    jmp svc_store_probe
svc_budget_exhausted:
    mov qword ptr [rip+svc_control_output+8], 1
    jmp svc_empty_probe
svc_unavailable:
    mov qword ptr [rip+svc_control_output+8], 3
svc_empty_probe:
    mov qword ptr [rip+svc_control_output+16], 0
    mov qword ptr [rip+svc_control_output+24], 0
    mov qword ptr [rip+svc_control_output+32], 0
svc_store_probe:
    mov r12, [rip+svc_control_output+24]
    add r12, [rip+svc_control_output+32]
    jc svc_fail
    mov r13, [rip+svc_pair_size]
    mov r14, r13
    add r14, r12
    jc svc_fail
    lea rdi, [rip+svc_pair]
    mov rsi, r14
    mov rdx, r13
    call svc_reserve
    mov rax, [rip+svc_sequence_result+24]
    shl rax, 5
    mov rdi, [rip+svc_pair]
    lea rdi, [rdi+rax+16]
    lea rsi, [rip+svc_control_output+8]
    mov ecx, 32
    rep movsb
    mov rdi, [rip+svc_pair]
    add rdi, r13
    mov rsi, [rip+svc_data]
    mov rcx, r12
    rep movsb
    mov [rip+svc_pair_size], r14
    mov esi, 1
    call svc_sequence
    jmp svc_next_action
svc_observe:
    lea rdi, [rip+svc_value]
    mov esi, 4096
    xor edx, edx
    call svc_reserve
svc_observe_retry:
    mov rdi, [rip+svc_pair]
    mov rsi, [rip+svc_pair_size]
    mov rdx, [rip+svc_value]
    mov rcx, [rip+svc_value+8]
    lea r8, [rip+svc_scratch]
    mov r9d, 1024
    call service_hia_observation
    cmp eax, 0xfffffffe
    je svc_value_grow
    cmp eax, 0xffff0000
    jae svc_fail
    cmp rax, [rip+svc_value+8]
    ja svc_fail
    mov r12, rax
    lea rdi, [rip+svc_aggregate_input]
    lea rsi, [r12+24]
    xor edx, edx
    call svc_reserve
    mov rsi, [rip+svc_value]
    mov rdi, [rip+svc_aggregate_input]
    add rdi, 24
    mov rcx, r12
    rep movsb
    mov rax, 0x3130304741435653 # SVCAG001
    mov rdx, [rip+svc_aggregate_input]
    mov [rdx], rax
    mov qword ptr [rdx+8], 1
    mov rax, [rip+svc_sequence_result+16]
    mov [rdx+16], rax
    add r12, 24
    mov rdi, [rip+svc_aggregate_input]
    mov rsi, r12
    call svc_aggregate_call
    cmp eax, 0xffff0000
    jae svc_fail
    cmp rax, [rip+svc_final+8]
    ja svc_fail
    mov [rip+svc_final_size], rax
    mov esi, 2
    call svc_sequence
    jmp svc_next_action
svc_value_grow:
    lea rdi, [rip+svc_value]
    mov rsi, [rip+svc_value+8]
    add rsi, 1
    jc svc_fail
    xor edx, edx
    call svc_reserve
    jmp svc_observe_retry

svc_aggregate_call:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
svc_aggregate_retry:
    mov rdi, r12
    mov rsi, r13
    mov rdx, [rip+svc_final]
    mov rcx, [rip+svc_final+8]
    mov r8, [rip+svc_aggregate_work]
    mov r9, [rip+svc_aggregate_work+8]
    call service_hia_controller
    cmp eax, 0xfffffffe
    jne svc_aggregate_return
    lea rdi, [rip+svc_aggregate_work]
    mov rdx, [rip+svc_aggregate_work+8]
    lea rsi, [rdx+1]
    call svc_reserve
    lea rdi, [rip+svc_final]
    mov rsi, [rip+svc_final+8]
    add rsi, 1
    jc svc_fail
    xor edx, edx
    call svc_reserve
    jmp svc_aggregate_retry
svc_aggregate_return:
    add rsp, 8
    pop r13
    pop r12
    ret

svc_sequence:
    sub rsp, 8
    mov rax, 0x3130305153435653
    mov [rip+svc_control_input], rax
    mov [rip+svc_control_input+8], rsi
    mov qword ptr [rip+svc_control_input+16], 0
    HIA service_hia_controller, svc_control_input, 24, svc_sequence_result, 32, svc_sequence_work, 64
    cmp rax, 32
    jne svc_fail
    add rsp, 8
    ret

svc_finish:
    cmp qword ptr [rip+svc_final_size], 0
    je svc_fail
    mov qword ptr [rip+svc_exit_code], 0
    jmp svc_cleanup
svc_invalid:
    mov qword ptr [rip+svc_exit_code], 64
    jmp svc_cleanup
svc_fail:
    mov qword ptr [rip+svc_exit_code], 75
    jmp svc_cleanup
svc_cancel:
    mov qword ptr [rip+svc_exit_code], 130
    cmp qword ptr [rip+svc_sequence_work], 0
    je svc_cleanup
    cmp qword ptr [rip+svc_sequence_work+32], 2
    jae svc_cleanup
    mov esi, 3
    call svc_sequence
svc_cleanup:
    mov rdi, [rip+svc_active]
    test rdi, rdi
    jz svc_shutdown
    call ssh_direct_cancel
svc_cancel_wait:
    mov rdi, [rip+svc_active]
    lea rsi, [rip+svc_raw_result]
    call ssh_direct_result
    test rax, rax
    jz svc_cancel_release
    call svc_tick
    jmp svc_cancel_wait
svc_cancel_release:
    mov rdi, [rip+svc_active]
    call ssh_direct_request_release
    mov qword ptr [rip+svc_active], 0
svc_shutdown:
    mov rdi, [rip+svc_owner]
    test rdi, rdi
    jz svc_write_or_exit
    call ssh_direct_shutdown
    test rax, rax
    js svc_join_failed
svc_join_wait:
    mov rdi, [rip+svc_owner]
    call ssh_direct_join_result
    test rax, rax
    js svc_join_failed
    jz svc_write_or_exit
    call svc_tick
    jmp svc_join_wait
svc_join_failed:
    mov qword ptr [rip+svc_exit_code], 75
svc_write_or_exit:
    cmp qword ptr [rip+svc_cancelled], 0
    je svc_write_check
    mov qword ptr [rip+svc_exit_code], 130
svc_write_check:
    cmp qword ptr [rip+svc_exit_code], 0
    jne svc_exit
    mov r12, [rip+svc_final]
    mov r13, [rip+svc_final_size]
svc_write:
    mov edi, 1
    mov rsi, r12
    mov rdx, r13
    mov eax, 1
    syscall
    cmp rax, -4
    je svc_write_interrupted
    test rax, rax
    jle svc_write_failed
    add r12, rax
    sub r13, rax
    jnz svc_write
    jmp svc_exit
svc_write_interrupted:
    cmp qword ptr [rip+svc_cancelled], 0
    je svc_write
svc_write_failed:
    mov qword ptr [rip+svc_exit_code], 75
svc_exit:
    mov rdi, [rip+svc_exit_code]
    mov eax, 231
    syscall
    ud2

svc_install_signal:
    lea rsi, [rip+svc_action]
    xor edx, edx
    mov r10d, 8
    mov eax, 13
    syscall
    test rax, rax
    js svc_fail
    ret

# The SSH shell may remain alive after its connection disappears. Observe the
# actual output pipe as well as parent death: POLLERR/HUP means its reader no
# longer exists. POLLOUT/backpressure never completes or cancels a query.
# Every caller reloads volatile arguments after CHECK_CANCEL.
svc_check_output_owner:
    sub rsp, 24
    mov qword ptr [rsp], 1
    mov rdi, rsp
    mov esi, 1
    xor edx, edx
    mov eax, 7
    syscall
    cmp rax, -4
    je svc_output_owner_checked
    test rax, rax
    js svc_output_owner_failed
    test word ptr [rsp+6], 32
    jnz svc_output_owner_failed
    test word ptr [rsp+6], 24
    jz svc_output_owner_checked
    mov qword ptr [rip+svc_cancelled], 1
svc_output_owner_checked:
    add rsp, 24
    ret
svc_output_owner_failed:
    add rsp, 24
    jmp svc_fail

svc_signal:
    mov qword ptr [rip+svc_cancelled], 1
    ret
svc_restorer:
    mov eax, 15
    syscall
    ud2
svc_now:
    mov edi, 1
    lea rsi, [rip+svc_time]
    mov eax, 228
    syscall
    test rax, rax
    js svc_fail
    mov rax, [rip+svc_time]
    mov edx, 1000000000
    mul rdx
    test rdx, rdx
    jnz svc_fail
    add rax, [rip+svc_time+8]
    jc svc_fail
    ret
svc_tick:
    lea rdi, [rip+svc_sleep]
    xor esi, esi
    mov eax, 35
    syscall
    ret

# Owned mapping descriptor, required bytes, preserved bytes. The OS supplies
# capacity; no service byte limit is substituted for the original observation.
svc_reserve:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r15, rdx
    mov rbx, rsi
    mov rdi, [r12+8]
    cmp rbx, rdi
    jbe svc_reserve_done
    test rdi, rdi
    jnz svc_reserve_growth
    mov edi, 4096
svc_reserve_growth:
    cmp rdi, rbx
    jae svc_reserve_allocate
    shl rdi, 1
    jc svc_fail
    test rdi, rdi
    jle svc_fail
    jmp svc_reserve_growth
svc_reserve_allocate:
    call ssh_alloc
    test rax, rax
    js svc_fail
    mov r13, rax
    mov r14, rdx
    mov rdi, rax
    mov rsi, [r12]
    mov rcx, r15
    rep movsb
    mov rdi, [r12]
    mov rsi, [r12+8]
    mov [r12], r13
    mov [r12+8], r14
    call ssh_free
svc_reserve_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .data
.balign 8
svc_sleep: .quad 0,1000000
svc_options: .quad -1,-1,0,0,0,0,0,0
svc_exit_code: .quad 75
.section .bss
.balign 16
svc_action: .zero 32
svc_time: .zero 16
svc_cancelled: .zero 8
svc_uid: .zero 8
svc_started: .zero 8
svc_owner: .zero 8
svc_active: .zero 8
svc_environment_size: .zero 8
svc_environment_count: .zero 8
svc_count: .zero 8
svc_name: .zero 8
svc_name_size: .zero 8
svc_pair_size: .zero 8
svc_command_size: .zero 8
svc_final_size: .zero 8
svc_data: .zero 8
svc_stat_result: .zero 144
svc_raw_result: .zero 96
svc_control_input: .zero 64
svc_control_output: .zero 64
svc_sequence_work: .zero 64
svc_sequence_result: .zero 32
svc_scratch: .zero 1024
svc_plan: .zero 1040
svc_request: .zero REQUEST_CAP+1
.balign 16
svc_environment: .zero ENV_CAP
svc_command_input: .zero ENV_CAP+208
svc_command_output: .zero ENV_CAP+1024
svc_capture_input: .zero 16
svc_capture_output: .zero 16
svc_pair: .zero 16
svc_value: .zero 16
svc_aggregate_input: .zero 16
svc_aggregate_work: .zero 16
svc_final: .zero 16
.section .note.GNU-stack,"",@progbits
