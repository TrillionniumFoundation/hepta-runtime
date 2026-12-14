# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Private execution harness. The production capture carrier, HIA wire,
# bootstrap and complete original SSH actor are linked without substitutions.
.intel_syntax noprefix
.section .text
.global _start
_start:
    mov rax,[rsp]
    lea r12,[rsp+rax*8+16]
    and rsp,-16
    xor r13d,r13d
hp_fixture_read:
    xor edi,edi
    lea rsi,[rip+hp_fixture_input]
    add rsi,r13
    mov edx,65536
    sub rdx,r13
    jz hp_fixture_invalid
    xor eax,eax
    syscall
    cmp rax,-4
    je hp_fixture_read
    test rax,rax
    js hp_fixture_failed
    jz hp_fixture_ready
    add r13,rax
    jmp hp_fixture_read
hp_fixture_ready:
    cmp r13,104
    jb hp_fixture_invalid
    mov rdi,r12
    lea rsi,[rip+hp_fixture_library]
    lea rdx,[rip+hp_fixture_bootstrap]
    lea rcx,[rip+hp_fixture_wire]
    lea r8,[rip+hp_fixture_helpers]
    call runtime_host_processes_hub_create
    cmp rax,-4095
    jae hp_fixture_failed
    test rax,rax
    jz hp_fixture_failed
    mov [rip+hp_fixture_hub],rax
    mov edi,4096
    call view_allocate
    cmp rax,-4095
    jae hp_fixture_failed
    mov [rip+hp_fixture_context],rax
    mov rdi,rax
    mov rsi,[rip+hp_fixture_hub]
    lea rdx,[rip+hp_fixture_input+8]
    lea rcx,[r13-8]
    call runtime_host_processes_request_start
    test rax,rax
    jnz hp_fixture_failed
    cmp qword ptr [rip+hp_fixture_input],0
    je hp_fixture_poll
    cmp qword ptr [rip+hp_fixture_input],1
    jne hp_fixture_failed
    lea rdi,[rip+hp_fixture_cancel_delay]
    xor esi,esi
    mov eax,35
    syscall
    mov rdi,[rip+hp_fixture_context]
    call runtime_host_processes_request_drop
    test rax,rax
    jnz hp_fixture_failed
    jmp hp_fixture_reset
hp_fixture_poll:
    mov rdi,[rip+hp_fixture_context]
    call runtime_host_processes_request_poll
    test rax,rax
    jz hp_fixture_write
    cmp rax,1
    jne hp_fixture_failed
    call hp_fixture_tick
    jmp hp_fixture_poll
hp_fixture_write:
    mov rax,[rip+hp_fixture_context]
    mov rsi,[rax+224]
    mov rdx,[rax+448]
    mov edi,1
    call view_write_all
    test rax,rax
    jnz hp_fixture_failed
hp_fixture_reset:
    mov rdi,[rip+hp_fixture_context]
    call runtime_host_processes_request_reset
    test rax,rax
    jnz hp_fixture_failed
    mov rdi,[rip+hp_fixture_hub]
    call runtime_host_processes_hub_shutdown
    test rax,rax
    js hp_fixture_failed
hp_fixture_join:
    mov rdi,[rip+hp_fixture_hub]
    call runtime_host_processes_hub_shutdown
    test rax,rax
    jz hp_fixture_success
    js hp_fixture_failed
    call hp_fixture_tick
    jmp hp_fixture_join
hp_fixture_tick:
    lea rdi,[rip+hp_fixture_tick_time]
    xor esi,esi
    mov eax,35
    syscall
    ret
hp_fixture_success:
    xor edi,edi
    jmp hp_fixture_exit
hp_fixture_invalid:
    mov edi,64
    jmp hp_fixture_exit
hp_fixture_failed:
    mov edi,75
hp_fixture_exit:
    mov eax,231
    syscall
    ud2
.section .data
.balign 8
hp_fixture_tick_time: .quad 0,1000000
hp_fixture_cancel_delay: .quad 0,250000000
.section .bss
.balign 16
hp_fixture_hub: .zero 8
hp_fixture_context: .zero 8
hp_fixture_input: .zero 65536
.section .note.GNU-stack,"",@progbits
