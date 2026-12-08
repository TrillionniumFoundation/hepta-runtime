#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive a mechanical installed-operation carrier from the complete preflight carrier.

The HIA operation chooses every child and every public result. This projection
reuses the complete guarded-map, retained-delivery and loan APIs, with an exact
whole-source inverse. The new physical wait belongs only to the existing SSH
actor. No deadline is constructed here and no child is replayed for delivery.
"""
from pathlib import Path
import argparse
import hashlib
import json

BASE = {"bytes": 26380, "sha256": "c5fe2570a2b531740c33c3fcb7602e6a916b585ff0585ebec6bd1ac1b966349d"}

LAYOUT = r""".equ NO_CACHE,104
.equ NO_HUB,112
.equ NO_BUSY,120
.equ NO_STATE,124
.equ NO_CODE,128
.equ NO_EXTENT,136
.equ NO_STEPS,144
.equ NO_SEQUENCE,152
.equ NO_CHILD,160
.equ NO_CHILD_CODE,168
.equ NO_CHILD_EXTENT,176
.equ NO_INPUT_EXTENT,184
.equ NO_CHILD_INPUT_EXTENT,192
.equ NO_INPUT,200
.equ NO_WORK,232
.equ NO_OUTPUT,264
.equ NO_CHILD_INPUT,296
.equ NO_CHILD_OUTPUT,328
.equ NO_MATERIAL_INPUT,360
.equ NO_VIEW,392
.equ NO_TRACE,424
.equ NO_PENDING,472
.equ NO_TRANSPORT,480
.equ NO_CLOCK_CALLS,488
.equ NO_PREPARE_CALLS,496
.equ NO_SUBMIT_CALLS,504
.equ NO_PREPARE_STEPS,512
.equ NO_DIRECT,4096
.equ NO_REQUEST_BYTES,8192
"""

EXECUTE = r"""/* A real monotonic sample. No EINTR retry: the original Rust now() uses
 * cvt(clock_gettime(...)).unwrap(). The HIA operation owns checked_add and
 * nanosecond conversion. An observed build may replace only the syscall. */
NO_EXPORT runtime_observation_monotonic_native
    push rbx
    sub rsp,16
    mov rbx,rdx
    test rdi,rdi
    jz .Lno_clock_invalid
    cmp rsi,8
    jne .Lno_clock_invalid
    mov rax,0x313030434e4f4a50 /* PJONC001 */
    cmp [rdi],rax
    jne .Lno_clock_invalid
    test rdx,rdx
    jz .Lno_clock_invalid
    cmp rcx,40
    jb .Lno_clock_short
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov edi,1
    mov rsi,rsp
.ifdef HIA_OBSERVATION_CLOCK_TEST
    call hia_observation_clock_test
.else
    mov eax,228
    syscall
.endif
    xor edx,edx
    xor ecx,ecx
    test rax,rax
    jz .Lno_clock_sample
    cmp rax,-4095
    jb .Lno_clock_invalid
    neg rax
    mov rcx,rax
    mov edx,1
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
.Lno_clock_sample:
    mov rax,0x313054434e4f4a50 /* PJONCT01 */
    mov [rbx],rax
    mov [rbx+8],rdx
    mov [rbx+16],rcx
    mov rax,[rsp]
    mov [rbx+24],rax
    mov rax,[rsp+8]
    mov [rbx+32],rax
    mov eax,40
    jmp .Lno_clock_return
.Lno_clock_short:
    mov eax,NO_SHORT
    jmp .Lno_clock_return
.Lno_clock_invalid:
    mov eax,NO_INVALID
.Lno_clock_return:
    add rsp,16
    pop rbx
    ret

/* p, child, input, bytes, output map, extent*. All image returns use RAX.
 * A pure child's completed output survives parent delivery growth. */
.Lno_pure:
    NO_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbx,r8
    mov rbp,r9
    mov qword ptr [rbp],0
    mov rdi,rsp
    xor eax,eax
    mov ecx,7
    cld
    rep stosq
    mov eax,NO_RESOURCE
    mov [rsp+32],rax
    mov rdi,rsp
    mov esi,4096
    cmp r13,7
    jne .Lno_pure_work_ready
    mov esi,268435456 /* Original diagnostic ABI; no grow negotiation. */
.Lno_pure_work_ready:
    call .Lno_resize
    test eax,eax
    jnz .Lno_pure_done
    mov rdi,rbx
    mov esi,64
    cmp r13,7
    jne .Lno_pure_output_ready
    mov esi,1024
.Lno_pure_output_ready:
    call .Lno_resize
    test eax,eax
    jnz .Lno_pure_done
.Lno_pure_call:
    mov rdi,r14
    mov rsi,r15
    mov rdx,[rbx+8]
    mov rcx,[rbx+24]
    mov r8,[rsp+8]
    mov r9,[rsp+24]
    call r12
    mov [rsp+32],rax
    mov edx,eax
    cmp rax,rdx
    jne .Lno_pure_invalid
    mov edx,NO_GROW
    cmp rax,rdx
    je .Lno_pure_grow
    mov edx,NO_ERROR
    cmp rax,rdx
    jae .Lno_pure_done
    mov rdx,[rbx+8]
    cmp r13,6
    je .Lno_pure_value
    cmp r13,5
    jne .Lno_pure_extent
    cmp rax,64
    jne .Lno_pure_invalid
    cmp qword ptr [rbx+24],64
    jb .Lno_pure_invalid
    /* The exact header is validated again by the owning HIA continuation. */
    mov rcx,[rdx+56]
    add rcx,64
    jc .Lno_pure_invalid
    mov rax,rcx
    jmp .Lno_pure_extent
.Lno_pure_value:
    cmp rax,32
    jne .Lno_pure_invalid
    cmp qword ptr [rbx+24],32
    jb .Lno_pure_invalid
    mov rax,0x3230305256534a48 /* HJSVR002 */
    cmp [rdx],rax
    jne .Lno_pure_invalid
    mov rax,[rdx+8]
    cmp rax,2
    je .Lno_pure_value_work
    cmp rax,3
    je .Lno_pure_value_output
    cmp rax,4
    je .Lno_pure_resource
    cmp rax,1
    ja .Lno_pure_invalid
    mov rax,[rdx+16]
    add rax,32
    jc .Lno_pure_invalid
    jmp .Lno_pure_extent
.Lno_pure_value_work:
    mov rdi,rsp
    jmp .Lno_pure_value_resize
.Lno_pure_value_output:
    mov rdi,rbx
.Lno_pure_value_resize:
    mov rsi,[rdx+24]
    cmp rsi,[rdi+24]
    jbe .Lno_pure_invalid
    call .Lno_resize
    test eax,eax
    jnz .Lno_pure_resource
    jmp .Lno_pure_call
.Lno_pure_extent:
    cmp rax,[rbx+24]
    ja .Lno_pure_invalid
    mov [rbp],rax
    jmp .Lno_pure_done
.Lno_pure_grow:
    mov rdi,rbx
    mov rsi,rsp
    call .Lno_grow
    test eax,eax
    jnz .Lno_pure_resource
    jmp .Lno_pure_call
.Lno_pure_invalid:
    mov eax,NO_INVALID
    mov [rsp+32],rax
    jmp .Lno_pure_done
.Lno_pure_resource:
    mov eax,NO_RESOURCE
    mov [rsp+32],rax
.Lno_pure_done:
    mov rdi,rsp
    call .Lno_release
    mov rax,[rsp+32]
    mov edx,NO_ERROR
    cmp rax,rdx
    jb .Lno_pure_return
    mov qword ptr [rbp],0
.Lno_pure_return:
    NO_LEAVE 56

/* p,input,n,extent*. Only private successful preparation installs NO_VIEW.
 * Borrow and copy environment and image within this same serialized call. */
.Lno_materialize:
    NO_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov qword ptr [r15],0
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    cmp r14,32
    jb .Lno_material_invalid
    mov rax,0x3130514d4e4f4a50 /* PJONMQ01 */
    cmp [r13],rax
    jne .Lno_material_invalid
    cmp qword ptr [r13+24],0
    jne .Lno_material_invalid
    mov rax,r14
    sub rax,32
    cmp [r13+8],rax
    ja .Lno_material_invalid
    sub rax,[r13+8]
    cmp [r13+16],rax
    jne .Lno_material_invalid
    cmp qword ptr [r12+NO_VIEW],0
    je .Lno_material_invalid
    mov rax,[r12+NO_VIEW+8]
    cmp rax,64
    jb .Lno_material_invalid
    cmp rax,4194304
    ja .Lno_material_invalid
    add rax,[r12+NO_VIEW]
    jc .Lno_material_invalid
    cmp qword ptr [r12+NO_VIEW+16],0
    je .Lno_material_invalid
    cmp qword ptr [r12+NO_VIEW+24],2
    jne .Lno_material_invalid
    mov rdi,[r12+NO_HUB]
    mov rsi,rsp
    lea rdx,[rsp+8]
    lea rcx,[rsp+16]
    call runtime_observation_direct_environment_native
    test rax,rax
    jnz .Lno_material_invalid
    mov rbx,r14
    add rbx,32
    jc .Lno_material_resource
    add rbx,[rsp+8]
    jc .Lno_material_resource
    add rbx,[r12+NO_VIEW+8]
    jc .Lno_material_resource
    lea rdi,[r12+NO_MATERIAL_INPUT]
    mov rsi,rbx
    call .Lno_resize
    test eax,eax
    jnz .Lno_material_resource
    mov rbp,[r12+NO_MATERIAL_INPUT+8]
    mov rax,0x313030514d4f4a50 /* PJOMQ001 */
    mov [rbp],rax
    mov rax,[r13+8]
    mov [rbp+8],rax
    mov rax,[r13+16]
    mov [rbp+16],rax
    mov rax,[rsp+8]
    mov [rbp+24],rax
    mov rax,[rsp+16]
    mov [rbp+32],rax
    mov rax,[r12+NO_VIEW+8]
    mov [rbp+40],rax
    mov rax,[r12+NO_VIEW+16]
    mov [rbp+48],rax
    mov qword ptr [rbp+56],2
    lea rdi,[rbp+64]
    lea rsi,[r13+32]
    lea rcx,[r14-32]
    cld
    rep movsb
    mov rsi,[rsp]
    mov rcx,[rsp+8]
    rep movsb
    mov rsi,[r12+NO_VIEW]
    mov rcx,[r12+NO_VIEW+8]
    rep movsb
    mov rdi,[r12+8]
    mov esi,2
    mov rdx,rbp
    mov rcx,rbx
    lea r8,[r12+NO_CHILD_OUTPUT]
    mov r9,r15
    call .Lno_pure
    mov [rsp+24],rax
    lea rdi,[r12+NO_MATERIAL_INPUT]
    call .Lno_release
    mov rax,[rsp+24]
    jmp .Lno_material_return
.Lno_material_invalid:
    mov eax,NO_INVALID
    jmp .Lno_material_return
.Lno_material_resource:
    mov eax,NO_RESOURCE
.Lno_material_return:
    NO_LEAVE 56

/* p,child,input,n,extent*. Preparation's original 131072-byte local result
 * is provided in full once. SHORT never reopens or reexecutes preparation. */
.Lno_execute:
    NO_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov rbp,r8
    lea rbx,[rdi+NO_CHILD_OUTPUT]
    mov qword ptr [rbp],0
    cmp r13,0
    je .Lno_execute_clock
    cmp r13,1
    je .Lno_execute_prepare
    cmp r13,2
    je .Lno_execute_material
    cmp r13,4
    je .Lno_execute_capture
    cmp r13,3
    je .Lno_execute_command
    cmp r13,5
    jb .Lno_execute_invalid
    cmp r13,7
    ja .Lno_execute_invalid
    mov rdi,[r12+r13*8-16]
    jmp .Lno_execute_pure
.Lno_execute_command:
    mov rdi,[r12+16]
.Lno_execute_pure:
    mov rsi,r13
    mov rdx,r14
    mov rcx,r15
    mov r8,rbx
    mov r9,rbp
    call .Lno_pure
    jmp .Lno_execute_return
.Lno_execute_clock:
    mov rdi,rbx
    mov esi,40
    call .Lno_resize
    test eax,eax
    jnz .Lno_execute_resource
    inc qword ptr [r12+NO_CLOCK_CALLS]
    mov rdi,r14
    mov rsi,r15
    mov rdx,[rbx+8]
    mov rcx,[rbx+24]
    call runtime_observation_monotonic_native
    cmp rax,40
    jne .Lno_execute_return
    mov qword ptr [rbp],40
    jmp .Lno_execute_return
.Lno_execute_prepare:
    mov rdi,rbx
    mov esi,131072
    call .Lno_resize
    test eax,eax
    jnz .Lno_execute_resource
    lea rdi,[r12+NO_VIEW]
    xor eax,eax
    mov ecx,4
    cld
    rep stosq
    mov qword ptr [rsp+32],0
    lea rax,[r12+NO_VIEW]
    mov [rsp],rax
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    lea rax,[rsp+32]
    mov [rsp+24],rax
    inc qword ptr [r12+NO_PREPARE_CALLS]
    lea rdi,[r12+48]
    mov rsi,[r12+NO_CACHE]
    mov rdx,r14
    mov rcx,r15
    mov r8,[rbx+8]
    mov r9,[rbx+24]
    call runtime_observation_prepare_text
    mov eax,eax /* Fixed carrier's actual uint32_t ABI, not an HIA image. */
    mov rdx,[rsp+32]
    mov [r12+NO_PREPARE_STEPS],rdx
    mov edx,NO_ERROR
    cmp rax,rdx
    jae .Lno_execute_return
    cmp rax,[rbx+24]
    ja .Lno_execute_invalid
    mov [rbp],rax
    jmp .Lno_execute_return
.Lno_execute_material:
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    mov rcx,rbp
    call .Lno_materialize
    jmp .Lno_execute_return
.Lno_execute_capture:
    cmp qword ptr [r12+NO_TRANSPORT],0
    jne .Lno_capture_poll
    cmp r15,104
    jb .Lno_execute_invalid
    mov rax,0x31305153444f4a50 /* PJODSQ01 */
    cmp [r14],rax
    jne .Lno_execute_invalid
    lea rax,[r15-40]
    cmp [r14+24],rax
    jne .Lno_execute_invalid
    cmp qword ptr [r14+32],0
    jne .Lno_execute_invalid
    lea rdi,[r12+NO_DIRECT]
    mov rsi,[r12+NO_HUB]
    lea rdx,[r14+40]
    mov rcx,rax
    mov r8,[r14+8]
    mov r9,[r14+16]
    inc qword ptr [r12+NO_SUBMIT_CALLS]
    call runtime_observation_direct_start_native
    mov qword ptr [r12+NO_TRANSPORT],1
    test rax,rax
    jnz .Lno_capture_failed
.Lno_capture_poll:
    lea rdi,[r12+NO_DIRECT]
    call runtime_observation_direct_poll_native
    cmp rax,1
    je .Lno_execute_wait
    test rax,rax
    jnz .Lno_capture_failed
    mov rdx,[r12+NO_DIRECT+448]
    cmp rdx,128
    jb .Lno_capture_protocol
    cmp rdx,[r12+NO_DIRECT+232]
    ja .Lno_capture_protocol
    cmp qword ptr [r12+NO_DIRECT+224],0
    je .Lno_capture_protocol
    mov rax,[r12+NO_DIRECT+224]
    add rax,rdx
    jc .Lno_capture_protocol
    mov rdi,rbx
    mov rsi,rdx
    call .Lno_resize
    test eax,eax
    jnz .Lno_capture_resource
    mov rdi,[rbx+8]
    mov rsi,[r12+NO_DIRECT+224]
    mov rcx,[r12+NO_DIRECT+448]
    mov [rsp+40],rcx
    cld
    rep movsb
    lea rdi,[r12+NO_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Lno_capture_retained_error
    mov qword ptr [r12+NO_TRANSPORT],0
    mov rax,[rsp+40]
    mov [rbp],rax
    mov eax,128
    jmp .Lno_execute_return
.Lno_capture_protocol:
    mov rax,-71
    jmp .Lno_capture_failed
.Lno_capture_resource:
    mov rax,-12
.Lno_capture_failed:
    mov edx,NO_FAULT
    cmp rax,-12
    mov eax,NO_RESOURCE
    cmovne eax,edx
    mov [rsp+40],rax
    lea rdi,[r12+NO_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Lno_capture_retained_error
    mov qword ptr [r12+NO_TRANSPORT],0
    mov rax,[rsp+40]
    jmp .Lno_execute_return
.Lno_capture_retained_error:
    mov eax,NO_FAULT
    jmp .Lno_execute_return
.Lno_execute_wait:
    mov eax,NO_WAIT
    jmp .Lno_execute_return
.Lno_execute_invalid:
    mov eax,NO_INVALID
    jmp .Lno_execute_return
.Lno_execute_resource:
    mov eax,NO_RESOURCE
.Lno_execute_return:
    NO_LEAVE 56

"""

NEW = r"""NO_EXPORT runtime_observation_native_operation_new_native
    NO_ENTER 8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    test rdi,rdi
    jz .Lno_new_bad
    test rsi,rsi
    jz .Lno_new_bad
    test rdx,rdx
    jz .Lno_new_bad
    mov ecx,13
    mov rax,rdi
.Lno_new_images:
    cmp qword ptr [rax],0
    je .Lno_new_bad
    add rax,8
    dec ecx
    jnz .Lno_new_images
    mov rax,0x3142554848535248 /* Original actual shared read hub. */
    cmp [r14],rax
    jne .Lno_new_bad
    xor edi,edi
    mov esi,NO_REQUEST_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Lno_new_bad
    mov rbx,rax
    mov rdi,rax
    mov rsi,r12
    mov ecx,13
    cld
    rep movsq
    mov [rbx+NO_CACHE],r13
    mov [rbx+NO_HUB],r14
    mov rax,rbx
    jmp .Lno_new_return
.Lno_new_bad:
    xor eax,eax
.Lno_new_return:
    NO_LEAVE 8

"""

POLL = r"""/* No yield occurs between clock, preparation and actor submission.
 * Completed pure/physical children are retained before acknowledging HIA.
 * WAIT is exposed only while this same original actor future is pending. */
NO_EXPORT runtime_observation_native_operation_poll_native
    NO_ENTER 24
    mov r12,rdi
    mov r13,rsi
    test rsi,rsi
    jz .Lno_poll_refuse
    call .Lno_enter
    test eax,eax
    jnz .Lno_poll_refuse
    mov qword ptr [r13],0
    mov qword ptr [r13+8],0
    mov qword ptr [r13+16],0
    mov ebx,NO_INVALID
    mov eax,[r12+NO_STATE]
    cmp eax,2
    je .Lno_poll_ready
    cmp eax,3
    je .Lno_poll_ready
    cmp eax,1
    jne .Lno_poll_done
    cmp qword ptr [r12+NO_PENDING],0
    jne .Lno_poll_action
.Lno_poll_call:
    mov rdi,[r12+NO_INPUT+8]
    mov rsi,[r12+NO_INPUT_EXTENT]
    mov rdx,[r12+NO_OUTPUT+8]
    mov rcx,[r12+NO_OUTPUT+24]
    mov r8,[r12+NO_WORK+8]
    mov r9,[r12+NO_WORK+24]
    call qword ptr [r12]
    mov rbx,rax
    mov edx,eax
    cmp rax,rdx
    jne .Lno_poll_invalid
    mov edx,NO_GROW
    cmp rax,rdx
    je .Lno_poll_grow
    mov edx,NO_CALL
    cmp rax,rdx
    jne .Lno_poll_finish
.Lno_poll_action:
    lea rdi,[r12+NO_WORK]
    mov esi,256
    mov edx,112
    call .Lno_window
    test rax,rax
    jz .Lno_poll_invalid
    mov r14,rax
    mov rdx,0x3130414f4e4f4a50 /* PJONOA01 */
    cmp [rax],rdx
    jne .Lno_poll_invalid
    cmp qword ptr [rax+24],1
    ja .Lno_poll_invalid
    mov rdx,[rax+64]
    or rdx,[rax+72]
    or rdx,[rax+80]
    or rdx,[rax+88]
    or rdx,[rax+96]
    or rdx,[rax+104]
    jnz .Lno_poll_invalid
    lea rdi,[r12+NO_WORK]
    mov rsi,[r14+32]
    mov rdx,[r14+40]
    call .Lno_window
    test rax,rax
    jz .Lno_poll_invalid
    mov r15,rax
    lea rdi,[r12+NO_WORK]
    mov rsi,[r14+48]
    mov rdx,[r14+56]
    call .Lno_window
    test rax,rax
    jz .Lno_poll_invalid
    mov rbp,rax
    cmp qword ptr [r12+NO_PENDING],0
    jne .Lno_poll_resume_capture
    cmp qword ptr [r14+24],0
    jne .Lno_poll_redeliver
    mov rax,[r12+NO_STEPS]
    inc rax
    cmp [r14+8],rax
    jne .Lno_poll_invalid
    cmp qword ptr [r14+16],7
    ja .Lno_poll_invalid
    lea rdi,[r12+NO_CHILD_INPUT]
    mov rsi,[r14+40]
    call .Lno_resize
    test eax,eax
    jnz .Lno_poll_resource
    mov rdi,[r12+NO_CHILD_INPUT+8]
    mov rsi,r15
    mov rcx,[r14+40]
    cld
    rep movsb
    mov rax,[r14+8]
    mov [r12+NO_SEQUENCE],rax
    mov rax,[r14+16]
    mov [r12+NO_CHILD],rax
    mov rax,[r14+40]
    mov [r12+NO_CHILD_INPUT_EXTENT],rax
    mov qword ptr [r12+NO_CHILD_EXTENT],0
    jmp .Lno_poll_execute
.Lno_poll_resume_capture:
    cmp qword ptr [r14+24],0
    jne .Lno_poll_invalid
    cmp qword ptr [r14+16],4
    jne .Lno_poll_invalid
    call .Lno_poll_same_child
    test eax,eax
    jnz .Lno_poll_invalid
.Lno_poll_execute:
    mov rdi,r12
    mov rsi,[r14+16]
    mov rdx,[r12+NO_CHILD_INPUT+8]
    mov rcx,[r12+NO_CHILD_INPUT_EXTENT]
    lea r8,[r12+NO_CHILD_EXTENT]
    call .Lno_execute
    mov edx,NO_WAIT
    cmp rax,rdx
    je .Lno_poll_physical_wait
    mov [r12+NO_CHILD_CODE],rax
    mov qword ptr [r12+NO_PENDING],0
    inc qword ptr [r12+NO_STEPS]
    mov rdx,[r14+8]
    mov [r12+NO_TRACE],rdx
    mov rdx,[r12+NO_WORK+8]
    mov rdx,[rdx+8]
    mov [r12+NO_TRACE+8],rdx
    mov rdx,[r14+16]
    mov [r12+NO_TRACE+16],rdx
    mov [r12+NO_TRACE+24],rax
    mov rdx,[r12+NO_CHILD_EXTENT]
    mov [r12+NO_TRACE+32],rdx
    mov qword ptr [r12+NO_TRACE+40],0
    jmp .Lno_poll_ack
.Lno_poll_physical_wait:
    cmp qword ptr [r14+16],4
    jne .Lno_poll_invalid
    cmp qword ptr [r12+NO_CHILD_EXTENT],0
    jne .Lno_poll_invalid
    mov qword ptr [r12+NO_PENDING],1
    mov ebx,NO_WAIT
    jmp .Lno_poll_done
.Lno_poll_redeliver:
    call .Lno_poll_same_child
    test eax,eax
    jnz .Lno_poll_invalid
    inc qword ptr [r12+NO_TRACE+40]
.Lno_poll_ack:
    mov rax,[r14+8]
    mov [r14+64],rax
    mov rcx,[r12+NO_CHILD_EXTENT]
    mov [r14+96],rcx
    cmp rcx,[r14+56]
    ja .Lno_poll_delivery_short
    test rcx,rcx
    jz .Lno_poll_delivery_copied
    mov rdi,rbp
    mov rsi,[r12+NO_CHILD_OUTPUT+8]
    cld
    rep movsb
.Lno_poll_delivery_copied:
    mov rax,[r12+NO_CHILD_CODE]
    mov [r14+72],rax
    jmp .Lno_poll_call
.Lno_poll_delivery_short:
    mov eax,NO_DELIVERY
    mov [r14+72],rax
    jmp .Lno_poll_call
.Lno_poll_grow:
    lea rdi,[r12+NO_OUTPUT]
    lea rsi,[r12+NO_WORK]
    call .Lno_grow
    test eax,eax
    jnz .Lno_poll_resource
    jmp .Lno_poll_call
.Lno_poll_invalid:
    mov ebx,NO_INVALID
    jmp .Lno_poll_finish
.Lno_poll_resource:
    mov ebx,NO_RESOURCE
.Lno_poll_finish:
    mov qword ptr [r12+NO_EXTENT],0
    cmp rbx,32
    jne .Lno_poll_finish_error
    cmp qword ptr [r12+NO_OUTPUT+24],32
    jb .Lno_poll_bad_result
    mov rdx,[r12+NO_OUTPUT+8]
    mov rax,0x313030524f4f4a50 /* PJOOR001 */
    cmp [rdx],rax
    jne .Lno_poll_bad_result
    cmp qword ptr [rdx+8],3
    ja .Lno_poll_bad_result
    cmp qword ptr [rdx+16],0
    jne .Lno_poll_bad_result
    mov rax,[rdx+24]
    add rax,32
    jc .Lno_poll_bad_result
    cmp rax,[r12+NO_OUTPUT+24]
    ja .Lno_poll_bad_result
    mov [r12+NO_EXTENT],rax
    jmp .Lno_poll_finish_store
.Lno_poll_finish_error:
    mov eax,NO_ERROR
    cmp rbx,rax
    jae .Lno_poll_finish_store
.Lno_poll_bad_result:
    mov ebx,NO_INVALID
.Lno_poll_finish_store:
    mov [r12+NO_CODE],rbx
    mov dword ptr [r12+NO_STATE],2
.Lno_poll_ready:
    mov rbx,[r12+NO_CODE]
    mov rdx,[r12+NO_EXTENT]
    xor eax,eax
    test rdx,rdx
    jz .Lno_poll_view
    mov rax,[r12+NO_OUTPUT+8]
.Lno_poll_view:
    mov [r13],rax
    mov [r13+8],rdx
    mov [r13+16],rbx
.Lno_poll_done:
    mov byte ptr [r12+NO_BUSY],0
    mov eax,ebx
    jmp .Lno_poll_return
.Lno_poll_refuse:
    mov eax,NO_INVALID
.Lno_poll_return:
    NO_LEAVE 24

/* Preserves parent registers, checks retained child identity and input bytes. */
.Lno_poll_same_child:
    mov rax,[r14+8]
    cmp rax,[r12+NO_SEQUENCE]
    jne .Lno_poll_not_same
    mov rax,[r14+16]
    cmp rax,[r12+NO_CHILD]
    jne .Lno_poll_not_same
    mov rcx,[r14+40]
    cmp rcx,[r12+NO_CHILD_INPUT_EXTENT]
    jne .Lno_poll_not_same
    test rcx,rcx
    jz .Lno_poll_is_same
    mov rdi,[r12+NO_CHILD_INPUT+8]
    mov rsi,r15
    cld
    repe cmpsb
    jne .Lno_poll_not_same
.Lno_poll_is_same:
    xor eax,eax
    ret
.Lno_poll_not_same:
    mov eax,1
    ret

"""

DROP_RESET = r"""NO_EXPORT runtime_observation_native_operation_drop_native
    push rbx
    mov rbx,rdi
    call .Lno_enter
    test eax,eax
    jnz .Lno_drop_refuse
    mov eax,NO_INVALID
    mov edx,[rbx+NO_STATE]
    cmp edx,1
    je .Lno_drop_active
    cmp edx,2
    jne .Lno_drop_leave
.Lno_drop_active:
    cmp qword ptr [rbx+NO_TRANSPORT],0
    je .Lno_drop_mark
    lea rdi,[rbx+NO_DIRECT]
    call runtime_observation_direct_drop_native
    test rax,rax
    jnz .Lno_drop_failed
    lea rdi,[rbx+NO_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Lno_drop_failed
    mov qword ptr [rbx+NO_TRANSPORT],0
.Lno_drop_mark:
    mov qword ptr [rbx+NO_PENDING],0
    mov dword ptr [rbx+NO_STATE],3
    mov eax,NO_CANCELLED
    mov [rbx+NO_CODE],rax
    mov qword ptr [rbx+NO_EXTENT],0
    xor eax,eax
    jmp .Lno_drop_leave
.Lno_drop_failed:
    mov eax,NO_FAULT
.Lno_drop_leave:
    mov byte ptr [rbx+NO_BUSY],0
    jmp .Lno_drop_return
.Lno_drop_refuse:
    mov eax,NO_INVALID
.Lno_drop_return:
    pop rbx
    ret

NO_EXPORT runtime_observation_native_operation_reset_native
    NO_ENTER 8
    mov r12,rdi
    call .Lno_enter
    test eax,eax
    jnz .Lno_reset_refuse
    cmp dword ptr [r12+NO_STATE],1
    je .Lno_reset_active
    cmp qword ptr [r12+NO_TRANSPORT],0
    je .Lno_reset_release_maps
    lea rdi,[r12+NO_DIRECT]
    call runtime_observation_direct_reset_native
    test rax,rax
    jnz .Lno_reset_failed
.Lno_reset_release_maps:
    lea rbx,[r12+NO_INPUT]
    mov ebp,6
.Lno_reset_maps:
    mov rdi,rbx
    call .Lno_release
    add rbx,32
    dec ebp
    jnz .Lno_reset_maps
    mov dword ptr [r12+NO_STATE],0
    lea rdi,[r12+NO_CODE]
    xor eax,eax
    mov ecx,9
    cld
    rep stosq
    lea rdi,[r12+NO_VIEW]
    mov ecx,16
    rep stosq
    mov byte ptr [r12+NO_BUSY],0
    xor eax,eax
    jmp .Lno_reset_return
.Lno_reset_failed:
    mov byte ptr [r12+NO_BUSY],0
    mov eax,NO_FAULT
    jmp .Lno_reset_return
.Lno_reset_active:
    mov byte ptr [r12+NO_BUSY],0
.Lno_reset_refuse:
    mov eax,NO_INVALID
.Lno_reset_return:
    NO_LEAVE 8

"""


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def derive(original):
    assert identity(original) == BASE, "complete original preflight carrier differs"
    current = original.decode()
    transforms = []

    def change(old, new, expected=1):
        nonlocal current
        assert current.count(old) == expected, (old[:80], current.count(old), expected)
        assert new not in current
        current = current.replace(old, new)
        transforms.append((old, new, expected))

    for old, new in (("observation_preflight", "observation_native_operation"),
                     ("PF_", "NO_"), (".Lpf_", ".Lno_")):
        change(old, new, current.count(old))
    change(".equ NO_CONFIG,88\n" + current.split(".equ NO_CONFIG,88\n", 1)[1].split(".macro NO_ENTER", 1)[0], LAYOUT)
    change(".equ NO_ERROR,0xffff0000\n", ".equ NO_ERROR,0xffff0000\n.equ NO_FAULT,0xfffffff9\n")
    first = current.index("/* Pure child framing:")
    last = current.index(".Lno_enter:\n", first)
    change(current[first:last], EXECUTE)
    first = current.index("NO_EXPORT runtime_observation_native_operation_new_native\n")
    last = current.index("NO_EXPORT runtime_observation_native_operation_start_native\n", first)
    change(current[first:last], NEW)
    first = current.index("/* One poll invokes at most one child.")
    last = current.index("NO_EXPORT runtime_observation_native_operation_result_native\n", first)
    change(current[first:last], POLL)
    first = current.index("NO_EXPORT runtime_observation_native_operation_drop_native\n")
    last = current.index("NO_EXPORT runtime_observation_native_operation_free_native\n", first)
    change(current[first:last], DROP_RESET)
    old = """/* Mechanical Linux x86-64 continuation for the observation preflight HIA graph.
 * Configuration and the shared statx anchor are borrowed installed capabilities.
 * HIA selects every parameter, path, record, binding, plan and diagnostic.
 * No libc, TLS or writable static storage is linked into production. */"""
    new = """/* Mechanical Linux x86-64 continuation for one native observation operation.
 * HIA owns the absolute deadline, child sequence, wire and public result.
 * The installed release cache and original actor hub are private borrows.
 * No libc, TLS, replacement actor or writable static storage is linked. */"""
    change(old, new)
    restored = current
    for old, new, count in reversed(transforms):
        assert restored.count(new) == count, (new[:80], restored.count(new), count)
        restored = restored.replace(new, old)
    assert restored.encode() == original
    raw = current.encode()
    return raw, dict(schema="hepta.runtime.observation-native-operation-carrier-projection.v1",
        original=identity(original), derived=identity(raw),
        author=identity(Path(__file__).read_bytes()), transforms=transforms,
        whole_original_preflight_carrier_inverse_exact=True,
        hia_policy_unchanged=True, production_clock="one original CLOCK_MONOTONIC syscall",
        actual_installed_cache_required=True, same_deadline_no_reset=True,
        no_yield_before_actor_pending=True, caller_drop_is_not_actor_join=True,
        physical_actor_qualified=False, public_route_qualified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw, proof = derive(args.original.read_bytes())
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "observation_native_operation_bridge.S").write_bytes(raw)
    (args.output / "PROJECTION.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status="PASS", source=identity(raw), source_only=True)), flush=True)
