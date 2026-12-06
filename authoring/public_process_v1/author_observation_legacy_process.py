#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the original direct compatibility read and status owners to the process.

Only private image storage, exclusive request allocations, fixed slots,
one environment capability and matching retirement are added. All policy and deadline decisions remain in
the qualified HIA route owners. The complete preceding process source is
recovered and hashed by the inverse; this is not an alternate runtime.
"""
import argparse
import hashlib
import json
from pathlib import Path

BASE = {'bytes': 25061, 'sha256': '8f89f2990eedf2ab8411d84c6dee8691558652573a0edf5a940a0564d7344ced'}
EDITS = [('.equ OPF_IMAGE_COUNT,57\n', '.equ OPF_LEGACY_READ_IMAGES,968\n.equ OPF_IMAGE_COUNT,64\n'), ('.equ OPB_SEQUENCE,88\n', '.equ OPB_SEQUENCE,88\n.equ OPB_SYSTEM_READ,96\n.equ OPB_PYTHON_READ,104\n'), ('    mov [r12+OPB_STATUS],rax\n    lea rdi,[r13+OPF_FINISH_IMAGES]\n', '    mov [r12+OPB_STATUS],rax\n    lea rdi,[r13+OPF_LEGACY_READ_IMAGES]\n    mov rsi,[r13+OPF_READ_HUB]\n    call runtime_observation_legacy_read_new_native\n    test rax,rax\n    jz .Lopf_new_unwind\n    mov [r12+OPB_SYSTEM_READ],rax\n    lea rdi,[r13+OPF_LEGACY_READ_IMAGES]\n    mov rsi,[r13+OPF_READ_HUB]\n    call runtime_observation_legacy_read_new_native\n    test rax,rax\n    jz .Lopf_new_unwind\n    mov [r12+OPB_PYTHON_READ],rax\n    lea rdi,[r13+OPF_FINISH_IMAGES]\n'), ('    /* Missing routes remain absent; the HIA dispatcher refuses them without\n     * fallback. Their complete owners must be linked before whole admission. */\n', '    lea rdi,[r12+OPB_CHILDREN+160] /* Actual system read owner: slot 4. */\n    mov rsi,[r12+OPB_SYSTEM_READ]\n    lea rdx,[rip+runtime_observation_legacy_read_start_native]\n    lea rcx,[rip+runtime_observation_legacy_read_poll_native]\n    lea r8,[rip+runtime_observation_legacy_read_drop_native]\n    lea r9,[rip+runtime_observation_legacy_read_reset_native]\n    call .Lopf_binding\n    lea rdi,[r12+OPB_CHILDREN+240] /* Actual Python read owner: slot 6. */\n    mov rsi,[r12+OPB_PYTHON_READ]\n    lea rdx,[rip+runtime_observation_legacy_read_start_native]\n    lea rcx,[rip+runtime_observation_legacy_read_poll_native]\n    lea r8,[rip+runtime_observation_legacy_read_drop_native]\n    lea r9,[rip+runtime_observation_legacy_read_reset_native]\n    call .Lopf_binding\n    /* Pool and compatibility status routes remain absent. The HIA owner\n     * rejects a selected absent route; it never substitutes direct. */\n'), ('    mov rdi,[r12+OPB_SNAPSHOT]\n    test rdi,rdi\n    jz .Lopf_free_finish\n', '    mov rdi,[r12+OPB_SNAPSHOT]\n    test rdi,rdi\n    jz .Lopf_free_system_read\n'), ('    mov qword ptr [r12+OPB_SNAPSHOT],0\n.Lopf_free_finish:\n', '    mov qword ptr [r12+OPB_SNAPSHOT],0\n.Lopf_free_system_read:\n    mov rdi,[r12+OPB_SYSTEM_READ]\n    test rdi,rdi\n    jz .Lopf_free_python_read\n    call runtime_observation_legacy_read_free_native\n    test eax,eax\n    jnz .Lopf_free_child_error\n    mov qword ptr [r12+OPB_SYSTEM_READ],0\n.Lopf_free_python_read:\n    mov rdi,[r12+OPB_PYTHON_READ]\n    test rdi,rdi\n    jz .Lopf_free_finish\n    call runtime_observation_legacy_read_free_native\n    test eax,eax\n    jnz .Lopf_free_child_error\n    mov qword ptr [r12+OPB_PYTHON_READ],0\n.Lopf_free_finish:\n'), ('.equ OPF_CLOSE_ERROR,320\n', '.equ OPF_CLOSE_ERROR,320\n.equ OPF_LEGACY_HELPERS,328\n'), ('.equ OPF_IMAGE_COUNT,64\n.equ OPF_SHUTDOWN_OUTPUT,1024\n.equ OPF_SHUTDOWN_USED,2048\n.equ OPF_STARTUP_TRACE,2080\n', '.equ OPF_LEGACY_HELPER_IMAGES,1024\n.equ OPF_LEGACY_OPERATION_IMAGES,1048\n.equ OPF_LEGACY_STATUS_IMAGES,1112\n.equ OPF_IMAGE_COUNT,82\n.equ OPF_SHUTDOWN_OUTPUT,1280\n.equ OPF_SHUTDOWN_USED,2304\n.equ OPF_STARTUP_TRACE,2336\n'), ('.equ OPB_PYTHON_READ,104\n', '.equ OPB_PYTHON_READ,104\n.equ OPB_SYSTEM_STATUS,112\n.equ OPB_PYTHON_STATUS,120\n'), ('.equ OPB_EXECUTION_BINDING,448\n', '.equ OPB_EXECUTION_BINDING,448\n.equ OPB_SYSTEM_STATUS_OPERATION,512\n.equ OPB_PYTHON_STATUS_OPERATION,520\n'), ('    mov [r12+OPF_STATUS5],rax\n    lea rdi,[r12+OPF_HELPER_IMAGES]\n', '    mov [r12+OPF_STATUS5],rax\n    lea rdi,[r12+OPF_LEGACY_HELPER_IMAGES]\n    mov rsi,rax\n    mov rdx,[r12+OPF_ENV] /* The exact immutable kernel envp admitted above. */\n    lea rcx,[r12+OPF_ANCHOR]\n    call runtime_observation_legacy_helpers_new_native\n    test rax,rax\n    jz .Lopf_bind_unwind_resource\n    mov [r12+OPF_LEGACY_HELPERS],rax\n    lea rdi,[r12+OPF_HELPER_IMAGES]\n'), ('    mov [r12+OPB_PYTHON_READ],rax\n    lea rdi,[r13+OPF_FINISH_IMAGES]\n', '    mov [r12+OPB_PYTHON_READ],rax\n    lea rdi,[r13+OPF_LEGACY_OPERATION_IMAGES]\n    mov rsi,[r13+OPF_READ_HUB]\n    call runtime_observation_legacy_status_operation_new_native\n    test rax,rax\n    jz .Lopf_new_unwind\n    mov [r12+OPB_SYSTEM_STATUS_OPERATION],rax\n    lea rdi,[r13+OPF_LEGACY_STATUS_IMAGES]\n    mov rsi,[r13+OPF_LEGACY_HELPERS]\n    mov rdx,[r13+OPF_HELPERS]\n    mov rcx,rax\n    lea r8,[r13+OPF_INSTALLED]\n    call runtime_observation_legacy_status_owner_new_native\n    test rax,rax\n    jz .Lopf_new_unwind\n    mov [r12+OPB_SYSTEM_STATUS],rax\n    lea rdi,[r13+OPF_LEGACY_OPERATION_IMAGES]\n    mov rsi,[r13+OPF_READ_HUB]\n    call runtime_observation_legacy_status_operation_new_native\n    test rax,rax\n    jz .Lopf_new_unwind\n    mov [r12+OPB_PYTHON_STATUS_OPERATION],rax\n    lea rdi,[r13+OPF_LEGACY_STATUS_IMAGES]\n    mov rsi,[r13+OPF_LEGACY_HELPERS]\n    mov rdx,[r13+OPF_HELPERS]\n    mov rcx,rax\n    lea r8,[r13+OPF_INSTALLED]\n    call runtime_observation_legacy_status_owner_new_native\n    test rax,rax\n    jz .Lopf_new_unwind\n    mov [r12+OPB_PYTHON_STATUS],rax\n    lea rdi,[r13+OPF_FINISH_IMAGES]\n'), ('    /* Pool and compatibility status routes remain absent. The HIA owner\n     * rejects a selected absent route; it never substitutes direct. */\n', '    lea rdi,[r12+OPB_CHILDREN+200] /* Actual system status owner: slot 5. */\n    mov rsi,[r12+OPB_SYSTEM_STATUS]\n    lea rdx,[rip+runtime_observation_legacy_status_owner_start_native]\n    lea rcx,[rip+runtime_observation_legacy_status_owner_poll_native]\n    lea r8,[rip+runtime_observation_legacy_status_owner_drop_native]\n    lea r9,[rip+runtime_observation_legacy_status_owner_reset_native]\n    call .Lopf_binding\n    lea rdi,[r12+OPB_CHILDREN+280] /* Actual python status owner: slot 7. */\n    mov rsi,[r12+OPB_PYTHON_STATUS]\n    lea rdx,[rip+runtime_observation_legacy_status_owner_start_native]\n    lea rcx,[rip+runtime_observation_legacy_status_owner_poll_native]\n    lea r8,[rip+runtime_observation_legacy_status_owner_drop_native]\n    lea r9,[rip+runtime_observation_legacy_status_owner_reset_native]\n    call .Lopf_binding\n    /* Opt-in pool routes remain absent. A selected absent pool route\n     * is refused by HIA; it is never substituted by any direct owner. */\n'), ('.Lopf_close_status5:\n    mov rdi,[r12+OPF_STATUS5]\n', '.Lopf_close_status5:\n    mov rdi,[r12+OPF_LEGACY_HELPERS]\n    test rdi,rdi\n    jz .Lopf_close_installed_status5\n    call runtime_observation_legacy_helpers_free_native\n    test rax,rax /* This capability returns the complete uint64_t status. */\n    jnz .Lopf_close_done\n    mov qword ptr [r12+OPF_LEGACY_HELPERS],0\n.Lopf_close_installed_status5:\n    mov rdi,[r12+OPF_STATUS5]\n'), ('    mov rdi,[r12+OPB_PYTHON_READ]\n    test rdi,rdi\n    jz .Lopf_free_finish\n', '    mov rdi,[r12+OPB_PYTHON_READ]\n    test rdi,rdi\n    jz .Lopf_free_system_status\n'), ('    mov qword ptr [r12+OPB_PYTHON_READ],0\n.Lopf_free_finish:\n', '    mov qword ptr [r12+OPB_PYTHON_READ],0\n.Lopf_free_system_status:\n    mov rdi,[r12+OPB_SYSTEM_STATUS]\n    test rdi,rdi\n    jz .Lopf_free_system_status_operation\n    call runtime_observation_legacy_status_owner_free_native\n    test eax,eax\n    jnz .Lopf_free_child_error\n    mov qword ptr [r12+OPB_SYSTEM_STATUS],0\n.Lopf_free_system_status_operation:\n    mov rdi,[r12+OPB_SYSTEM_STATUS_OPERATION]\n    test rdi,rdi\n    jz .Lopf_free_python_status\n    call runtime_observation_legacy_status_operation_free_native\n    test eax,eax\n    jnz .Lopf_free_child_error\n    mov qword ptr [r12+OPB_SYSTEM_STATUS_OPERATION],0\n.Lopf_free_python_status:\n    mov rdi,[r12+OPB_PYTHON_STATUS]\n    test rdi,rdi\n    jz .Lopf_free_python_status_operation\n    call runtime_observation_legacy_status_owner_free_native\n    test eax,eax\n    jnz .Lopf_free_child_error\n    mov qword ptr [r12+OPB_PYTHON_STATUS],0\n.Lopf_free_python_status_operation:\n    mov rdi,[r12+OPB_PYTHON_STATUS_OPERATION]\n    test rdi,rdi\n    jz .Lopf_free_finish\n    call runtime_observation_legacy_status_operation_free_native\n    test eax,eax\n    jnz .Lopf_free_child_error\n    mov qword ptr [r12+OPB_PYTHON_STATUS_OPERATION],0\n.Lopf_free_finish:\n')]

def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def derive(original):
    if identity(original) != BASE:
        raise ValueError('Complete preceding process source differs')
    result = original.decode()
    for before, after in EDITS:
        if result.count(before) != 1:
            raise ValueError('Process source anchor differs')
        result = result.replace(before, after, 1)
    return result.encode()

def verify(current):
    previous = current.decode()
    for before, after in reversed(EDITS):
        if previous.count(after) != 1:
            raise ValueError('Process source inverse is ambiguous')
        previous = previous.replace(after, before, 1)
    raw = previous.encode()
    if identity(raw) != BASE or derive(raw) != current:
        raise ValueError('Complete preceding process source inverse differs')
    return dict(schema='hepta.runtime.observation-legacy-process-projection.v2',
        baseline=BASE, derived=identity(current), edits=EDITS,
        complete_source_inverse_exact=True, original_shared_hub_borrowed=True,
        distinct_request_owners=True, new_execution_slots=[4, 5, 6, 7],
        image_entries=82, same_initial_environment_and_status5_borrowed=True, original_deadline_and_policy_owners_unchanged=True,
        public_route_qualified=False, whole_runtime_qualified=False)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--original', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    raw = a.original.read_bytes()
    result = derive(raw)
    proof = verify(result)
    if a.original.read_bytes() != raw:
        raise ValueError('Original process source changed')
    a.output.mkdir()
    (a.output / 'observation_process_native_bridge.S').write_bytes(result)
    (a.output / 'PROJECTION.json').write_text(json.dumps(proof, indent=2, sort_keys=True) + '\n')

if __name__ == '__main__':
    main()
