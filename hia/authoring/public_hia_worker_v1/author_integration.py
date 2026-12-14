#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind one owned persistent HIA service into the exact existing public pump.

The original complete mechanical prefix is admitted and can be projected
back byte-for-byte. New semantic modules are separate fixed HIA images.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import types

HERE = Path(__file__).resolve().parent
BASE = (970787, '772bc8d624b6694bba3998281389dc7eaf4fafedc351762de9745fc2a21b8556')


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def derive(root, base):
    if (len(base), hashlib.sha256(base).hexdigest()) != BASE:
        raise ValueError('complete retained public adapter differs')
    text = base.decode()
    edits = []
    def replace(old, new):
        nonlocal text
        if text.count(old) != 1:
            raise ValueError('exact public HIA integration anchor differs: ' + old[:100])
        text = text.replace(old, new, 1)
        edits.append((old, new))
    replace('.equ RG_SLOTS, 98\n', '.equ RG_SLOTS, 101\n')
    replace('.equ RG_WORK_HIGH, 14464\n', '.equ RG_WORK_HIGH, 15872\n')
    replace('.equ RG_OUTPUT_HIGH, 14472\n', '.equ RG_OUTPUT_HIGH, 15880\n')
    replace('    .zero 784 /* 98 fixed slots; read/write, health and profiles. */',
            '    .zero 808 /* 101 fixed slots, including the HIA Worker pair and result. */')
    replace('.equ PM_HEALTH_HUB,1232\n', '.equ PM_HEALTH_HUB,1232\n.equ PM_HIA_HUB,1240\n'
            '.equ PN_HIA_ACTIVE,2608\n.equ PN_HIA_DESCRIPTORS,2640\n.equ PN_HIA_CONTINUATIONS,2768\n'
            '.equ PN_HIA_CONTEXT,2896\n.equ PN_HIA_WORKMAP,2904\n.equ PN_HIA_OUTMAP,2912\n')
    replace('    mov [r15 + 496], rdi\n', '    mov [r15 + 496], rdi\n'
            '    lea rdi, [r12 + PM_HIA_HUB]\n    mov [r15 + 504], rdi\n')
    replace('    or rax, [r15 + 496] /* The process health cell must be detached. */\n',
            '    or rax, [r15 + 496] /* The process health cell must be detached. */\n'
            '    or rax, [r15 + 504] /* The process HIA service cell must be detached. */\n')
    replace('    call runtime_health_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n',
            '    call runtime_health_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n'
            '    call runtime_hia_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n')
    replace('    cmp ebp, 84\n    je runtime_grow_health_body_dispatch\n',
            '    cmp ebp, 99\n    je runtime_grow_hia_body_dispatch\n'
            '    cmp ebp, 84\n    je runtime_grow_health_body_dispatch\n')
    replace('    cmp ebp, 84\n    je runtime_grow_resume_health_body\n',
            '    cmp ebp, 99\n    je runtime_grow_resume_hia_body\n'
            '    cmp ebp, 84\n    je runtime_grow_resume_health_body\n')
    replace('runtime_grow_resume_health_body:\n',
            'runtime_grow_resume_hia_body:\n    cmp qword ptr [r12 + 8], 0\n'
            '    jne runtime_grow_bad_early\n    mov rdx, [rsp + 80]\n'
            '    call runtime_hia_public_resume\n    jmp runtime_grow_done\n\n'
            'runtime_grow_resume_health_body:\n')
    replace('runtime_grow_health_body_dispatch:\n',
            'runtime_grow_hia_body_dispatch:\n    call runtime_hia_public_owned\n'
            '    jmp runtime_grow_done\n\n' + 'runtime_grow_health_body_dispatch:\n')
    replace('    cmp esi, 83\n    je runtime_grow_extract_chain_ok\n',
            '    cmp esi, 83\n    je runtime_grow_extract_chain_ok\n'
            '    cmp esi, 98\n    je runtime_grow_extract_chain_ok\n')
    replace('runtime_grow_health_chain_83:\n    cmp edi, 83\n    jne runtime_grow_extract_chain_bad\n',
            'runtime_grow_hia_chain_98:\n    cmp edi, 98\n    jne runtime_grow_health_chain_original_83\n'
            '    cmp esi, 99\n    jne runtime_grow_extract_chain_bad\n'
            '    jmp runtime_grow_extract_chain_ok\n'
            'runtime_grow_health_chain_83:\n    jmp runtime_grow_hia_chain_98\n'
            'runtime_grow_health_chain_original_83:\n    cmp edi, 83\n    jne runtime_grow_extract_chain_bad\n')
    replace('    mov r13, [rbx + 32]\n    cmp ebp, 0\n',
            '    mov r13, [rbx + 32]\n    cmp ebp, 98\n    je runtime_grow_catalog_result\n'
            '    cmp ebp, 100\n    je runtime_grow_hia_result\n    cmp ebp, 0\n')
    replace('runtime_grow_catalog_result:\n',
            'runtime_grow_hia_result:\n    cmp eax, 32\n    jne runtime_grow_bad\n'
            '    mov rdx, 0x3130305252494848 /* HHIRR001 */\n'
            '    cmp [r13], rdx\n    jne runtime_grow_bad\n'
            '    cmp qword ptr [r13 + 8], 1\n    jb runtime_grow_bad\n'
            '    cmp qword ptr [r13 + 8], 2\n    ja runtime_grow_bad\n'
            '    cmp qword ptr [r13 + 24], 1\n    ja runtime_grow_bad\n'
            '    mov rax, [r13 + 16]\n    add rax, 32\n    jc runtime_grow_bad\n'
            '    jmp runtime_grow_extent_ready\n\nruntime_grow_catalog_result:\n')
    replace('runtime_grow_target:\nruntime_grow_target_flat:\n',
            'runtime_grow_target:\nruntime_grow_target_flat:\n'
            '    cmp edi, 98\n    je runtime_grow_target_hia_gateway\n')
    replace('runtime_grow_target_health_gateway:\n',
            'runtime_grow_target_hia_gateway:\n    cmp rsi, 1\n    ja runtime_grow_target_invalid\n'
            '    lea rdx, [rip + runtime_grow_hia_gateway_targets]\n    jmp runtime_grow_target_byte\n'
            'runtime_grow_target_health_gateway:\n')
    replace('runtime_grow_target_frontend:\n    cmp rsi, 22\n',
            'runtime_grow_target_frontend:\n    cmp rsi, 33\n')
    replace('    .quad 0, 0, 0 /* 95 typed inode, 96 selected gateway, 97 pure selector. */\n',
            '    .quad 0, 0, 0 /* 95 typed inode, 96 selected gateway, 97 pure selector. */\n'
            '    .ascii "HHIWA001" /* 98 HIA Worker gateway */\n'
            '    .quad 0, 0 /* 99 owned service transport, 100 pure response admission */\n'
            'runtime_grow_hia_gateway_targets:\n    .byte 99, 100\n')
    replace('    .byte 19, 1, 0, 10, 2, 13, 11, 20, 21, 37, 46, 54, 56, 47, 57, 59, 64, 73, 83, 89, 92, 73, 73\n',
            '    .byte 19, 1, 0, 10, 2, 13, 11, 20, 21, 37, 46, 54, 56, 47, 57, 59, 64, 73, 83, 89, 92, 73, 73\n'
            '    .byte 98, 98, 98, 98, 98, 98, 98, 98, 98, 98, 98\n')
    replace('    add rcx,r8\n    add rcx,rdx\n',
            '    add rcx,r8\n    mov r8,[rbp+PN_HIA_ACTIVE]\n'
            '    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n'
            '    mov r8,[rbp+PN_H_ACTIVE]\n    add rcx,rdx\n')
    replace('    lea rax,[r8*4]\npp_kind_done:\n',
            '    lea rax,[r8*4]\n    test rax,rax\n    jnz pp_kind_done\n'
            '    mov rcx,[rbp+PN_HIA_ACTIVE]\n    lea rax,[rcx+rcx*4]\npp_kind_done:\n')
    # A queued service request owns its process/capture continuation; it never
    # acquires the local workspace Scope or write fence of extract/publisher.
    # Admit this exact additional wait kind at both detach and restore edges.
    for label in ('ps_detach_done', 'ps_restore_done', 'pf_detach_done', 'pf_restore_done'):
        anchor = ('    cmp eax,4\n    je ' + label
                  + ' /* Fixed health owns no local Scope or write fence. */\n')
        replace(anchor, anchor + '    cmp eax,5\n    je ' + label
                + ' /* HIA service owns no local Scope or write fence. */\n')
    replace('    cmp rax,83\n    je pump_accept_health_wait\n',
            '    cmp rax,98\n    je pump_accept_hia_wait\n'
            '    cmp rax,83\n    je pump_accept_health_wait\n')
    replace('pump_accept_health_wait:\n',
            'pump_accept_hia_wait:\n    mov qword ptr [rbp+PN_HIA_ACTIVE],1\n'
            '    jmp pump_accept_frontend_returned\npump_accept_health_wait:\n')
    replace('    cmp eax,4\n    je pump_handle_health_wait\n',
            '    cmp eax,5\n    je pump_handle_hia_wait\n'
            '    cmp eax,4\n    je pump_handle_health_wait\n')
    replace('pump_handle_health_wait:\n',
            'pump_handle_hia_wait:\n    mov rdi,rbp\n    call pump_hia_pending\n'
            '    jmp pump_frontend_done\npump_handle_health_wait:\n')
    replace('    cmp eax,4\n    je pump_resume_health_prepare\n',
            '    cmp eax,5\n    je pump_resume_hia_prepare\n'
            '    cmp eax,4\n    je pump_resume_health_prepare\n')
    replace('pump_resume_health_prepare:\n',
            'pump_resume_hia_prepare:\n    mov rdi,rbp\n    mov rsi,r13\n'
            '    call pump_resume_hia\n    PM_RETURN\npump_resume_health_prepare:\n')
    for event in ('detach', 'restore', 'retire'):
        replace(f'    call pump_health_{event}\n',
                f'    call pump_health_{event}\n    mov rdi,rbp\n    call pump_hia_{event}\n')
    replace('    call pump_service_health\n', '    call pump_service_health\n    call pump_service_hia\n')
    replace('    call pump_health_clear_idle\n    mov qword ptr [r15+496],0\n',
            '    call pump_health_clear_idle\n    call pump_hia_clear_idle\n'
            '    mov qword ptr [r15+504],0\n    mov qword ptr [r15+496],0\n')
    replace('    call pump_close_health\n', '    call pump_close_health\n    call pump_close_hia\n')
    # Admin argv and one exact original filesystem snapshot; no later reload.
    replace('    call grow_config_auxv\n    cmp qword ptr [rbx], 1\n',
            '    call grow_config_auxv\n    call hia_startup_options\n    cmp qword ptr [rbx], 1\n')
    replace('    cmp qword ptr [rbx], 3\n    jne argv_fatal\n',
            '    cmp qword ptr [rbx], 7\n    je hia_startup_config_argv\n'
            '    cmp qword ptr [rbx], 3\n    jne argv_fatal\nhia_startup_config_argv:\n')
    replace('    lea rax, [rbx + 40]\n    mov [r15 + 648], rax\n',
            '    mov rax,[rbx]\n    lea rax,[rbx+rax*8+16]\n    mov [r15 + 648], rax\n')
    replace('start_fs:\n    jmp native_resume\n',
            'start_fs:\n    call hia_snapshot_fs_start\n    jmp native_resume\n')
    replace('child_result_ok:\n    mov [r15 + CG_EXTENT], rcx\n',
            'child_result_ok:\n    call hia_snapshot_fs_complete\n    mov [r15 + CG_EXTENT], rcx\n')
    replace('    mov esi, 6 /* LOCK_EX|LOCK_NB */\n    mov eax, 73\n    syscall\n    jmp acknowledge\n',
            '    mov esi, 6 /* LOCK_EX|LOCK_NB */\n    mov eax, 73\n    syscall\n'
            '    call hia_snapshot_lock_acquired\n    jmp acknowledge\n')
    replace('startup_completed:\n    test eax, eax\n    jz public_span_start\n',
            'startup_completed:\n    test eax, eax\n    jnz hia_startup_error\n'
            '    call hia_snapshot_startup_complete\n    jmp public_span_start\nhia_startup_error:\n')
    replace('cleanup_all:\n', 'cleanup_all:\n    call hia_snapshot_release\n')
    inverse = text
    for old, new in reversed(edits):
        if inverse.count(new) != 1:
            raise ValueError('public integration inverse anchor differs')
        inverse = inverse.replace(new, old, 1)
    if inverse.encode() != base:
        raise ValueError('complete original public prefix inverse differs')
    author = HERE / 'author_async.py'
    module = types.ModuleType('public_hia_async_author')
    module.__file__ = str(author)
    exec(compile(author.read_bytes(), str(author), 'exec', dont_inherit=True), module.__dict__)
    parts = module.derive(root)
    additions = [parts['runtime_mcp_task_hia_v1.S'], parts['runtime_mcp_hia_bridge_v1.S'],
                 (HERE / 'native_service_process.S').read_bytes(), (HERE / 'startup_snapshot.S').read_bytes()]
    before_aliases = text + '\n' + b'\n'.join(additions).decode()
    text = before_aliases
    for name in re.findall(r'^\.global ([A-Za-z_][A-Za-z_0-9]*)$', text, re.M):
        if name == '_start':
            continue
        alias = name + '_flat'
        if '\n' + alias + ':' not in text:
            text = text.replace('\n' + name + ':', '\n' + name + ':\n' + alias + ':')
        text = re.sub(r'\b(call|jmp) ' + re.escape(name) + r'\b', lambda m: m[1] + ' ' + alias, text)
        text = text.replace('[rip + ' + name + ']', '[rip + ' + alias + ']')
    proof = {'schema': 'hepta.runtime.public-hia-worker.persistent-service-integration.v1',
             'baseline': identity(base), 'assembled_source': identity(text.encode()),
             'transforms': edits, 'whole_original_prefix_inverse_exact': True,
             'additions': [identity(raw) for raw in additions],
             'shared_installed_config': True, 'original_config_read_bytes_sealed_once': True,
             'same_service_and_audit_owner_for_public_session': True,
             'queued_hia_pair': [98,99], 'pure_result': 100, 'public_selectors': list(range(23,34)),
             'worker_executed': False, 'public_route_qualified': False,
             'full_runtime_request_audit_qualified': False, 'old_stack_removed': False}
    return text.encode(), proof


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--runtime', type=Path, required=True)
    p.add_argument('--base', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    raw, proof = derive(a.runtime.resolve(strict=True), a.base.read_bytes())
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output / 'combined.S').write_bytes(raw)
    (a.output / 'integration.json').write_text(json.dumps(proof, indent=2, sort_keys=True) + '\n')
    print(json.dumps(proof['assembled_source'], sort_keys=True))
