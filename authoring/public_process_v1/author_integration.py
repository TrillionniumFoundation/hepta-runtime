#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Register process_list on the complete public prefix, with an exact inverse.

The appended carrier owns native HIA registry state for one request.  No
catalog, JSON, record, ordering, filter or path policy is implemented here.
"""
from pathlib import Path
import argparse
import hashlib
import json
import re

BASE = {"bytes": 1059591, "sha256":
        "2ba35a2292f92a1dd095c6342861e246300633a7dcd1322ff544a00f70efb990"}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def task_source(root):
    """Retain the complete owned-request pair protocol, with fixed new rows."""
    source = (root / "scripts/runtime_mcp_task_health.S").read_text()
    current = source
    changes = []

    def replace(old, new, count=None):
        nonlocal current
        actual = current.count(old)
        assert actual and (count is None or actual == count), (old, actual)
        current = current.replace(old, new)
        changes.append((old, new, actual))

    replace("health", "process_list")
    replace("PH_MASK", "PJL_MASK")
    replace("PH_OUTPUT", "PJL_OUTPUT")
    replace("ph_", "pjl_task_")
    replace("PN_H_", "PN_LIST_")
    replace(".equ PJL_MASK,1572864", ".equ PJL_MASK,3", 1)
    replace(".equ PJL_OUTPUT,524288", ".equ PJL_OUTPUT,1", 1)
    replace("[r15+RG_WORK_HIGH]", "[r15+RG_WORK_HIGH+8]")
    replace("[r15+RG_OUTPUT_HIGH]", "[r15+RG_OUTPUT_HIGH+8]")
    replace("83*64", "128*64")
    replace("+24],84", "+24],129", 1)
    replace("+24],83", "+24],128", 1)
    replace("],-1572865", "],-4", 2)
    for bitmap in ('RG_WORK_HIGH', 'RG_OUTPUT_HIGH'):
        replace(f'bt qword ptr [r15+{bitmap}+8],20\n',
                f'bt qword ptr [r15+{bitmap}+8],1\n', 1)
        for instruction in ('bt', 'btr'):
            replace(f'{instruction} qword ptr [r15+{bitmap}+8],19\n',
                    f'{instruction} qword ptr [r15+{bitmap}+8],0\n', 1)
    start = current.index("pump_close_process_list:\n")
    old = current[start:]
    replace(old, "pump_close_process_list:\n    xor eax,eax\n    ret\n", 1)
    inverse = current
    for old, new, count in reversed(changes):
        assert inverse.count(new) == count, (new, inverse.count(new), count)
        inverse = inverse.replace(new, old)
    assert inverse == source
    return current.encode(), {"source": identity(source.encode()),
                              "transforms": changes,
                              "whole_original_request_pair_inverse_exact": True}


TYPED = """runtime_grow_process_list_params_result:
    cmp eax,256
    jne runtime_grow_bad
    cmp qword ptr [rbx+40],256
    jb runtime_grow_bad
    mov rdx,0x3130305252504a50 /* PJPRR001 */
    cmp [r13],rdx
    jne runtime_grow_bad
    cmp qword ptr [r13+16],3
    jne runtime_grow_bad
    mov ecx,88
runtime_grow_process_list_params_reserved:
    cmp qword ptr [r13+rcx],0
    jne runtime_grow_bad
    add ecx,8
    cmp ecx,256
    jb runtime_grow_process_list_params_reserved
    mov rdx,[r13+8]
    test rdx,rdx
    jz runtime_grow_process_list_params_success
    cmp rdx,1
    je runtime_grow_process_list_params_error
    cmp rdx,4
    ja runtime_grow_bad
    mov ecx,24
runtime_grow_process_list_params_growth_fields:
    cmp qword ptr [r13+rcx],0
    jne runtime_grow_bad
    add ecx,8
    cmp ecx,80
    jb runtime_grow_process_list_params_growth_fields
    cmp rdx,4
    je runtime_grow_resource
    mov esi,1
    cmp rdx,2
    je runtime_grow_process_list_params_resize
    mov esi,2
runtime_grow_process_list_params_resize:
    mov rdx,[r13+80]
    jmp runtime_grow_resize_requested
runtime_grow_process_list_params_error:
    mov ecx,24
runtime_grow_process_list_params_error_fields:
    cmp qword ptr [r13+rcx],0
    jne runtime_grow_bad
    add ecx,8
    cmp ecx,72
    jb runtime_grow_process_list_params_error_fields
    cmp qword ptr [r13+80],0
    jne runtime_grow_bad
    mov rax,[r13+72]
    jmp runtime_grow_process_list_params_extent
runtime_grow_process_list_params_success:
    cmp qword ptr [r13+24],1
    ja runtime_grow_bad
    mov rdx,[r13+32]
    or rdx,[r13+40]
    or rdx,[r13+64]
    or rdx,[r13+72]
    or rdx,[r13+80]
    jnz runtime_grow_bad
    cmp qword ptr [r13+48],16384
    jne runtime_grow_bad
    mov rax,[r13+56]
    cmp qword ptr [r13+24],0
    jne runtime_grow_process_list_params_extent
    test rax,rax
    jnz runtime_grow_bad
runtime_grow_process_list_params_extent:
    add rax,256
    jc runtime_grow_bad
    jmp runtime_grow_extent_ready

"""


def derive(root, base):
    root = Path(root).resolve(strict=True)
    assert identity(base) == BASE, "complete retained production prefix differs"
    original = base.decode()
    current = original
    edits = []

    def replace(old, new):
        nonlocal current
        assert current.count(old) == 1, (old, current.count(old))
        current = current.replace(old, new, 1)
        edits.append((old, new))

    replace('.equ RG_SLOTS, 128\n', '.equ RG_SLOTS, 135\n')
    replace('.equ RG_WORK_HIGH, 24576\n', '.equ RG_WORK_HIGH, 28672\n')
    replace('.equ RG_OUTPUT_HIGH, 24584\n', '.equ RG_OUTPUT_HIGH, 28688\n')
    replace('.equ RG_SERVICE_CELL,24592\n', '.equ RG_SERVICE_CELL,28704\n')
    replace('.equ RG_HIGH_BYTES, 8\n', '.equ RG_HIGH_BYTES, 16\n')
    replace('    .zero 1024 /* 128 fixed slots, with separately owned service queries. */',
            '    .zero 1080 /* 135 fixed slots, with request-owned native process inventory. */')
    replace('.equ PN_SVC_OUTMAP,3248\n', '.equ PN_SVC_OUTMAP,3248\n'
            '.equ PN_LIST_ACTIVE,3280\n.equ PN_LIST_DESCRIPTORS,3296\n'
            '.equ PN_LIST_CONTINUATIONS,3424\n.equ PN_LIST_CONTEXT,3552\n'
            '.equ PN_LIST_WORKMAP,3560\n.equ PN_LIST_OUTMAP,3568\n')
    anchor = '    call runtime_service_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n'
    replace(anchor, anchor + '    call runtime_process_list_public_destroy\n'
            '    test rax, rax\n    jnz runtime_grow_destroy_done\n')
    replace('    cmp ebp, 121\n    je runtime_grow_service_body_dispatch\n',
            '    cmp ebp, 129\n    je runtime_grow_process_list_body_dispatch\n'
            '    cmp ebp, 121\n    je runtime_grow_service_body_dispatch\n')
    replace('    cmp ebp, 121\n    je runtime_grow_resume_service_body\n',
            '    cmp ebp, 129\n    je runtime_grow_resume_process_list_body\n'
            '    cmp ebp, 121\n    je runtime_grow_resume_service_body\n')
    replace('runtime_grow_resume_service_body:\n',
            'runtime_grow_resume_process_list_body:\n    cmp qword ptr [r12 + 8], 0\n'
            '    jne runtime_grow_bad_early\n    mov rdx, [rsp + 80]\n'
            '    call runtime_process_list_public_resume\n    jmp runtime_grow_done\n\n'
            'runtime_grow_resume_service_body:\n')
    replace('runtime_grow_service_body_dispatch:\n',
            'runtime_grow_process_list_body_dispatch:\n    call runtime_process_list_public_owned\n'
            '    jmp runtime_grow_done\n\nruntime_grow_service_body_dispatch:\n')
    replace('    cmp esi, 120\n    je runtime_grow_extract_chain_ok\n',
            '    cmp esi, 120\n    je runtime_grow_extract_chain_ok\n'
            '    cmp esi, 128\n    je runtime_grow_extract_chain_ok\n')
    replace('runtime_grow_service_chain_120:\n    cmp edi, 120\n',
            'runtime_grow_service_chain_120:\n    cmp edi, 128\n'
            '    jne runtime_grow_retained_service_chain_120\n'
            '    cmp esi, 129\n    jne runtime_grow_extract_chain_bad\n'
            '    jmp runtime_grow_extract_chain_ok\n'
            'runtime_grow_retained_service_chain_120:\n    cmp edi, 120\n')
    replace('runtime_grow_classify_result:\n', 'runtime_grow_classify_result:\n'
            '    cmp ebp, 128\n    je runtime_grow_text_gateway_result\n')
    replace('    mov r13, [rbx + 32]\n    cmp ebp, 120\n',
            '    mov r13, [rbx + 32]\n    cmp ebp, 130\n'
            '    je runtime_grow_process_list_params_result\n    cmp ebp, 120\n')
    replace('runtime_grow_service_params_result:\n', TYPED + 'runtime_grow_service_params_result:\n')
    # Admit only the immutable exact-name lookup; operation 5 stays excluded.
    replace('    cmp rax, 3\n    je runtime_grow_config_query_admitted\n',
            '    cmp rax, 3\n    je runtime_grow_config_query_admitted\n'
            '    cmp rax, 4\n    je runtime_grow_config_query_admitted\n')
    # Config op4 is an immutable exact-name lookup. Like the other installed
    # reads, its original error bytes may exceed the initial output mapping.
    replace('    cmp qword ptr [rdx + 8], 6\n    je runtime_grow_config_empty_query\n',
            '    cmp qword ptr [rdx + 8], 4\n    je runtime_grow_config_output\n'
            '    cmp qword ptr [rdx + 8], 6\n    je runtime_grow_config_empty_query\n')
    replace('runtime_grow_target:\nruntime_grow_target_flat:\n',
            'runtime_grow_target:\nruntime_grow_target_flat:\n'
            '    cmp edi, 128\n    je runtime_grow_target_process_list_gateway\n')
    replace('runtime_grow_target_service_gateway:\n',
            'runtime_grow_target_process_list_gateway:\n    cmp rsi, 2\n'
            '    ja runtime_grow_target_invalid\n'
            '    lea rdx, [rip + runtime_grow_process_list_gateway_targets]\n'
            '    jmp runtime_grow_target_byte\nruntime_grow_target_service_gateway:\n')
    replace('runtime_grow_target_frontend:\n    cmp rsi, 40\n',
            'runtime_grow_target_frontend:\n    cmp rsi, 41\n')
    anchor = '    .zero 56 /* 121 owned SSH; 122..125 pure/fixed service inputs; 126..127 reserved. */\n'
    replace(anchor, anchor + '    .ascii "PJLWGA01" /* 128 process_list gateway */\n'
            '    .zero 48 /* 129 owned registry; 130..134 fixed native HIA leaves. */\n'
            'runtime_grow_process_list_gateway_targets:\n    .byte 130, 11, 129\n')
    anchor = '    .byte 0, 0, 0, 0, 0, 0, 120 /* selectors34..39 reserved; service40 */\n'
    replace(anchor, anchor + '    .byte 128 /* selector41: process_list */\n')
    anchor = '    mov r8,[rbp+PN_SVC_ACTIVE]\n    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n'
    replace(anchor, anchor + '    mov r8,[rbp+PN_LIST_ACTIVE]\n'
            '    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n')
    replace('    imul rax,rcx,6\npp_kind_done:\n',
            '    imul rax,rcx,6\n    test rax,rax\n    jnz pp_kind_done\n'
            '    mov rcx,[rbp+PN_LIST_ACTIVE]\n    imul rax,rcx,7\npp_kind_done:\n')
    for label in ('ps_detach_done', 'ps_restore_done', 'pf_detach_done', 'pf_restore_done'):
        anchor = '    cmp eax,6\n    je ' + label + ' /* Service query owns no local Scope or write fence. */\n'
        replace(anchor, anchor + '    cmp eax,7\n    je ' + label +
                ' /* Process inventory owns only its private native registry. */\n')
    replace('    cmp rax,120\n    je pump_accept_service_wait\n',
            '    cmp rax,128\n    je pump_accept_process_list_wait\n'
            '    cmp rax,120\n    je pump_accept_service_wait\n')
    replace('pump_accept_service_wait:\n',
            'pump_accept_process_list_wait:\n    mov qword ptr [rbp+PN_LIST_ACTIVE],1\n'
            '    jmp pump_accept_frontend_returned\npump_accept_service_wait:\n')
    replace('    cmp eax,6\n    je pump_handle_service_wait\n',
            '    cmp eax,7\n    je pump_handle_process_list_wait\n'
            '    cmp eax,6\n    je pump_handle_service_wait\n')
    replace('pump_handle_service_wait:\n',
            'pump_handle_process_list_wait:\n    mov rdi,rbp\n    call pump_process_list_pending\n'
            '    jmp pump_frontend_done\npump_handle_service_wait:\n')
    replace('    cmp eax,6\n    je pump_resume_service_prepare\n',
            '    cmp eax,7\n    je pump_resume_process_list_prepare\n'
            '    cmp eax,6\n    je pump_resume_service_prepare\n')
    replace('pump_resume_service_prepare:\n',
            'pump_resume_process_list_prepare:\n    mov rdi,rbp\n    mov rsi,r13\n'
            '    call pump_resume_process_list\n    PM_RETURN\npump_resume_service_prepare:\n')
    for event in ('detach', 'restore', 'retire'):
        anchor = '    call pump_service_status_' + event + '\n'
        replace(anchor, anchor + '    mov rdi,rbp\n    call pump_process_list_' + event + '\n')
    replace('    call pump_service_status_poll\n',
            '    call pump_service_status_poll\n    call pump_service_process_list\n')
    replace('    call pump_service_status_clear_idle\n    mov qword ptr [r15+RG_SERVICE_CELL],0\n',
            '    call pump_service_status_clear_idle\n    call pump_process_list_clear_idle\n'
            '    mov qword ptr [r15+RG_SERVICE_CELL],0\n')
    replace('    call pump_close_service_status\n',
            '    call pump_close_service_status\n    call pump_close_process_list\n')
    # Verify every third-word owner is released before the engine mapping is
    # unmapped. Existing descriptor loops already cover all RG_SLOTS entries.
    replace('runtime_grow_destroy_engine:\n    mov rdi, r15\n',
            'runtime_grow_destroy_engine:\n'
            '    mov rax, [r15 + 64]\n    or rax, [r15 + 72]\n'
            '    or rax, [r15 + RG_WORK_HIGH]\n    or rax, [r15 + RG_WORK_HIGH + 8]\n'
            '    or rax, [r15 + RG_OUTPUT_HIGH]\n    or rax, [r15 + RG_OUTPUT_HIGH + 8]\n'
            '    jnz runtime_grow_destroy_invalid\n    mov rdi, r15\n')
    inverse = current
    for old, new in reversed(edits):
        assert inverse.count(new) == 1
        inverse = inverse.replace(new, old, 1)
    assert inverse.encode() == base
    assert 512 + 135 * 64 <= 16384 and 16384 + 135 * 64 <= 28672
    assert 28672 + 16 <= 28688 and 28688 + 16 <= 28704 and 28704 + 8 <= 32768
    spans = [(2608, 2920), (2944, 3256), (3280, 3288), (3296, 3424),
             (3424, 3552), (3552, 3576), (3584, 3888)]
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    task, task_proof = task_source(root)
    parts = {"runtime_mcp_task_process_list_v1.S": task}
    for name in ('record_io_bridge.S', 'list_registry_bridge.S', 'public_registry_carrier.S'):
        parts[name] = (root / 'authoring/public_process_v1' / name).read_bytes()
    additions = '\n.section .text\n' + '\n.section .text\n'.join(
        raw.decode() for raw in parts.values()) + '\n.section .text\n'
    before_aliases = current + additions
    text = before_aliases
    aliases = []

    def splice(start, end, new):
        nonlocal text
        old = text[start:end]
        text = text[:start] + new + text[end:]
        aliases.append((start, old, new))

    for name in re.findall(r'^\.global ([A-Za-z_][A-Za-z_0-9]*)$', text, re.M):
        if name == '_start':
            continue
        alias = name + '_flat'
        if '\n' + alias + ':' not in text:
            old = '\n' + name + ':'
            assert text.count(old) == 1
            at = text.index(old)
            splice(at, at + len(old), old + '\n' + alias + ':')
        pattern = r'\b(call|jmp) ' + re.escape(name) + r'\b'
        for match in reversed(list(re.finditer(pattern, text))):
            splice(match.start(), match.end(), match[1] + ' ' + alias)
        old = '[rip + ' + name + ']'
        for match in reversed(list(re.finditer(re.escape(old), text))):
            splice(match.start(), match.end(), '[rip + ' + alias + ']')
    check = text
    for at, old, new in reversed(aliases):
        assert check[at:at + len(new)] == new
        check = check[:at] + old + check[at + len(new):]
    assert check == before_aliases and check.endswith(additions)
    check = check[:-len(additions)]
    for old, new in reversed(edits):
        check = check.replace(new, old, 1)
    assert check.encode() == base
    proof = {"schema": "hepta.runtime.public-process.list-integration.v1",
             "baseline": identity(base), "assembled_source": identity(text.encode()),
             "transforms": edits, "alias_splices": aliases,
             "additions": {name: identity(raw) for name, raw in parts.items()},
             "task_composition": task_proof,
             "author": identity(Path(__file__).read_bytes()),
             "whole_previous_public_prefix_inverse_exact": True,
             "retained_global_slots": list(range(128)),
             "global_slots": list(range(128, 135)), "selector": 41,
             "gateway_children": [130, 11, 129], "pending_edges": [[18, 128], [128, 129]],
             "layout": {"slots": 135, "table": 16384, "engine": 32768,
                        "work_high": 28672, "output_high": 28688,
                        "high_bitmap_bytes": 16, "service_cell": 28704,
                        "node_spans": spans},
             "normal_cancellation_notification_destroys_future": False,
             "public_route_qualified": False, "whole_cold_qualified": False}
    return text.encode(), proof


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'base', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    args = p.parse_args()
    raw, proof = derive(args.runtime, args.base.read_bytes())
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'combined.S').write_bytes(raw)
    (args.output / 'integration.json').write_text(json.dumps(proof, sort_keys=True, indent=2) + '\n')
    print(json.dumps({"source": identity(raw), "whole_previous_public_prefix_inverse_exact": True}))
