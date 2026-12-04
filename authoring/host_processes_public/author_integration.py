#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose the exact current325 public graph and qualified process owners.

The complete predecessor is recovered by reversing byte splices. Only the
fixed new selector and private child tables select the appended image rows.
The output is source evidence; native qualification is a separate gate.
"""
from pathlib import Path
import argparse
import base64
import difflib
import gzip
import hashlib
import json
import re
import types


BASE_SHA = '2ba35a2292f92a1dd095c6342861e246300633a7dcd1322ff544a00f70efb990'
LAYOUT_SHA = '56b485fd70e98dffb2f8a9b8a5eb474939384d307db8f91dbad5b1cb8bc4ea86'
PARAMS_SHA = 'e91862cd6a7faea9dd7df14d0b53f70b00c7ee15f9dfe0f25d57feee01ba8bd9'
AUDIT_SOURCE_SHA = 'e610c42e5b164673ad2cbcd883f69fc0fda729f68237089a0e9af8ded12d2650'
NODE_GUARD_SHA = '8084b0b43c9c3ce4eaeff20e6fd34de9cd362b4331f2e7f10874abe704323f02'
AUDIT_FIELDS = {'PN_A_CONTEXT': 3888, 'PN_A_TOKEN': 3896,
                'PN_A_RETRY': 3904, 'PN_A_CLOSED_DROP': 3912}
FULL_MESSAGE = '''/* Full HRCFGM01 return, unlike the retained 32-byte gateway ABI.
 * The pretty child at133 returns raw JSON and deliberately bypasses this. */
runtime_grow_process_full_message:
    cmp rax,32
    jb runtime_grow_bad
    cmp rax,[rbx+40]
    ja runtime_grow_bad
    mov rdx,0x31304d4746435248
    cmp [r13],rdx
    jne runtime_grow_bad
    cmp qword ptr [r13+8],1
    ja runtime_grow_bad
    cmp qword ptr [r13+16],0
    jne runtime_grow_bad
    mov rdx,[r13+24]
    add rdx,32
    jc runtime_grow_bad
    cmp rax,rdx
    jne runtime_grow_bad
    jmp runtime_grow_extent_ready
'''


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def checked(path, expected=None):
    raw = path.read_bytes()
    if expected is not None:
        assert identity(raw) == expected, (str(path), identity(raw), expected)
    return raw


def project_audit(current, archive_raw, audit_root, captured_read, replace):
    """Project every original audit delta through the existing flat aliases.

    Each changed normalized module must be reproduced in full. Context may
    extend only inside the original unchanged matching blocks; a candidate
    must be unique in both complete modules and the complete public source.
    """
    archive = json.loads(gzip.decompress(archive_raw))
    assert archive['original_mechanical_pins_equal_current325']
    proof_raw = captured_read(audit_root / 'REPRODUCTION.json')
    proof = json.loads(proof_raw)
    assert proof['status'] == 'PASS' and proof['original_source_inverse']
    assert proof['owned_intent_guard']['full_inverse_equal']
    source = captured_read(audit_root / 'native/jobs_audit_inode_append.hepta',
                           proof['installed_candidate'])
    assert hashlib.sha256(source).hexdigest() == AUDIT_SOURCE_SHA
    pairs = {}
    names = set(re.findall(r'^\.global ([A-Za-z_][A-Za-z_0-9]*)$', current, re.M))
    for path, pins in proof['projected_mechanical_sources'].items():
        before = base64.b64decode(archive['files'][path]['base64'], validate=True)
        assert identity(before) == pins['before']
        after = captured_read(audit_root / path, pins['after'])
        pairs[path] = before.decode(), after.decode()
        names.update(re.findall(r'^\.global ([A-Za-z_][A-Za-z_0-9]*)$', after.decode(), re.M))

    def normalized(text):
        for name in sorted(names):
            if name == '_start':
                continue
            alias = name + '_flat'
            label = '\n' + name + ':'
            if label in text and '\n' + alias + ':' not in text:
                assert text.count(label) == 1, name
                text = text.replace(label, label + '\n' + alias + ':')
            text = re.sub(r'\b(call|jmp) ' + re.escape(name) + r'\b',
                          lambda match: match[1] + ' ' + alias, text)
            text = text.replace('[rip + ' + name + ']', '[rip + ' + alias + ']')
        return text

    modules = {}
    total = 0
    for path, (raw_before, raw_after) in pairs.items():
        before, after = normalized(raw_before), normalized(raw_after)
        original = before
        old_lines, new_lines = before.splitlines(True), after.splitlines(True)
        matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
        matches = matcher.get_matching_blocks()
        splices = []
        for group in matcher.get_grouped_opcodes(3):
            i1, i2, j1, j2 = group[0][1], group[-1][2], group[0][3], group[-1][4]
            left = max([i1 - block.a for block in matches
                        if block.a <= i1 < block.a + block.size] or [0])
            right = max([block.a + block.size - i2 for block in matches
                         if block.a <= i2 <= block.a + block.size] or [0])
            prefix = group[0][2] - group[0][1] if group[0][0] == 'equal' else 0
            suffix = group[-1][2] - group[-1][1] if group[-1][0] == 'equal' else 0
            trials = sorted(((l, z) for l in range(-min(left, 64), prefix + 1)
                             for z in range(-min(right, 64), suffix + 1)),
                            key=lambda pair: abs(pair[0]) + abs(pair[1]))
            for left_delta, right_delta in trials:
                old = ''.join(old_lines[i1 + left_delta:i2 - right_delta])
                new = ''.join(new_lines[j1 + left_delta:j2 - right_delta])
                if old and new and current.count(old) == before.count(old) == after.count(new) == 1:
                    break
            else:
                raise ValueError(('audit-delta-not-unique', path, i1, i2))
            at = before.index(old)
            before = before[:at] + new + before[at + len(old):]
            current = current.replace(old, new, 1)
            replace(old, new)
            splices.append((at, old, new))
        assert before == after, ('audit-whole-forward', path)
        inverse = after
        for at, old, new in reversed(splices):
            assert inverse[at:at + len(new)] == new
            inverse = inverse[:at] + old + inverse[at + len(new):]
        assert inverse == original, ('audit-whole-inverse', path)
        modules[path] = {'normalized_before': identity(original.encode()),
                         'normalized_after': identity(after.encode()),
                         'splices': splices, 'whole_forward_exact': True,
                         'whole_inverse_exact': True}
        total += len(splices)
    assert len(modules) == 7 and total == 31
    return {'original_proof': identity(proof_raw), 'installed_candidate': identity(source),
            'modules': modules, 'delta_groups': total,
            'all_seven_complete_module_deltas_applied': True}


def freeze_layout(text, memory, layout, audit=False):
    """Reject unknown/aliased fields, then freeze every physical PM/PN symbol."""
    expected = dict(memory['original_constants'])
    # These are compile-time public/fixture switches, not physical PM fields.
    switches = {name: 0 for name in ('PM_FIXED_PUBLICATION_TRACE', 'PM_FIXED_FIXTURE_FDS', 'PM_FIXED_TRACE_FD')}
    expected.update(switches)
    for row in memory['new_pn_intervals'] + [memory['new_pm_interval']]:
        assert row['name'] not in expected
        expected[row['name']] = row['start']
    audit_rows = [{'name': name, 'start': offset, 'end': offset + 8}
                  for name, offset in AUDIT_FIELDS.items()] if audit else []
    if audit:
        assert not set(AUDIT_FIELDS) & set(expected)
        expected.update(AUDIT_FIELDS)
    matches = list(re.finditer(r'^\.equ (P[MN]_[A-Z_0-9]+),\s*([0-9]+)\s*$', text, re.M))
    found = {}
    for match in matches:
        name, value = match[1], int(match[2])
        assert name not in found, ('redefined-layout-symbol', name)
        found[name] = value
    assert found == expected, ('layout-definitions-differ', sorted(set(found) ^ set(expected)))
    used = set(re.findall(r'\bP[MN]_[A-Z_0-9]+\b', text))
    macros = set(re.findall(r'^\.macro (P[MN]_[A-Z_0-9]+)\b', text, re.M))
    assert macros == {'PM_SAVE', 'PM_RETURN', 'PM_PORT_EXPORT'}
    assert used == set(expected) | macros, ('unknown-layout-reference', sorted(used - set(expected) - macros))
    regions = {}
    for group, additions in [('PM', [memory['new_pm_interval']]),
                             ('PN', memory['new_pn_intervals'] + audit_rows)]:
        rows = sorted(memory['original_intervals'][group] + additions, key=lambda r: r['start'])
        for row in rows:
            assert 0 <= row['start'] < row['end'] <= 4096
        for left, right in zip(rows, rows[1:]):
            assert left['end'] <= right['start'], ('overlap', left, right)
        regions[group] = rows
    engine = [(0, 512), (512, 512 + layout['slot_count'] * 64),
              (layout['descriptor_table'], layout['descriptor_table'] + layout['slot_count'] * 64),
              (layout['work_high'], layout['work_high'] + layout['high_bytes']),
              (layout['output_high'], layout['output_high'] + layout['high_bytes']),
              (layout['service_cell'], layout['service_cell'] + 8),
              (layout['process_cell'], layout['process_cell'] + 8)]
    assert layout['high_bytes'] == 16 and layout['slot_count'] == 139
    assert (layout['slot_count'] - 64 + 63) // 64 * 8 <= layout['high_bytes']
    assert all(0 <= a < b <= layout['engine_bytes'] for a, b in engine)
    assert all(a[1] <= b[0] for a, b in zip(engine, engine[1:]))
    splices = []
    for match in reversed(matches):
        # The original strict request-node guard freezes PN declarations after
        # this complete PM/PN/engine validation. Keep its canonical input.
        if audit and match[1].startswith('PN_'):
            continue
        old = match[0]
        new = old.replace('.equ ', '.equiv ', 1)
        text = text[:match.start()] + new + text[match.end():]
        splices.append((match.start(), old, new))
    guard = '\n/* Final whole-combination physical layout assertions. */\n'
    for name, value in sorted(expected.items()):
        guard += f'.if {name} != {value}\n.error "fixed {name} changed"\n.endif\n'
    for group, rows in regions.items():
        for row in rows:
            if row['name'] not in expected:
                continue
            guard += f'.if {row["name"]}+{row["end"]-row["start"]} > 4096\n.error "{group} allocation overflow"\n.endif\n'
        for left, right in zip(rows, rows[1:]):
            if left['name'] in expected and right['name'] in expected:
                guard += f'.if {left["name"]}+{left["end"]-left["start"]} > {right["name"]}\n.error "{group} overlap"\n.endif\n'
    for expression in ('512+RG_SLOTS*64 > RG_TABLE', 'RG_TABLE+RG_SLOTS*64 > RG_WORK_HIGH',
                       'RG_WORK_HIGH+16 > RG_OUTPUT_HIGH', 'RG_OUTPUT_HIGH+16 > RG_SERVICE_CELL',
                       'RG_SERVICE_CELL+8 > RG_PROCESS_CELL', 'RG_PROCESS_CELL+8 > RG_ENGINE'):
        guard += f'.if {expression}\n.error "engine region overlap"\n.endif\n'
    inverse = text
    for at, old, new in reversed(splices):
        assert inverse[at:at+len(new)] == new
        inverse = inverse[:at] + old + inverse[at+len(new):]
    return text + guard, {'symbols': expected, 'nonphysical_switches': switches,
                          'regions': regions, 'engine_regions': engine,
                          'freeze_splices': splices, 'guard': guard,
                          'unguarded_source': identity(inverse.encode())}


def derive(runtime, pure_path, audit_root=None, node_layout_path=None):
    captures = {}

    def captured_read(path, expected=None):
        raw = checked(path, expected)
        captures[path.resolve(strict=True)] = raw
        return raw

    captured_read(Path(__file__).resolve())
    root = runtime / 'authoring'
    transport = root / 'host_processes_public_transport'
    public = root / 'host_processes_public'
    archive_raw = captured_read(transport / 'baseline.json.gz')
    archive = json.loads(gzip.decompress(archive_raw))
    baseline = base64.b64decode(archive['files']['combined.S']['base64'], validate=True)
    assert len(baseline) == 1059591 and hashlib.sha256(baseline).hexdigest() == BASE_SHA
    layout_raw = captured_read(public / 'transport_layout.json')
    assert hashlib.sha256(layout_raw).hexdigest() == LAYOUT_SHA
    layout = json.loads(layout_raw)
    tp_raw = captured_read(transport / 'generated/composition.json')
    tp = json.loads(tp_raw)
    assert tp['layout'] == layout
    assert tp['whole_task_predecessor_inverse_exact'] and tp['whole_bridge_predecessor_inverse_exact']
    assert tp['baseline_final_combined'] == identity(baseline)
    params = captured_read(public / 'params_boundary.S')
    assert hashlib.sha256(params).hexdigest() == PARAMS_SHA
    params_proof = json.loads(captured_read(public / 'params_boundary_composition.json'))
    assert params_proof['whole_original_boundary_inverse_exact'] and params_proof['source'] == identity(params)
    current = baseline.decode()
    edits = []

    def replace(old, new):
        nonlocal current
        assert current.count(old) == 1, ('forward-occurrence', old, current.count(old))
        at = current.index(old)
        current = current[:at] + new + current[at+len(old):]
        edits.append((at, old, new))

    assert (audit_root is None) == (node_layout_path is None)
    audit_projection = None
    node_guard = None
    if audit_root is not None:
        audit_projection = project_audit(current,
            captured_read(public / 'audit_sources.json.gz'), audit_root, captured_read, replace)
        guard_raw = captured_read(node_layout_path)
        assert hashlib.sha256(guard_raw).hexdigest() == NODE_GUARD_SHA
        node_guard = types.ModuleType('captured_host_processes_node_layout')
        node_guard.__file__ = str(node_layout_path)
        exec(compile(guard_raw, str(node_layout_path), 'exec'), node_guard.__dict__)

    # The original final-release failure consumes its caller reference.
    # Keep normal owner joins observable; only nonzero main fatal exits end
    # the complete process, including an already-idle SSH owner thread.
    replace('process_exit:\n    call cfg_destroy_borrows\n    mov edi, ebp\n    mov eax, 60\n    syscall\nbare_fatal:\n    mov edi, 112\n    mov eax, 60\n    syscall\n',
            'process_exit:\n    call cfg_destroy_borrows\n    mov edi, ebp\n    mov eax, 60\n    /* Successful shutdown retains the original thread-exit/reaping checks.\n     * A fatal main-process result must terminate the complete thread group. */\n    test ebp, ebp\n    jz main_process_exit\n    mov eax, 231\nmain_process_exit:\n    syscall\nbare_fatal:\n    mov edi, 112\n    mov eax, 231\n    syscall\n')

    replace('.equ RG_SLOTS, 128\n', '.equ RG_SLOTS, 139\n')
    replace('.equ RG_WORK_HIGH, 24576\n', '.equ RG_WORK_HIGH, 25280\n')
    replace('.equ RG_OUTPUT_HIGH, 24584\n.equ RG_SERVICE_CELL,24592\n',
            '.equ RG_OUTPUT_HIGH, 25296\n.equ RG_SERVICE_CELL,25312\n.equ RG_PROCESS_CELL,25320\n')
    replace('    .zero 1024 /* 128 fixed slots, with separately owned service queries. */',
            '    .zero 1112 /* 139 fixed slots; prior128 retain their identities. */')
    anchor = '    mov [r15 + RG_SERVICE_CELL], rdi\n'
    replace(anchor, anchor + '    lea rdi, [r12 + PM_PROCESSES_HUB]\n    mov [r15 + RG_PROCESS_CELL], rdi\n')
    anchor = '    or rax, [r15 + RG_SERVICE_CELL] /* The process service query cell must be detached. */\n'
    replace(anchor, anchor + '    or rax, [r15 + RG_PROCESS_CELL] /* Host-processes singleton cell must be detached. */\n')
    anchor = '    call runtime_service_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n'
    replace(anchor, anchor + '    call runtime_processes_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n')
    anchor = '    cmp ebp, 121\n    je runtime_grow_service_body_dispatch\n'
    replace(anchor, '    cmp ebp, 129\n    je runtime_grow_processes_body_dispatch\n' + anchor)
    anchor = '    cmp ebp, 121\n    je runtime_grow_resume_service_body\n'
    replace(anchor, '    cmp ebp, 129\n    je runtime_grow_resume_processes_body\n' + anchor)
    anchor = 'runtime_grow_resume_service_body:\n'
    replace(anchor, 'runtime_grow_resume_processes_body:\n    cmp qword ptr [r12 + 8], 0\n'
            '    jne runtime_grow_bad_early\n    mov rdx, [rsp + 80]\n'
            '    call runtime_processes_public_resume\n    jmp runtime_grow_done\n\n' + anchor)
    anchor = 'runtime_grow_service_body_dispatch:\n'
    replace(anchor, 'runtime_grow_processes_body_dispatch:\n    call runtime_processes_public_owned\n'
            '    jmp runtime_grow_done\n\n' + anchor)
    pure_proof_raw = captured_read(pure_path.parent / 'composition.json')
    pure_proof = json.loads(pure_proof_raw)
    assert pure_proof['baseline_combined'] == identity(baseline)
    assert pure_proof['layout'] == layout and pure_proof['whole_engine_hook_inverse_exact']
    assert pure_proof['no_parent_or_effect_dispatch'] and pure_proof['accepts_only_operation_one']
    assert pure_proof['second_high_word_bits'] == [9, 10]
    for edit in pure_proof['integration_replacements']:
        assert edit['occurrences'] == 1
        replace(edit['before'], edit['after'])
    anchor = '    cmp esi, 120\n    je runtime_grow_extract_chain_ok\n'
    replace(anchor, anchor + '    cmp esi, 128\n    je runtime_grow_extract_chain_ok\n')
    anchor = 'runtime_grow_service_chain_120:\n    cmp edi, 120\n'
    replace(anchor, 'runtime_grow_service_chain_120:\n    cmp edi, 128\n'
            '    jne runtime_grow_original_service_chain_120\n    cmp esi, 129\n'
            '    jne runtime_grow_extract_chain_bad\n    jmp runtime_grow_extract_chain_ok\n'
            'runtime_grow_original_service_chain_120:\n    cmp edi, 120\n')
    anchor = '    mov r13, [rbx + 32]\n    cmp ebp, 120\n'
    replace(anchor, '    mov r13, [rbx + 32]\n    cmp ebp, 128\n    je runtime_grow_gateway_result\n'
            '    cmp ebp, 130\n    je runtime_grow_process_params_result\n'
            '    cmp ebp, 131\n    je runtime_grow_process_full_message\n'
            '    cmp ebp, 132\n    je runtime_grow_process_full_message\n'
            '    cmp ebp, 134\n    je runtime_grow_process_full_message\n    cmp ebp, 120\n')
    anchor = 'runtime_grow_target:\nruntime_grow_target_flat:\n'
    replace(anchor, anchor + '    cmp edi, 128\n    je runtime_grow_target_processes_gateway\n'
            '    cmp edi, 132\n    je runtime_grow_target_processes_result\n')
    anchor = 'runtime_grow_target_service_gateway:\n'
    replace(anchor, 'runtime_grow_target_processes_gateway:\n    cmp rsi, 4\n'
            '    ja runtime_grow_target_invalid\n    lea rdx, [rip + runtime_grow_processes_gateway_targets]\n'
            '    jmp runtime_grow_target_byte\nruntime_grow_target_processes_result:\n'
            '    cmp rsi, 3\n    ja runtime_grow_target_invalid\n'
            '    lea rdx, [rip + runtime_grow_processes_result_targets]\n    jmp runtime_grow_target_byte\n' + anchor)
    replace('runtime_grow_target_frontend:\n    cmp rsi, 40\n',
            'runtime_grow_target_frontend:\n    cmp rsi, 41\n')
    anchor = '    .zero 56 /* 121 owned SSH; 122..125 pure/fixed service inputs; 126..127 reserved. */\n'
    replace(anchor, anchor + '    .ascii "HPCGA001" /* 128 host-processes gateway */\n'
            '    .zero 24 /* 129 owned capture; 130 params; 131 installed config projection */\n'
            '    .ascii "HPRGA001" /* 132 result continuation */\n'
            '    .zero 48 /* 133..138 pure result leaves and fixed transport inputs */\n'
            'runtime_grow_processes_gateway_targets:\n    .byte 130, 11, 131, 129, 132\n'
            'runtime_grow_processes_result_targets:\n    .byte 138, 137, 133, 134\n')
    anchor = '    .byte 0, 0, 0, 0, 0, 0, 120 /* selectors34..39 reserved; service40 */\n'
    replace(anchor, anchor + '    .byte 128 /* host_processes41 */\n')
    anchor = '    mov r8,[rbp+PN_SVC_ACTIVE]\n    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n'
    replace(anchor, anchor + '    mov r8,[rbp+PN_HP_ACTIVE]\n    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n')
    anchor = '    imul rax,rcx,6\npp_kind_done:\n'
    replace(anchor, '    imul rax,rcx,6\n    test rax,rax\n    jnz pp_kind_done\n'
            '    mov rcx,[rbp+PN_HP_ACTIVE]\n    imul rax,rcx,7\npp_kind_done:\n')
    for label in ('ps_detach_done', 'ps_restore_done', 'pf_detach_done', 'pf_restore_done'):
        anchor = '    cmp eax,6\n    je ' + label + ' /* Service query owns no local Scope or write fence. */\n'
        replace(anchor, anchor + '    cmp eax,7\n    je ' + label + ' /* Process query owns no local Scope or write fence. */\n')
    anchor = '    cmp rax,120\n    je pump_accept_service_wait\n'
    replace(anchor, '    cmp rax,128\n    je pump_accept_processes_wait\n' + anchor)
    replace('pump_accept_service_wait:\n', 'pump_accept_processes_wait:\n'
            '    mov qword ptr [rbp+PN_HP_ACTIVE],1\n    jmp pump_accept_frontend_returned\npump_accept_service_wait:\n')
    anchor = '    cmp eax,6\n    je pump_handle_service_wait\n'
    replace(anchor, '    cmp eax,7\n    je pump_handle_processes_wait\n' + anchor)
    replace('pump_handle_service_wait:\n', 'pump_handle_processes_wait:\n    mov rdi,rbp\n'
            '    call pump_processes_pending\n    jmp pump_frontend_done\npump_handle_service_wait:\n')
    anchor = '    cmp eax,6\n    je pump_resume_service_prepare\n'
    replace(anchor, '    cmp eax,7\n    je pump_resume_processes_prepare\n' + anchor)
    replace('pump_resume_service_prepare:\n', 'pump_resume_processes_prepare:\n    mov rdi,rbp\n'
            '    mov rsi,r13\n    call pump_resume_processes\n    PM_RETURN\npump_resume_service_prepare:\n')
    for event in ('detach', 'restore', 'retire'):
        anchor = f'    call pump_service_status_{event}\n'
        replace(anchor, anchor + f'    mov rdi,rbp\n    call pump_processes_{event}\n')
    replace('    call pump_service_status_poll\n', '    call pump_service_status_poll\n    call pump_processes_poll\n')
    anchor = '    call pump_service_status_clear_idle\n    mov qword ptr [r15+RG_SERVICE_CELL],0\n'
    replace(anchor, '    call pump_service_status_clear_idle\n    call pump_processes_clear_idle\n'
            '    mov qword ptr [r15+RG_PROCESS_CELL],0\n    mov qword ptr [r15+RG_SERVICE_CELL],0\n')
    replace('    call pump_close_service_status\n', '    call pump_close_service_status\n    call pump_close_processes\n')
    parts = {}
    for name in ('definitions.S', 'task.S', 'bridge.S'):
        parts['transport/' + name] = captured_read(transport / 'generated' / name, tp['sources'][name])
    parts['transport/actor_constants.S'] = captured_read(transport / 'generated/actor_constants.S')
    parts['transport/transport.S'] = captured_read(root / 'host_processes_transport/transport.S')
    parts['params_boundary.S'] = params
    parts['full_message_boundary.S'] = FULL_MESSAGE.encode()
    parts['pure_leaf_definitions.S'] = captured_read(pure_path.parent / 'definitions.S', pure_proof['sources']['definitions.S'])
    parts['pure_leaves.S'] = captured_read(pure_path, pure_proof['sources']['pure.S'])
    assert b'\nruntime_processes_pure_owned:' in parts['pure_leaves.S']
    # Some complete transport files end in .note.GNU-stack. Each independent
    # fragment starts in executable text before its own explicit directives.
    framing = '\n.section .text\n'
    additions = framing + framing.join(raw.decode() for raw in parts.values())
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
            assert text.count(old) == 1, name
            at = text.index(old)
            splice(at, at+len(old), old + '\n' + alias + ':')
        for match in reversed(list(re.finditer(r'\b(call|jmp) ' + re.escape(name) + r'\b', text))):
            splice(match.start(), match.end(), match[1] + ' ' + alias)
        for match in reversed(list(re.finditer(re.escape('[rip + ' + name + ']'), text))):
            splice(match.start(), match.end(), '[rip + ' + alias + ']')
    before_guard = text
    text, guard = freeze_layout(text, tp['memory'], layout, audit_root is not None)
    assert identity(before_guard.encode()) == guard['unguarded_source']
    strict_guard = None
    if node_guard is not None:
        before_node_guard = text
        text, strict_guard = node_guard.guarded(before_node_guard)
        frozen = before_node_guard
        node_splices = []
        for match in reversed(list(re.finditer(
                r'(?m)^\s*\.equ(?=\s+PN_[A-Za-z0-9_]+\b)',
                node_guard.visible_source(before_node_guard)))):
            at = match.end()
            frozen = frozen[:at] + 'iv' + frozen[at:]
            node_splices.append((at, '', 'iv'))
        assert text.startswith(frozen)
        strict_guard['freeze_splices'] = node_splices
        strict_guard['guard'] = text[len(frozen):]
        strict_guard['guarded_source'] = identity(text.encode())
        inverse_node = frozen
        for at, old, new in reversed(node_splices):
            assert inverse_node[at:at+len(new)] == new
            inverse_node = inverse_node[:at] + old + inverse_node[at+len(new):]
        assert inverse_node == before_node_guard
        inverse = inverse_node
    else:
        inverse = text
    inverse = inverse[:-len(guard['guard'])]
    for at, old, new in reversed(guard['freeze_splices']):
        assert inverse[at:at+len(new)] == new
        inverse = inverse[:at] + old + inverse[at+len(new):]
    assert inverse == before_guard
    for at, old, new in reversed(aliases):
        assert inverse[at:at+len(new)] == new
        inverse = inverse[:at] + old + inverse[at+len(new):]
    assert inverse == before_aliases and inverse.endswith(additions)
    inverse = inverse[:-len(additions)]
    for at, old, new in reversed(edits):
        assert inverse[at:at+len(new)] == new
        inverse = inverse[:at] + old + inverse[at+len(new):]
    assert inverse.encode() == baseline
    assert all(path.read_bytes() == raw for path, raw in captures.items())
    proof = {'schema': 'hepta.runtime.host-processes-public.integration.v1',
             'baseline': identity(baseline), 'baseline_archive': identity(archive_raw),
             'transport_composition': identity(tp_raw), 'layout': layout,
             'pure_leaf_composition': identity(pure_proof_raw),
             'transforms': edits, 'alias_splices': aliases, 'final_layout': guard,
             'strict_node_layout': strict_guard, 'audit_projection': audit_projection,
             'additions': {name: identity(raw) for name, raw in parts.items()},
             'fragment_framing': framing,
             'input_pins': {str(path): identity(raw) for path, raw in captures.items()},
             'all_inputs_rechecked': True,
             'whole_current325_prefix_inverse_exact': True,
             'raw_assembled_source': identity(before_guard.encode()),
             'assembled_source': identity(text.encode()), 'selector': 41,
             'retained_global_slots': list(range(128)),
             'gateway_children': [130, 11, 131, 129, 132],
             'result_children': [138, 137, 133, 134],
             'full_message_slots': [131, 132, 134], 'raw_pretty_slot': 133,
             'separately_owned_pure_serde_slots': [137, 138],
             'pure_leaf_retry_cannot_replay_effects': True,
             'audit_await_intent_composed': audit_projection is not None,
             'public_native_qualified': False, 'whole_runtime_replaced': False}
    return text.encode(), proof, before_guard.encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'pure', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--audit', type=Path)
    parser.add_argument('--node-layout', type=Path)
    args = parser.parse_args()
    raw, proof, raw_combination = derive(args.runtime.resolve(strict=True), args.pure.resolve(strict=True),
                        args.audit.resolve(strict=True) if args.audit else None,
                        args.node_layout.resolve(strict=True) if args.node_layout else None)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'combined.S').write_bytes(raw)
    (args.output / 'raw-combined.S').write_bytes(raw_combination)
    (args.output / 'integration.json').write_text(json.dumps(proof, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'source': identity(raw), 'whole_current325_prefix_inverse_exact': True,
                      'public_native_qualified': False}, sort_keys=True))


if __name__ == '__main__':
    main()
