# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Audit retained completed calls and package the original isolated attempt.

No Runtime module, native function, model, random source or database is opened.
"""
import hashlib
import json
import os
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT.parent


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def read(path):
    return json.loads(path.read_bytes())


def put(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return pin(raw)


def need(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    protocol = read(ROOT / 'OWNER_PROTOCOL.json')
    freeze = read(ROOT / 'OWNER_SOURCE_FREEZE.json')
    for section, base in [('files', ROOT), ('dependencies', RUNTIME),
                          ('compiler_files', RUNTIME / 'compiler_62649')]:
        for name, expected in freeze[section].items():
            need(pin((base / name).read_bytes()) == expected, 'retained source changed: ' + name)
    out = Path(protocol['output_root'])
    result = read(out / 'owner/RESULT.json')
    need((out / 'owner/RESULT.json').read_bytes() == (out / 'owner/SUMMARY.json').read_bytes(),
         'terminal result and summary differ')
    execution = read(ROOT / 'state_owner/EXECUTION.json')
    need(execution['completed'] and result['completed'] and execution['returncode'] == 0,
         'complete original one-shot result required')
    need(execution['stage_result'] == pin((out / 'owner/RESULT.json').read_bytes()), 'terminal identity changed')
    native = out / 'owner/native'
    old_calls = []
    leases = set()
    for path in sorted(native.glob('CALL_*_INTENT.json')):
        stem = path.name.removesuffix('_INTENT.json')
        intent = read(path)
        lease = read(native / (stem + '_LEASE.json'))
        invocation = read(native / (stem + '_INVOCATION.json'))
        release = read(native / (stem + '_RELEASE.json'))
        completion = read(native / (stem + '_COMPLETION.json'))
        need(invocation['status'] == 'returned' and invocation['termination_confirmed'] is True
             and invocation['artifact'] == lease['artifact']
             and invocation['generation'] == lease['generation']
             and release['released'] is True and completion['completed'] is True
             and completion['native_return_confirmed'] is True and completion['lease_released'] is True,
             'old native return/release is not jointly confirmed')
        need(completion['result']['input'] == intent['input']
             and completion['result']['output'] == intent['expected'], 'retained complete byte result differs')
        key = json.dumps(lease, sort_keys=True)
        need(key not in leases, 'formal code lease reused'); leases.add(key)
        old_calls.append({'kind': intent['kind'], 'intent': pin(path.read_bytes()),
                          'completion': pin((native / (stem + '_COMPLETION.json')).read_bytes())})
    scalar_calls, intent_only = [], []
    for directory in sorted((out / 'owner/scalar').iterdir()):
        intent = read(directory / 'INTENT.json')
        if not (directory / 'DISPATCH.json').exists():
            need(sorted(x.name for x in directory.iterdir()) == ['INTENT.json'], 'ambiguous original pending custody')
            intent_only.append(pin((directory / 'INTENT.json').read_bytes()))
            continue
        lease = read(directory / 'LEASE.json')
        invocation = read(directory / 'INVOCATION.json')
        release = read(directory / 'RELEASE.json')
        completion = read(directory / 'COMPLETION.json')
        need(invocation['status'] == 'returned' and invocation['termination_confirmed'] is True
             and invocation['artifact'] == lease['artifact']
             and invocation['generation'] == lease['generation']
             and release['released'] is True and completion['completed'] is True,
             'trajectory return/release is not jointly confirmed')
        need(completion['invocation'] == pin((directory / 'INVOCATION.json').read_bytes())
             and completion['release'] == pin((directory / 'RELEASE.json').read_bytes()),
             'original trajectory receipt identity differs')
        key = json.dumps(lease, sort_keys=True)
        need(key not in leases, 'formal code lease reused'); leases.add(key)
        scalar_calls.append({'intent': pin((directory / 'INTENT.json').read_bytes()),
                             'completion': pin((directory / 'COMPLETION.json').read_bytes()),
                             'native_status_code': invocation['values'][0] & 255})
    need(len(old_calls) == 13 and 20 <= len(scalar_calls) <= 32 and len(intent_only) == 1,
         'finite original call inventory differs')
    total = len(old_calls) + len(scalar_calls)
    need(total == result['native_calls_confirmed'] == execution['native_calls_confirmed']
         and len(leases) == total, 'complete original lease count differs')
    need(len(result['checks']) == 27 and all(x['passed'] for x in result['checks']), 'fault matrix incomplete')
    slots = read(out / 'owner/FINAL_CODE_SLOTS.json')
    need(set(slots) == set(protocol['qualifications']) and
         all(x['in_flight_leases'] == 0 for x in slots.values()), 'final original slot observation incomplete')
    audit = {'schema': 'hepta-trajectory-owner-retained-call-audit-v1',
        'completed': True, 'source_freeze': pin((ROOT / 'OWNER_SOURCE_FREEZE.json').read_bytes()),
        'terminal_result': pin((out / 'owner/RESULT.json').read_bytes()),
        'execution': pin((ROOT / 'state_owner/EXECUTION.json').read_bytes()),
        'old_calls': old_calls, 'trajectory_calls': scalar_calls,
        'retained_native_intent_without_dispatch': intent_only,
        'total_confirmed_distinct_leases': len(leases),
        'all_retained_invocations_returned_and_released': True,
        'final_four_code_slots_have_zero_in_flight_leases': True,
        'checks': [{'name': x['name'], 'passed': x['passed']} for x in result['checks']],
        'reexecuted_native_VM_model_DP_gradient_world_calls': [0] * 6,
        'audit_scope': 'Read existing JSON/byte records only; no HIA import, database opening or scientific replay.'}
    audit_pin = put(ROOT / 'OWNER_RETAINED_AUDIT.json', audit)
    trace_check = next(x for x in result['checks'] if x['name'] == 'actual_once_root_and_complete_trace')
    returned_codes = {str(code): sum(x['native_status_code'] == code for x in scalar_calls)
                      for code in sorted({x['native_status_code'] for x in scalar_calls})}
    public = {'schema': 'hepta-trajectory-owner-public-qualification-v1',
        'completed': True, 'source_freeze': audit['source_freeze'],
        'protocol': pin((ROOT / 'OWNER_PROTOCOL.json').read_bytes()),
        'original_result': audit['terminal_result'], 'retained_call_audit': audit_pin,
        'code_qualification_repeated': False, 'original_code_case_count': 3773,
        'new_native_calls': total, 'original_parameter_quality_selector_calls': len(old_calls),
        'new_trajectory_calls': len(scalar_calls), 'distinct_formal_code_leases': len(leases),
        'all_actual_native_leases_released': True, 'trajectory_return_code_counts': returned_codes,
        'receipt_observations_not_new_native_calls': result['counters']['receipt_observations'],
        'actual_root_OS_draws': 3, 'administrative_UUIDs': 1,
        'actual_primary_draw_selected_policy': trace_check['episode']['policy_label'],
        'actual_primary_legal_trace_length': len(trace_check['trace']),
        'actual_complete_control_traces': 2, 'random_environment_payoff_samples': 0,
        'fixed_global_policy_channel_fixtures': [1, 2, 3],
        'fixed_global_fixtures_are_random_root_draws': False,
        'checks': audit['checks'], 'check_count': len(audit['checks']),
        'injected_pending_original_requests_retained_not_reissued': 2,
        'new_native_calls_on_cold_observation_or_replay': 0,
        'actual_parameter_publications': 3,
        'final_current': {'generation': result['final_current']['current']['generation'],
                          'epoch': result['final_current']['current']['epoch'], 'k': 0,
                          'parameter': result['final_current']['parameter']},
        'published_corruption_fenced_and_complete_safe_parent_restored': True,
        'quality_budget_anchor': 'E6', 'transaction_parent': 'support_safe_k0',
        'scope': 'Old first development world, two archived known laws, isolated new physical owner.',
        'both_laws_improve_J_over_transaction_parent': False,
        'cost': {'stage_and_waited_descendants_CPU_seconds': execution['waited_stage_and_descendants_CPU_seconds'],
                 'launcher_postdispatch_CPU_seconds': execution['launcher_CPU_seconds'],
                 'launcher_wall_seconds': execution['wall_seconds'],
                 'stage_record_window_self_CPU_seconds': result['self_CPU_seconds'],
                 'stage_record_window_children_CPU_seconds': result['waited_children_CPU_seconds'],
                 'stage_record_window_wall_seconds': result['wall_seconds'],
                 'pure_native_CPU_seconds': None,
                 'preparation_collection_review_and_archive_cost_included': False},
        'unchanged_limits': {'scalar_VM_steps': 1000000, 'foreign_buffer_bytes': 65536},
        'boundaries': ['Native kernel decides trajectory state and ticket transitions.',
            'Host performs complete identity binding, physical locking, entropy custody and SQLite durable publication.',
            'Original incomplete requests remain observe-only; this is not distributed I/O exactly-once execution.',
            'Existing Linux embedding leases, not installed MCP capability or full Rust Runtime release qualification.',
            'Recovery trigger is parameter-content corruption and direct approved safe-k0 parent only.',
            'All tickets explicitly lack external dispatch authority.'],
        'new_model_DP_gradient_world_calls': [0] * 4,
        'live_MCP_calls': 0, 'production_adoption': False,
        'original_v2_VM_calls_range_unchanged': [0, 512]}
    public_pin = put(ROOT / 'OWNER_QUALIFICATION_PUBLIC.json', public)
    members = {}
    def add(name, path):
        need(name not in members and path.is_file() and not path.is_symlink(), 'archive identity or regular-file scope')
        members[name] = (path, pin(path.read_bytes()))
    for name in freeze['files']:
        add('source/' + name, ROOT / name)
    for name in ('OWNER_SOURCE_FREEZE.json', 'OWNER_PREPARATION.json', 'OWNER_LIBRARY_RECEIPT.json',
                 'OWNER_RETAINED_AUDIT.json', 'OWNER_QUALIFICATION_PUBLIC.json', 'collect_owner.py'):
        add('source/' + name, ROOT / name)
    for path in sorted((ROOT / 'state_owner').iterdir()):
        add('source/state_owner/' + path.name, path)
    for name in freeze['dependencies']:
        add('reused/' + name, RUNTIME / name)
    for path in sorted(out.rglob('*')):
        if path.is_file():
            add('execution/' + str(path.relative_to(out)), path)
    for kind, item in protocol['qualifications'].items():
        qpath = Path(item['path']); q = read(qpath)
        add('original_code/' + kind + '/RESULT.json', qpath)
        for role in ('state_root', 'artifact_root'):
            base = Path(q[role])
            for path in sorted(base.rglob('*')):
                if path.is_file():
                    add('original_code/' + kind + '/' + role + '/' + str(path.relative_to(base)), path)
    archive = ROOT / 'WSP_20261225_trajectory_owner_qualified_v1.private.zip'
    with archive.open('xb') as stream:
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for name, (path, expected) in members.items():
                raw = path.read_bytes()
                need(pin(raw) == expected, 'completed evidence changed during archive')
                z.writestr(name, raw)
            z.writestr('CONTENT_MANIFEST.json', json.dumps({name: expected for name, (_, expected) in members.items()},
                           sort_keys=True, indent=2).encode() + b'\n')
        stream.flush(); os.fsync(stream.fileno())
    receipt = {'schema': 'hepta-trajectory-owner-complete-package-v1',
        'archive': {'path': str(archive), **pin(archive.read_bytes())},
        'members': {name: expected for name, (_, expected) in members.items()},
        'public_projection': public_pin, 'completed_original_native_calls': total,
        'new_calls_by_collection': 0,
        'restoration_scope': 'Forensic exact bytes only. Relocated physical owner or code stores are not authorized original owners.'}
    put(ROOT / 'OWNER_COMPLETE_PACKAGE.json', receipt)
    print(json.dumps({'archive': receipt['archive'], 'members': len(members),
                      'public_projection': public_pin, 'native_calls': total, 'collection_new_calls': 0}))


if __name__ == '__main__':
    main()
