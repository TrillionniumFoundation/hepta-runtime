#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe original and HIA directory ownership at real kernel boundaries."""
if not __debug__:
    raise SystemExit('optimized Python disables qualification checks')
import argparse
import ctypes
import errno
import json
import os
from pathlib import Path
import platform
import stat
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from qualify_open_job_basic import Fixture, PIN, Q, U64, require, original_target, request, extents
from open_job_kernel_observer import Regs, traced_call


def identities(values):
    return {fd: (info['dev'], info['ino']) for fd, info in values.items()}


def normalized(events):
    return [(e['role'], 'new-fd' if e['role'].startswith('open-') and e['result'] >= 0 else e['result']) for e in events]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capsule', type=Path, required=True)
    parser.add_argument('--capsule-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, 'isolated -I -B required')
    require(sys.platform == 'linux' and platform.machine() == 'x86_64' and ctypes.sizeof(Regs) == 216, 'unqualified kernel ABI')
    os.umask(0o077)
    root = args.capsule.resolve(strict=True).parent
    captured = {}
    def read(path):
        path = Path(path).resolve(strict=True)
        raw = path.read_bytes()
        require(path not in captured or captured[path] == raw, 'input changed')
        captured[path] = raw
        return raw
    capsule_bytes = read(args.capsule)
    require(PIN(capsule_bytes)['sha256'] == args.capsule_sha256, 'capsule pin differs')
    capsule = json.loads(capsule_bytes)
    for name, digest in capsule['files'].items():
        require(PIN(read(root / name)) == digest, 'capsule input differs: ' + name)
    require(json.loads(read(root / 'ABI.json')) == capsule['expected_abi'], 'actual directory ABI differs')
    require(PIN(read(root / 'native/retirement-open-job.so')) == capsule['native_owner'], 'native owner differs')
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    (args.output / 'raw').mkdir()
    library = ctypes.CDLL(str(root / 'native/retirement-open-job.so'))
    owner = library.retirement_open_job_owner
    owner.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
                      ctypes.c_void_p, ctypes.c_size_t]
    owner.restype = ctypes.c_uint32
    functions = read(root / 'source/reference_functions.py')
    from extract_reference import select
    require(select(read(root / 'source/original_reference.py'), read(root / 'source/private_reference.rs')) == functions,
            'independent original-function extraction differs')
    records = []
    def retain(row):
        records.append(row)
        with (args.output / 'cases.jsonl').open('a') as stream:
            stream.write(json.dumps(row, sort_keys=True) + '\n')
            stream.flush()
        print(json.dumps({'completed_cases': len(records), 'case': row['case']}), flush=True)

    def one(label, *, kind='existing', mode=1, inject=None, corrupt=None, mutation=None, stat_patch=None):
        observations = []
        for implementation in (('native', 'original') if corrupt is None else ('native',)):
            fixture = Fixture(args.output / (label + '-' + implementation), kind, mode)
            undos = []
            def mutate():
                action = mutation['action']
                if action.startswith('winner-'):
                    fixture.job.mkdir(mode=0o700)
                    if action == 'winner-755':
                        fixture.job.chmod(0o755)
                elif action == 'chmod-job':
                    before = stat.S_IMODE(fixture.job.stat().st_mode)
                    fixture.job.chmod(0o755)
                    undos.append(lambda: fixture.job.chmod(before))
                elif action == 'remove-job':
                    fixture.job.rmdir()
                elif action in ('replace-file', 'replace-directory'):
                    retained = fixture.root / 'retained-job'
                    fixture.job.rename(retained)
                    if action == 'replace-file':
                        fixture.job.write_bytes(b'concurrent replacement remains untouched\n')
                    else:
                        fixture.job.mkdir(mode=0o700)
                    def undo():
                        if action == 'replace-file':
                            require(fixture.job.read_bytes() == b'concurrent replacement remains untouched\n', 'replacement file changed')
                            fixture.job.unlink()
                        else:
                            fixture.job.rmdir()
                        retained.rename(fixture.job)
                    undos.append(undo)
                else:
                    raise ValueError('unknown directory mutation')
            observed_mutation = None if mutation is None else {**mutation, 'callback': mutate}
            try:
                target = owner if implementation == 'native' else original_target(functions, fixture.raw, mode)
                result = traced_call(target, request(fixture.raw, mode), inject=inject, corrupt=corrupt,
                                     mutation=observed_mutation, stat_patch=stat_patch)
                result['filesystem'] = fixture.observe()
                (args.output / 'raw' / (label + '-' + implementation + '.json')).write_text(
                    json.dumps(result, sort_keys=True, indent=2) + '\n')
                if mutation is not None and mutation['action'] in ('winner-755', 'chmod-job'):
                    require(result['code'] == 9 and stat.S_IMODE(result['filesystem']['job']['mode']) == 0o755,
                            'unsafe concurrent leaf fixture did not reach the original fallback refusal')
                before = identities(result['descriptor_inventory_at_entry'])
                after = identities(result['descriptor_inventory_at_return'])
                cleanup = identities(result['descriptor_inventory_after_caller_cleanup'])
                require(all(after.get(fd) == identity for fd, identity in before.items()), 'directory owner changed caller fds')
                require(set(after) - set(before) == {str(fd) for fd in result['pins']}, 'returned vector omits an acquired directory fd')
                require(cleanup == before, 'caller cleanup did not release precisely the acquired directory pins')
                require(result['caller_closes'] == [{'fd': fd, 'result': 0} for fd in reversed(result['pins'])],
                        'caller cleanup order/result differs')
                opens = [e for e in result['events'] if e['role'].startswith('open-') and e['result'] >= 0]
                require(result['pins'] == [e['result'] for e in opens], 'pin vector is not the actual successful open sequence')
                for event in result['events']:
                    if event['role'].startswith('open-'):
                        expected_flags = 720896 if event['role'] in ('open-state', 'open-jobs', 'open-job') else 2818048
                        require(event['args'][2] == expected_flags, 'shared/private nofollow directory flags changed')
                    if event['role'] == 'mkdir-job':
                        require(event['args'][2] == 0o700 and event['path_hex'] == fixture.raw.split(b'/')[-1].hex(),
                                'mkdir escaped the final leaf or changed its mode')
                if implementation == 'native':
                    words = result['words']
                    require(words[0] == 0 and words[1] == result['code'] and words[11] == 11, 'directory terminal frame differs')
                    require(words[3] == len(result['events']) and words[4] == len(result['pins']), 'directory counts differ from kernel effects')
                    require(words[5] == (result['pins'][-1] if result['pins'] else U64)
                            and words[6] == (result['pins'][-2] if len(result['pins']) >= 2 else U64), 'last two pins differ')
                    expected_effects = [sum(e['role'] == 'mkdir-job' and e['result'] == 0 for e in result['events']),
                                        sum(e['role'].startswith('fsync-') and e['result'] == 0 for e in result['events']),
                                        int(any(e['role'] == 'fchdir' and e['result'] == 0 for e in result['events']))]
                    require(words[7:10] == expected_effects, 'successful directory effects were erased or invented')
                    require(words[14] == int(bool(result['pins'])), 'fd vector ownership transfer missing')
                    if corrupt is not None:
                        require(result['source_mutated_by_test'] and result['code'] == 8, 'source mutation failed to refuse after capturing effects')
                    if words[9]:
                        info = result['descriptor_inventory_at_return'][str(result['pins'][-1])]
                        require(result['cwd_at_return'] == [info['dev'], info['ino']], 'cwd is not the retained job inode')
                    else:
                        require(result['cwd_at_return'] == result['cwd_at_entry'], 'refused fchdir changed cwd')
                observations.append(result)
            finally:
                for undo in reversed(undos):
                    undo()
                rollback = fixture.rollback()
            result['rollback'] = rollback
        if corrupt is None:
            actual, expected = observations
            require((actual['code'], actual['words'][2], actual['words'][12]) ==
                    (expected['code'], expected['words'][2], expected['words'][12]),
                    ('original directory outcome differs', label, actual['words'], expected['words']))
            require(actual['words'][4] == expected['words'][4] and actual['words'][7:10] == expected['words'][7:10],
                    ('original directory ownership/effects differ', label))
            require(normalized(actual['events']) == normalized(expected['events']),
                    ('original directory kernel sequence differs', label, normalized(actual['events']), normalized(expected['events'])))
        retain({'case': label, 'native': observations[0], 'original': observations[1] if corrupt is None else None,
                'actual_original_kernel_comparison': corrupt is None, 'mutation': mutation,
                'python_signal_callback_raised': False})

    for kind in ('existing', 'missing'):
        for mode in (0, 1):
            one('baseline-' + kind + '-' + str(mode), kind=kind, mode=mode)
    for kind in ('missing-state', 'missing-jobs', 'missing-same-leaf-ancestor', 'symlink-state', 'symlink-job',
                 'mode-state', 'mode-jobs', 'mode-job', 'shared-search-only', 'shared-unsearchable', 'nul-leaf'):
        one('initial-' + kind, kind=kind)
    for role in ('open-root', 'open-ancestor', 'open-state', 'open-jobs', 'open-job',
                 'fstat-ancestor', 'fstat-state', 'fstat-jobs', 'fstat-job', 'fchdir'):
        for error in (errno.EINTR, errno.EIO):
            one('existing-' + role + '-' + str(error), inject={'role': role, 'errno': error})
    for role, occurrence in (('mkdir-job', 1), ('fsync-jobs', 1), ('open-job', 2), ('fstat-job', 1), ('fchdir', 1)):
        for error in (errno.EINTR, errno.EIO):
            one('creation-' + role + '-' + str(error), kind='missing',
                inject={'role': role, 'occurrence': occurrence, 'errno': error})
    one('eexist-without-external-winner', kind='missing', inject={'role': 'mkdir-job', 'errno': errno.EEXIST})
    for action in ('winner-700', 'winner-755'):
        one('actual-' + action, kind='missing', mutation={'role': 'mkdir-job', 'when': 'entry', 'action': action})
    for action in ('chmod-job', 'remove-job', 'replace-file'):
        one('after-mkdir-' + action, kind='missing', mutation={'role': 'mkdir-job', 'action': action})
    one('replacement-after-open', mutation={'role': 'open-job', 'action': 'replace-directory'})
    for kind in ('existing', 'missing'):
        for role in (('fstat-state', 'fstat-jobs', 'fstat-job') if kind == 'existing' else ('fstat-job',)):
            for field, offset, value in (('uid', 28, os.geteuid() + 1), ('mode', 24, stat.S_IFDIR | 0o755)):
                one(kind + '-' + role + '-' + field, kind=kind,
                    stat_patch={'role': role, 'offset': offset, 'size': 4, 'value': value})
    for field, offset, value in (('uid', 28, os.geteuid() + 1), ('mode', 24, stat.S_IFDIR | 0o755)):
        one('shared-ignored-' + field, stat_patch={'role': 'fstat-shared', 'offset': offset, 'size': 4, 'value': value})
    for role in ('open-root', 'open-state', 'fstat-state', 'uid-state', 'open-job', 'fchdir'):
        one('source-after-' + role, corrupt={'role': role})
    for role, occurrence in (('mkdir-job', 1), ('fsync-jobs', 1), ('open-job', 2), ('fstat-job', 1)):
        one('source-after-creation-' + role, kind='missing', corrupt={'role': role, 'occurrence': occurrence})

    fixture = Fixture(args.output / 'private-boundaries', 'existing')
    try:
        good = request(fixture.raw, 1)
        frames = [('empty', b''), ('short', good[:32]), ('oversize', request(b'/' * 65537, 1)),
                  ('magic', b'INVALID!' + good[8:]), ('version', good[:8] + Q(2) + good[16:]),
                  ('mode', good[:16] + Q(2) + good[24:]), ('size', good[:24] + Q(0) + good[32:])]
        for name, wire in frames:
            result = traced_call(owner, wire)
            require(result['code'] == (5 if name in ('empty', 'short', 'oversize') else 2)
                    and not result['events'] and not result['pins'], 'private frame reached an OS effect')
            require(identities(result['descriptor_inventory_at_entry']) == identities(result['descriptor_inventory_at_return'])
                    == identities(result['descriptor_inventory_after_caller_cleanup']), 'private refusal changed ownership')
            retain({'case': 'frame-' + name, 'native': result, 'actual_original_kernel_comparison': False})
        output, workspace = extents(good)
        for capacity in (0, output - 1, output + 1):
            result = traced_call(owner, good, output_size=capacity)
            require(result['code'] == 5 and not result['events'] and not result['pins'], 'output capacity reached kernel')
            retain({'case': 'output-capacity-' + str(capacity), 'native': result, 'actual_original_kernel_comparison': False})
        for capacity in (0, workspace - 1, workspace + 1):
            result = traced_call(owner, good, workspace_size=capacity)
            require(result['code'] == 5 and not result['events'] and not result['pins'], 'workspace capacity reached kernel')
            retain({'case': 'workspace-capacity-' + str(capacity), 'native': result, 'actual_original_kernel_comparison': False})
    finally:
        boundary_rollback = fixture.rollback()
    for path, original in captured.items():
        require(path.read_bytes() == original, 'terminal directory input changed')
    report = {'schema': 'hepta.runtime.retirement-open-job.kernel-boundaries.v1', 'status': 'PASS',
              'cases': len(records), 'original_kernel_comparisons': sum(r['actual_original_kernel_comparison'] for r in records),
              'native_owner': capsule['native_owner'], 'capsule': PIN(capsule_bytes), 'observations': records,
              'inputs': {str(p): PIN(b) for p, b in captured.items()}, 'terminal_inputs_rechecked': True,
              'boundary_fixture_rollback': boundary_rollback, 'python_version': sys.version, 'platform': platform.platform(),
              'original_directory_kernel_EINTR_compared': True, 'original_partial_pin_transfer_preserved': True,
              'actual_external_mkdir_winner_and_post_mkdir_mutations_compared': True,
              'successful_open_mkdir_fsync_fchdir_effects_recorded_before_source_guard': True,
              'all_transferred_pins_observed_live_then_caller_closed': True, 'one_20_second_deadline_per_observation': True,
              'python_signal_callback_bridge_qualified': False, 'general_private_create_true_qualified': False,
              'public_route_registered': False, 'retirement_fence_owner_complete': False, 'production_qualified': False}
    (args.output / 'QUALIFICATION.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'kernel_cases': len(records)}), flush=True)


if __name__ == '__main__':
    main()
