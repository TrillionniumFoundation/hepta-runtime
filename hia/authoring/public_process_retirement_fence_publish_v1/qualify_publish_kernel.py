#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real kernel faults and effects for immutable publication and ordered resync."""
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
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from qualify_publish_basic import Fixture, PIN, Q, U64, require, original_target, request
from publish_kernel_observer import Regs, traced_call


def identities(inventory):
    return {fd: (row['dev'], row['ino']) for fd, row in inventory.items()}


def normalized(events):
    return [(e['role'], 'opened-fd' if e['role'] == 'openat' and e['result'] >= 0 else e['result'],
             e.get('requested_write_bytes'), e.get('requested_write_data')) for e in events]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capsule', type=Path, required=True)
    parser.add_argument('--capsule-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, 'isolated -I -B required')
    require(sys.platform == 'linux' and platform.machine() == 'x86_64' and ctypes.sizeof(Regs) == 216,
            'unqualified tracing ABI')
    os.umask(0o077)
    root = args.capsule.resolve(strict=True).parent
    captured = {}
    def read(path):
        path = Path(path).resolve(strict=True)
        raw = path.read_bytes()
        require(path not in captured or captured[path] == raw, 'qualification input changed')
        captured[path] = raw
        return raw
    raw = read(args.capsule)
    require(PIN(raw)['sha256'] == args.capsule_sha256, 'capsule manifest changed')
    manifest = json.loads(raw)
    for name, identity in manifest['files'].items():
        require(PIN(read(root / name)) == identity, 'capsule material changed: ' + name)
    require(PIN(read(root / 'native/retirement-fence-publish.so')) == manifest['native_owner'], 'native owner pin differs')
    require(json.loads(read(root / 'ABI.json')) == manifest['expected_abi'], 'actual host syscall ABI differs')
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    (args.output / 'raw').mkdir()
    library = ctypes.CDLL(str(root / 'native/retirement-fence-publish.so'))
    owner = library.retirement_fence_publish_owner
    owner.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
                      ctypes.c_void_p, ctypes.c_size_t]
    owner.restype = ctypes.c_uint32
    functions = read(root / 'source/reference_functions.py')
    records = []
    def retain(row):
        records.append(row)
        with (args.output / 'cases.jsonl').open('a') as stream:
            stream.write(json.dumps(row, sort_keys=True) + '\n')
            stream.flush()
        print(json.dumps({'completed_cases': len(records), 'case': row['case']}), flush=True)

    def one(label, *, kind='missing', resync=False, size=127, inject=None, corrupt=None, source_code=8):
        payload = bytes(i % 251 for i in range(size))
        values = []
        for implementation in (('native', 'original') if corrupt is None else ('native',)):
            fixture = Fixture(args.output / (label + '-' + implementation), kind, resync)
            try:
                function = owner if implementation == 'native' else original_target(functions, fixture, payload)
                result = traced_call(function, request(fixture, payload), inject=inject, corrupt=corrupt)
                result['filesystem'] = fixture.observation()
                (args.output / 'raw' / (label + '-' + implementation + '.json')).write_text(
                    json.dumps(result, sort_keys=True, indent=2) + '\n')
                before = identities(result['descriptor_inventory_at_entry'])
                after = identities(result['descriptor_inventory_at_return'])
                require(all(after.get(fd) == identity for fd, identity in before.items()), 'owner closed a borrowed descriptor')
                extra = set(after) - set(before)
                controls = [] if inject is None else (inject if isinstance(inject, list) else [inject])
                skipped_close = any(c['role'] == 'close' and not c.get('after_real', False) for c in controls)
                if skipped_close:
                    require(len(extra) == 1, 'skipped close did not preserve uncertain owned fd')
                else:
                    require(not extra, 'publication leaked an owned fd')
                result['unclosed_new_descriptors_at_return'] = sorted(extra)
                opens = [e for e in result['events'] if e['role'] == 'openat' and e['result'] >= 0]
                closes = [e for e in result['events'] if e['role'] == 'close']
                writes = [e for e in result['events'] if e['role'] == 'write' and e['result'] > 0]
                for event in closes:
                    require(opens and event['args'][0] == opens[-1]['result'], 'owner closed a descriptor it did not open')
                require(len(closes) <= 1, 'close was retried')
                for event in result['events']:
                    if event['role'] == 'openat':
                        require(event['path_hex'] == b'launch.json'.hex() and event['args'][2:4] == [655553, 384],
                                'exclusive publication path/flags/mode changed')
                if resync:
                    require(not opens and not writes and not closes, 'resync changed borrowed ownership or wrote bytes')
                elif opens:
                    written = sum(e['result'] for e in writes)
                    require(fixture.path.exists() and fixture.path.read_bytes() == payload[:written],
                            'partial or complete refusal artifact was lost or changed')
                    require(stat.S_IMODE(fixture.path.stat().st_mode) == 0o600, 'created artifact mode changed')
                if implementation == 'native':
                    words = result['words']
                    require(words[0] == 0 and words[1] == result['code'] and words[12] == 9, 'native terminal frame differs')
                    require(words[3] == len(result['events']), 'HIA issued count differs from kernel trace')
                    expected_effects = [int(bool(opens)), sum(e['result'] for e in writes)] + [
                        sum(e['result'] == 0 for e in result['events'] if e['role'] == role)
                        for role in ('file-fsync', 'job-fsync', 'retained-fsync', 'lock-fsync')]
                    require(words[6:12] == expected_effects, ('known effects were erased or invented', label, words, expected_effects))
                    close_errors = [e for e in closes if e['result'] < 0]
                    expected_disposition = 4 if close_errors else (3 if closes else 0)
                    require(words[5] == expected_disposition, 'close certainty differs from observed result')
                    if close_errors:
                        require(words[15] == -close_errors[-1]['result'], 'close errno evidence missing')
                    if label == 'primary-enospc-and-close-eio':
                        require(words[13:16] == [3, errno.ENOSPC, errno.EIO], 'close error erased the earlier write refusal')
                    if corrupt is not None:
                        require(result['source_mutated_by_test'] and result['code'] == source_code,
                                'source mutation did not refuse after preserving known effects')
                values.append(result)
            finally:
                rollback = fixture.rollback()
            result['rollback'] = rollback
        if corrupt is None:
            actual, expected = values
            require((actual['code'], actual['words'][2]) == (expected['code'], expected['words'][2]),
                    ('original kernel outcome differs', label, actual['code'], expected['code']))
            require(normalized(actual['events']) == normalized(expected['events']),
                    ('original kernel sequence differs', label, normalized(actual['events']), normalized(expected['events'])))
        retain({'case': label, 'native': values[0], 'original': values[1] if corrupt is None else None,
                'actual_original_kernel_comparison': corrupt is None, 'python_signal_callback_raised': False})

    one('baseline-publication')
    one('baseline-empty', size=0)
    one('baseline-maximum', size=8192)
    one('baseline-resync', kind='existing', resync=True, size=0)
    for kind in ('existing', 'hardlink', 'symlink', 'dangling-symlink', 'fifo', 'directory', 'invalid-job'):
        one('initial-' + kind, kind=kind)
    for role in ('openat', 'write', 'file-fsync', 'job-fsync'):
        for error in (errno.EINTR, errno.EIO):
            one('publish-' + role + '-' + str(error), inject={'role': role, 'errno': error})
    for role in ('retained-fsync', 'lock-fsync', 'job-fsync'):
        for error in (errno.EINTR, errno.EIO):
            one('resync-' + role + '-' + str(error), kind='existing', resync=True, size=0,
                inject={'role': role, 'errno': error})
    for count in (1, 63, 126):
        one('actual-short-write-' + str(count), inject={'role': 'write', 'short_count': count})
    one('two-short-writes', inject=[{'role': 'write', 'occurrence': 1, 'short_count': 7},
                                    {'role': 'write', 'occurrence': 2, 'short_count': 13}])
    one('zero-write', inject={'role': 'write', 'return_value': 0})
    one('partial-then-zero', inject=[{'role': 'write', 'short_count': 31},
                                   {'role': 'write', 'occurrence': 2, 'return_value': 0}])
    one('partial-then-enospc', inject=[{'role': 'write', 'short_count': 31},
                                     {'role': 'write', 'occurrence': 2, 'errno': errno.ENOSPC}])
    one('partial-then-eintr', inject=[{'role': 'write', 'short_count': 31},
                                    {'role': 'write', 'occurrence': 2, 'errno': errno.EINTR}])
    one('two-eintr-before-write', inject=[{'role': 'write', 'occurrence': 1, 'errno': errno.EINTR},
                                        {'role': 'write', 'occurrence': 2, 'errno': errno.EINTR}])
    for after_real in (False, True):
        for error in (errno.EINTR, errno.EIO):
            one('close-' + str(error) + '-' + str(int(after_real)),
                inject={'role': 'close', 'errno': error, 'after_real': after_real})
    one('primary-enospc-and-close-eio', inject=[{'role': 'write', 'errno': errno.ENOSPC},
                                               {'role': 'close', 'errno': errno.EIO}])
    for role in ('openat', 'write', 'file-fsync', 'close', 'job-fsync'):
        one('source-after-' + role, corrupt={'role': role, 'offset': 64})
    one('source-after-real-short-write', inject={'role': 'write', 'short_count': 17},
        corrupt={'role': 'write', 'offset': 64})
    one('source-after-failure-cleanup', inject={'role': 'write', 'return_value': 0},
        corrupt={'role': 'close', 'offset': 64}, source_code=4)
    for role in ('retained-fsync', 'lock-fsync', 'job-fsync'):
        one('source-after-resync-' + role, kind='existing', resync=True, size=0, corrupt={'role': role})

    fixture = Fixture(args.output / 'private-boundaries')
    try:
        good = request(fixture, b'x')
        frames = [('empty', b''), ('short', good[:63]), ('oversize', good[:64] + bytes(8193)),
                  ('magic', b'INVALID!' + good[8:]), ('version', good[:8] + Q(2) + good[16:]),
                  ('mode', good[:16] + Q(2) + good[24:]), ('job-fd', good[:24] + Q(2**31) + good[32:]),
                  ('retained-fd', good[:32] + Q(1) + good[40:]), ('lock-fd', good[:40] + Q(1) + good[48:]),
                  ('length', good[:48] + Q(0) + good[56:]), ('payload-limit', good[:48] + Q(8193) + good[56:]),
                  ('reserved', good[:56] + Q(1) + good[64:]), ('resync-with-payload', good[:16] + Q(1) + good[24:])]
        for name, wire in frames:
            result = traced_call(owner, wire)
            require(result['code'] == (5 if name in ('empty', 'short', 'oversize') else 2)
                    and not result['events'], 'private frame reached an OS effect')
            require(identities(result['descriptor_inventory_at_entry']) == identities(result['descriptor_inventory_at_return']),
                    'private frame changed fd ownership')
            retain({'case': 'frame-' + name, 'native': result, 'actual_original_kernel_comparison': False})
        for capacity in (0, 127, 129):
            result = traced_call(owner, good, output_size=capacity)
            require(result['code'] == 5 and not result['events'], 'output capacity reached kernel')
            retain({'case': 'output-capacity-' + str(capacity), 'native': result, 'actual_original_kernel_comparison': False})
        for capacity in (0, 9215, 9217):
            result = traced_call(owner, good, workspace_size=capacity)
            require(result['code'] == 5 and not result['events'], 'workspace capacity reached kernel')
            retain({'case': 'workspace-capacity-' + str(capacity), 'native': result, 'actual_original_kernel_comparison': False})
    finally:
        boundary_rollback = fixture.rollback()
    for path, initial in captured.items():
        require(path.read_bytes() == initial, 'terminal source changed')
    report = {'schema': 'hepta.runtime.retirement-fence-publish.kernel-boundaries.v1', 'status': 'PASS',
              'cases': len(records), 'original_kernel_comparisons': sum(r['actual_original_kernel_comparison'] for r in records),
              'native_owner': manifest['native_owner'], 'capsule': PIN(raw),
              'inputs': {str(p): PIN(b) for p, b in captured.items()}, 'observations': records,
              'boundary_fixture_rollback': boundary_rollback, 'terminal_inputs_rechecked': True,
              'python_version': sys.version, 'platform': platform.platform(),
              'owner_interval_markers_observed': True, 'original_kernel_EINTR_compared': True,
              'actual_short_writes_executed': True, 'failed_partial_artifacts_preserved': True,
              'successful_effect_before_source_guard_checked': True, 'uncertain_close_not_retried': True,
              'one_20_second_deadline_per_observation': True, 'python_signal_callback_bridge_qualified': False,
              'full_retirement_readback_or_namespace_qualified': False,
              'public_route_registered': False, 'retirement_fence_owner_complete': False, 'production_qualified': False}
    (args.output / 'QUALIFICATION.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'kernel_cases': len(records)}), flush=True)


if __name__ == '__main__':
    main()
