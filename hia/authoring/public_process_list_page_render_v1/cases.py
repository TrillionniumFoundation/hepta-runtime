# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Typed page inputs and bounded differential campaigns; no renderer model."""
from __future__ import annotations
import copy
import struct

REQUEST = int.from_bytes(b'PJPRQ001', 'little')
MAX = (1 << 64) - 1


def base(count=0, captured=False):
    rows = [{'id': 'job-' + str(index).zfill(6), 'host': 'rog',
             'created_unix_ms': index * 7 + 1,
             'execution_mode': 'isolated' if index % 2 == 0 else 'operator',
             'launch_state': 'launched'} for index in range(count)]
    return {'name': 'base', 'rows': rows, 'source_records': count + 5,
            'token': '0123456789abcdef' * 4, 'fingerprint': 'fedcba9876543210' * 4,
            'observation': [101, 110, 9], 'content': [105, 110, 5],
            'capture': [100, 104, 4, 1, 2] if captured else None,
            'validation': None, 'lease': [110, 299991, 17, 300], 'lease_projected': False, 'lease_json': None,
            'limit': None, 'after': None}


def semantic_cases():
    result = []
    for count in (0, 1, 2, 7, 128, 129, 257):
        for captured in (False, True):
            value = base(count, captured)
            positions = [None, 'before', 'job-999999']
            if count:
                positions += [value['rows'][0]['id'], value['rows'][count // 2]['id'], value['rows'][-1]['id']]
            positions = list(dict.fromkeys(positions))
            for limit in (None, 1, 2, 127, 128):
                for after in positions:
                    case = copy.deepcopy(value)
                    case.update(name='selection-domain', limit=limit, after=after)
                    result.append(case)
    for scalar in list(range(256)) + [0x7ff, 0x800, 0xd7ff, 0xe000, 0xffff, 0x10000, 0x10ffff, 0x2028, 0x2029, 0x1f642]:
        case = base(2, scalar % 2 == 1)
        case.update(name='typed-string-scalar-' + str(scalar), limit=1)
        case['rows'][0]['host'] = '前' + chr(scalar) + '後'
        case['rows'][0]['launch_state'] = '\\"' + chr(scalar) + '\n'
        result.append(case)
    for value in (0, 1, 9, 10, (1 << 53) - 1, 1 << 53, 1 << 63, MAX):
        for captured in (False, True):
            case = base(3, captured)
            case.update(name='u64-projection-' + str(value), limit=2,
                        observation=[value] * 3, content=[value] * 3,
                        validation=[value] * 3, source_records=value)
            case['lease'] = [value, 300000 if value else 0, value, 300]
            case['capture'] = [value] * 5 if captured else None
            for row in case['rows']:
                row['created_unix_ms'] = value
            result.append(case)
    for captured in (False, True):
        for unit in ('a', '"', '\x00'):
            for count, width in ((2, 40000), (4, 20000), (9, 4096), (128, 512)):
                case = base(count, captured)
                case['name'] = 'wire-shrink-' + str(ord(unit)) + '-' + str(count)
                for row in case['rows']:
                    row['launch_state'] = unit * width
                result.append(case)
        case = base(2, captured)
        case['name'] = 'cursor-error-before-wire-budget'
        case['after'] = 'missing'
        case['rows'][0]['launch_state'] = 'a' * 70000
        result.append(case)
    case = base(3, True)
    case['name'] = 'id-prefix-order'
    for row, name in zip(case['rows'], ('a', 'a-', 'a@b.C_9-z'), strict=True):
        row['id'] = name
    case['after'] = 'a-'
    result.append(case)
    for value in (None, True, False, 0, MAX, 1.25, 'plain', {'z': [None, '用户', '\x00'], 'a': {'b': 2}}, 'a' * 70000):
        for count in (0, 2):
            case = base(count, count == 2)
            case.update(name='arbitrary-original-lease-value', lease_projected=True, lease_json=value)
            result.append(case)
    return result


UNITS = ('a', '"', '\\', '\n', '\x00', '中', '🙂')


def calibration_cases():
    result = []
    for captured in (False, True):
        for unit in ('', *UNITS):
            case = base(1, captured)
            case['name'] = 'actual-sdk-budget-calibration'
            case['rows'][0]['launch_state'] = unit
            result.append(case)
    return result


def budget_cases(calibration, observed):
    result = []
    for captured_index, captured in enumerate((False, True)):
        begin = captured_index * (1 + len(UNITS))
        baseline = observed[begin]
        if baseline['status'] != 'ok':
            raise ValueError('original budget calibration refused its empty scalar')
        for offset, unit in enumerate(UNITS, 1):
            measured = observed[begin + offset]
            if measured['status'] != 'ok':
                raise ValueError('original budget calibration refused its scalar')
            cost = measured['wire_bytes'] - baseline['wire_bytes']
            if cost <= 0:
                raise ValueError('original scalar has no positive wire extent')
            for target in (65535, 65536, 65537):
                count, filler = divmod(target - baseline['wire_bytes'], cost)
                case = copy.deepcopy(calibration[begin])
                case['name'] = 'exact-original-wire-budget-' + str(target)
                case['desired_wire_bytes'] = target
                case['rows'][0]['launch_state'] = unit * count + 'a' * filler
                result.append(case)
    return result


def frame(case):
    rows = case['rows']
    raw = bytearray(280 + 64 * len(rows))
    def text(value):
        data = value.encode()
        if not data:
            return 0, 0
        offset = len(raw)
        raw.extend(data)
        return offset, len(data)
    after, after_size = text(case['after'] or '')
    token, token_size = text(case['token'])
    fingerprint, fingerprint_size = text(case['fingerprint'])
    lease, lease_size = 0, 0
    if case['lease_projected']:
        projection = case['lease_projection']
        lease, lease_size = len(raw), len(projection)
        raw.extend(projection)
    for index, row in enumerate(rows):
        identity, identity_size = text(row['id'])
        host, host_size = text(row['host'])
        state, state_size = text(row['launch_state'])
        struct.pack_into('<8Q', raw, 280 + 64 * index, row['created_unix_ms'],
                         {'isolated': 0, 'operator': 1}[row['execution_mode']],
                         identity, identity_size, host, host_size, state, state_size)
    words = [REQUEST, 128 if case['limit'] is None else case['limit'], int(case['capture'] is not None),
             int(case['validation'] is not None), int(case['after'] is not None), after, after_size,
             len(rows), token, token_size, fingerprint, fingerprint_size, case['source_records'],
             *case['lease'], *case['observation'], *case['content'], *(case['validation'] or [0] * 3),
             *(case['capture'] or [0] * 5), int(case['lease_projected']), lease, lease_size, 0]
    if len(words) != 35:
        raise ValueError('typed render header extent differs')
    struct.pack_into('<35Q', raw, 0, *words)
    return bytes(raw)
