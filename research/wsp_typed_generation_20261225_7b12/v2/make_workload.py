# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed finite cases with an independently written decision table.

Expected words below do not call generation_contract.reference or the generator.
They are fixture semantics, not a universal compiler refinement proof.
"""
import json
from pathlib import Path

Q = (1 << 28) - 1
ERROR = 1 << 63
TARGET = 'hia_weight_generation_v1'
TABLE = {1: ({0}, 1823, 1, 1, 1), 2: ({1}, 1055, 2, 0, 0),
         3: ({2}, 1087, 3, 0, 0), 4: ({2}, 1119, 0, 0, 0),
         5: ({3}, 1087, 0, 0, 0), 6: ({0, 1, 2, 3, 5}, 135, 4, 0, 1),
         7: ({4}, 1823, 0, 1, 1)}


def expected(a, b, control):
    if a >= 1 << 60 or b >= 1 << 60 or a % 16 > 5 or b % 16 > 5:
        return ERROR + 1
    if a != b:
        return ERROR + 2
    op = control % 256
    if control >= 1 << 20 or op not in TABLE:
        return ERROR + 3
    allowed, required, phase, dg, de = TABLE[op]
    if a % 16 not in allowed:
        return ERROR + 4
    if (control // 256) % 4096 != required:
        return ERROR + 5
    generation = (a // 16) % (1 << 28)
    epoch = (a // (1 << 32)) % (1 << 28)
    if generation + dg > Q or epoch + de > Q:
        return ERROR + 6
    return phase + (generation + dg) * 16 + (epoch + de) * (1 << 32)


def cases():
    rows = []
    def add(tag, a, b, c):
        assert all(type(v) is int and 0 <= v < 1 << 64 for v in (a, b, c))
        rows.append({'tag': tag, 'function': TARGET, 'arguments': [a, b, c],
                     'expected': {'status':'returned', 'values':[expected(a, b, c)]}})
    for op, (phases, facts, _, _, _) in TABLE.items():
        control = op + facts * 256
        for phase in range(6):
            add(f'phase_{op}_{phase}', phase, phase, control)
        phase = min(phases)
        for n, (g, e) in enumerate(((Q, Q), (Q - 1, Q - 1), (Q, 0), (0, Q), (17, 29))):
            value = phase + g * 16 + e * (1 << 32)
            add(f'counter_{op}_{n}', value, value, control)
        for bit in range(12):
            add(f'facts_{op}_{bit}', phase, phase, op + (facts ^ (1 << bit)) * 256)
        for label, other in (('phase', (phase + 1) % 6), ('generation', phase + 16),
                             ('epoch', phase + (1 << 32))):
            add(f'stale_{op}_{label}', phase, other, control)
    for value in list(range(6, 16)) + [1 << n for n in range(60, 64)]:
        add(f'bad_current_{value}', value, 0, 1 + 1823 * 256)
        add(f'bad_expected_{value}', 0, value, 1 + 1823 * 256)
    for i, control in enumerate([0, 8, 255, 256, 1 << 20, (1 << 64) - 1,
                                *[(1 + 1823 * 256) | (1 << n) for n in range(20, 30)]]):
        add(f'bad_control_{i}', 0, 0, control)
    assert len(rows) == 226 and len({x['tag'] for x in rows}) == len(rows)
    return rows


def workload():
    return {'schema': 'hepta.hia.agent.workload.v1',
            'cases': [{k:v for k,v in row.items() if k != 'tag'} for row in cases()],
            'warmup_iterations':0, 'repetitions':1}


if __name__ == '__main__':
    root = Path(__file__).resolve().parent
    for name, value in [('WORKLOAD.json', workload()), ('CASE_TAGS.json', cases())]:
        with (root / name).open('x') as stream:
            json.dump(value, stream, sort_keys=True, separators=(',', ':'))
            stream.write('\n')
