# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze every original graph transition; never run an Actor or graph DP."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import time
from transition_contract import TARGET, state, event, edges, output, reference, decode
from generate_transition import source_text
from negative_cases import append_negative_cases

ROOT = Path(__file__).resolve().parent
PROGRAM_SHA = '704b98950580cdff49f406718e6411b5b2265a9848897fdb3184de7f43ac52c8'


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def put(path, value):
    raw = value if type(value) is bytes else encode(value)
    with path.open('xb') as stream:
        stream.write(raw)
    return pin(raw)


def main():
    start, wall = time.process_time(), time.monotonic()
    raw = (ROOT.parent / 'root_lottery_v1/bundle/PROGRAM.private.json').read_bytes()
    if pin(raw)['sha256'] != PROGRAM_SHA:
        raise ValueError('original complete graph differs')
    nodes = json.loads(raw)['nodes']
    if len(nodes) != 396:
        raise ValueError('wrong graph extent')
    cases, tags, continuations = [], [], []

    def add(name, args, expected, category):
        if reference(args) != expected:
            raise AssertionError('fixed expectation differs: ' + name)
        decode(expected)
        tags.append({'name': name, 'category': category})
        cases.append({'function': TARGET, 'arguments': args,
                      'expected': {'status': 'returned', 'values': [expected]}})

    edge_count = 0
    for n, row in enumerate(nodes):
        t, m = row['tick'], row['legal_mask']
        if not 0 <= t <= 6 or (t == 6) != (m == 49):
            raise ValueError('source tick/mask outside frozen domain')
        for a in range(6):
            if not m & (1 << a):
                continue
            children = [e['child'] for e in row['branches'].get(str(a), [])]
            if a in (0, 4, 5) and children or a in (1, 2, 3) and len(children) not in (1, 3):
                raise ValueError('source branch multiplicity changed')
            eword = edges(children)
            add(f'node{n}-action{a}-issue', [state(n, t, t, m, a), event(0, t), eword],
                output(n, t, t, a, 0, 1), 'all_legal_issues')
            if not children:
                add(f'node{n}-action{a}-terminal', [state(n, t, t, m, a, ticket=1), event(1, t), eword],
                    output(n, t, t, a, 1, 2), 'all_legal_terminals')
            else:
                continuations.append((n, t, m, a, children))
                for child in children:
                    if nodes[child]['tick'] != t + 1:
                        raise ValueError('source edge fails tick+1')
                    edge_count += 1
                    add(f'node{n}-action{a}-child{child}',
                        [state(n, t, t, m, a, ticket=1), event(1, t, child, t + 1), eword],
                        output(child, t + 1, t + 1, a, 0, 2), 'all_legal_edges')
    if edge_count != 437 or len(continuations) != 265:
        raise ValueError('original complete edge inventory changed')
    append_negative_cases(add, cases[0]['arguments'], continuations)
    if len(cases) > 4096:
        raise ValueError('case budget exceeded; truncation is forbidden')
    future = [0, 1]
    for category in sorted(set(t['category'] for t in tags)):
        i = next(i for i, tag in enumerate(tags) if tag['category'] == category)
        if i not in future:
            future.append(i)
    for code in range(1, 8):
        i = next(i for i, case in enumerate(cases) if case['expected']['values'][0] == code)
        if i not in future:
            future.append(i)
    document = {'schema': 'hepta.hia.agent.workload.v1', 'cases': cases,
                'warmup_iterations': 0, 'repetitions': 1}
    source = source_text().encode()
    files = {'transition.hia': put(ROOT / 'transition.hia', source),
             'WORKLOAD.private.json': put(ROOT / 'WORKLOAD.private.json', document),
             'CASE_TAGS.private.json': put(ROOT / 'CASE_TAGS.private.json', tags)}
    result = {'schema': 'hepta-trajectory-input-preparation-v1', 'completed': True,
        'program': pin(raw), 'nodes': 396, 'continuation_actions': 265, 'edges': edge_count,
        'cases': len(cases), 'categories': dict(Counter(x['category'] for x in tags)),
        'future_lease_case_indices': future, 'future_lease_cases': len(future),
        'reference_only_calls': len(cases), 'new_native_model_DP_gradient_world_calls': [0] * 5,
        'files': files, 'source_operations_and_terminators': sum(x.startswith('  ') for x in source.decode().splitlines()),
        'blocks': sum(x.startswith('block ') for x in source.decode().splitlines()),
        'self_CPU_seconds': time.process_time() - start, 'wall_seconds': time.monotonic() - wall}
    put(ROOT / 'INPUT_PREPARATION.json', result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
