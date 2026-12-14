#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Generate independent current-catalog requests for the unchanged Rust oracle."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import copy
import hashlib
import json
from pathlib import Path

def witness(schema):
    if 'const' in schema:
        return copy.deepcopy(schema['const'])
    if 'enum' in schema:
        return copy.deepcopy(schema['enum'][0])
    for key in ('oneOf', 'anyOf'):
        if key in schema:
            return witness(schema[key][0])
    kind = schema.get('type')
    if kind == 'object':
        return {key: witness(schema['properties'][key]) for key in schema.get('required', [])}
    if kind == 'array':
        return [witness(schema.get('items', {})) for _ in range(schema.get('minItems', 0))]
    if kind == 'string':
        pattern = schema.get('pattern')
        if pattern == '^[0-9a-f]{64}$':
            return 'a' * 64
        if pattern == '^(0|[1-9][0-9]{0,19})$':
            return '0'
        if pattern == '^hia://artifacts/[A-Za-z0-9][A-Za-z0-9._~-]{0,191}$':
            return 'hia://artifacts/a'
        return 'a' * max(1, schema.get('minLength', 0))
    if kind in ('integer', 'number'):
        return schema.get('minimum', 0)
    if kind == 'boolean':
        return False
    if kind == 'null':
        return None
    raise ValueError('no witness for ' + repr(schema))

def leaves(value, path=()):
    if isinstance(value, dict):
        for key, child in value.items():
            yield from leaves(child, path + (key,))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from leaves(child, path + (index,))
    else:
        yield path, value

def changed(value, path, replacement, remove=False):
    result = copy.deepcopy(value)
    parent = result
    for key in path[:-1]:
        parent = parent[key]
    if remove:
        del parent[path[-1]]
    else:
        parent[path[-1]] = replacement
    return result

def make(catalog, proof):
    cases, seen, bases = [], set(), {}
    def add(tool, direction, value, label, category='predicate', expected=None, raw=None):
        encoded = json.dumps(value, ensure_ascii=False, separators=(',', ':')) if raw is None else raw
        key = (tool, direction, encoded)
        if key in seen:
            return
        seen.add(key)
        item = dict(tool=tool, direction=direction, json=encoded, label=label, category=category)
        if expected is not None:
            item['expected_original'] = expected
        cases.append(item)
    for tool in catalog['tools']:
        name = tool['name']
        inp = witness(tool['inputSchema'])
        out = dict(contract_version='hepta.hia.agent-native.v1', request_id='result-1',
                   status='completed', result=witness(tool['outputSchema']['properties']['result'])) if name != 'hia_verify' else copy.deepcopy(proof)
        for direction, value in [('input', inp), ('output', out)]:
            bases[(name, direction)] = value
            add(name, direction, value, name + '-' + direction + '-baseline', expected=True)
            for key in value:
                add(name, direction, changed(value, (key,), None, True), name + '-' + direction + '-omit-' + key)
            add(name, direction, dict(value, unexpected_field=True), name + '-' + direction + '-unknown-field', expected=False)
            for index, wrong in enumerate([None, False, True, 0, '', [], {}]):
                add(name, direction, wrong, name + '-' + direction + '-root-type-' + str(index), expected=False)
            for index, (path, leaf) in enumerate(list(leaves(value))[:8]):
                alternatives = [None, False] if isinstance(leaf, str) else ['wrong-type', None]
                for j, alternative in enumerate(alternatives):
                    add(name, direction, changed(value, path, alternative), name + '-' + direction + '-leaf-' + str(index) + '-' + str(j))
        props = tool['outputSchema']['properties']
        for status in ('accepted', 'rejected', 'unknown'):
            value = dict(contract_version='hepta.hia.agent-native.v1', request_id='result-1', status=status)
            if status in ('accepted', 'unknown'):
                value['operation'] = witness(props['operation'])
            if status in ('rejected', 'unknown'):
                value['error'] = witness(props['error'])
            add(name, 'output', value, name + '-output-' + status, expected=True)
            add(name, 'output', dict(value, result={}), name + '-output-' + status + '-hidden-result', expected=False)
    for name in ('hia_read', 'hia_candidate', 'hia_verify', 'hia_adopt'):
        value = bases[(name, 'input')]
        for path in [('catalog_sha256',), ('context', 'id')] if 'context' in value else [('catalog_sha256',), ('artifact', 'id'), ('artifact', 'uri')]:
            old = value
            for key in path:
                old = old[key]
            for suffix in ('\n', '\r', '\r\n', '\0', '雪'):
                add(name, 'input', changed(value, path, old + suffix), name + '-strict-pattern-' + '-'.join(path) + '-' + repr(suffix), expected=False)
    value = bases[('hia_adopt', 'input')]
    for number in ['0', '1', '9999999999999999999', '10000000000000000000', '18446744073709551614',
                   '18446744073709551615', '18446744073709551616', '18446744073709551619', '184467440737095516150',
                   '99999999999999999999', '01', '-0', '+1', '', '0\n', '18446744073709551615\n']:
        add('hia_adopt', 'input', changed(value, ('expected_current', 'generation'), number), 'u64-decimal-' + repr(number))
    for name, path in [('hia_describe', ('max_bytes',)), ('hia_context', ('budget', 'max_model_tokens'))]:
        value = bases[(name, 'input')]
        for number in ['-0', '0', '1', '511', '512', '65536', '65537', '100000000', '100000001',
                       '512.0', '512e0', '5.12e2', '512.00000000000001', '511.99999999999999',
                       '0.0000000000000000000000000000000000000', '-0.0', '1e-999999', '-1e-999999',
                       '1e309', '18446744073709551615', '18446744073709551616']:
            marked = changed(value, path, '__NUMBER_LITERAL__')
            raw = json.dumps(marked, ensure_ascii=False, separators=(',', ':')).replace('"__NUMBER_LITERAL__"', number)
            add(name, 'input', None, 'numeric-' + name + '-' + number, raw=raw)
    candidate = bases[('hia_candidate', 'input')]
    for fmt in ('hia-asm.v1', 'core-json', 'core-workspace-json.v1', 'core-workspace-json.v2'):
        add('hia_candidate', 'input', changed(candidate, ('change', 'format'), fmt), 'candidate-format-' + fmt, expected=fmt != 'core-workspace-json.v2')
    fields = ('typed_scalar_workspace_profile', 'typed_scalar_workspace_graph_manifest',
              'typed_scalar_workspace_graph_manifest_sha256', 'typed_scalar_workspace_object_manifest',
              'typed_scalar_workspace_object_manifest_sha256', 'typed_scalar_workspace_linker_manifest',
              'typed_scalar_workspace_linker_manifest_sha256')
    for field in fields:
        add('hia_candidate', 'input', dict(candidate, **{field: '/caller-field'}), 'candidate-owner-outer-' + field, expected=False)
        value = copy.deepcopy(candidate);value['change'][field] = '/caller-field'
        add('hia_candidate', 'input', value, 'candidate-owner-nested-' + field, expected=False)
    for name in ('hia_evaluate', 'hia_adopt'):
        for profile in ('selfhost-scalar-shared-execution-v1', 'selfhost-scalar-leaf-execution-v1', 'unreviewed'):
            value = copy.deepcopy(bases[(name, 'output')]);value['result']['selfhost_execution_profile'] = profile
            add(name, 'output', value, name + '-execution-profile-' + profile, expected=profile != 'unreviewed')
    emit = bases[('hia_emit', 'output')]
    for backend in ('hia-direct', 'hia-selfhost', 'hia-native-arm64', 'hia-native-typed-modules'):
        for linked in (False, True):
            for delivery in (None, 'selfhost-scalar-shared-v1', 'selfhost-scalar-leaf-v1'):
                for typed in (False, True):
                    value = copy.deepcopy(emit)
                    value['result'].update(codegen_backend=backend, linker_used=linked)
                    if delivery:
                        value['result']['selfhost_delivery_profile'] = delivery
                    if typed:
                        value['result'].update(typed_scalar_workspace_profile='hepta.hia.agent.typed-scalar-workspace-elf.v1',
                                               target_triple='x86_64-unknown-linux-gnu', object_format='elf')
                    add('hia_emit', 'output', value, 'emit-branch-' + repr((backend, linked, delivery, typed)))
    typed_emit = copy.deepcopy(emit)
    typed_emit['result'].update(codegen_backend='hia-native-typed-modules', linker_used=True,
        typed_scalar_workspace_profile='hepta.hia.agent.typed-scalar-workspace-elf.v1',
        target_triple='x86_64-unknown-linux-gnu', object_format='elf')
    typed_proof = copy.deepcopy(proof)
    typed_proof['result'].update(typed_scalar_workspace_profile='hepta.hia.agent.typed-scalar-workspace-elf.v1',
                               target_triple='x86_64-unknown-linux-gnu', object_format='elf')
    for name, value in [('hia_emit', typed_emit), ('hia_verify', typed_proof)]:
        add(name, 'output', value, name + '-typed-complete', expected=True)
        for field in ('typed_scalar_workspace_profile', 'target_triple', 'object_format'):
            add(name, 'output', changed(value, ('result', field), None, True), name + '-typed-missing-' + field, expected=False)
            add(name, 'output', changed(value, ('result', field), 'unreviewed'), name + '-typed-invalid-' + field, expected=False)
        for field in ('hosted_scalar_object_owner_profile', 'selfhost_delivery_profile'):
            invalid = copy.deepcopy(value);invalid['result'][field] = 'unreviewed'
            add(name, 'output', invalid, name + '-typed-mixed-' + field, expected=False)
    for field in proof['result']['checks'][0]:
        value = changed(proof, ('result', 'checks', 0, field), None, True)
        add('hia_verify', 'output', value, 'proof-missing-' + field)
    for status in ('proved', 'refuted', 'unknown', 'unsupported', 'not_run'):
        add('hia_verify', 'output', changed(proof, ('result', 'checks', 0, 'status'), status), 'proof-status-' + status, expected=True)
    for claim in ('core_admission', 'encoding_check', 'behavior_equivalence', 'lowering_refinement'):
        value = copy.deepcopy(typed_proof)
        value['result']['checks'][0]['claim'] = claim;value['result']['checks'][0]['property']['id'] = claim
        add('hia_verify', 'output', value, 'typed-proof-claim-' + claim, expected=claim == 'core_admission')
    for field in ('global_safety_proved', 'execution_authority_granted'):
        add('hia_verify', 'output', changed(proof, ('result', 'checks', 0, field), True), 'proof-escalated-' + field, expected=False)
    for text, label in [('x' * 65536, 'ascii-max'), ('\0' * 65536, 'control-max'), ('🌍' * 65536, 'astral-max'),
                        ('x' * 65537, 'ascii-over'), ('🌍' * 65537, 'astral-over')]:
        value = copy.deepcopy(bases[('hia_artifact', 'input')]);value['source'] = dict(kind='utf8', text=text)
        add('hia_artifact', 'input', value, 'artifact-' + label, category='large-boundary', expected=not label.endswith('over'))
    raw = json.dumps(bases[('hia_describe', 'input')], separators=(',', ':'))
    add('hia_describe', 'input', None, 'raw-whitespace-over-serialized-bound', category='large-boundary', expected=True, raw=' ' * 524289 + raw)
    for raw, label in [('{"section":"manifest","section":"backend"}', 'duplicate-decoded-key'),
                       ('{"section":"manifest","se\\u0063tion":"backend"}', 'duplicate-escaped-key'),
                       ('{"section":"manifest","cursor":"\\ud800"}', 'lone-surrogate'),
                       ('{"section":"manifest",}', 'trailing-comma')]:
        add('hia_describe', 'input', None, label, category='strict-json-guard', raw=raw)
    return cases

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog', type=Path, required=True)
    parser.add_argument('--proof', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    raw = args.catalog.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == 'ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29'
    proof = args.proof.read_bytes()
    assert hashlib.sha256(proof).hexdigest() == '50594b03d27e87c4522204684cfa7a160fa387f614b1fdab5555174b03f33804'
    cases = make(json.loads(raw), json.loads(proof))
    assert len({x['label'] for x in cases}) == len(cases)
    args.output.mkdir(parents=True, exist_ok=False)
    encoded = ''.join(json.dumps(x, ensure_ascii=True, sort_keys=True) + '\n' for x in cases).encode()
    (args.output / 'requests.jsonl').write_bytes(encoded)
    summary = dict(schema='hepta.runtime.current-tool-schema.corpus.v1', cases=len(cases),
        distinct_request_triples=len({(x['tool'], x['direction'], x['json']) for x in cases}),
        payload_bytes=len(encoded), sha256=hashlib.sha256(encoded).hexdigest(),
        categories={kind: sum(x['category'] == kind for x in cases) for kind in sorted({x['category'] for x in cases})},
        original_rust_executed=False, native_executed=False)
    (args.output / 'CORPUS.json').write_text(json.dumps(summary, sort_keys=True, indent=2) + '\n')
    print(json.dumps(summary, sort_keys=True), flush=True)

if __name__ == '__main__':
    main()
