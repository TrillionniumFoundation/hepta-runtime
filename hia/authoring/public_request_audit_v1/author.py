#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author closed request metadata parameters and the private native query ABI.

This creates actual HIA policy components. The query packet does not manufacture
a caller lease or a trusted owner. Root transport, shared audit admission and
completion must supply those capabilities before any public route is registered.
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import stat
import types

HERE = 'authoring/public_request_audit_v1/'
BASE = 'native/multi_read_params.hepta'
BASE_COMPOSITION = 'native/multi_read_params_composition.json'
BASE_PIN = {'bytes': 294556, 'sha256': '02ed47eee61c4b899234ee084c54f8e6a2d8eb0dee74869821e099b0449d879c'}
SUPPORT = 'authoring/public_publication_v1/source_support.py'
SUPPORT_PIN = {'bytes': 10613, 'sha256': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
TARGET = '0d6496483b0119bc8a55ee08779ac4e4d4ec0366'
TARGET_TREE = 'd6b9a47719781b41a9660420ba44b2311b9ef63f'


def require(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def ordinary(path):
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, 'canonical ordinary source required: ' + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    require(all(getattr(before, name) == getattr(after, name) for name in
                ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')),
            'source changed while being captured: ' + str(path))
    return raw


def literals():
    values = {1: b'missing field `after_id`', 2: b'missing field `limit`',
        3: b'invalid type: ', 4: b', expected ', 5: b'a string', 6: b'a boolean',
        7: b'string or map', 8: b'invalid value: map, expected map with a single key',
        9: b'unit', 10: b'unknown variant `', 11: b'`, expected one of ',
        14: b'unknown field `', 16: b'invalid value: ', 17: b'u16', 18: b'a sequence'}
    text = '\ndef literal(w:mutbuf,o:mutbuf,code:u64) -> u64:\n'
    for code, raw in sorted(values.items()):
        text += '    if code==' + str(code) + ':\n'
        text += ''.join('        emit(w,o,' + str(byte) + ')\n' for byte in raw)
        text += '        return 0\n'
    text += '    if code==15:\n        if get(w,824)==5:\n'
    text += ''.join('            emit(w,o,' + str(byte) + ')\n'
                    for byte in b'`, there are no fields')
    text += '        else:\n'
    text += ''.join('            emit(w,o,' + str(byte) + ')\n'
                    for byte in b'`, expected one of `after_id`, `limit`')
    return text + '    return 0\n'


def derive(runtime, hepta):
    runtime, hepta = Path(runtime).resolve(strict=True), Path(hepta).resolve(strict=True)
    captured = {}

    def read(name):
        raw = ordinary(runtime / name)
        require(name not in captured or captured[name] == raw, 'source changed: ' + name)
        captured[name] = raw
        return raw

    inputs = json.loads(read(HERE + 'INPUTS.json'))
    require(inputs['target_commit'] == TARGET and inputs['target_tree'] == TARGET_TREE,
            'selected complete migration target differs')
    for name, expected in inputs['files'].items():
        require(pin(read(name)) == expected, 'retained query source differs: ' + name)
    require(pin(read(BASE)) == BASE_PIN and pin(read(SUPPORT)) == SUPPORT_PIN,
            'complete retained parser or authoring support differs')
    support = types.ModuleType('request_audit_pinned_authoring')
    support.__file__ = str(runtime / SUPPORT)
    exec(compile(captured[SUPPORT], support.__file__, 'exec', dont_inherit=True), support.__dict__)
    api = support.tools(hepta)
    source = captured[BASE]
    aliases = json.loads(read(BASE_COMPOSITION))['aliases']
    before = api[3](source).as_dict()
    pseudo = read(HERE + 'params.pseudo').decode() + literals()
    constants = {'INVALID': 0xffffffff, 'CAPACITY': 0xfffffffe, 'MAXIMUM': (1 << 64) - 1,
        'META': 65536, 'REQUEST': support.WORD('RQAPQ001'), 'RESPONSE': support.WORD('RQAPR001'),
        'AFTER_HEAD': int.from_bytes(b'"after_i', 'little')}
    raw, names, proof = support.compile_delta(api, source, aliases, pseudo, constants,
                                             'runtime_public_request_audit_params_v1')
    generated = {aliases[node.name] for node in ast.parse(pseudo).body}
    after = api[3](raw).as_dict()
    require(set(proof['generated_functions']) == generated, 'parameter function domain differs')
    old = {function['name']: function for function in before['functions']}
    require(len(after['functions']) == len(before['functions']), 'unexpected parameter helper')
    inverse = copy.deepcopy(after)
    inverse['module'] = before['module']
    inverse['functions'] = [copy.deepcopy(old[f['name']]) if f['name'] in generated else f
                            for f in after['functions']]
    require(api[4](inverse).encode() == source, 'complete original parameter inverse differs')
    proof.update(schema='hepta.runtime.public-request-audit-params.v1', aliases=names,
        baseline=BASE_PIN, baseline_composition=pin(captured[BASE_COMPOSITION]),
        pseudo=pin(read(HERE + 'params.pseudo')), constants=constants,
        target_commit=TARGET, target_tree=TARGET_TREE,
        operation_names={'3': 'request_history', '4': 'request_archive', '5': 'usage_stats'},
        exact_closed_fields={'3': ['after_id', 'limit'], '4': ['after_id', 'limit'], '5': []},
        limit_type='Option<u16>', default_limit=32, semantic_page_limit_enforced_by_query_packet=True,
        whole_original_source_inverse_exact=True, native_executed=False,
        root_audit_lifecycle_integrated=False, public_route_registered=False,
        public_route_qualified=False, complete_cold_qualified=False, installed_qualified=False)
    outputs = {'public_request_audit_params_v1.hepta': raw,
               'public_request_audit_params_v1_composition.json': encode(proof)}

    pseudo = read(HERE + 'query_packet.pseudo').decode()
    constants = {'INVALID': 0xffffffff, 'SHORT': 0xfffffffe,
        **{name: support.WORD(value) for name, value in {
            'REQUEST': 'PRAQRY01', 'CONTEXT': 'PRACTX01', 'OWNER': 'HROWR001',
            'PARAMS': 'RQAPR001', 'HISTORY': 'HIAAHQ01',
            'ARCHIVE': 'HIARQY02', 'USAGE': 'HIAUSQ02'}.items()}}
    raw, names, proof = support.compile_new(api, source,
        {name: aliases[name] for name in ('load', 'put')}, pseudo, constants,
        'runtime_public_request_audit_query_packet_v1')
    proof.update(schema='hepta.runtime.public-request-audit-query-packet.v1', aliases=names,
        baseline=BASE_PIN, pseudo=pin(read(HERE + 'query_packet.pseudo')), constants=constants,
        packet_bytes='512 plus exact private state-root bytes', metadata_page_limit=[1, 32],
        worker_slot_count=32, native_scope='stdio', owner_projection='slot 56 HROWR001',
        original_daemon_authority_retained=True, original_query_seconds=3,
        deadline_origin='caller-established original deadline; encoding never renews it',
        public_parameters_cannot_supply_owner_or_context=True,
        kernel_lease_established_by_this_component=False, native_executed=False,
        root_transport_integrated=False, root_audit_lifecycle_integrated=False,
        public_route_registered=False, public_route_qualified=False,
        complete_cold_qualified=False, installed_qualified=False)
    outputs.update({'public_request_audit_query_packet_v1.hepta': raw,
                    'public_request_audit_query_packet_v1_composition.json': encode(proof)})

    pseudo = read(HERE + 'query_response.pseudo').decode()
    constants = {'INVALID': 0xffffffff, 'SHORT': 0xfffffffe,
        **{name: support.WORD(value) for name, value in {
            'REQUEST': 'PRARES01', 'RESPONSE': 'RQAQR001', 'CONTROL': 'HIAAUO01',
            'HISTORY': 'HIAAHO01', 'ARCHIVE_OLD': 'HIARQO01', 'USAGE_OLD': 'HIAUSO01',
            'ARCHIVE': 'HIARQO02', 'USAGE': 'HIAUSO02'}.items()}}
    raw, names, proof = support.compile_new(api, source,
        {name: aliases[name] for name in ('load', 'put')}, pseudo, constants,
        'runtime_public_request_audit_query_response_v1')
    proof.update(schema='hepta.runtime.public-request-audit-query-response.v1', aliases=names,
        baseline=BASE_PIN, pseudo=pin(read(HERE + 'query_response.pseudo')), constants=constants,
        original_daemon_reply_maximum=65600, exact_body_preserved=True,
        history_valid_predecessor_disposition='drain under the same original channel lease',
        private_metadata_wrong_generation_disposition='refuse; never consume as current reply',
        query_deadline_renewed=False, native_executed=False,
        root_transport_integrated=False, root_audit_lifecycle_integrated=False,
        scope_annotation_integrated=False, public_route_registered=False,
        public_route_qualified=False, complete_cold_qualified=False, installed_qualified=False)
    outputs.update({'public_request_audit_query_response_v1.hepta': raw,
                    'public_request_audit_query_response_v1_composition.json': encode(proof)})
    author = read(HERE + 'author.py')
    for name, raw in captured.items():
        require(ordinary(runtime / name) == raw, 'source changed at terminal readback: ' + name)
    relation = {'schema': 'hepta.runtime.public-request-audit-source-components.v1',
        'author': pin(author), 'target_commit': TARGET, 'target_tree': TARGET_TREE,
        'inputs': {name: pin(raw) for name, raw in captured.items()},
        'outputs': {name: pin(raw) for name, raw in outputs.items()},
        'native_executed': False, 'root_audit_lifecycle_integrated': False,
        'public_route_registered': False, 'public_route_qualified': False,
        'complete_cold_qualified': False, 'installed_qualified': False}
    outputs['COMPONENTS.json'] = encode(relation)
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    outputs = derive(args.runtime, args.hepta)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in outputs.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: pin(raw) for name, raw in outputs.items()}, sort_keys=True))


if __name__ == '__main__':
    main()
