#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose process_list over retained HIA request/continuation ownership.

Authoring produces HIA source only. The installed configuration supplies its
exact host lookup and canonical state root; tool arguments cannot choose paths.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
def derive(runtime, hepta):
    support_path = runtime / 'authoring/public_publication_v1/source_support.py'
    support_raw = support_path.read_bytes()
    spec = importlib.util.spec_from_file_location('process_list_gateway_source', support_path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(support_raw, str(support_path), 'exec', dont_inherit=True), support.__dict__)
    api = support.tools(hepta)
    source_path = runtime / 'native/extract_gateway.hepta'
    original = source_path.read_bytes()
    composition_path = runtime / 'native/extract_gateway_composition.json'
    composition_raw = composition_path.read_bytes()
    composition = json.loads(composition_raw)
    support.require(support.identity(original) == composition['source'],
                    'complete continuation source differs from its composition')
    private_names = {'HEXWGQ02': 'PJLWGQ02', 'HEXWGQ03': 'PJLWGQ03',
                     'HEXWGS01': 'PJLWGS01', 'HEXWGA01': 'PJLWGA01'}
    renamed, changes = support.renamed(api, original, private_names,
                                       'runtime_public_process_list_gateway_v1')
    constants = {'INVALID': 0xffffffff, 'MAXIMUM': (1 << 64) - 1,
        **{key: support.WORD(value) for key, value in {
            'PARAMS_REQUEST': 'PJPRQ001', 'PARAMS_RESULT': 'PJPRR001',
            'MESSAGE': 'HRCFGM01', 'CONFIG_REQUEST': 'HRCFGQ01',
            'HOST_RESULT': 'HRCFHOST', 'REGISTRY_REQUEST': 'PJRGQ001'}.items()}}
    pseudo_path = HERE / 'list_gateway.pseudo'
    pseudo = pseudo_path.read_bytes()
    raw, names, proof = support.compile_delta(api, renamed, composition['aliases'],
        pseudo.decode(), constants, 'runtime_public_process_list_gateway_v1')
    inputs = {'authoring/public_publication_v1/source_support.py': support.identity(support_raw),
              'native/extract_gateway.hepta': support.identity(original),
              'native/extract_gateway_composition.json': support.identity(composition_raw),
              'authoring/public_process_v1/list_gateway.pseudo': support.identity(pseudo),
              'authoring/public_process_v1/author_list_gateway.py': support.identity(Path(__file__).read_bytes())}
    proof.update(schema='hepta.runtime.public-process.list-gateway-author.v1', aliases=names,
        baseline=support.identity(original), private_magic_changes=changes, source_inputs=inputs,
        local_children=['typed-process-params', 'installed-configuration', 'native-list-registry'],
        operation_order=['typed-process-list', 'optional-exact-host-lookup',
                         'installed-state-root', 'complete-native-registry'],
        config_queries=[4, 6], tool_argument_path_authority=False,
        original_continuation_and_growth_retained=True, native_executed=False,
        public_route_qualified=False, whole_runtime_replaced=False, old_stack_removed=False)
    for path, identity in inputs.items():
        source = HERE / Path(path).name if path.startswith('authoring/public_process_v1/') else runtime / path
        support.require(support.identity(source.read_bytes()) == identity,
                        'source changed during authoring: ' + path)
    return {'public_process_list_gateway_v1.hepta': raw,
            'public_process_list_gateway_v1_composition.json': support.ENCODE(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    result = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in result.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
                      for name, raw in result.items()}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
