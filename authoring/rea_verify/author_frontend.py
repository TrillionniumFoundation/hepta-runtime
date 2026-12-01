#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add the REA file verifier within the unchanged 1536-block frontend budget."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location('rea_frontend_support', root / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta.resolve(strict=True))
    assemble, render = api[3:]
    original = (root / 'native/public_current_filebytes_frontend.hepta').read_bytes()
    metadata = json.loads((root / 'native/public_current_filebytes_frontend_composition.json').read_bytes())
    support.require(support.identity(original) == metadata['source'] == {
        'bytes': 419251, 'sha256': '915a94c312563d4fbf3c51344d5eb6d931dab49a7875febbc83cb1fff5129292'}, 'complete current frontend baseline')
    before = assemble(original).as_dict()
    old = {function['name']: function for function in before['functions']}
    aliases = dict(metadata['aliases'])
    seed = copy.deepcopy(before)
    functions = {function['name']: function for function in seed['functions']}
    range_owner = functions[aliases['retained_current_file_prepare']]
    range_changes = []
    for block in range_owner['blocks']:
        for op in block['ops']:
            if op['op'] == 'const' and op['attrs']['value'] == 22:
                range_changes.append([block['id'], copy.deepcopy(op)])
                op['attrs']['value'] = 23
    support.require(len(range_changes) == 1, 'retained route upper range anchor')
    prepared = functions[aliases['prepare_binary_read']]
    block = next(block for block in prepared['blocks'] if block['id'] == 'b16')
    prior_selector = copy.deepcopy(block['ops'])
    selector = next(op for op in block['ops'] if op['out'] == [{'name': 'v177', 'type': 'u64'}])
    support.require(selector['op'] == 'select' and selector['args'] == ['v910004', 'v910002', 'v910005'], 'retained prepared selector')
    occupied = {value['name'] for b in prepared['blocks'] for op in b['ops'] for value in op['out']}
    added_names = {'v920001', 'v920002', 'v920003', 'v920004'}
    support.require(not occupied & added_names, 'new fixed selector value collision')
    selector['out'] = [{'name': 'v920001', 'type': 'u64'}]
    index = block['ops'].index(selector) + 1
    block['ops'][index:index] = [
        {'args': [], 'attrs': {'value': 23}, 'op': 'const', 'out': [{'name': 'v920002', 'type': 'u64'}]},
        {'args': ['v910002', 'v920002'], 'attrs': {}, 'op': 'compare.eq', 'out': [{'name': 'v920003', 'type': 'bool'}]},
        {'args': [], 'attrs': {'value': 24}, 'op': 'const', 'out': [{'name': 'v920004', 'type': 'u64'}]},
        {'args': ['v920003', 'v920004', 'v920001'], 'attrs': {}, 'op': 'select', 'out': [{'name': 'v177', 'type': 'u64'}]},
    ]
    labels = dict(INFO_WORD='file_inf', READ_WORD='binary_r', WRITE_WORD='binary_w', HEALTH_WORD='host_hea',
                  MULTI_WORD0='read_mul', MULTI_WORD1='tiple_fi', MULTI_REQUEST='HRDMQ002', READ_REQUEST='HRDRQ002',
                  WRITE_REQUEST='HBWWQ002', HEALTH_REQUEST='HHGWQ002', WEIGHT_WORD0='weight_p', WEIGHT_WORD1='profiles',
                  WEIGHT_REQUEST='HWPGQ002', REA_WORD0='rea_stat', REA_WORD1='ic_profi', REA_REQUEST='HRPGQ002',
                  UPLOAD_WORD0='binary_u', UPLOAD_WORD1='y_upload', UPLOAD_REQUEST='HBUWQ002',
                  INODE_WORD0='binary_p', INODE_WORD1='atch_ino', INODE_REQUEST='HBIWQ002',
                  VERIFY_WORD0='rea_veri', VERIFY_WORD1='fy_evide', VERIFY_REQUEST='HRVGQ002', FILE_SELECTION='HFBSEL01')
    constants = {name: support.WORD(value) for name, value in labels.items()}
    constants.update(CALL=0xfffffff0, CANCELLED=0xfffffff7, INVALID=0xffffffff)
    pseudo = (HERE / 'frontend.pseudo').read_bytes()
    generated, names, proof = support.compile_delta(api, render(seed).encode(), aliases, pseudo.decode(), constants, 'runtime_public_rea_verify_frontend')
    after = assemble(generated).as_dict()
    changed = {aliases[name] for name in ('tool_kind', 'binary_request_magic', 'after_tool', 'retained_current_file_prepare', 'prepare_binary_read')}
    current = {function['name']: function for function in after['functions']}
    support.require(set(current) == set(old), 'frontend function set is retained')
    for name, function in old.items():
        if name not in changed:
            support.require(current[name] == function, 'complete retained frontend function: ' + name)
    inverse = copy.deepcopy(after)
    inverse['module'] = before['module']
    inverse['functions'] = [old[function['name']] if function['name'] in changed else function for function in inverse['functions']]
    support.require(render(inverse).encode() == original, 'complete original frontend inverse')
    support.require(proof['functions'] == 106 and proof['blocks'] <= 1536, 'unchanged frontend compiler budget')
    proof.update(schema='hepta.runtime.public-rea-verify.frontend-author.v1', aliases=names,
                 baseline=support.identity(original), changed_functions=sorted(changed),
                 original_functions={name: support.SHA(support.CANON(function)) for name, function in old.items()},
                 whole_original_program_inverse_exact=True, range_changes=range_changes,
                 original_prepared_selector=prior_selector, public_selector=23, frontend_local_child=24,
                 global_gateway_slot=106, request_magic='HRVGQ002',
                 compiler_block_budget=1536, catalog_unchanged=True, public_route_qualified=False)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    (out / 'public_rea_verify_frontend.hepta').write_bytes(generated)
    (out / 'public_rea_verify_frontend_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations')}), flush=True)


if __name__ == '__main__':
    main()
