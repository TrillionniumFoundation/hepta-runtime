"""Compose the native REA public gateway from exact retained HIA state machinery.

This author emits HIA and a complete inverse proof; it executes no application
logic and introduces no runtime Python dependency.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys


def author(root: Path, hepta: Path, output: Path) -> dict:
    sys.path.insert(0, str(root / 'authoring/public_publication_v1'))
    from source_support import CANON, ENCODE, SHA, WORD, compile_delta, identity, renamed, require, tools
    api = tools(hepta)
    assemble = api[3]
    original = (root / 'native/extract_gateway.hepta').read_bytes()
    require(identity(original) == dict(bytes=147439, sha256='0ef9fb3fb78e03f695ddad302adff0cdcf24d2cef3c2ad3df3a5ae294265eb49'),
            'fixed original gateway source differs')
    old_meta = json.loads((root / 'native/extract_gateway_composition.json').read_bytes())
    aliases = old_meta['aliases']
    before = assemble(original).as_dict()
    require(len(before['functions']) == 37, 'original gateway roster differs')
    renamed_source, changes = renamed(api, original, {
        'HEXWGQ02': 'HRVWQ002', 'HEXWGQ03': 'HRVWQ003',
        'HEXWGS01': 'HRVWS001', 'HEXWGA01': 'HRVWA001',
    }, 'runtime_rea_verify_gateway')
    constants = dict(INVALID=0xffffffff, MAXIMUM=(1 << 64)-1, CANCELLED=0xfffffff7,
                     MESSAGE=WORD('HRCFGM01'), CONFIG_REQUEST=WORD('HRCFGQ01'),
                     CONFIG_IDENTITY=WORD('HRCFGI01'), ROOTS=WORD('HREART01'),
                     PARAMS_REQUEST=WORD('HRVPQ001'), PARAMS_RESULT=WORD('HRVPR001'),
                     FILE_REQUEST=WORD('HREAFPL1'), BODY_RESULT=WORD('HRVBR001'))
    pseudo = root / 'authoring/rea_verify_public_v1/gateway.pseudo'
    raw, names, proof = compile_delta(api, renamed_source, aliases, pseudo.read_text(), constants,
                                      'runtime_rea_verify_gateway')
    original_by_name = {f['name']: f for f in before['functions']}
    final_by_name = {f['name']: f for f in assemble(raw).as_dict()['functions']}
    generated = set(proof['generated_functions'])
    inverse = {}
    for name, final in final_by_name.items():
        if name in generated:
            continue
        restored = copy.deepcopy(final)
        for function, block_id, outs, previous, current in changes:
            if function != name:
                continue
            ops = [op for b in restored['blocks'] if b['id'] == block_id for op in b['ops'] if op['out'] == outs]
            require(len(ops) == 1 and ops[0]['attrs']['value'] == current, 'private label inverse differs')
            ops[0]['attrs']['value'] = previous
        require(restored == original_by_name[name], 'retained full HIA inverse differs: ' + name)
        inverse[name] = SHA(CANON(restored))
    proof.update(schema='hepta.runtime.rea-verify-gateway-recovery.v1', owner='rea_verify_gateway',
                 aliases=names, baseline=identity(original), private_magic_changes=changes,
                 retained_original_inverse_ast_exact=inverse,
                 pseudo=identity(pseudo.read_bytes()), constants=constants,
                 private_global_slot=105, private_children=[106, 11, 107, 108],
                 installed_config_query=16, public_parameters=['path'],
                 authority_sources=['installed_config.controller_workspace_roots'],
                 parameter_errors_before_config=True, config_owner_unchanged=True,
                 no_public_private_pointers=True, no_new_root_count_or_length_quota=True,
                 native_executed=False, public_route_qualified=False)
    paths = {'native/rea_verify_gateway.hepta': raw,
             'native/rea_verify_gateway_composition.json': ENCODE(proof)}
    for path, content in paths.items():
        target = output / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return {'schema': 'hepta.runtime.rea-verify-gateway-author-result.v1',
            'products': {path: identity(content) for path, content in paths.items()},
            'functions': proof['functions'], 'blocks': proof['blocks'], 'operations': proof['operations']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(author(args.source_root.resolve(), args.hepta.resolve(), args.output.resolve()), sort_keys=True))
