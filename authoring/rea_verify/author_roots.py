#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Project real current-config roots into the existing native file actor wire.

The original complete arena validator is retained. Its read-only input view is
mechanically rebased past the public path prefix; every rewrite is invertible.
This is source authoring only, with no runtime Python parsing or policy.
"""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import sys

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location(
        'rea_verify_roots_support', root / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta)
    assemble = api[3]
    source = (root / 'native/config_identity_current_filebytes.hepta').read_bytes()
    composition_raw = (root / 'native/config_identity_current_filebytes_composition.json').read_bytes()
    composition = json.loads(composition_raw)
    support.require(composition['source'] == support.identity(source), 'current schema source differs')
    original = assemble(source).as_dict()
    before = {function['name']: function for function in original['functions']}
    validator_closure, pending = set(), ['f6']
    while pending:
        name = pending.pop()
        if name in validator_closure:
            continue
        validator_closure.add(name)
        pending += [op['attrs']['function'] for block in before[name]['blocks']
                    for op in block['ops'] if op['op'] == 'call']
    support.require('f40' not in validator_closure, 'raw outer reader unexpectedly belongs to validator')
    pseudo = (HERE / 'roots.pseudo').read_text()
    constants = dict(REQUEST=support.WORD('HREVRI01'), IDENTITY=support.WORD('HRCFGI01'),
                     RESPONSE=support.WORD('HRCFGM01'), ACTOR=support.WORD('HREAFPL1'),
                     GROW=support.WORD('HGRWS002'), INVALID=0xffffffff,
                     CAPACITY=0xfffffffe, NEED_GROW=0xffffffd0, MAX_OUTPUT=4294901760)
    imports = dict(admit_arena='f6', schema_init='f32', read64='f40', put='f39', arena_get='f24')
    raw, names, proof = support.compile_new(
        api, source, imports, pseudo, constants, 'runtime_public_rea_verify_roots')
    document = assemble(raw).as_dict()
    imported = {old: row['destination'] for old, row in proof['imports_inverse_ast_exact'].items()}
    bound = {imported[name] for name in validator_closure}
    rewrites = []
    for function in document['functions']:
        if function['name'] not in bound:
            continue
        prior = copy.deepcopy(function)
        types = {p['name']: p['type'] for p in function['params']}
        for block in function['blocks']:
            types.update({p['name']: p['type'] for p in block['params']})
            for op in block['ops']:
                types.update({p['name']: p['type'] for p in op['out']})
        local = []
        for block in function['blocks']:
            for index, op in enumerate(block['ops']):
                if op['op'] not in ('buffer.len', 'buffer.load') or types[op['args'][0]] != 'readbuf':
                    continue
                previous = copy.deepcopy(op)
                helper = names['config_length' if op['op'] == 'buffer.len' else 'config_byte']
                op['op'] = 'call'
                op['attrs'] = {'function': helper}
                local.append(dict(function=function['name'], block=block['id'], index=index,
                                  before=previous, after=copy.deepcopy(op)))
        restored = copy.deepcopy(function)
        blocks = {block['id']: block for block in restored['blocks']}
        for row in local:
            support.require(blocks[row['block']]['ops'][row['index']] == row['after'], 'rebased operation differs')
            blocks[row['block']]['ops'][row['index']] = row['before']
        support.require(restored == prior, 'whole validator inverse AST differs')
        rewrites.extend(local)
    support.require(bool(rewrites), 'validator read-only source view was not rebased')
    raw, stats = support.checked_program(api, document)
    proof.update(schema='hepta.runtime.public-rea-verify-roots.author.v1',
                 source=support.identity(raw), **stats, names=names,
                 schema_source=support.identity(source), schema_composition=support.identity(composition_raw),
                 author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo.encode()),
                 constants=constants, original_file_actor=support.identity((root / 'src/mcp/rea_files.rs').read_bytes()),
                 config_authority='current owner query 16 complete HRCFGI01 v3 payload',
                 source_view_prefix='24 + path_size; suffix length exactly config_size',
                 source_view_rewrites=rewrites, whole_validator_inverse_ast_exact=True,
                 preserve_root_order=True, preserve_unix_path_bytes=True,
                 file_policy_owned_by_existing_actor=True, native_executed=False,
                 original_compared=False, public_route_qualified=False)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / 'public_rea_verify_roots.hepta').write_bytes(raw)
    (output / 'public_rea_verify_roots_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations')}))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
