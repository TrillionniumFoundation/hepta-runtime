#!/usr/bin/env python3
"""Register upload on the retained complete public MCP frontend."""
import argparse
import ast
import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    sys.path.insert(0, str(root / 'authoring/public_publication_v1'))
    import source_support as support
    api = support.tools(args.hepta.resolve(strict=True))
    raw = (root / 'native/public_rea_frontend.hepta').read_bytes()
    prior = json.loads((root / 'native/public_rea_frontend_composition.json').read_bytes())
    support.require(support.identity(raw) == prior['source'], 'original public190 frontend differs')
    original_pseudo = (root / 'authoring/rea_profiles/public_frontend.pseudo').read_text()
    edits = [
        ('    if size==15:\n', '    if size==13:\n'
         '        kind=choose(get(w,at)==UPLOAD_WORD0,21,0)*choose(get(w,at+5)==UPLOAD_WORD1,1,0)\n'
         '    if size==15:\n'),
        ('get(w,112)<=20:', 'get(w,112)<=21:'),
        ('    return choose(get(w,112)==20,REA_REQUEST,',
         '    return choose(get(w,112)==21,UPLOAD_REQUEST,choose(get(w,112)==20,REA_REQUEST,'),
        ('WRITE_REQUEST,READ_REQUEST)))))\n', 'WRITE_REQUEST,READ_REQUEST))))))\n'),
    ]
    pseudo = original_pseudo
    for before, after in edits:
        support.require(pseudo.count(before) == 1, 'original public frontend anchor differs')
        pseudo = pseudo.replace(before, after)
    restored = pseudo
    for before, after in reversed(edits):
        support.require(restored.count(after) == 1, 'public frontend inverse anchor differs')
        restored = restored.replace(after, before)
    support.require(restored == original_pseudo, 'complete public frontend pseudo inverse differs')
    # The retained preparation uses tool kinds >=18 as the actual local child.
    # Upload therefore owns child21; EOF must consume its exact destruction
    # terminal as it already does for the retained child17/18 futures.
    health_pseudo = (root / 'authoring/host_health/public_frontend.pseudo').read_text()
    after_tool = next(node for node in ast.parse(health_pseudo).body
                      if isinstance(node, ast.FunctionDef) and node.name == 'after_tool')
    old_after_tool = ast.get_source_segment(health_pseudo, after_tool) + '\n'
    old_predicate = 'get(w,48)>=17 and get(w,48)<=18'
    new_predicate = '((get(w,48)>=17 and get(w,48)<=18) or get(w,48)==21)'
    support.require(old_after_tool.count(old_predicate) == 1, 'retained future destruction predicate changed')
    new_after_tool = old_after_tool.replace(old_predicate, new_predicate)
    support.require(new_after_tool.replace(new_predicate, old_predicate) == old_after_tool,
                    'complete retained destruction policy inverse differs')
    pseudo += '\n' + new_after_tool
    constants = {key: support.WORD(value) for key, value in {
        'INFO_WORD':'file_inf', 'READ_WORD':'binary_r', 'WRITE_WORD':'binary_w',
        'HEALTH_WORD':'host_hea', 'MULTI_WORD0':'read_mul', 'MULTI_WORD1':'tiple_fi',
        'MULTI_REQUEST':'HRDMQ002', 'READ_REQUEST':'HRDRQ002', 'WRITE_REQUEST':'HBWWQ002',
        'HEALTH_REQUEST':'HHGWQ002', 'WEIGHT_WORD0':'weight_p', 'WEIGHT_WORD1':'profiles',
        'WEIGHT_REQUEST':'HWPGQ002', 'REA_WORD0':'rea_stat', 'REA_WORD1':'ic_profi',
        'REA_REQUEST':'HRPGQ002', 'UPLOAD_WORD0':'binary_u', 'UPLOAD_WORD1':'y_upload',
        'UPLOAD_REQUEST':'HBUWQ002',
    }.items()}
    before = api[3](raw).as_dict()
    rebuilt, _, _ = support.compile_delta(api, raw, prior['aliases'], original_pseudo + '\n' + old_after_tool,
                                          constants, before['module'])
    support.require(rebuilt == raw, 'whole original frontend reproduction differs')
    result, aliases, proof = support.compile_delta(api, raw, prior['aliases'], pseudo,
                                                  constants, before['module'])
    changed = {aliases[name] for name in ('tool_kind', 'prepare', 'binary_request_magic', 'after_tool')}
    old = {f['name']: f for f in before['functions']}
    after = api[3](result).as_dict()
    support.require(len(after['functions']) == len(before['functions']), 'unplanned frontend function')
    inverse = copy.deepcopy(after)
    inverse['functions'] = [old[f['name']] if f['name'] in changed else f
                            for f in after['functions']]
    support.require(api[4](inverse).encode() == raw, 'whole original public190 program inverse differs')
    proof.update(schema='hepta.runtime.public-upload.frontend-author.v1', aliases=aliases,
        baseline=support.identity(raw), changed_functions=sorted(changed),
        whole_original_program_regeneration=True, whole_original_program_inverse_exact=True,
        pseudo_edits=edits, public_selector=21, frontend_local_child=21, global_slot=73,
        request_magic='HBUWQ002', catalog_unchanged=True,
        prior_cancellation_and_wait_unchanged=True, upload_destroyed_future_child=21,
        destroyed_future_predicate={'before': old_predicate, 'after': new_predicate,
                                   'complete_previous_function_inverse_exact': True},
        public_route_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, data in {
        'public_upload_frontend.hepta':result,
        'public_upload_frontend_composition.json':support.ENCODE(proof),
        'public_upload_frontend.pseudo':pseudo.encode(),
        'author.py':Path(__file__).read_bytes(),
    }.items():
        (args.output/name).write_bytes(data)
    print(json.dumps({key:proof[key] for key in ('source','functions','blocks','operations')}, sort_keys=True))


if __name__ == '__main__':
    main()
