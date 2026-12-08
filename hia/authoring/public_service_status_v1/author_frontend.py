#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add service_status while retaining all prior public and eleven HIA routes."""
from pathlib import Path
import argparse
import ast
import copy
import importlib.util
import json
import sys


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):
        p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args()
    root=args.runtime.resolve(strict=True);here=Path(__file__).resolve().parent
    spec=importlib.util.spec_from_file_location('service_frontend_support',root/'authoring/public_publication_v1/source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(args.hepta.resolve(strict=True))
    folder=here/'retained_frontend'
    raw=(folder/'public_hia_worker_frontend_v1.hepta').read_bytes()
    composition_raw=(folder/'public_hia_worker_frontend_v1_composition.json').read_bytes()
    composition=json.loads(composition_raw)
    assert support.identity(raw)==composition['source']
    assert sorted(composition['public_selectors'].values())==list(range(23,34))
    prior=(folder/'public_hia_worker_frontend_v1.pseudo').read_text()
    constants=json.loads((folder/'constants.json').read_bytes())
    before=api[3](raw).as_dict()
    aliases=composition['aliases']
    rebuilt,_,_=support.compile_delta(api,raw,aliases,prior,constants,before['module'])
    assert rebuilt==raw,'complete previous frontend reproduction differs'
    current=prior;edits=[]
    def replace(old,new):
        nonlocal current
        assert current.count(old)==1,old
        current=current.replace(old,new,1);edits.append((old,new))
    name=b'service_status'
    match='*'.join([f'choose(get(w,at)=={int.from_bytes(name[:8],"little")},40,0)']+
        [f'choose(byte(w,at+{i})=={name[i]},1,0)' for i in range(8,len(name))])
    replace('    if kind!=0:\n',f'    if size==14:\n        kind={match}\n    if kind!=0:\n')
    replace('phase==6 and get(w,112)>=14 and get(w,112)<=33:',
        'phase==6 and ((get(w,112)>=14 and get(w,112)<=33) or get(w,112)==40):')
    node=next(n for n in ast.parse(current).body if n.name=='binary_request_magic').body[0]
    expression=ast.get_source_segment(current,node.value)
    replace(ast.get_source_segment(current,node),'return choose(get(w,112)==40,'+
            str(support.WORD('SVCGQ002'))+','+expression+')')
    replace('or get(w,48)==22 or extended!=0):',
            'or get(w,48)==22 or extended!=0 or get(w,48)==40):')
    inverse=current
    for old,new in reversed(edits):
        assert inverse.count(new)==1
        inverse=inverse.replace(new,old,1)
    assert inverse==prior
    generated,names,proof=support.compile_delta(api,raw,aliases,current,constants,'runtime_public_service_status_frontend')
    after=api[3](generated).as_dict()
    changed={aliases[name] for name in ('tool_kind','prepare','binary_request_magic','after_tool')}
    old_functions={f['name']:f for f in before['functions']}
    for f in after['functions']:
        if f['name'] not in changed:
            assert f==old_functions[f['name']]
    original=copy.deepcopy(after);original['module']=before['module']
    original['functions']=[copy.deepcopy(old_functions[f['name']]) if f['name'] in changed else f for f in after['functions']]
    assert api[4](original).encode()==raw
    proof.update(schema='hepta.runtime.public-service-status.frontend.v1',aliases=names,
        baseline=support.identity(raw),baseline_composition=support.identity(composition_raw),
        retained_frontend_files={p.name:support.identity(p.read_bytes()) for p in sorted(folder.iterdir())},
        pseudo_edits=edits,pseudo=support.identity(current.encode()),author=support.identity(Path(__file__).read_bytes()),
        whole_original_source_inverse_exact=True,whole_original_source_reproduced=True,
        prior_hia_selectors=list(range(23,34)),service_selector=40,public_route_qualified=False)
    args.output.mkdir(parents=True,exist_ok=False)
    (args.output/'public_service_frontend.hepta').write_bytes(generated)
    (args.output/'public_service_frontend_composition.json').write_bytes(support.ENCODE(proof))
    (args.output/'public_service_frontend.pseudo').write_text(current)
    print(json.dumps({'source':proof['source'],'prior_hia_selectors':proof['prior_hia_selectors']},sort_keys=True))


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
