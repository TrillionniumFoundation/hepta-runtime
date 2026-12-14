#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add process_list without changing the existing public/service/HIA routes."""
import argparse
import ast
import copy
import importlib.util
import json
from pathlib import Path
import sys

def derive(root,hepta):
    support_path=root/'authoring/public_publication_v1/source_support.py'
    spec=importlib.util.spec_from_file_location('process_list_frontend_support',support_path)
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(hepta)
    raw=(root/'native/public_service_frontend.hepta').read_bytes()
    composition_raw=(root/'native/public_service_frontend_composition.json').read_bytes()
    composition=json.loads(composition_raw)
    assert support.identity(raw)==composition['source']
    assert composition['service_selector']==40 and composition['prior_hia_selectors']==list(range(23,34))
    prior_path=root/'authoring/public_service_status_v1/retained_frontend/public_hia_worker_frontend_v1.pseudo'
    constants_path=prior_path.with_name('constants.json')
    current=prior_path.read_text()
    for old,new in composition['pseudo_edits']:
        assert current.count(old)==1
        current=current.replace(old,new,1)
    assert support.identity(current.encode())==composition['pseudo']
    constants=json.loads(constants_path.read_bytes())
    before=api[3](raw).as_dict();aliases=composition['aliases']
    rebuilt,_,_=support.compile_delta(api,raw,aliases,current,constants,before['module'])
    assert rebuilt==raw,'entire current service/frontend reproduction differs'
    original=current;edits=[]
    def replace(old,new):
        nonlocal current
        assert current.count(old)==1,old
        current=current.replace(old,new,1);edits.append((old,new))
    name=b'process_list'
    match='*'.join([f'choose(get(w,at)=={int.from_bytes(name[:8],"little")},41,0)']+
        [f'choose(byte(w,at+{i})=={name[i]},1,0)' for i in range(8,len(name))])
    kind_function=next(n for n in ast.parse(current).body if n.name=='tool_kind')
    size_branch=next(n for n in kind_function.body if isinstance(n,ast.If)
        and isinstance(n.test,ast.Compare) and isinstance(n.test.left,ast.Name)
        and n.test.left.id=='size' and ast.literal_eval(n.test.comparators[0])==12)
    old=''.join(current.splitlines(keepends=True)[size_branch.lineno-1:size_branch.end_lineno])
    replace(old,old+f'        process={match}\n        kind=choose(process!=0,process,kind)\n')
    replace('phase==6 and ((get(w,112)>=14 and get(w,112)<=33) or get(w,112)==40):',
        'phase==6 and ((get(w,112)>=14 and get(w,112)<=33) or (get(w,112)&18446744073709551614)==40):')
    node=next(n for n in ast.parse(current).body if n.name=='binary_request_magic').body[0]
    expression=ast.get_source_segment(current,node.value)
    replace(ast.get_source_segment(current,node),'return choose(get(w,112)==41,'+
            str(support.WORD('PJLWGQ02'))+','+expression+')')
    replace('or get(w,48)==22 or extended!=0 or get(w,48)==40):',
            'or get(w,48)==22 or extended!=0 or (get(w,48)&18446744073709551614)==40):')
    inverse=current
    for old,new in reversed(edits):
        assert inverse.count(new)==1
        inverse=inverse.replace(new,old,1)
    assert inverse==original
    generated,names,proof=support.compile_delta(api,raw,aliases,current,constants,'runtime_public_process_list_frontend')
    after=api[3](generated).as_dict();old_functions={f['name']:f for f in before['functions']}
    changed={aliases[n] for n in ('tool_kind','prepare','binary_request_magic','after_tool')}
    for function in after['functions']:
        if function['name'] not in changed:assert function==old_functions[function['name']]
    restored=copy.deepcopy(after);restored['module']=before['module']
    restored['functions']=[copy.deepcopy(old_functions[f['name']]) if f['name'] in changed else f for f in after['functions']]
    assert api[4](restored).encode()==raw
    proof.update(schema='hepta.runtime.public-process.list-frontend.v1',aliases=names,
        baseline=support.identity(raw),baseline_composition=support.identity(composition_raw),
        pseudo_edits=edits,pseudo=support.identity(current.encode()),
        source_inputs={str(p.relative_to(root)):support.identity(p.read_bytes()) for p in
            [support_path,root/'native/public_service_frontend.hepta',root/'native/public_service_frontend_composition.json',prior_path,constants_path]},
        author=support.identity(Path(__file__).read_bytes()),whole_original_source_inverse_exact=True,
        whole_original_source_reproduced=True,retained_service_selector=40,prior_hia_selectors=list(range(23,34)),
        process_list_selector=41,public_route_qualified=False)
    return {'public_process_list_frontend.hepta':generated,
            'public_process_list_frontend_composition.json':support.ENCODE(proof),
            'public_process_list_frontend.pseudo':current.encode()}

if __name__=='__main__':
    sys.dont_write_bytecode=True
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();result=derive(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True,exist_ok=False)
    for name,raw in result.items():(args.output/name).write_bytes(raw)
