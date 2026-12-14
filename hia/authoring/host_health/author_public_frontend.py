#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Register host_health through the complete current frontend continuation."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();root=args.runtime.resolve(strict=True)
    spec=importlib.util.spec_from_file_location('health_frontend_support',root/'authoring/public_publication_v1/source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(args.hepta.resolve(strict=True));_,_,_,assemble,render=api
    original=(root/'native/public_io_frontend.hepta').read_bytes()
    composition=json.loads((root/'native/public_io_frontend_composition.json').read_bytes())
    support.require(support.identity(original)==composition['source'],'complete writer frontend identity differs')
    before=assemble(original).as_dict();old={f['name']:f for f in before['functions']}
    names=dict(composition['aliases']);seed=copy.deepcopy(before)
    prepared=next(f for f in seed['functions'] if f['name']==names['prepare_binary_read'])
    block=next(b for b in prepared['blocks'] if b['id']=='b16')
    original_child=copy.deepcopy(block['ops'][0])
    support.require(original_child=={'args':[],'attrs':{'value':17},'op':'const','out':[{'name':'v177','type':'u64'}]},'retained public local selector differs')
    occupied={value['name'] for f in seed['functions'] for b in f['blocks'] for op in b['ops'] for value in op['out']}
    support.require(not occupied & {'v910001','v910002','v910003','v910004','v910005'},'fixed new selector registers collide')
    request_selector=[
        {'args':[],'attrs':{'value':112},'op':'const','out':[{'name':'v910001','type':'u64'}]},
        {'args':['v171','v910001'],'attrs':{'function':names['get']},'op':'call','out':[{'name':'v910002','type':'u64'}]},
        {'args':[],'attrs':{'value':18},'op':'const','out':[{'name':'v910003','type':'u64'}]},
        {'args':['v910002','v910003'],'attrs':{},'op':'compare.ge','out':[{'name':'v910004','type':'bool'}]},
        {'args':[],'attrs':{'value':17},'op':'const','out':[{'name':'v910005','type':'u64'}]},
        {'args':['v910004','v910002','v910005'],'attrs':{},'op':'select','out':[{'name':'v177','type':'u64'}]},
    ]
    block['ops']=request_selector+block['ops'][1:]
    constants={key:support.WORD(value) for key,value in {
        'INFO_WORD':'file_inf','READ_WORD':'binary_r','WRITE_WORD':'binary_w','HEALTH_WORD':'host_hea',
        'MULTI_WORD0':'read_mul','MULTI_WORD1':'tiple_fi','MULTI_REQUEST':'HRDMQ002',
        'READ_REQUEST':'HRDRQ002','WRITE_REQUEST':'HBWWQ002','HEALTH_REQUEST':'HHGWQ002',
        'WEIGHT_WORD0':'weight_p','WEIGHT_WORD1':'profiles','WEIGHT_REQUEST':'HWPGQ002'}.items()}
    raw,names,proof=support.compile_delta(api,render(seed).encode(),names,
        (HERE/'public_frontend.pseudo').read_text(),constants,before['module'])
    after=assemble(raw).as_dict();current={f['name']:f for f in after['functions']}
    changed={names[a] for a in ('tool_kind','prepare','after_tool','binary_request_magic','prepare_binary_read')}
    support.require(set(current)==set(old),'health frontend does not duplicate original continuations')
    for name,function in old.items():
        if name not in changed:support.require(current[name]==function,'retained frontend function changed: '+name)
    inverse=copy.deepcopy(current[names['prepare_binary_read']])
    block=next(b for b in inverse['blocks'] if b['id']=='b16')
    support.require(block['ops'][:len(request_selector)]==request_selector,'health request selector inverse anchor differs')
    block['ops']=[original_child]+block['ops'][len(request_selector):]
    support.require(inverse==old[names['prepare_binary_read']],'complete prepared health request inverse differs')
    restored=copy.deepcopy(after)
    restored['functions']=[old[f['name']] if f['name'] in changed else f for f in after['functions']]
    support.require(render(restored).encode()==original,'complete original writer frontend inverse differs')
    proof.update(schema='hepta.runtime.public-health.frontend-author.v1',aliases=names,
        baseline=support.identity(original),changed_functions=sorted(changed),
        prepared_request_selector={'before':original_child,'after':request_selector},
        whole_original_program_inverse_exact=True,complete_prepared_request_inverse_exact=True,
        original_entry_unchanged=True,original_result_framing_unchanged=True,
        new_tools={'host_health':{'tool_kind':18,'local_child':18,'global_descriptor':83},
                   'weight_profiles':{'tool_kind':19,'local_child':19,'global_descriptor':89}},
        catalog_changed=False,public_route_qualified=False)
    output=args.output.absolute();output.mkdir(parents=True,exist_ok=False)
    (output/'public_health_frontend.hepta').write_bytes(raw)
    (output/'public_health_frontend_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({k:proof[k] for k in ('source','functions','blocks','operations')},sort_keys=True))


if __name__=='__main__':main()
