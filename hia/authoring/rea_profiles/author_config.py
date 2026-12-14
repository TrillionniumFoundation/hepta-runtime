#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Export an immutable typed snapshot solely to the closed REA projection edge."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();spec=importlib.util.spec_from_file_location('rea_owner_support',a.runtime/'authoring/public_publication_v1/source_support.py');support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta);assemble,render=api[3:]
 raw=(HERE/'baseline/config_catalog_owner_span.hepta').read_bytes();assert support.SHA(raw)=='8eed8896026864e6181a6593a7b6a8955ee8672773108f836a994f1fb5334408'
 prior=json.loads((HERE/'baseline/config_catalog_owner_composition.json').read_bytes());assert prior['source']==support.identity(raw)
 before=assemble(raw).as_dict();old={f['name']:f for f in before['functions']};seed=copy.deepcopy(before);changes=[]
 for block in seed['functions'][0]['blocks']:
  for i,op in enumerate(block['ops']):
   if op==dict(args=[],attrs=dict(value=15),op='const',out=[dict(name='v647',type='u64')]):
    assert block['id']=='b39';changes.append(dict(block=block['id'],index=i,before=copy.deepcopy(op)));op['attrs']['value']=16
 assert len(changes)==1
 retained=copy.deepcopy(old['f8']);retained['name']='f'+str(len(old));seed['functions'].append(retained);aliases=dict(prior['aliases']);aliases['retained_rea_profiles_query']=retained['name']
 pseudo=(HERE/'config_profiles.pseudo').read_text();generated,names,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,dict(REQUEST=support.WORD('HRCFGQ01'),RESPONSE=support.WORD('HRCFGM01'),IDENTITY=support.WORD('HRCFGI01'),INVALID=0xffffffff,MAX_OUTPUT=4294901760),before['module'])
 after=assemble(generated).as_dict();now={f['name']:f for f in after['functions']}
 for name,function in old.items():
  if name not in ['f0','f8']:assert now[name]==function,name
 restored=copy.deepcopy(now[retained['name']]);restored['name']='f8';assert restored==old['f8'];restored=copy.deepcopy(now['f0'])
 for change in changes:
  block=next(b for b in restored['blocks'] if b['id']==change['block']);assert block['ops'][change['index']]['attrs']==dict(value=16);block['ops'][change['index']]=change['before']
 assert restored==old['f0'];inverse=copy.deepcopy(after);inverse['functions']=[old[f['name']] if f['name'] in ['f0','f8'] else f for f in after['functions'] if f['name'] in old];assert render(inverse).encode()==raw
 proof.update(schema='hepta.runtime.rea-profiles-config.author.v1',aliases=names,baseline=support.identity(raw),whole_original_program_inverse_exact=True,old_queries_unchanged=True,operation=16,installed_owner_authority=True,immutable_private_snapshot=True,public_snapshot_route=False,workspace_write_by_projection=False,public_route_qualified=False,author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);(out/'config_rea_profiles_owner_span.hepta').write_bytes(generated);(out/'config_rea_profiles_owner_composition.json').write_bytes(support.ENCODE(proof));print(json.dumps(dict(source=proof['source'],functions=proof['functions'],blocks=proof['blocks'],operations=proof['operations'])),flush=True)
if __name__=='__main__':main()
