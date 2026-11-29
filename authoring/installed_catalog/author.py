#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Project installed catalog flags without changing the retained catalog owner."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 args=p.parse_args();runtime=args.runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location('installed_catalog_support',runtime/'authoring/public_publication_v1/source_support.py')
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 api=support.tools(args.hepta);_,_,_,assemble,render=api
 inputs=json.loads((HERE/'INPUTS.json').read_bytes())
 for name,identity in inputs.items():support.require(support.identity((HERE/'baseline'/name).read_bytes())==identity,'baseline differs: '+name)
 output=args.output.absolute();output.mkdir(parents=True,exist_ok=False)
 for kind in ['config','frontend']:
  name='config_weight_profiles_owner_span' if kind=='config' else 'public_health_frontend'
  comp='config_weight_profiles_owner_composition' if kind=='config' else 'public_health_frontend_composition'
  raw=(HERE/'baseline/native'/f'{name}.hepta').read_bytes();before=assemble(raw).as_dict()
  prior=json.loads((HERE/'baseline/native'/f'{comp}.json').read_bytes());support.require(prior['source']==support.identity(raw),'baseline composition differs')
  old={f['name']:f for f in before['functions']};seed=copy.deepcopy(before);aliases=dict(prior['aliases']);changes=[]
  if kind=='config':
   target='f0';block_name='b39';register='v647';old_value=14;new_value=15
  else:
   target=aliases['retained_publication_prepare'];block_name='b6';register='v50';old_value=3;new_value=15
  function=next(f for f in seed['functions'] if f['name']==target)
  for block in function['blocks']:
   for i,op in enumerate(block['ops']):
    if op=={'args':[],'attrs':{'value':old_value},'op':'const','out':[{'name':register,'type':'u64'}]}:
     support.require(block['id']==block_name,'exact selector block differs')
     changes.append(dict(function=target,block=block['id'],index=i,before=copy.deepcopy(op)));op['attrs']['value']=new_value
  support.require(len(changes)==1,'exact selector anchor count differs')
  if kind=='config':
   retained=copy.deepcopy(old[aliases['query']]);retained['name']='f'+str(len(old));seed['functions'].append(retained);aliases['retained_catalog_query']=retained['name']
   pseudo=(HERE/'config_catalog.pseudo').read_text();constants=dict(REQUEST=support.WORD('HRCFGQ01'),RESPONSE=support.WORD('HRCFGM01'),INVALID=0xffffffff,RESOURCE=0xfffffffe)
   generated,aliases,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,constants,before['module'])
   changed={target,aliases['query']}
   restored=copy.deepcopy(assemble(generated).as_dict());now={f['name']:f for f in restored['functions']}
   old_query=copy.deepcopy(now[retained['name']]);old_query['name']=prior['aliases']['query'];support.require(old_query==old[old_query['name']],'complete old query inverse differs')
   out_name='config_catalog_owner_span';out_comp='config_catalog_owner_composition'
  else:
   pseudo=(HERE/'catalog_frontend.pseudo').read_text();constants=dict(CATALOG_QUERY=support.WORD('HRMCD002'),CONFIG_RESULT=support.WORD('HRCFGM01'),INVALID=0xffffffff)
   generated,aliases,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,constants,before['module'])
   changed={target,aliases['retained_read_prepare'],aliases['after_catalog_presence']}
   restored=copy.deepcopy(assemble(generated).as_dict());now={f['name']:f for f in restored['functions']}
   support.require(set(now)==set(old),'catalog frontend must not duplicate continuations')
   out_name='public_catalog_frontend';out_comp='public_catalog_frontend_composition'
  for name,f in old.items():
   if name not in changed:support.require(now[name]==f,'retained function changed: '+name)
  inverse=copy.deepcopy(now[target])
  for change in changes:
   block=next(b for b in inverse['blocks'] if b['id']==change['block']);support.require(block['ops'][change['index']]['attrs']=={'value':new_value},'selector inverse differs');block['ops'][change['index']]=change['before']
  support.require(inverse==old[target],'complete selector function inverse differs')
  restored['functions']=[old[f['name']] if f['name'] in changed else f for f in restored['functions'] if f['name'] in old]
  support.require(render(restored).encode()==raw,'whole baseline program inverse differs')
  proof.update(schema='hepta.runtime.installed-catalog-'+kind+'.author.v1',aliases=aliases,baseline=support.identity(raw),original_composition=support.identity((HERE/'baseline/native'/f'{comp}.json').read_bytes()),whole_original_program_inverse_exact=True,changed_functions=sorted(changed),selector_changes=changes,author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),public_route_qualified=False,catalog_owner_changed=False,configuration_operation=15,flag_domain=[0,1,3,5,7,9,11,13,15])
  (output/f'{out_name}.hepta').write_bytes(generated);(output/f'{out_comp}.json').write_bytes(support.ENCODE(proof))
  print(json.dumps(dict(kind=kind,source=proof['source'],functions=proof['functions'],blocks=proof['blocks'],operations=proof['operations'])),flush=True)

if __name__=='__main__':main()
