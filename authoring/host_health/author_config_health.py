#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add the exact configured host-health lookup, preserving every old query."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location('health_config_support',root/'authoring/public_publication_v1/source_support.py')
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 api=support.tools(a.hepta);_,_,_,assemble,render=api
 source=(root/'native/config_directory_owner_span.hepta').read_bytes()
 prior=json.loads((root/'native/config_read_target_composition.json').read_bytes())
 assert support.identity(source)==prior['source']
 health=(root/'src/mcp/runtime/health.rs').read_bytes()
 assert support.SHA(health)=='5a6f8b483ac0a4f077da9aeea975baa03dee7e6f4e62369d4d31967d8bea79bf'
 missing=b'unknown host; call host_list for configured names'
 assert b'anyhow::anyhow!("'+missing+b'")' in health
 schema_path=root/'scripts/config_schema.py'
 assert support.SHA(schema_path.read_bytes())==prior['source_schema']['sha256']
 spec=importlib.util.spec_from_file_location('health_config_schema',schema_path)
 schema=importlib.util.module_from_spec(spec);spec.loader.exec_module(schema)
 assert schema.SCHEMAS[101][2][3:5]==[('ssh_target',1,None,False),('platform',10,0,False)]
 assert schema.ENUMS[10]==['linux','macos']
 before=assemble(source).as_dict();seed=copy.deepcopy(before)
 old={f['name']:f for f in before['functions']}
 assert prior['function_names']['entry']=='f0' and prior['function_names']['query']=='f8'
 entry=seed['functions'][0];changes=[]
 for b in entry['blocks']:
  for i,op in enumerate(b['ops']):
   if op=={'args':[],'attrs':{'value':12},'op':'const','out':[{'name':'v647','type':'u64'}]}:
    assert b['id']=='b39'
    changes.append(dict(block=b['id'],index=i,before=copy.deepcopy(op)))
    op['attrs']['value']=13
 assert len(changes)==1
 retained=copy.deepcopy(old['f8']);retained['name']='f'+str(len(old));seed['functions'].append(retained)
 aliases=dict(prior['function_names']);aliases['retained_health_query']=retained['name']
 pseudo=(HERE/'config_health.pseudo').read_text()
 pseudo+='\ndef health_missing_literal(o:mutbuf,at:u64) -> u64:\n'
 pseudo+=''.join('    store(o,at+'+str(i)+','+str(v)+')\n' for i,v in enumerate(missing))
 pseudo+='    return at+'+str(len(missing))+'\n'
 constants=dict(REQUEST=support.WORD('HRCFGQ01'),RESPONSE=support.WORD('HRCFGM01'),
  HEALTH_CONFIG=support.WORD('HHCFI001'),INVALID=0xffffffff,CAPACITY=0xfffffffe,MISSING_SIZE=len(missing))
 raw,names,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,constants,before['module'])
 after=assemble(raw).as_dict();now={f['name']:f for f in after['functions']}
 for name,function in old.items():
  if name not in ['f0','f8']:assert now[name]==function,name
 restored=copy.deepcopy(now[retained['name']]);restored['name']='f8';assert restored==old['f8']
 restored_entry=copy.deepcopy(now['f0'])
 for change in changes:
  b=next(b for b in restored_entry['blocks'] if b['id']==change['block'])
  op=b['ops'][change['index']];assert op['attrs']=={'value':13};b['ops'][change['index']]=change['before']
 assert restored_entry==old['f0']
 restored_program=copy.deepcopy(after);restored_program['functions']=[old[f['name']] if f['name'] in ['f0','f8'] else f for f in after['functions'] if f['name'] in old]
 assert render(restored_program).encode()==source
 proof.update(schema='hepta.runtime.health-config.author.v1',aliases=names,baseline=support.identity(source),
  original_health=support.identity(health),whole_original_program_inverse_exact=True,old_queries_unchanged=True,
  configured_name_only=True,ssh_target_field=3,platform_field=4,platform_offset=280,
  health_operation=13,new_root_or_execute_permission=False,public_route_qualified=False,
  author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 (out/'config_health_owner_span.hepta').write_bytes(raw)
 (out/'config_health_owner_composition.json').write_bytes(support.ENCODE(proof))
 print(json.dumps(dict(source=proof['source'],functions=proof['functions'],operations=proof['operations'])))
if __name__=='__main__':main()
