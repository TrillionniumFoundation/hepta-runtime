#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Export only installed weight-profile projection inputs; retain all old queries."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
p=argparse.ArgumentParser(description=__doc__)
for n in ['runtime','hepta','health','output']:p.add_argument('--'+n,type=Path,required=True)
a=p.parse_args();root=a.runtime.resolve(strict=True);health=a.health.resolve(strict=True)
spec=importlib.util.spec_from_file_location('weight_config_support',root/'authoring/public_publication_v1/source_support.py')
support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
api=support.tools(a.hepta);_,_,_,assemble,render=api
source=(health/'native/config_health_owner_span.hepta').read_bytes()
assert support.SHA(source)=='e20b97f0ebcb9b7deaed4f8c491df98e0a778f90b9601a3dc4997277ee371101'
prior=json.loads((health/'native/config_health_owner_composition.json').read_bytes());assert support.identity(source)==prior['source']
originals={n:support.identity((HERE/'original'/n).read_bytes()) for n in ['weight.rs','weight_config.rs','config_schema.py']}
spec=importlib.util.spec_from_file_location('weight_profiles_schema',HERE/'original/config_schema.py');schema=importlib.util.module_from_spec(spec);spec.loader.exec_module(schema)
assert [x[0] for x in schema.SCHEMAS[100][2]][3]=='weight_workers'
assert [x[0] for x in schema.SCHEMAS[103][2]]==['host','python_executable','worker_path','worker_sha256','worker_package_sha256','native_client','session_root','input_roots','allowed_providers','max_memory_bytes','max_cpu_threads','max_lifetime_seconds','max_request_ms','max_active_sessions','max_requests_per_session']
before=assemble(source).as_dict();old={f['name']:f for f in before['functions']};seed=copy.deepcopy(before)
changes=[]
for b in seed['functions'][0]['blocks']:
 for i,op in enumerate(b['ops']):
  if op=={'args':[],'attrs':{'value':13},'op':'const','out':[{'name':'v647','type':'u64'}]}:
   assert b['id']=='b39';changes.append(dict(block=b['id'],index=i,before=copy.deepcopy(op)));op['attrs']['value']=14
assert len(changes)==1
retained=copy.deepcopy(old['f8']);retained['name']='f'+str(len(old));seed['functions'].append(retained)
aliases=dict(prior['aliases']);aliases['retained_profiles_query']=retained['name']
pseudo=(HERE/'config_profiles.pseudo').read_text()
constants=dict(REQUEST=support.WORD('HRCFGQ01'),RESPONSE=support.WORD('HRCFGM01'),PROFILES=support.WORD('HWPFL001'),INVALID=0xffffffff,MAXIMUM=(1<<64)-1,MAX_OUTPUT=4294901760)
raw,names,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,constants,before['module'])
after=assemble(raw).as_dict();now={f['name']:f for f in after['functions']}
for name,f in old.items():
 if name not in ['f0','f8']:assert now[name]==f,name
restored=copy.deepcopy(now[retained['name']]);restored['name']='f8';assert restored==old['f8']
restored_entry=copy.deepcopy(now['f0'])
for change in changes:
 b=next(b for b in restored_entry['blocks'] if b['id']==change['block']);op=b['ops'][change['index']];assert op['attrs']=={'value':14};b['ops'][change['index']]=change['before']
assert restored_entry==old['f0']
restored_program=copy.deepcopy(after);restored_program['functions']=[old[f['name']] if f['name'] in ['f0','f8'] else f for f in after['functions'] if f['name'] in old]
assert render(restored_program).encode()==source
proof.update(schema='hepta.runtime.weight-profiles-config.author.v1',aliases=names,baseline=support.identity(source),original_sources=originals,whole_original_program_inverse_exact=True,old_queries_unchanged=True,operation=14,installed_owner_authority=True,projection_only=True,workspace_write_by_projection=False,public_route_qualified=False,author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
(out/'config_weight_profiles_owner_span.hepta').write_bytes(raw);(out/'config_weight_profiles_owner_composition.json').write_bytes(support.ENCODE(proof))
print(json.dumps(dict(source=proof['source'],functions=proof['functions'],operations=proof['operations'])))
