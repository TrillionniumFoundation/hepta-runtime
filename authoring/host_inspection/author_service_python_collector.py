#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain the service coordinator and replace its clock arithmetic and command profile."""
from pathlib import Path
from hashlib import sha256
import argparse,copy,importlib.util,json,struct,sys
sys.dont_write_bytecode=True
FP=lambda x:struct.unpack('<Q',struct.pack('<d',x))[0]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_service_python_support',r/'authoring/public_publication_v1/source_support.py');support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta);assemble,render=api[3:]
 old=(r/'native/host_service_collector.hepta').read_bytes();assert sha256(old).hexdigest()=='d57d9b571c3f326a0f2164f2991a671d5d9b42c66cc57ec5dffa2d2eb29e1cf7'
 math=(r/'native/host_python_wait_timing.hepta').read_bytes();assert sha256(math).hexdigest()=='ce02529c9a4a6cfb3c3e68d7dee2ef848dd830b1881ad613923c7de1fb11a8f6'
 oldmeta=json.loads((r/'native/host_service_collector_composition.json').read_bytes());waitmeta=json.loads((r/'native/host_python_wait_timing_composition.json').read_bytes());timemeta=json.loads((r/'native/host_python_timing_composition.json').read_bytes())
 first=assemble(old).as_dict();second=assemble(math).as_dict();combined=copy.deepcopy(first);shift=len(first['functions']);mapping={f['name']:'f'+str(shift+i)for i,f in enumerate(second['functions'])};inverse={v:k for k,v in mapping.items()};math_inverse=[]
 for f in second['functions']:
  node=copy.deepcopy(f);node['name']=mapping[f['name']]
  for block in node['blocks']:
   for op in block['ops']:
    if op['op']=='call':op['attrs']['function']=mapping[op['attrs']['function']]
  back=copy.deepcopy(node);back['name']=inverse[back['name']]
  for block in back['blocks']:
   for op in block['ops']:
    if op['op']=='call':op['attrs']['function']=inverse[op['attrs']['function']]
  assert back==f;math_inverse.append(support.SHA(support.CANON(back)));combined['functions'].append(node)
 assert combined['functions'][:shift]==first['functions'];combined['module']='runtime_host_service_python_imports';union,union_stats=support.checked_program(api,combined)
 aliases=dict(oldmeta['aliases'])
 for name,original in{'fp_clock':'clock_float','fp_add':'add','fp_subtract':'subtract'}.items():
  target=waitmeta['imports_inverse_ast_exact'][timemeta['aliases'][original]]['destination'];aliases[name]=mapping[target]
 constants=dict(oldmeta['constants'],COMMAND_REQUEST=support.WORD('HOBCTQ01'),THREE=FP(3.0),FIFTEEN=FP(15.0))
 pseudo=(r/'authoring/host_inspection/service_python_collector.pseudo').read_text()
 raw,names,proof=support.compile_delta(api,union,aliases,pseudo,constants,'runtime_host_service_python_collector_v1')
 command=oldmeta['aliases']['command'];after={f['name']:f for f in assemble(raw).as_dict()['functions']};restored=copy.deepcopy(after[command]);changed=0
 for block in restored['blocks']:
  for op in block['ops']:
   if op['op']=='const'and op['attrs'].get('value')==constants['COMMAND_REQUEST']:
    op['attrs']['value']=oldmeta['constants']['COMMAND_REQUEST'];changed+=1
 assert changed==1 and restored==next(f for f in first['functions']if f['name']==command)
 assert len([x for x in proof['retained_exact_functions']if int(x[1:])<shift])==shift-2
 proof.update(schema='hepta.runtime.host-service-python-collector.author.v1',aliases=names,constants=constants,
  retained_service_source=support.identity(old),retained_math_source=support.identity(math),all_other_service_functions_AST_exact=True,
  command_only_request_tag_inverse_exact=True,math_all_functions_inverse_ast_sha256=math_inverse,
  original_initial_helper_environment_required=True,original_service_reference=oldmeta['original_service'],
  original_probe_seconds=3,original_total_seconds=15,clock='actual PyTime_AsSecondsDouble with binary64 addition/subtraction and original min policy',
  native_effects=oldmeta['native_effects'],command_child='host_python_command.hepta HOBCTQ01/128',
  actual_float_boundaries_and_collector_qualified=False,whole_startup_locale_and_public_host_qualified=False,
  author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 (out/'host_service_python_collector.hepta').write_bytes(raw);(out/'host_service_python_collector_composition.json').write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k]for k in['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
