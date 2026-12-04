#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose retained complete command ownership with the original Python helper time policy."""
from pathlib import Path
from hashlib import sha256
import argparse,ast,copy,importlib.util,json,struct,sys
sys.dont_write_bytecode=True
FP=lambda x:struct.unpack('<Q',struct.pack('<d',x))[0]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_python_command_support',r/'authoring/public_publication_v1/source_support.py');support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta)
 old=(r/'native/host_observation_command.hepta').read_bytes();assert sha256(old).hexdigest()=='f5c9708052793a368adcb7b380f2ef2f30eb01aaa304289dbd5bc1920ad63919'
 math=(r/'native/host_python_wait_timing.hepta').read_bytes();assert sha256(math).hexdigest()=='ce02529c9a4a6cfb3c3e68d7dee2ef848dd830b1881ad613923c7de1fb11a8f6'
 oldmeta=json.loads((r/'native/host_observation_command_composition.json').read_bytes());waitmeta=json.loads((r/'native/host_python_wait_timing_composition.json').read_bytes());timemeta=json.loads((r/'native/host_python_timing_composition.json').read_bytes())
 assemble,render=api[3:];first=assemble(old).as_dict();second=assemble(math).as_dict();combined=copy.deepcopy(first);shift=len(first['functions']);mapping={f['name']:'f'+str(shift+i)for i,f in enumerate(second['functions'])};inverse={v:k for k,v in mapping.items()};restored=[]
 for f in second['functions']:
  node=copy.deepcopy(f);node['name']=mapping[f['name']]
  for block in node['blocks']:
   for op in block['ops']:
    if op['op']=='call':op['attrs']['function']=mapping[op['attrs']['function']]
  back=copy.deepcopy(node);back['name']=inverse[back['name']]
  for block in back['blocks']:
   for op in block['ops']:
    if op['op']=='call':op['attrs']['function']=inverse[op['attrs']['function']]
  assert back==f;restored.append(support.SHA(support.CANON(back)));combined['functions'].append(node)
 assert combined['functions'][:shift]==first['functions']
 combined['module']='runtime_host_python_command_complete_imports';union,union_stats=support.checked_program(api,combined)
 pseudo=(r/'authoring/host_inspection/python_command_timing.pseudo').read_text();new={n.name for n in ast.parse(pseudo).body}
 roots={name:target for name,target in oldmeta['aliases'].items()if name not in new}
 roots.update(legacy_entry=oldmeta['aliases']['entry'],legacy_initialize=oldmeta['aliases']['initialize'],legacy_finish=oldmeta['aliases']['finish'])
 for name,original in{'fp_clock':'clock_float','fp_add':'add','fp_subtract':'subtract','fp_milli':'times1000','fp_ceil':'ceil_integer'}.items():
  target=waitmeta['imports_inverse_ast_exact'][timemeta['aliases'][original]]['destination'];roots[name]=mapping[target]
 roots['fp_sleep']=mapping[waitmeta['aliases']['sleep_nanoseconds']]
 constants=dict(oldmeta['fields'],REQUEST=support.WORD('HOBCTQ01'),LEGACY_REQUEST=support.WORD('HOBCRQ01'),WORK=support.WORD('HOBTWS01'),MAX=2**64-1,INVALID=0xffffffff,GROW_WORK=0xffffffef,GROW_OUTPUT=0xffffffee,EFFECT=0xfffffff0,AGAIN=1,
  PY_WAIT_DEADLINE=66208,PY_WAIT_DELAY=66216,PY_WAIT_REMAIN=66224,PY_WAIT_NS=66232,PY_SLEEPBUF=66240,PY_POLL_END=66256,PY_POLL_DELAY=66264,PY_WAIT_PUBLIC_END=66272,
  MAX_HELPER_TIMEOUT=FP(300.0),WAIT_INITIAL=FP(.0005),WAIT_MAXIMUM=FP(.05))
 raw,names,proof=support.compile_new(api,union,roots,pseudo,constants,'runtime_host_python_command_v1')
 command_names={f['name']for f in first['functions']};assert command_names<=set(proof['imports_inverse_ast_exact'])
 proof.update(schema='hepta.runtime.host-python-command.author.v1',aliases=names,constants=constants,fields=oldmeta['fields'],
  retained_command_source=support.identity(old),retained_math_source=support.identity(math),complete_original_command_functions=len(command_names),
  command_union_prefix_exact=True,math_complete_inverse_ast_sha256=restored,import_union_stats=union_stats,
  original_raw_command_ABI_and_full_domain_retained=True,
  timed_request='HOBCTQ01/128 with a positive binary64 timeout <= 300 seconds; unchanged complete argv/environment/stdin frame',
  timed_workspace='HOBTWS01; original fields with independent extra slots inside the original unused prefix',
  timed_response='unchanged HOBCRS01 full raw stream borrow and raw monotonic timestamps',
  reference={'subprocess':'actual CPython 3.14.4 full _communicate/public wait/_wait','poll':'v3.14.4 Modules/selectmodule.c','sleep':'v3.14.4 Modules/timemodule.c and Python/pytime.c'},
  new_effects={40:'CLOCK_MONOTONIC absolute clock_nanosleep; HIA supplies complete timespec and retries the same deadline'},
  full_float_clock_deadline_millisecond_and_sleep_rounding=True,read_quantum=32768,stdin_quantum=4096,
  original_poll_postcheck_strict_greater=True,original_poll_integer_EINTR_deadline=True,original_wait_exponential_backoff=True,
  actual_process_and_public_host_qualified=False,author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 (out/'host_python_command.hepta').write_bytes(raw);(out/'host_python_command_composition.json').write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k]for k in['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
