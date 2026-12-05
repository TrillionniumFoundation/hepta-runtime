#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Preserve the whole Process typed/projection API and expose the pre-host key predicate."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('process_key_projection_support',r/'authoring/public_publication_v1/source_support.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta);assemble,render=api[3:]
 raw=(r/'native/process_typed_projection.hepta').read_bytes();assert s.SHA(raw)=='0f1f0193955ce6d81e8645cdf8f4c9027731d34f4ddbe2eaf24bb0e653bd501b'
 comp_raw=(r/'native/process_typed_projection_composition.json').read_bytes();assert s.SHA(comp_raw)=='95119def2bb1fd263cf3c58dad7bd2c0572b7acd45d0f9821291f8e475043da6';prior=json.loads(comp_raw)
 fields=json.loads((r/'native/process_public_params_composition.json').read_bytes())['field_ids']
 jobs=(r/'src/mcp/runtime/jobs.rs').read_bytes();assert s.SHA(jobs)=='f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c'
 before=assemble(raw).as_dict();old={f['name']:f for f in before['functions']};n=len(old);assert set(old)=={'f'+str(i)for i in range(n)}
 seed=copy.deepcopy(before)
 retained=copy.deepcopy(old['f0']);retained['name']='f'+str(n);seed['functions'].append(retained)
 projected=copy.deepcopy(old['f0']);projected['name']='f'+str(n+1)
 typed_name=prior['aliases']['project_typed'];typed=copy.deepcopy(old[typed_name]);typed['name']='f'+str(n+2)
 anchors=[]
 for f in [projected,typed]:
  constants=calls=0
  for b in f['blocks']:
   for op in b['ops']:
    if op['op']=='const'and op['attrs'].get('value')==s.WORD('HPRPPQ01'):
     op['attrs']['value']=s.WORD('HPRPPQ02');constants+=1
    if f is projected and op['op']=='call'and op['attrs']['function']==typed_name:
     op['attrs']['function']=typed['name'];calls+=1
  assert constants==1 and calls==(1 if f is projected else 0),(f['name'],constants,calls)
  restored=copy.deepcopy(f);restored['name']='f0'if f is projected else typed_name
  for b in restored['blocks']:
   for op in b['ops']:
    if op['op']=='const'and op['attrs'].get('value')==s.WORD('HPRPPQ02'):op['attrs']['value']=s.WORD('HPRPPQ01')
    if op['op']=='call'and op['attrs']['function']==typed['name']:op['attrs']['function']=typed_name
  assert restored==old[restored['name']]
  anchors.append(dict(function=f['name'],whole_predecessor_function=restored['name'],request_magic_only=True,typed_dispatch_clone=(f is projected)))
 seed['functions'] += [projected,typed]
 aliases=dict(prior['aliases'],retained_projection=retained['name'],key_projection=projected['name'])
 constants=dict(KEY_REQUEST=s.WORD('HPRPPQ02'),KEY_RESULT=s.WORD('HPRPXR02'),PROJECT_RESULT=s.WORD('HPRPXR01'),P=16384,KEY_FIELD=fields['idempotency_key'],FIRST_ERROR=0xffff0000)
 result,names,proof=s.compile_delta(api,render(seed).encode(),aliases,(HERE/'key_projection.pseudo').read_text(),constants,'runtime_process_key_projection')
 after=assemble(result).as_dict();now={f['name']:f for f in after['functions']}
 for name,f in old.items():
  if name!='f0':assert now[name]==f,name
 restored=copy.deepcopy(now[retained['name']]);restored['name']='f0';assert restored==old['f0']
 assert now[projected['name']]==projected and now[typed['name']]==typed
 inverse=copy.deepcopy(after);inverse['module']=before['module'];inverse['functions']=[copy.deepcopy(old['f0'])if f['name']=='f0'else f for f in after['functions']if f['name']in old]
 assert inverse==before and render(inverse).encode()==raw
 proof.update(schema='hepta.runtime.process-key-projection.author.v1',aliases=names,original=s.identity(raw),original_composition=s.identity(comp_raw),original_jobs=s.identity(jobs),whole_original_program_inverse_exact=True,complete_old_request_domains=['HPRPRQ01','HPRPPQ01'],new_request='HPRPPQ02: original64-byte header and complete canonical Value',new_success='HPRPXR02: original128-byte projection header, pre-host key predicate at64',key_predicate='method1 only: Some string, nonblank under original Rust trim, UTF8 bytes <=256',key_valid_offset=64,typed_error_bytes_unchanged=True,source_clones=anchors,public_slot=111,public_business_qualified=False)
 (out/'process_key_projection.hepta').write_bytes(result);(out/'process_key_projection_composition.json').write_bytes(s.ENCODE(proof))
 print(json.dumps({k:proof[k]for k in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
