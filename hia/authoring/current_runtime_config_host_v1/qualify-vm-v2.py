#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe and compare pure configuration HIA with the exact original Rust.

This fresh attempt follows a lost local executor. It imports no local pass.
Regex cases stop at their first actual dependency request, without a reply.
"""
if not __debug__:raise SystemExit('run without -O/-OO')
import argparse,gzip,hashlib,json,struct,sys,time,traceback
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
PACK=lambda *v:struct.pack('<'+'Q'*len(v),*v)
WORD=lambda b,p:struct.unpack_from('<Q',b,p)[0]
HEPTA_BLOBS={'hepta/hia_agent_assembly.py':'2abf20d39bad748500a1a0fab462761c9cd099c1','hepta/hia_program_runtime.py':'54a54bc2268877202063c9a063c7ede7f116dba7','tests/hia_independent_vm.py':'8126216d641c630f984794505d1eeb30bafd44c8'}
SOURCES={
 'json':('generated-v1/json.hepta','a78964aa97e7e8daf655014dc271d22c1fa9a4d863587ccb95fb001bc0bc5cc1'),
 'host':('generated-v1/host_prefix.hepta','cdd6bd52eeb635c84041aa494e3e48a8f944a5182c9ec45fe48a942c662aa742'),
 'projection':('projection-v1/projection.hepta','e4d1150f273eff7a5f485b041e5d84584070e8559b0e7bda7fcf30bbf273b56d')}
def require(ok,message):
 if not ok:raise ValueError(message)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['hepta','source','cases','original','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 captures={name:(a.source/path).read_bytes() for name,(path,_) in SOURCES.items()}
 for name,(_,sha) in SOURCES.items():require(PIN(captures[name])['sha256']==sha,'HIA source differs '+name)
 toolpins={}
 for path,expected in HEPTA_BLOBS.items():
  raw=(a.hepta/path).read_bytes();blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
  require(blob==expected,'VM dependency differs '+path);toolpins[path]={**PIN(raw),'git_blob':blob}
 original_receipt_raw=(a.original/'REPLAY.json').read_bytes();original_receipt=json.loads(original_receipt_raw)
 original_raw=(a.original/'stdout.jsonl').read_bytes();cases_raw=a.cases.read_bytes();cases=json.loads(cases_raw)
 require(original_receipt['status']=='OBSERVED' and original_receipt['exit_code']==0 and original_receipt['source_inputs_unchanged'],'original observation incomplete')
 require(PIN(original_raw)==original_receipt['stdout'] and PIN(cases_raw)==original_receipt['cases_input'],'original corpus differs')
 refs=[json.loads(line) for line in original_raw.splitlines()]
 require([r['label'] for r in refs]==[c['label'] for c in cases],'original ordering differs')
 sys.path.insert(0,str(a.hepta.resolve()))
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_runtime import _Owner,_View
 from tests.hia_independent_vm import IndependentMachine
 programs={name:assemble_program(raw) for name,raw in captures.items()}
 rawlog=gzip.open(a.output/'full-buffers.bin.gz','xb',compresslevel=1)
 log=(a.output/'observations.jsonl').open('x')
 case_log=(a.output/'comparisons.jsonl').open('x')
 calls=[];results=[];failures=[];raw_offset=0
 counts=dict(schema_refusals=0,canonical_byte_matches=0,projection_byte_matches=0,completed_host_comparisons=0,regex_first_suspensions=0)
 report=dict(schema='hepta.runtime.current-config-host.original-vm-equivalence.v2',status='RUNNING',
  source={n:PIN(b) for n,b in captures.items()},hepta_inputs=toolpins,qualifier=PIN(Path(__file__).read_bytes()),
  cases=PIN(cases_raw),original_receipt=PIN(original_receipt_raw),original_output=PIN(original_raw),original_binary=original_receipt['binary'],
  HIA_native_executed=False,old_local_attempt_pass_imported=False,default_route_enabled=False,
  regex_child_executed_by_HIA=False,post_host_profile_validators_executed=False,actual_configuration_files_loaded=False,
  typed_error_text_equivalence_claimed=False,regex_complete_predicate_equivalence_claimed=False,
  whole_runtime_qualified=False,step_limit=8000000,heap_limit=8388608,call_limit=128)
 def invoke(label,kind,wire):
  nonlocal raw_offset
  out=bytearray([0xa5])*1048576;work=bytearray(524288);bo,bw=bytes(out),bytes(work)
  owners=[_Owner(1,bytearray(wire)),_Owner(2,out),_Owner(3,work)]
  vm=IndependentMachine(programs[kind],8000000,8388608,None,128);before=time.monotonic()
  scalar=vm.invoke(vm.functions['f0'],[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
  require(bytes(owners[0].data)==wire,'readonly input changed')
  record=b'HRCCVM01'+PACK(len(calls)+1,scalar,len(wire),len(out),len(work))+wire+bo+bw+bytes(out)+bytes(work)
  rawlog.write(record)
  row=dict(label=label,kind=kind,code=scalar,steps=vm.steps,seconds=time.monotonic()-before,
   input=PIN(wire),before_output=PIN(bo),before_workspace=PIN(bw),output=PIN(out),workspace=PIN(work),
   raw_offset=raw_offset,raw_bytes=len(record),raw_sha256=PIN(record)['sha256'],readonly_input_unchanged=True)
  if scalar<0xffff0000:
   require(scalar<=len(out) and bytes(out[scalar:])==bo[scalar:],'output tail differs')
   row['output_tail_unchanged']=True
  raw_offset+=len(record);calls.append(row);log.write(json.dumps(row,sort_keys=True)+'\n');log.flush()
  return scalar,out,work
 try:
  for index,(case,refrow) in enumerate(zip(cases,refs,strict=True)):
   label=case['label'];ref=refrow['result'];payload=case['payload'].encode();default=case['default_state_dir'].encode()
   wire=b'HRCCJ001'+PACK(2,100,len(default),len(payload))+default+payload
   code,out,work=invoke(label,'json',wire);row=dict(label=label,category=case['category'],parse_code=code);errors=[]
   if code>=0xffff0000:
    if ref['phase']=='deserialize' and code==0xffffffff:counts['schema_refusals']+=1
    else:errors.append('typed refusal differs')
   else:
    if ref['phase']!='host_prefix':errors.append('accepted original typed refusal')
    arena=bytes(out[:code]);row['arena']=PIN(arena)
    hc,ho,hw=invoke(label,'host',b'HRCFHP01'+PACK(1,len(arena))+arena);row['host_code']=hc
    if hc<0xffff0000:
     require(ho[:8]==b'HRCFHR01' and WORD(ho,24)==hc-32,'host response framing')
     row.update(host_status=WORD(ho,8),host_error_code=WORD(ho,16),host_error=bytes(ho[32:hc]).decode())
    elif hc==0xffffffe0:
     footer=len(hw)-256;require(hw[footer:footer+8]==b'HIACAL01' and WORD(hw,footer+16)==15,'regex child binding')
     at,n=WORD(hw,footer+32),WORD(hw,footer+40);require(at<=len(hw) and n<=len(hw)-at,'regex child span')
     child=bytes(hw[at:at+n]);require(WORD(child,0)==3544386062418137672 and WORD(child,8)==1 and WORD(child,16)==len(child)-32 and WORD(child,24)==0,'regex request frame')
     row.update(regex_pending=True,first_regex_pattern=child[32:].decode(),regex_request=PIN(child),regex_not_executed=True)
    else:errors.append('unexpected host scalar')
    pc,po,pw=invoke(label,'projection',b'HRCFWP01'+PACK(1,len(arena))+arena);row['projection_code']=pc
    if pc<0xffff0000:
     require(po[:8]==b'HRCFWM01' and WORD(po,24)==pc-32,'projection response framing');row['projection']=bytes(po[32:pc]).decode()
    else:errors.append('projection refused original typed arena')
    canonical=b'HRCCJ001'+PACK(1,100,len(default),len(payload))+default+payload
    cc,co,cw=invoke(label,'json',canonical);row['canonical_code']=cc
    if cc<0xffff0000:row['canonical']=bytes(co[:cc]).decode()
    else:errors.append('canonical serialization refused')
    if ref['phase']=='host_prefix':
     for key,counter in [('canonical','canonical_byte_matches'),('projection','projection_byte_matches')]:
      if row.get(key)==ref[key]:counts[counter]+=1
      else:errors.append(key+' bytes differ')
     if ref['regex_calls']:
      if row.get('regex_pending') and r'\A(?:'+row['first_regex_pattern']+r')\z'==ref['regex_calls'][0]:counts['regex_first_suspensions']+=1
      else:errors.append('first regex dependency differs')
     elif row.get('regex_pending') or row.get('host_error')!=(ref['host_error'] or ''):errors.append('complete host prefix first result differs')
     elif row.get('host_status')!=(0 if ref['host_prefix_ok'] else 1) or (row.get('host_error_code')==0)!=ref['host_prefix_ok']:errors.append('host result class differs')
     else:counts['completed_host_comparisons']+=1
   row.update(passed=not errors,errors=errors);results.append(row);case_log.write(json.dumps(row,sort_keys=True)+'\n');case_log.flush()
   if errors:failures.append(dict(label=label,errors=errors,hia=row,original=ref))
   if (index+1)%25==0:print(json.dumps(dict(completed=index+1,calls=len(calls),failures=len(failures))),flush=True)
  report.update(status='PASS' if not failures else 'FAIL',cases_count=len(results),distinct_requests=len({(c['payload'],c['default_state_dir']) for c in cases}),
   calls_count=len(calls),counts=counts,failures=failures,max_steps=max(c['steps'] for c in calls),
   source_inputs_unchanged=all((a.source/path).read_bytes()==captures[name] for name,(path,_) in SOURCES.items()),
   case_inputs_unchanged=a.cases.read_bytes()==cases_raw,original_inputs_unchanged=(a.original/'stdout.jsonl').read_bytes()==original_raw and (a.original/'REPLAY.json').read_bytes()==original_receipt_raw)
 except BaseException as e:
  report.update(status='FAIL',error=repr(e),traceback=traceback.format_exc(),cases_count=len(results),calls_count=len(calls),counts=counts,failures=failures)
  raise
 finally:
  log.close();case_log.close();rawlog.close();report['seconds']=time.monotonic()-started
  report['artifacts']={f.name:PIN(f.read_bytes()) for f in a.output.iterdir() if f.is_file()}
  (a.output/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in report.items() if k not in ('artifacts','failures')},sort_keys=True),flush=True)
 require(report['status']=='PASS','differential mismatches retained')
if __name__=='__main__':main()
