#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual stateful original lease and native transition risk/commit comparisons."""
import argparse,hashlib,json,os,struct,subprocess,sys,types
from pathlib import Path
MAX=(1<<64)-1
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def enc(v):return (json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
def require(ok,msg):
 if not ok:raise ValueError(msg)
def mod(p,n):
 m=types.ModuleType(n);m.__file__=str(p);exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__);return m
def action(**over):
 return dict(validated_age=100,completed_unix=2002,gate=0,poison_inner=False,invalidated_inner=False,source_invalidated_inner=False,finish_fail=False,finish_delay_ms=0,budget_ms=1000,response_age_ms=0,**over) if not over else {**action(),**over}
def scenario(captured=True,**over):
 return {**dict(captured=captured,created_age=1000,old_age=500,old_anchor=1001,old_renewals=7,invalidated=False,source_invalidated=False,poison_initial=False,actions=[action()]),**over}
def scenarios():
 yield 'strict-no-renewal',scenario(False)
 yield 'strict-finish-error',scenario(False,actions=[action(finish_fail=True)])
 yield 'strict-poisoned-lease',scenario(False,poison_initial=True)
 yield 'strict-direct-call-expired-no-renewal',scenario(False,created_age=301000,old_age=301000)
 yield 'strict-created-future-saturation',scenario(False,created_age=-1000)
 yield 'captured-new-renewal',scenario()
 yield 'captured-equal-no-renewal',scenario(actions=[action(validated_age=500)])
 yield 'captured-older-no-renewal',scenario(actions=[action(validated_age=700)])
 yield 'captured-expired-initial',scenario(old_age=301000,created_age=302000)
 yield 'captured-invalidated-initial',scenario(invalidated=True)
 yield 'captured-source-invalidated-initial',scenario(source_invalidated=True)
 yield 'captured-poison-initial',scenario(poison_initial=True)
 yield 'validated-future',scenario(actions=[action(validated_age=-5000)])
 yield 'validated-before-created',scenario(actions=[action(validated_age=2000)])
 yield 'projected-read-fence-refused',scenario(actions=[action(gate=1)])
 yield 'projected-directory-refused',scenario(actions=[action(gate=2)])
 yield 'projected-capture-refused',scenario(actions=[action(gate=3)])
 yield 'real-budget-before-response',scenario(actions=[action(budget_ms=2,response_age_ms=10)])
 yield 'inner-lock-poison-refusal',scenario(actions=[action(poison_inner=True)])
 yield 'inner-snapshot-invalidated',scenario(actions=[action(invalidated_inner=True)])
 yield 'inner-source-invalidated',scenario(actions=[action(source_invalidated_inner=True)])
 yield 'renewal-counter-exhausted',scenario(old_renewals=MAX)
 yield 'max-counter-no-renewal',scenario(old_renewals=MAX,actions=[action(validated_age=500)])
 yield 'finish-refusal-candidate-not-committed',scenario(actions=[action(finish_fail=True)])
 yield 'real-budget-after-finish-refusal',scenario(actions=[action(finish_delay_ms=65,budget_ms=20)])
 yield 'real-old-anchor-expiry-after-finish',scenario(created_age=301000,old_age=299800,actions=[action(finish_delay_ms=280,budget_ms=1000)])
 yield 'stateful-new-then-old-then-new',scenario(actions=[action(validated_age=300,completed_unix=2010),action(validated_age=500,completed_unix=2011),action(validated_age=100,completed_unix=2012)])
 yield 'stateful-failed-finish-invalidates-next',scenario(actions=[action(validated_age=300),action(validated_age=200,finish_fail=True),action(validated_age=100)])
 yield 'stateful-initial-invalid-order-does-not-invalidate',scenario(actions=[action(validated_age=-1000),action(validated_age=100)])
 yield 'strict-stateful-finish-fail-does-not-invalidate',scenario(False,actions=[action(finish_fail=True),action()])
def expected(actual):
 f=actual['finish_lease']
 if f is None:tail=[0,0,0,0,0]
 else:
  require(set(f)=={'policy','ttl_seconds','remaining_ms','anchor_unix_ms','renewals'} and f['ttl_seconds']==300,'actual original lease value shape')
  tail=[1,int(f['policy']=='idle_after_consumed_original_validation'),f['remaining_ms'],f['anchor_unix_ms'],f['renewals']]
 return struct.pack('<8s11Q',b'PJLCR001',actual['status'],int(actual['invalidated']),int(actual['committed']),actual['validated'],actual['anchor'],actual['renewals'],*tail)
def run(a):
 require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B')
 r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();require(not out.exists() and r not in out.parents and h not in out.parents,'external output required');out.mkdir(mode=0o700,parents=True)
 here=Path(__file__).resolve().parent;auth=mod(here/'author.py','lease_author_source')
 src,proof=auth.derive(r,h,(here/'lease.pseudo').read_bytes());(out/'lease.hepta').write_bytes(src);(out/'COMPOSITION.json').write_bytes(enc(proof))
 proj=a.projection_sources.resolve(strict=True);prior=a.projection_evidence.resolve(strict=True);p=mod(proj/'qualify.py','lease_native_test')
 report=json.loads((prior/'REPORT.json').read_bytes());require(report['runtime']==auth.RUNTIME and report['hepta']==auth.CORE,'prior exact compiler generation differs')
 b1=prior/'B1.image.bin';b2=prior/'B2.image.bin';require(b1.read_bytes()==b2.read_bytes() and pin(b2.read_bytes())==report['compilers']['fresh_B1_B2'],'same-pair actual compiler differs')
 custody_path=r/'hia/authoring/public_process_list_page_v1/custody.py';cust=mod(custody_path,'lease_core_custody')
 custody=cust.CoreCustody(h,auth.CORE,out,Path(__file__),Path(__file__).read_bytes(),custody_path.read_bytes())
 from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 image,_=compile_stage(out,'native',b2,src);native=p.Native.flat(image.read_bytes())
 checked=assemble_program(src);machine=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));dpath=out/'direct.so';rec=compile_program_machine(machine,program=checked,output=dpath,linker='ld');require(rec['foreign_buffer_exports']==[['f0',1<<20]],'Direct ABI differs');direct=p.Native.direct(dpath)
 ref=a.reference.resolve(strict=True);rec=json.loads((ref/'RECEIPT.json').read_bytes());oracle=ref/'reference-rust';require(rec['runtime']==auth.RUNTIME and rec['all_dependencies_match_original_lock'] and pin(oracle.read_bytes())==rec['binary'],'exact actual original lease oracle differs')
 seqs=list(scenarios());data=''.join(json.dumps(v,sort_keys=True,separators=(',',':'))+'\n' for _,v in seqs)
 proc=subprocess.run([str(oracle)],input=data,capture_output=True,text=True,check=True,timeout=90)
 lines=proc.stdout.split('\n');require(lines[-1]=='' and len(lines)-1==len(seqs),'actual original sequence count differs')
 records=[];abi=[];last_native=None
 for (label,sequence),line in zip(seqs,lines[:-1],strict=True):
  values=json.loads(line);require(len(values)==len(sequence['actions']),'actual stateful original sequence omitted step')
  chain=[];previous=None
  for i,v in enumerate(values):
   require(v['real_monotonic'] and len(v['input'])==22,'original real-time fact projection differs')
   raw=struct.pack('<8s22Q',b'PJLCQ001',*v['input']);want=expected(v['actual'])
   if previous is not None:
    # The actual next original input old state must be the previous native output.
    words=struct.unpack('<12Q',previous)
    require(v['input'][2]==words[2] and tuple(v['input'][5:8])==words[4:7],'stateful next original input differs from previous native receipt')
   c,b=native.call(raw,107,7,0);d,e=direct.call(raw,107,7,0)
   require(c==d==96 and b==e==want,'original current lease result differs '+label+' '+str(i))
   previous=b;last_native=raw
   chain.append({'step':i,'input':v['input'],'actual':v['actual'],'native':pin(b),'observed_now_count':v['observed_now_count'],'observed_budget_count':v['observed_budget_count']})
  records.append({'label':label,'steps':chain})
 # Require real final expiry and real pre/post budget branches rather than
 # accepting a timing race as successful qualification.
 lookup={v['label']:v['steps'] for v in records}
 for label,status,finish in [('real-old-anchor-expiry-after-finish',2,True),('real-budget-before-response',6,False),('real-budget-after-finish-refusal',6,True),('finish-refusal-candidate-not-committed',7,True),('renewal-counter-exhausted',8,False),('inner-lock-poison-refusal',1,False)]:
  a0=lookup[label][0]['actual'];require(a0['status']==status and (a0['finish_lease'] is not None)==finish and not a0['committed'],'actual intended refusal frontier missed '+label)
 require([x['actual']['renewals'] for x in lookup['stateful-new-then-old-then-new']]==[8,8,9],'actual original no-regress renewal sequence differs')
 require([x['actual']['status'] for x in lookup['stateful-failed-finish-invalidates-next']]==[0,7,2],'actual original failure invalidation chain differs')
 require([x['actual']['status'] for x in lookup['stateful-initial-invalid-order-does-not-invalidate']]==[2,0],'initial guard mutated original state')
 require([x['actual']['status'] for x in lookup['strict-stateful-finish-fail-does-not-invalidate']]==[7,0],'strict result failure changed original state')
 def control(label,raw,oc,wc,status):
  for n in (native,direct):
   code,body=n.call(raw,oc,wc,0);require(code==status and not body,'ABI refusal '+label)
  abi.append({'label':label,'return':status})
 for n in range(96):control('short-output-'+str(n),last_native,n,0,0xfffffffe)
 for n in range(184):control('short-input-'+str(n),last_native[:n],96,0,0xffffffff)
 for off,value in [(0,0),(8,2),(16,2),(24,2),(32,2),(96,4),(120,2),(128,2),(136,2),(152,2),(176,1)]:
  x=bytearray(last_native);struct.pack_into('<Q',x,off,value);control('mutated-'+str(off),bytes(x),96,0,0xffffffff)
 control('extra-input',last_native+b'x',96,0,0xffffffff)
 recovered,after=auth.derive(r,h,(here/'lease.pseudo').read_bytes());require(recovered==src and after==proof,'author input changed')
 flat=[step for v in records for step in v['steps']]
 result={'schema':'hepta.runtime.private-inventory-lease-observed-stateful-v1','runtime':auth.RUNTIME,'core':auth.CORE,'core_custody':custody.finish(),'source':pin(src),'composition':pin(enc(proof)),'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'selfhost_image':pin(image.read_bytes()),'direct_image':pin(dpath.read_bytes()),'counts':{'original_sequences':len(records),'actual_original_state_transitions_each':len(flat),'actual_hia_abi_controls_each':len(abi),'actual_selfhost_calls':native.calls,'actual_direct_calls':direct.calls,'original_commits':sum(v['actual']['committed'] for v in flat),'original_failures':sum(v['actual']['status']!=0 for v in flat),'real_observed_clock_samples':sum(v['observed_now_count'] for v in flat),'real_observed_budget_samples':sum(v['observed_budget_count'] for v in flat)},'sequences':records,'abi_controls':abi,'scope':'actual unchanged original stateful lease functions with real Mutex/AtomicBool/monotonic/budget and explicit projected physical gate/finish facts; native pure observed transition and same-state feedback, no actual owner commit or physical source/pending/install authority','production_activated':False,'public_registration':False}
 (out/'REPORT.json').write_bytes(enc(result));print(json.dumps(result['counts'],sort_keys=True))
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','reference','projection-sources','projection-evidence','output'):p.add_argument('--'+n,type=Path,required=True)
 run(p.parse_args())
