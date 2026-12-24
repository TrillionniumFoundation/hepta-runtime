#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare observed pending native decisions and original pending text on real private threads."""
import argparse,hashlib,json,os,struct,subprocess,sys,types
from pathlib import Path
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def enc(v):return (json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
def require(ok,msg):
 if not ok:raise ValueError(msg)
def mod(p,n):
 m=types.ModuleType(n);m.__file__=str(p);exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__);return m
def decision(row):
 pre=row['before'];post=row['after'];state=pre['input'][4];result=post['result'];error=result.get('error')
 messages={'invalid inventory pending cursor':1,'inventory progress cursor unavailable, expired or invalidated; restart from the first page':2,'inventory result unavailable':3,'durable inventory worker exited without a complete result':4,'inventory progress cursor already claimed; restart from the first page':5,'projected original full-source work refusal':6,'inventory snapshot cache unavailable':7}
 status=0 if result['ok'] else messages[error]
 if status in (1,2,3,7):action=0
 elif status==4:action=5
 elif status==5:action=6
 elif status==6:action=4
 elif result['response']['validation_pending']:action=1
 elif state==1:action=2
 elif state==2:action=3
 else:raise ValueError('unobserved ready result')
 claim=int(action in (2,3,4,5,6));retire=int(not pre['pending_invalidated'] and post['pending_invalidated'])
 invalidate=int(action==5 and pre['original_invalidated'] is False and post['original_invalidated'] is True)
 return struct.pack('<8s6Q',b'PJPDR001',status,action,claim,retire,invalidate,post['state'])
def response_frame(text):
 value=json.loads(text);require(value['jobs']==[] and value['validation_pending'] and not value['inventory_complete'] and not value['status_authoritative'],'not original pending response')
 cursor=value['next_cursor'];require(cursor.startswith('pending:') and cursor.endswith(':0'),'actual original pending token frame')
 token=cursor.removeprefix('pending:').removesuffix(':0').encode();require(len(token)==64,'actual original token extent')
 started=value['observation_started_unix_ms'];lease=value['lease']
 return struct.pack('<8s9Q',b'PJPTQ001',int(started is not None),started or 0,int(lease is not None),int(lease is not None and lease['policy']=='idle_after_consumed_original_validation'),lease['anchor_unix_ms'] if lease else 0,lease['remaining_ms'] if lease else 0,lease['renewals'] if lease else 0,lease['ttl_seconds'] if lease else 0,0)+token
def run(a):
 require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B')
 r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();require(not out.exists() and r not in out.parents and h not in out.parents,'external output required');out.mkdir(mode=0o700,parents=True)
 here=Path(__file__).resolve().parent;auth=mod(here/'author.py','pending_source_author');rauth=mod(here/'author_response.py','pending_response_author')
 source,proof=auth.derive(r,h,(here/'pending.pseudo').read_bytes());response,rproof=rauth.derive(r,h,(here/'response.pseudo').read_bytes())
 (out/'pending.hepta').write_bytes(source);(out/'response.hepta').write_bytes(response);(out/'PENDING_COMPOSITION.json').write_bytes(enc(proof));(out/'RESPONSE_COMPOSITION.json').write_bytes(enc(rproof))
 proj=a.projection_sources.resolve(strict=True);prior=a.projection_evidence.resolve(strict=True);native_class=mod(proj/'qualify.py','pending_native_guard')
 previous=json.loads((prior/'REPORT.json').read_bytes());require(previous['runtime']==auth.RUNTIME and previous['hepta']==auth.CORE,'exact prior compiler source pair')
 b1=prior/'B1.image.bin';b2=prior/'B2.image.bin';require(b1.read_bytes()==b2.read_bytes() and pin(b2.read_bytes())==previous['compilers']['fresh_B1_B2'],'same-pair native compiler differs')
 cpath=r/'hia/authoring/public_process_list_page_v1/custody.py';cust=mod(cpath,'pending_core_custody');custody=cust.CoreCustody(h,auth.CORE,out,Path(__file__),Path(__file__).read_bytes(),cpath.read_bytes())
 from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 native={};direct={};images={}
 for name,src in [('pending',source),('response',response)]:
  img,_=compile_stage(out,name,b2,src);raw=img.read_bytes();native[name]=native_class.Native.flat(raw)
  checked=assemble_program(src);m=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));dp=out/(name+'-direct.so');rec=compile_program_machine(m,program=checked,output=dp,linker='ld');require(rec['foreign_buffer_exports']==[['f0',1<<20]],'Direct ABI differs');direct[name]=native_class.Native.direct(dp)
  images[name]={'source':pin(src),'image':pin(raw),'direct_image':pin(dp.read_bytes()),'compile_receipt':pin((out/(name+'.receipt.json')).read_bytes())}
 ref=a.reference.resolve(strict=True);receipt=json.loads((ref/'RECEIPT.json').read_bytes());binary=ref/'reference-rust'
 sdk=a.renderer_reference.resolve(strict=True);sr=json.loads((sdk/'RECEIPT.json').read_bytes());sdkbin=sdk/'reference-rust'
 require(receipt['runtime']==auth.RUNTIME and receipt['all_dependencies_match_original_lock'] and pin(binary.read_bytes())==receipt['binary'],'actual original pending oracle differs')
 require(sr['original_runtime']==auth.RUNTIME and pin(sdkbin.read_bytes())==sr['binary'],'actual current original SDK reference differs')
 obs=[];textobs=[];abi=[];raw_campaigns=[];lastd=None;lastr=None;last_text=None
 def pair(role,raw,wanted,oc,wc,used,label):
  n,b=native[role].call(raw,oc,wc,used);d,e=direct[role].call(raw,oc,wc,used)
  require(n==d==len(wanted) and b==e==wanted,'actual original '+role+' differs '+label)
  return pin(b)
 for campaign in range(3):
  result=subprocess.run([str(binary),str(sdkbin)],capture_output=True,check=True,timeout=60)
  raw=result.stdout;raw_campaigns.append(pin(raw));(out/('original-private-'+str(campaign)+'.json')).write_bytes(raw)
  items=json.loads(raw);by={x['label']:x for x in items}
  require(len(items)==23,'actual original fixture coverage differs')
  # Actual original polling does not mutate state, reservation, or renewal.
  for label in ('real-working-poll-one','real-working-poll-two','validation-working-poll-no-renew'):
   z=by[label];pre=z['before'];post=z['after'];require(post['state']==0 and pre['bytes']==post['bytes'] and pre['pending']==post['pending']==1 and pre['original_renewals']==post['original_renewals'],'actual working poll mutated state')
  require(by['real-working-poll-one']['after']['result']['response']['next_cursor']==by['real-working-poll-two']['after']['result']['response']['next_cursor'],'pending token changed')
  z=by['ready-observation-original-publish'];require(z['after']['entries']==1 and z['after']['pending']==0 and z['after']['result']['response']['has_more'],'actual first-page publish failed')
  z=by['ready-observation-no-more'];require(z['after']['entries']==z['after']['pending']==z['after']['bytes']==0,'actual final page reservation not retired')
  z=by['second-claim-real-concurrent-refusal'];require(z['after']['pending']==1 and z['after']['original_renewals']==0 and z['after']['result']['error']=='inventory progress cursor already claimed; restart from the first page','actual competing claim priority differs')
  z=by['first-claim-real-validation'];require(z['after']['pending']==0 and z['after']['original_renewals']==1 and z['before']['original_renewals']==0,'actual original completed validation did not consume once')
  z=by['real-thread-exit-working-no-completion'];require(z['before']['original_invalidated'] is False and z['after']['original_invalidated'] is True and z['after']['pending']==0,'actual Working exit terminal semantics differ')
  for item in items:
   label=item['label']
   if 'before' in item:
    raw=struct.pack('<8s7Q',b'PJPDQ001',*item['before']['input']);want=decision(item)
    actual=pair('pending',raw,want,67,11,0,label);lastd=raw
    result=item['after']['result'];response_text=result.get('response_text')
    summary={'campaign':campaign,'label':label,'input_words':item['before']['input'],'original_before_state':{k:v for k,v in item['before'].items() if k!='input'},'original_after_state':{k:v for k,v in item['after'].items() if k!='result'},'original_error':result.get('error'),'actual_native_decision':list(struct.unpack('<7Q',want)[1:]),'native_output':actual}
    if response_text is not None:summary['original_response_text']=pin(response_text.encode())
    obs.append(summary)
    if response_text is None or not result['response']['validation_pending']:continue
   else:response_text=item['response_text']
   raw=response_frame(response_text);want=response_text.encode();actual=pair('response',raw,want,len(want)+11,1031,8+len(want),label)
   textobs.append({'campaign':campaign,'label':label,'input':pin(raw),'original_text':pin(want),'native_text':actual,'lease_present':json.loads(response_text)['lease'] is not None,'started_present':json.loads(response_text)['observation_started_unix_ms'] is not None})
   lastr=raw;last_text=want
 def control(role,label,raw,oc,wc,ret):
  for n in (native[role],direct[role]):
   code,body=n.call(raw,oc,wc,0);require(code==ret and not body,'atomic ABI '+role+' '+label)
  abi.append({'role':role,'label':label,'return':ret})
 def mutate(raw,off,value):x=bytearray(raw);struct.pack_into('<Q',x,off,value);return bytes(x)
 for n in range(56):control('pending','short-output-'+str(n),lastd,n,0,0xfffffffe)
 for n in range(64):control('pending','short-input-'+str(n),lastd[:n],56,0,0xffffffff)
 for off,val in [(0,0),(16,2),(24,2),(32,2),(40,5),(48,2),(56,2)]:control('pending','bad-field-'+str(off),mutate(lastd,off,val),56,0,0xffffffff)
 for n in range(144):control('response','short-input-'+str(n),lastr[:n],1024,1024,0xffffffff)
 for n in range(len(last_text)):control('response','short-output-'+str(n),lastr,n,1024,0xfffffffe)
 for n in (0,1,512,1023):control('response','short-work-'+str(n),lastr,len(last_text),n,0xfffffffc)
 for off,val in [(0,0),(8,2),(24,2),(32,2),(72,1)]:control('response','bad-field-'+str(off),mutate(lastr,off,val),1024,1024,0xffffffff)
 raw=bytearray(lastr);raw[80]=ord('G');control('response','bad-token-character',bytes(raw),1024,1024,0xffffffff)
 for engine in (native['response'],direct['response']):
  n,b=engine.call(lastr,len(last_text),1024,8+len(last_text));require(n==len(last_text) and b==last_text,'exact pending output/workspace fit')
 require(auth.derive(r,h,(here/'pending.pseudo').read_bytes())==(source,proof),'pending source replay changed')
 require(rauth.derive(r,h,(here/'response.pseudo').read_bytes())==(response,rproof),'pending response source replay changed')
 result={'schema':'hepta.runtime.private-inventory-pending-observed-decision-response-v1','runtime':auth.RUNTIME,'core':auth.CORE,'core_custody':custody.finish(),'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'original_sdk_reference':pin((sdk/'RECEIPT.json').read_bytes()),'images':images,'source_stats':{'pending':{k:proof[k] for k in ('functions','blocks','operations')},'response':{k:rproof[k] for k in ('functions','blocks','operations')}},'counts':{'original_campaigns':3,'original_pending_decisions_each':len(obs),'original_pending_text_comparisons_each':len(textobs),'pending_abi_each':sum(x['role']=='pending' for x in abi),'response_abi_each':sum(x['role']=='response' for x in abi),'pending_selfhost_calls':native['pending'].calls,'pending_direct_calls':direct['pending'].calls,'response_selfhost_calls':native['response'].calls,'response_direct_calls':direct['response'].calls,'real_concurrent_competing_claims':3,'real_original_validation_renewals':3},'raw_original_campaigns':raw_campaigns,'decisions':obs,'response_observations':textobs,'abi_controls':abi,'scope':'actual unchanged original pending start/worker publication/claim/retire and private real background threads; explicit projected physical run_work/source facts with actual original renderer SDK adapter. HIA pure observed decision and typed text, not actual state ownership/lease/source/ordinary installed service','public_registration':False,'production_activated':False}
 (out/'REPORT.json').write_bytes(enc(result));print(json.dumps(result['counts'],sort_keys=True))
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','reference','renderer-reference','projection-sources','projection-evidence','output'):p.add_argument('--'+n,type=Path,required=True)
 run(p.parse_args())
