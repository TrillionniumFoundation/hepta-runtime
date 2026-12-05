#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the pre-host key predicate with the complete original Rust validation."""
from pathlib import Path
import argparse,contextlib,copy,hashlib,json,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
from tests.hia_native.process_public_params_native import cases,bases,compact,frame
from tests.hia_native.process_start_policy_native import fixture
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack('<'+'Q'*len(v),*v)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['prior-manifest','manifest','typed-oracle','policy-oracle','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);began=time.monotonic();rows=cases();original_count=len(rows);b=bases()[1];b.update(executable='/bin/true',idempotency_key='stable-key',env={},args=[])
 whites=[9,10,11,12,13,32,133,160,5760,*range(8192,8203),8232,8233,8239,8287,12288]
 keys=[None,'','x',' x ','\0','/','..','a/b','\u200b','\ufeff','中','🙂']
 for v in whites:keys += [chr(v),chr(v)*3,chr(v)+'x',chr(v)+'\0'+chr(v)]
 for unit in ['a','中','🙂']:
  for n in [1,63,64,65,85,86,127,128,129,255,256,257]:keys.append(unit*n)
 keys += ['x'*(9<<20),'中'*85+'x','中'*85+'xx','🙂'*63+'abcd','🙂'*63+'abcde']
 for i,key in enumerate(keys):
  for host in ['configured','not-configured']:
   v=copy.deepcopy(b);v['idempotency_key']=key;v['host']=host;rows.append((1,'pre-host-key-'+str(i)+'-'+host,compact(v)))
 # A typed error still wins over an invalid key, without entering configuration.
 for name,value in [('host',False),('executable',None),('args',[False]),('nice',256)]:
  v=copy.deepcopy(b);v['idempotency_key']='';v[name]=value;rows.append((1,'type-before-key-'+name,compact(v)))
 wire=''.join(compact(dict(method=m,text=t))+'\n'for m,_,t in rows).encode()
 q=subprocess.run([str(a.typed_oracle)],input=wire,capture_output=True,check=True,timeout=120);assert not q.stderr
 wants=[json.loads(x)for x in q.stdout.splitlines()];assert len(wants)==len(rows)
 (a.output/'typed-inputs.jsonl').write_bytes(wire);(a.output/'typed-results.jsonl').write_bytes(q.stdout)
 eligible=[i for i,((m,_,_),v)in enumerate(zip(rows,wants,strict=True))if m==1 and 'typed_value'in v]
 pwire=''.join(compact(dict(params=wants[i]['canonical_value'],config=fixture(),mode=1))+'\n'for i in eligible).encode()
 q=subprocess.run([str(a.policy_oracle)],input=pwire,capture_output=True,check=True,timeout=120);assert not q.stderr
 policies=[json.loads(x)for x in q.stdout.splitlines()];assert len(policies)==len(eligible)
 (a.output/'policy-inputs.jsonl').write_bytes(pwire);(a.output/'policy-results.jsonl').write_bytes(q.stdout)
 predicate={}
 for i,v in zip(eligible,policies,strict=True):
  assert 'typed_error'not in v and 'upstream_value_error'not in v and 'result'in v
  predicate[i]=int(v['result']!={'Err':'idempotency_key is mandatory and must contain 1..256 nonblank bytes'})
 results=[];controls=[];errors=projected=upstream=0
 with contextlib.ExitStack()as stack:
  old=stack.enter_context(NativeModule(a.prior_manifest,manifest_sha256=SHA(a.prior_manifest.read_bytes())))
  new=stack.enter_context(NativeModule(a.manifest,manifest_sha256=SHA(a.manifest.read_bytes())))
  previous=stack.enter_context(old.session(output_capacity=12<<20,workspace_capacity=64<<20))
  current=stack.enter_context(new.session(output_capacity=12<<20,workspace_capacity=64<<20))
  for i,((method,label,raw),want)in enumerate(zip(rows,wants,strict=True)):
   if 'value_error'in want:
    upstream+=1;results.append(dict(index=i,name=label,status='UPSTREAM_VALUE_DOMAIN'));continue
   request=frame(method,want['canonical_value'].encode())
   before=previous(b'HPRPPQ01'+request[8:]);got=current(b'HPRPPQ02'+request[8:])
   if 'typed_error'in want:
    assert got==before and got[:8]==b'HPRPRS01',(i,label,'typed diagnostic precedence');errors+=1
   else:
    expected=bytearray(before);expected[:8]=b'HPRPXR02';struct.pack_into('<Q',expected,64,predicate[i]if method==1 else 0)
    assert got==expected,(i,label,got[:128],expected[:128]);projected+=1
   results.append(dict(index=i,name=label,status='PASS',request_sha256=SHA(request),whole_response_sha256=SHA(got),pre_host_key_admitted=predicate.get(i)))
  valid=frame(1,b'{"executable":"/bin/true","host":"configured","idempotency_key":" x "}')
  for oc in [0,1,31,32,64,127,128,137,138,139,256]:
   before=old.invoke_raw(b'HPRPPQ01'+valid[8:],output_capacity=oc,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
   code,out,work=new.invoke_raw(b'HPRPPQ02'+valid[8:],output_capacity=oc,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
   if oc<138:assert (code,out,work)==before
   else:
    expected=bytearray(before[1]);expected[:8]=b'HPRPXR02';struct.pack_into('<Q',expected,64,1);assert code==before[0] and out==expected
   controls.append(dict(domain='exact output',capacity=oc,status='PASS'))
  for wc in [0,1,65535,65536]:
   first=old.invoke_raw(b'HPRPPQ01'+valid[8:],output_capacity=128,workspace_capacity=wc,output_fill=0xc7,workspace_fill=0xd1)
   same=new.invoke_raw(b'HPRPPQ02'+valid[8:],output_capacity=128,workspace_capacity=wc,output_fill=0xc7,workspace_fill=0xd1)
   assert same==first;controls.append(dict(domain='exact workspace',capacity=wc,status='PASS'))
  invalid=[(b'HPRPPQ01'+valid[8:])[:n]for n in range(64)]
  for at,value in [(8,0),(8,2),(16,0),(16,(1<<64)-1),(24,0),(24,13),(32,1),(40,1),(48,1),(56,1)]:
   x=bytearray(b'HPRPPQ01'+valid[8:]);struct.pack_into('<Q',x,at,value);invalid.append(bytes(x))
  invalid += [b'HPRPPQ01'+valid[8:]+b'x',(b'HPRPPQ01'+valid[8:])[:-1]]
  for i,request in enumerate(invalid):
   fresh=(b'HPRPPQ02'+request[8:])if len(request)>=8 else request
   first=old.invoke_raw(request,output_capacity=128,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
   same=new.invoke_raw(fresh,output_capacity=128,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
   assert first==same and same[0]==0xffffffff,(i,'complete malformed buffers')
   controls.append(dict(domain='complete malformed buffers',index=i,status='PASS'))
 report=dict(schema='hepta.runtime.process-key-projection.native.v1',status='PASS',original_cases=original_count,total_cases=len(rows),complete_typed_errors=errors,complete_projections=projected,original_value_cases=upstream,original_key_policy_cases=len(predicate),whole_buffer_controls=len(controls),cases=results,controls=controls,typed_oracle_sha256=SHA(a.typed_oracle.read_bytes()),policy_oracle_sha256=SHA(a.policy_oracle.read_bytes()),manifest_sha256=SHA(a.manifest.read_bytes()),public_process_business=False,elapsed_seconds=time.monotonic()-began)
 (a.output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items()if k not in ['cases','controls']}),flush=True)
if __name__=='__main__':main()
