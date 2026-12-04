#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Full original serde Value controls for all six Host routes' five types."""
from pathlib import Path
from hashlib import sha256
import argparse,contextlib,copy,json,random,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
MAGIC=int.from_bytes(b'HPTPRQ01','little')
MASK=(1<<64)-1
FIELDS={
 1:['host'],
 2:['host','services'],
 3:['host','action','idempotency_key','args'],
 4:['host','after_pid','limit'],
 5:['host','pid','signal','expected_identity','sudo'],
}
BASE={
 1:{'host':'configured'},
 2:{'host':'configured','services':['demo.service']},
 3:{'host':'configured','action':'sample','idempotency_key':'stable','args':['a']},
 4:{'host':'configured','after_pid':1,'limit':64},
 5:{'host':'configured','pid':123,'signal':15,'expected_identity':'linux:boot:123','sudo':False},
}
def compact(v):
 return json.dumps(v,ensure_ascii=False,separators=(',',':'),allow_nan=False)
def frame(method,raw):
 return struct.pack('<8Q',MAGIC,1,len(raw),method,0,0,0,0)+raw
def cases():
 rows=[]
 def add(method,name,value):
  rows.append((method,name,compact(value)))
 variants=[('null',None),('false',False),('true',True),('zero',0),('negative',-1),
           ('float',1.5),('string','text\x00\u2028\u200b🙂'),('array',[]),('object',{}),('strings',['ok'])]
 for method,base in BASE.items():
  add(method,'base',base)
  for name,v in variants:add(method,'root-'+name,v)
  for field in FIELDS[method]:
   v=copy.deepcopy(base);del v[field];add(method,'missing-'+field,v)
   for name,value in variants:
    v=copy.deepcopy(base);v[field]=value;add(method,field+'-'+name,v)
  for name in ['aaa','zzz','\x00\n\u2028🙂','a"\\b']:
   v=copy.deepcopy(base);v[name]=False;add(method,'unknown-'+name,v)
  sequence=[base[k] for k in FIELDS[method]]
  for n in range(len(sequence)+3):
   value=sequence[:n] if n<=len(sequence) else sequence+[None]*(n-len(sequence))
   add(method,'sequence-'+str(n),value)
  for i in range(len(sequence)):
   v=copy.deepcopy(sequence);v[i]={};add(method,'sequence-type-'+str(i),v)
  v=copy.deepcopy(base);v['host']=7;v['zzz']=False;add(method,'earlier-type-before-late-unknown',v)
  v=copy.deepcopy(base);del v['host'];v['aaa']=False;add(method,'unknown-before-missing',v)
  v=copy.deepcopy(base);v['host']='x'*1048577;add(method,'typed-before-host-business-size',v)
 for method,field in [(4,'after_pid'),(4,'limit'),(5,'pid'),(5,'signal')]:
  for value in [-(1<<63),-(1<<31)-1,-(1<<31),-1,-0.0,0,1,65535,65536,(1<<31)-1,1<<31,(1<<32)-1,1<<32,(1<<64)-1,1e20,1e300,1e-320]:
   v=copy.deepcopy(BASE[method]);v[field]=value;add(method,field+'-range-'+repr(value),v)
  for raw in ['1e400','18446744073709551616','-9223372036854775809','1.0000000000000000000001','0.0000000000000000000001']:
   text=compact(BASE[method]);needle=compact(field)+':'+compact(BASE[method][field])
   assert text.count(needle)==1
   rows.append((method,field+'-numeric-wire-'+raw,text.replace(needle,compact(field)+':'+raw)))
 for method,field in [(2,'services'),(3,'args')]:
  for n in [0,1,32,33,64,65,128,8193]:
   v=copy.deepcopy(BASE[method]);v[field]=['x']*n;add(method,field+'-whole-array-'+str(n),v)
   if n:
    v[field][-1]=None;add(method,field+'-late-type-'+str(n),v)
  for value in ['','bad\x00name','../non-business','中文','x'*8193]:
   v=copy.deepcopy(BASE[method]);v[field]=[value];add(method,field+'-business-unchecked-'+str(len(value)),v)
 for method in BASE:
  rows.extend([(method,'duplicate-host-last-valid','{"host":1,"host":"x"}'),(method,'duplicate-host-last-invalid','{"host":"x","host":1}')])
  rows.append((method,'unknown-invalid-surrogate','{"host":"x","\\ud800":0}'))
  rows.append((method,'full-debug-string',compact(''.join(chr(i) for i in range(32))+'\u0085\u200b\u2028\ufeff🙂')))
 rng=random.Random(0x4849415f484f5354)
 for i in range(256):
  method=rng.randrange(1,6);v=copy.deepcopy(BASE[method])
  for _ in range(rng.randrange(1,5)):
   key=rng.choice(FIELDS[method]+['aaa','zzz'])
   if rng.randrange(5)==0:v.pop(key,None)
   else:v[key]=copy.deepcopy(rng.choice(variants)[1])
  add(method,'random-'+str(i),v)
 return rows
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['build','oracle','output']:p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--diagnostic-manifest',type=Path)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 rows=cases();wire=b'\n'.join(compact({'method':method,'text':raw}).encode() for method,_,raw in rows)+b'\n'
 start=time.monotonic()
 original=subprocess.run([str(a.oracle)],input=wire,capture_output=True,check=True,timeout=120)
 assert not original.stderr
 observations=[json.loads(v) for v in original.stdout.splitlines()];assert len(rows)==len(observations)
 (a.output/'original-inputs.jsonl').write_bytes(wire);(a.output/'original-results.jsonl').write_bytes(original.stdout)
 results=[];failures=[];controls=[]
 with contextlib.ExitStack() as stack:
  manifests=[a.build/'modules'/('host-public-'+n+'-v1')/'manifest.json' for n in ['params','diagnostic']]
  if a.diagnostic_manifest:manifests[1]=a.diagnostic_manifest
  modules=[stack.enter_context(NativeModule(p,manifest_sha256=sha256(p.read_bytes()).hexdigest())) for p in manifests]
  typed=stack.enter_context(modules[0].session(output_capacity=128,workspace_capacity=67108864))
  diagnostic=stack.enter_context(modules[1].session(output_capacity=2097152,workspace_capacity=4194304))
  for i,((method,name,_),want) in enumerate(zip(rows,observations,strict=True)):
   if 'value_error' in want:
    results.append({'index':i,'method':method,'name':name,'status':'UPSTREAM_VALUE_DOMAIN','original_error':want['value_error']});continue
   request=frame(method,want['canonical_value'].encode());actual=typed(request)
   saved=a.output/str(i).zfill(4);saved.mkdir();(saved/'request.bin').write_bytes(request);(saved/'typed.bin').write_bytes(actual)
   try:
    h=struct.unpack('<16Q',actual);assert actual[:8]==b'HPTPRS01' and h[1] in [0,1],h
    if 'typed_error' not in want:
     assert h[1]==0,(h,want);got=None
    else:
     assert h[1]==1,(h,want)
     response=diagnostic(actual+request);(saved/'diagnostic.bin').write_bytes(response)
     dh=struct.unpack('<8Q',response[:64])
     assert response[:8]==b'HPTPDR01' and dh[1]==0 and dh[2]==len(response)-64 and dh[3:]==(0,0,0,0,0),dh
     got=response[64:].decode();assert got==want['typed_error'],(got,want['typed_error'],h)
    results.append({'index':i,'method':method,'name':name,'status':'PASS','typed_error':got,'canonical_sha256':sha256(request[64:]).hexdigest(),'whole_typed_sha256':sha256(actual).hexdigest()})
   except Exception as error:
    failures.append({'index':i,'method':method,'name':name,'error':repr(error)})
    results.append({'index':i,'method':method,'name':name,'status':'FAIL'})
    print('FAIL',method,name,repr(error)[:600],flush=True)
  valid=frame(1,b'{"host":"x"}')
  for capacity in [0,1,64,127,128,256]:
   result,out,work=modules[0].invoke_raw(valid,output_capacity=capacity,workspace_capacity=1<<20,output_fill=0xC7,workspace_fill=0xD1)
   if capacity<128:assert result==0xFFFFFFFE and out==b'\xC7'*capacity and work==b'\xD1'*(1<<20)
   else:assert result==128 and out[:8]==b'HPTPRS01' and out[8:128]==b'\0'*120 and out[128:]==b'\xC7'*(capacity-128)
   controls.append({'case':'output-capacity','capacity':capacity,'result':result,'whole_output_sha256':sha256(out).hexdigest(),'whole_workspace_sha256':sha256(work).hexdigest()})
  for capacity in [0,1,65535,65536]:
   result,out,work=modules[0].invoke_raw(valid,output_capacity=128,workspace_capacity=capacity,output_fill=0xC7,workspace_fill=0xD1)
   h=struct.unpack('<16Q',out);assert result==128 and h[0]==int.from_bytes(b'HPTPRS01','little') and h[1]==2 and h[3]>capacity and work==b'\xD1'*capacity
   controls.append({'case':'workspace-capacity','capacity':capacity,'required':h[3],'whole_output_sha256':sha256(out).hexdigest(),'whole_workspace_sha256':sha256(work).hexdigest()})
  invalid=[valid[:i] for i in range(64)]
  for offset,value in [(0,0),(8,0),(8,2),(16,0),(16,MASK),(24,0),(24,6),(24,MASK),(32,1),(40,1),(48,1),(56,1)]:
   raw=bytearray(valid);struct.pack_into('<Q',raw,offset,value);invalid.append(bytes(raw))
  invalid.extend([valid+b'\0',valid[:-1]])
  for i,raw in enumerate(invalid):
   result,out,work=modules[0].invoke_raw(raw,output_capacity=128,workspace_capacity=1<<20,output_fill=0xC7,workspace_fill=0xD1)
   assert result==0xFFFFFFFF and out==b'\xC7'*128 and work==b'\xD1'*(1<<20)
   controls.append({'case':'ABI-refusal','index':i,'complete_buffers_unchanged':True,'input_sha256':sha256(raw).hexdigest()})
 report={'schema':'hepta.runtime.host-public-params.native.v1','passed':not failures,'cases':results,'failures':failures,'controls':controls,
         'original_oracle_sha256':sha256(a.oracle.read_bytes()).hexdigest(),'elapsed_seconds':time.monotonic()-start,
         'public_handler_qualified':False,'business_checks_qualified':False}
 (a.output/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
 print(json.dumps({'passed':not failures,'cases':len(rows),'native_cases':sum(x['status']!='UPSTREAM_VALUE_DOMAIN' for x in results),'failures':len(failures),'controls':len(controls),'elapsed_seconds':report['elapsed_seconds']}),flush=True)
 assert not failures
if __name__=='__main__':main()
