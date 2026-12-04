#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Native Host public typed gateway; actor business is an explicit fixture."""
from pathlib import Path
from hashlib import sha256
import argparse,contextlib,ctypes,importlib.util,json,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
GROW=0xffffffd0;CALL=0xfffffff0;DELIVERY=0xffffffcd
def sha(raw):return sha256(raw).hexdigest()
def q(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def words(raw):return struct.unpack('<'+'Q'*(len(raw)//8),raw)
class Buffer:
 def __init__(self,n,guard=0x5a):self.guard=guard;self.n=n;self.b=ctypes.create_string_buffer(n+16);ctypes.memset(self.ptr+n,guard,16)
 @property
 def ptr(self):return ctypes.addressof(self.b)
 def check(self):assert ctypes.string_at(self.ptr+self.n,16)==bytes([self.guard])*16
 def grow(self,n):
  assert n>self.n
  b=Buffer(n,self.guard);ctypes.memmove(b.ptr,self.ptr,self.n);return b
 def bytes(self,n=None,at=0):return ctypes.string_at(self.ptr+at,self.n-at if n is None else n)
 def put(self,at,b):assert at+len(b)<=self.n;ctypes.memmove(self.ptr+at,b,len(b))
class Pure:
 def __init__(self,module,value=False):
  self.m=module;self.value=value
  self.o=Buffer(128<<20 if value else 128,0xa5)
  self.w=Buffer(256<<20 if value else 65536)
 def run(self,wire):
  s=Buffer(len(wire),0xd6);s.put(0,wire)
  for _ in range(40):
   code=int(self.m._entry(s.ptr,s.n,self.o.ptr,self.o.n,self.w.ptr,self.w.n));s.check();self.o.check();self.w.check();assert s.bytes()==wire
   if code==GROW:
    h=words(self.o.bytes(32));assert h[0]==int.from_bytes(b"HGRWS002","little") and h[3]==0
    if h[1]==1:assert h[2]<=self.m.metadata["workspace_capacity"];self.w=self.w.grow(h[2])
    else:assert h[1]==2 and h[2]<=self.m.metadata["output_capacity"];self.o=self.o.grow(h[2])
    continue
   assert code<0xffff0000,(hex(code),self.o.bytes(128))
   size=code
   if self.value:
    assert code==32 and self.o.bytes(8)==b"HJSVR002";size=32+q(self.o.bytes(32),16)
   assert size<=self.o.n
   return code,self.o.bytes(size)
  raise AssertionError("unbounded pure growth")

class Request:
 def __init__(self,module,pure,original,method,version,caps,config,path,descriptors,actor_text,actor_error):
  names={1:b'hardware_snapshot',2:b'service_status',3:b'network_inspect',4:b'privileged_action',5:b'host_processes',6:b'host_signal'}
  name=names[method];context=b'' if caps is None else caps
  wire=b'HRLYRQ01'+struct.pack('<5Q',version,len(original),int(caps is not None),len(context),len(name))+original+context+name
  self.s=Buffer(len(wire),0xd6);self.s.put(0,wire);self.wire=wire;self.o=Buffer(64,0xa5);self.w=Buffer(4096)
  self.m=module;self.pure=pure;self.method=method;self.config=config;self.path=path;self.fds=descriptors;self.text=actor_text;self.error=actor_error
  self.reply=None;self.last=0;self.calls=[];self.result=None;self.raw_result=None
 def acknowledge(self,d,code,raw):
  self.reply=(d[1],d[2],self.w.bytes(d[5],d[4]),code,raw)
  if len(raw)>d[7]:code=DELIVERY
  else:self.w.put(d[6],raw)
  self.w.put(320,struct.pack('<6Q',d[1],code,0,0,len(raw),0))
 def actor(self,raw):
  h=words(raw[:96]);assert raw[:8]==b'HHPORQ01' and h[1]==1 and h[2]==len(self.wire) and h[3]==len(self.config) and h[4]==len(self.path)
  assert h[5:8]==(*self.fds,self.method) and h[8:]==(0,0,0,0)
  assert raw[96:]==self.wire+self.config+self.path
  return 64,b'HHPORS01'+struct.pack('<7Q',int(self.error),len(self.text),0,0,0,0,0)+self.text
 def config_call(self,raw):
  assert len(raw)==24 and raw[:8]==b'HRCFGQ01' and q(raw,16)==0
  op=q(raw,8);assert op in [17,6]
  if op==17:
   data=b'HRCFLY01'+struct.pack('<5Q',1,len(self.config),*self.fds,0)+self.config
  else:data=self.path
  output=b'HRCFGM01'+struct.pack('<3Q',0,0,len(data))+data
  return len(output),output
 def run(self):
  for _ in range(1000):
   code=int(self.m._entry(self.s.ptr,self.s.n,self.o.ptr,self.o.n,self.w.ptr,self.w.n));self.s.check();self.o.check();self.w.check();assert self.s.bytes()==self.wire
   if code==GROW:
    h=words(self.o.bytes(32));assert self.o.bytes(8)==b'HGRWS002' and h[3]==0
    if h[1]==1:assert h[2]<=self.m.metadata['workspace_capacity'],('gateway workspace growth',h,self.m.metadata['workspace_capacity']);self.w=self.w.grow(h[2])
    else:assert h[1]==2 and h[2]<=self.m.metadata['output_capacity'];self.o=self.o.grow(h[2])
    continue
   if code==CALL:
    d=words(self.w.bytes(112,256));assert d[0]==int.from_bytes(b'HHPGAC01','little') and d[2]<4 and d[3]<=1 and d[8:]==(0,0,0,0,0,0)
    assert d[4]>=4096 and d[4]+d[5]<=self.w.n and d[6]>=4096 and d[6]+d[7]<=self.w.n
    raw=self.w.bytes(d[5],d[4])
    if d[3]:
     assert self.reply is not None and self.reply[:3]==(d[1],d[2],raw)
     self.acknowledge(d,self.reply[3],self.reply[4]);continue
    assert d[1]>self.last;self.last=d[1]
    self.calls.append({'sequence':d[1],'target':d[2],'operation':q(raw,8) if d[2]==3 else None,'input_bytes':len(raw),'input_sha256':sha(raw)})
    if d[2]<2:result=self.pure[d[2]].run(raw)
    elif d[2]==3:result=self.config_call(raw)
    else:result=self.actor(raw)
    self.acknowledge(d,*result);continue
   assert code==64,('gateway',hex(code),self.o.bytes(64),self.calls)
   h=words(self.o.bytes(64));assert self.o.bytes(8)==b'HRTCRS01' and h[1] in (0,1) and h[2]<=1 and h[3]==q(self.wire,8)-1 and h[4]==64 and h[6:]==(0,0)
   raw=self.o.bytes(64+h[5]);self.raw_result=raw;self.result=(h[1],json.loads(raw[64:]));return self.result
  raise AssertionError('unbounded gateway turns')
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['build','oracle','output']:p.add_argument('--'+name,type=Path,required=True)
 p.add_argument('--gateway-module',default='host-public-gateway-v1')
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 spec=importlib.util.spec_from_file_location('host_whole_parameter_cases',ROOT/'tests/hia_native/host_public_params_native.py');cases=importlib.util.module_from_spec(spec);spec.loader.exec_module(cases)
 rows=[]
 for original_method,name,raw in cases.cases():
  methods=[1,3] if original_method==1 else [original_method if original_method==2 else original_method+1]
  for method in methods:
   for modern in [False,True]:
    index=len(rows);fixture='complete fixture '+str(index)+' '+''.join(chr(i) for i in range(32))+' "\\中文🙂\u200b\u2028\ufffd'
    if index%29==0:fixture+='x'*10000
    rows.append({'method':original_method,'tool_method':method,'name':name,'text':raw,'modern':modern,'fixture_text':fixture,'fixture_error':bool(index%2)})
 wire=b''.join(json.dumps(x,ensure_ascii=False,separators=(',',':')).encode()+b'\n' for x in rows)
 observed=subprocess.run([str(a.oracle)],input=wire,capture_output=True,check=True,timeout=120);assert not observed.stderr
 wants=[json.loads(x) for x in observed.stdout.splitlines()];assert len(rows)==len(wants)
 (a.output/'original-inputs.jsonl').write_bytes(wire);(a.output/'original-results.jsonl').write_bytes(observed.stdout)
 checks=[];failures=[]
 config=json.dumps({'hosts':{'configured':{'ssh_target':'target','remote_state_dir':'/var/state','extra_fixture':'界'*30000}}},ensure_ascii=False,separators=(',',':')).encode()
 path=b'/state/native-host'
 with contextlib.ExitStack() as stack:
  mods=[]
  for name in [a.gateway_module,'host-public-params-callable-v1','host-public-diagnostic-callable-v1']:
   pathm=a.build/'modules'/name/'manifest.json';mods.append(stack.enter_context(NativeModule(pathm,manifest_sha256=sha(pathm.read_bytes()))))
  pure=[Pure(x) for x in mods[1:]]
  locks=[stack.enter_context((a.output/name).open('w+b')) for name in ['owner.lock','legacy.lock']]
  fds=tuple(f.fileno() for f in locks);assert fds[0]>=3 and fds[1]>=3
  for index,(row,want) in enumerate(zip(rows,wants,strict=True)):
   if 'value_error' in want or 'upstream_object_domain' in want:
    checks.append({'index':index,'domain':'UPSTREAM_VALUE_OBJECT','status':'PRESERVED'});continue
   request=Request(mods[0],pure,want['canonical_value'].encode(),row['tool_method'],3 if row['modern'] else 2,
                   b'{"experimental":{"marker":{"text":"same client"}}}' if index%3 else None,config,path,fds,row['fixture_text'].encode(),row['fixture_error'])
   try:
    got=request.run();assert got==(want['kind'],want['payload']),(got,want)
    expected_targets=[0,1] if want['kind']==1 else [0,3,3,2]
    assert [x['target'] for x in request.calls]==expected_targets,request.calls
    if want['kind']==0:assert [x['operation'] for x in request.calls if x['target']==3]==[17,6]
    folder=a.output/str(index).zfill(4);folder.mkdir();(folder/'request.bin').write_bytes(request.wire);(folder/'result.bin').write_bytes(request.raw_result)
    checks.append({'index':index,'name':row['name'],'tool_method':row['tool_method'],'modern':row['modern'],'result_kind':got[0],'calls':request.calls,'whole_result_sha256':sha(request.raw_result),'status':'PASS'})
   except Exception as error:
    failure={'index':index,'name':row['name'],'error':repr(error),'calls':request.calls};failures.append(failure);checks.append({**failure,'status':'FAIL'});print(json.dumps(failure,ensure_ascii=False)[:2000],flush=True);break
  for f in locks:assert f.fileno()>=3
 report={'schema':'hepta.runtime.host-public-gateway.native.v1','passed':not failures,'cases':checks,'failures':failures,'case_count':len(checks),'original_sdk_wrapper':True,'typed_before_configuration':True,'captured_configuration_whole_bytes':True,'actor_business_fixture':True,'public_stdio_qualified':False,'elapsed_seconds':time.monotonic()-start}
 (a.output/'report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
 print(json.dumps({'passed':not failures,'cases':len(checks),'native_cases':sum(x['status']=='PASS' for x in checks),'upstream_cases':sum(x['status']=='PRESERVED' for x in checks),'elapsed_seconds':report['elapsed_seconds']}),flush=True)
 assert not failures
if __name__=='__main__':main()
