#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual installed Host/config -> gateway109 -> owned110, compared with the original SDK."""
from pathlib import Path
import argparse,contextlib,copy,ctypes,hashlib,importlib.util,json,os,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack('<'+'Q'*len(v),*v)
WORD=lambda b,n:struct.unpack_from('<Q',b,n)[0]
WORDS=lambda b:struct.unpack('<'+'Q'*(len(b)//8),b)
GROW=0xffffffd0;CALL=0xfffffff0;DELIVERY=0xffffffcd;PENDING=0xffffffdf
def compact(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
class Buffer:
 def __init__(self,n,guard=0x5a):self.n=n;self.guard=guard;self.b=ctypes.create_string_buffer(n+16);ctypes.memset(self.ptr+n,guard,16)
 @property
 def ptr(self):return ctypes.addressof(self.b)
 def check(self):assert ctypes.string_at(self.ptr+self.n,16)==bytes([self.guard])*16
 def bytes(self,n=None,at=0):return ctypes.string_at(self.ptr+at,self.n-at if n is None else n)
 def put(self,at,raw):assert at+len(raw)<=self.n;ctypes.memmove(self.ptr+at,raw,len(raw))
 def grow(self,n):
  assert n>self.n;b=Buffer(n,self.guard);ctypes.memmove(b.ptr,self.ptr,self.n);return b
class Pure:
 def __init__(self,module,value=False):self.m=module;self.value=value;self.o=Buffer(128,0xa5);self.w=Buffer(65536);self.calls=0;self.growths=[]
 def run(self,wire):
  s=Buffer(len(wire),0xd6);s.put(0,wire)
  for turn in range(64):
   code=int(self.m._entry(s.ptr,s.n,self.o.ptr,self.o.n,self.w.ptr,self.w.n));self.calls+=1
   s.check();self.o.check();self.w.check();assert s.bytes()==wire
   if code==GROW:
    h=WORDS(self.o.bytes(32));assert self.o.bytes(8)==b'HGRWS002' and h[3]==0
    if h[1]==1:assert h[2]<=self.m.metadata['workspace_capacity'];self.w=self.w.grow(h[2])
    else:assert h[1]==2 and h[2]<=self.m.metadata['output_capacity'];self.o=self.o.grow(h[2])
    self.growths.append(list(h[1:]));continue
   assert code<0xffff0000,('pure',hex(code),wire[:128],self.o.bytes(128))
   size=code
   if self.value:assert code==64 and self.o.bytes(8)==b'HJVPRS01';size=64+WORD(self.o.bytes(32),16)
   assert size<=self.o.n
   return code,self.o.bytes(size)
  raise AssertionError('unbounded native pure growth')
class Oracle:
 def __init__(self,path,folder):
  self.path=path;self.error=(folder/'oracle.stderr').open('xb');self.inputs=(folder/'oracle-inputs.jsonl').open('wb');self.outputs=(folder/'oracle-results.jsonl').open('wb')
  self.p=subprocess.Popen([str(path)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.error)
 def call(self,value):
  raw=compact(value)+b'\n';self.inputs.write(raw);self.inputs.flush();self.p.stdin.write(raw);self.p.stdin.flush()
  line=self.p.stdout.readline();assert line,('oracle EOF',self.path,self.p.poll());self.outputs.write(line);self.outputs.flush();return json.loads(line)
 def close(self):
  self.p.stdin.close();assert self.p.wait(timeout=30)==0;self.error.close();self.inputs.close();self.outputs.close()
 def abort(self):
  if self.p.poll()is None:self.p.kill();self.p.wait()
  self.error.close();self.inputs.close();self.outputs.close()
def session_class(lease):
 class Session(lease.Session):
  def wire(self,slot,request):
   wire=PACK(slot,len(request))+request;self.input.write(wire);self.input.flush();self.p.stdin.write(wire);self.p.stdin.flush()
   header=self.read(96);assert header[:8]==b'HRGFR002' and WORD(header,8)==slot
   code,size=WORD(header,16),WORD(header,24);body=self.read(size)
   if self.native_pid is None:
    children=Path('/proc',str(self.p.pid),'task',str(self.p.pid),'children').read_text().split();assert len(children)==1;self.native_pid=int(children[0])
   self.rows.append(dict(index=len(self.rows),slot=slot,input_sha256=SHA(wire),raw_return=code,body_bytes=len(body),body_sha256=SHA(body),header_hex=header.hex()))
   return code,body
  def query(self,op,payload=b''):
   code,body=self.wire(11,b'HRCFGQ01'+PACK(op,len(payload))+payload)
   assert code==len(body) and body[:8]==b'HRCFGM01' and WORD(body,24)==len(body)-32
   return body
  def action(self,op,payload=b''):return self.wire(18,b'HPRFIX01'+PACK(op,len(payload),0)+payload)
 return Session
def initialize(s,controller,image):
 env=[k+b'='+v for k,v in {**os.environb,b'PATH':b'',b'LC_ALL':b'C'}.items()]
 blob=b''.join(PACK(len(v))+v+b'\0'for v in env);path=os.fsencode(controller);pin=SHA(controller.read_bytes()).encode()
 raw=b'HPRFIX01'+PACK(0,len(path),64,len(image),len(env),len(blob),0)+path+pin+image+blob
 assert s.wire(18,raw)==(0,b'')
class Request:
 def __init__(self,module,pure,session,args,version=2,caps=None):
  name=b'process_start';context=b''if caps is None else caps
  self.wire=b'HRLYRQ01'+PACK(version,len(args),int(caps is not None),len(context),len(name))+args+context+name
  self.s=Buffer(len(self.wire),0xd6);self.s.put(0,self.wire);self.o=Buffer(64,0xa5);self.w=Buffer(4096)
  self.m=module;self.pure=pure;self.session=session;self.pending=None;self.reply=None;self.last=0;self.calls=[];self.result=None;self.raw_result=None;self.deliveries=0;self.growths=[];self.worker_calls=0
 def acknowledge(self,d,code,raw):
  self.reply=(d[1],d[2],self.w.bytes(d[5],d[4]),code,raw)
  if len(raw)>d[7]:code=DELIVERY;self.deliveries+=1
  else:self.w.put(d[6],raw)
  self.w.put(320,PACK(d[1],code,0,0,len(raw),0))
 def advance(self):
  if self.pending is not None:
   value=self.session.action(2)
   if value[0]==PENDING:assert value[1]==b'';return False
   self.acknowledge(self.pending,*value);self.pending=None
  for turn in range(1000):
   code=int(self.m._entry(self.s.ptr,self.s.n,self.o.ptr,self.o.n,self.w.ptr,self.w.n))
   self.s.check();self.o.check();self.w.check();assert self.s.bytes()==self.wire
   if code==GROW:
    h=WORDS(self.o.bytes(32));assert self.o.bytes(8)==b'HGRWS002' and h[3]==0
    if h[1]==1:assert h[2]<=self.m.metadata['workspace_capacity'];self.w=self.w.grow(h[2])
    else:assert h[1]==2 and h[2]<=self.m.metadata['output_capacity'];self.o=self.o.grow(h[2])
    self.growths.append(list(h[1:]));continue
   if code==CALL:
    d=WORDS(self.w.bytes(112,256));assert d[0]==int.from_bytes(b'HPRGAC01','little') and d[2]<6 and d[3]<=1 and d[8:]==(0,0,0,0,0,0)
    assert d[4]>=4096 and d[4]+d[5]<=self.w.n and d[6]>=4096 and d[6]+d[7]<=self.w.n
    raw=self.w.bytes(d[5],d[4])
    if d[3]:
     assert self.reply is not None and self.reply[:3]==(d[1],d[2],raw);self.acknowledge(d,self.reply[3],self.reply[4]);continue
    assert d[1]>self.last;self.last=d[1]
    row=dict(sequence=d[1],target=d[2],input_bytes=len(raw),input_sha256=SHA(raw));self.calls.append(row)
    if d[2]in[0,1,5]:value=self.pure[d[2]].run(raw)
    elif d[2]==3:
     assert raw[:8]==b'HRCFGQ01';row['query']=WORD(raw,8);value=self.session.wire(11,raw)
    elif d[2]==4:value=self.session.action(7,raw)
    else:
     self.worker_calls+=1;value=self.session.action(1,raw)
     if value[0]==PENDING:assert value[1]==b'';self.pending=d;return False
    row.update(raw_return=value[0],output_bytes=len(value[1]),output_sha256=SHA(value[1]))
    self.acknowledge(d,*value);continue
   assert code==64,('gateway',hex(code),self.o.bytes(64),self.calls,WORDS(self.w.bytes(224)))
   h=WORDS(self.o.bytes(64));assert self.o.bytes(8)==b'HRTCRS01' and h[1]in[0,1] and h[2]<=1 and h[3]==WORD(self.wire,8)-1 and h[4]==64 and h[6:]==(0,0)
   assert 64+h[5]<=self.o.n;self.raw_result=self.o.bytes(64+h[5]);self.result=(h[1],json.loads(self.raw_result[64:]));return True
  raise AssertionError('unbounded gateway phase sequence')
 def wait(self):
  end=time.monotonic()+90
  while not self.advance():assert time.monotonic()<end;time.sleep(.002)
  return self.result
 def save(self,folder):
  folder.mkdir(exist_ok=True);(folder/'request.bin').write_bytes(self.wire)
  if self.raw_result is not None:(folder/'result.bin').write_bytes(self.raw_result)
  (folder/'calls.json').write_text(json.dumps(dict(calls=self.calls,growths=self.growths,delivery_retries=self.deliveries),indent=2)+'\n')
 def failure(self,folder):
  self.save(folder);(folder/'output.bin').write_bytes(self.o.bytes());(folder/'workspace.bin').write_bytes(self.w.bytes())
def value_original(exe,raw):
 frame=b'HJVRAW01'+PACK(1,len(raw))+raw
 q=subprocess.run([str(exe)],input=PACK(len(frame))+frame,capture_output=True,timeout=90)
 assert q.returncode==0 and not q.stderr
 status,graph,compact_n,pretty_n=WORDS(q.stdout[:32]);assert status==0 and len(q.stdout)==32+graph+compact_n+pretty_n
 at=32+graph;return q.stdout[at:at+compact_n],q.stdout[at+compact_n:]
def interface_controls(module,pure):
 rows=[]
 valid=b'HRLYRQ01'+PACK(2,7,1,7,13)+b'{"x":1}'+b'{"y":1}'+b'process_start'
 malformed=[valid[:n]for n in [0,1,7,8,15,23,31,39,47,48,len(valid)-1]]
 malformed+=[valid+b' ',valid[:-1]+b'X']
 for off,value in [(0,0),(8,0),(8,1),(8,4),(16,0),(16,(1<<64)-1),(24,2),(32,(1<<64)-1),(40,0),(40,14)]:
  raw=bytearray(valid);struct.pack_into('<Q',raw,off,value);malformed.append(bytes(raw))
 for i,raw in enumerate(malformed):
  code,out,work=module.invoke_raw(raw,output_capacity=64,workspace_capacity=4096,output_fill=0xc7,workspace_fill=0xd1)
  assert code==0xffffffff and out==b'\xc7'*64 and work==b'\xd1'*4096,('request-refusal',i,hex(code))
  rows.append(dict(kind='malformed-complete-request',index=i,input_sha256=SHA(raw),status='PASS'))
 wire=b'HRLYRQ01'+PACK(2,2,0,0,13)+b'{}process_start'
 source=Buffer(len(wire),0xd6);source.put(0,wire);output=Buffer(64,0xa5);work=Buffer(16384)
 code=int(module._entry(source.ptr,source.n,output.ptr,output.n,work.ptr,work.n));assert code==CALL
 d=WORDS(work.bytes(112,256));assert d[2]==0
 result,body=pure.run(work.bytes(d[5],d[4]));assert result==len(body)==128 and len(body)<=d[7]
 work.put(d[6],body);work.put(320,PACK(d[1],result,0,0,len(body),0))
 original=work.bytes()
 changes=[(256,0),(264,d[1]+1),(272,1),(280,2),(288,d[4]+1),(296,d[5]+1),(304,d[6]+1),(312,d[7]+1),
          (320,d[1]+1),(336,1),(344,1),(360,1),(352,d[7]+1),(328,0xfffffffc),(d[6],0),(d[6]+8,2)]
 for i,(off,value)in enumerate(changes):
  w=Buffer(work.n);w.put(0,original);w.put(off,PACK(value));o=Buffer(64,0xa5);before=w.bytes()
  code=int(module._entry(source.ptr,source.n,o.ptr,o.n,w.ptr,w.n));source.check();o.check();w.check()
  assert code==0xffffffff and o.bytes()==bytes(64) and w.bytes()==before,('receipt-refusal',off,value,hex(code))
  rows.append(dict(kind='wrong-original-call-receipt',offset=off,value=value,status='PASS'))
 # Full immutable input includes capabilities and the protocol version, not
 # merely arguments lengths. No child has run in this control.
 source=Buffer(len(valid),0xd6);source.put(0,valid);w=Buffer(16384);o=Buffer(64,0xa5)
 assert int(module._entry(source.ptr,source.n,o.ptr,o.n,w.ptr,w.n))==CALL
 original=w.bytes()
 for off,value in [(8,3),(53,ord('2')),(60,ord('2'))]:
  changed=bytearray(valid)
  if off==8:struct.pack_into('<Q',changed,off,value)
  else:changed[off]=value
  s=Buffer(len(changed),0xd6);s.put(0,bytes(changed));w=Buffer(16384);w.put(0,original);o=Buffer(64,0xa5);before=w.bytes()
  code=int(module._entry(s.ptr,s.n,o.ptr,o.n,w.ptr,w.n));s.check();w.check();o.check()
  assert code==0xffffffff and o.bytes()==bytes(64) and w.bytes()==before,('immutable-input',off,hex(code))
  rows.append(dict(kind='immutable-whole-input',offset=off,status='PASS'))
 return rows

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['build','component','native-build','retained-source','controller','prior','parameters','baseline-report','sdk-oracle','host-oracle','value-oracle','policy-oracle','host-prior','output']:p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--gateway-module',default='process-public-gateway-v3')
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);began=time.monotonic()
 built=json.loads((a.build/'result.json').read_bytes());binary=Path(built['binary']);assert SHA(binary.read_bytes())==built['binary_sha256'] and len(built['members'])==20 and built['original_host_projection_descriptor_preserved']
 component=json.loads((a.component/'component.json').read_bytes());image=(a.component/component['file']).read_bytes();assert SHA(image)==component['executable']['sha256']
 lease=load('complete_original_installed_lease_109',a.retained_source/'tests/hia_native/config_span/lease.py');Session=session_class(lease)
 for name in ['sdk','host','policy']:(out/name).mkdir()
 sdk=Oracle(a.sdk_oracle,out/'sdk');host_oracle=Oracle(a.host_oracle,out/'host');policy=Oracle(a.policy_oracle,out/'policy');oracles=[sdk,host_oracle,policy]
 cfg0=json.loads((a.prior/'runtime-config.json').read_bytes());params=json.loads(a.parameters.read_bytes());prior=json.loads((a.prior/'report.json').read_bytes());job=prior['native']['response']['job']
 record=(a.prior/'native/controller-state/jobs'/(job['id']+'.json')).read_bytes();assert json.loads(record)==job
 baseline=json.loads(a.baseline_report.read_bytes())['original_single_call_response']['response']
 report=dict(schema='hepta.runtime.process-public-installed-gateway.actual.v1',status='RUNNING',public_frontend_route_qualified=False,whole_process_family_qualified=False,new_remote_launches=0)
 sessions=[];results=[];host_results=[];pins=[];upstream=valid_typed=0
 try:
  with contextlib.ExitStack()as stack:
   modules=[]
   names=[a.gateway_module,'process-key-projection-v2','process-callable-complete-v1-diagnostic-callable','known-value-json-v1']
   for name in names:
    path=a.native_build/'modules'/name/'manifest.json';modules.append(stack.enter_context(NativeModule(path,manifest_sha256=SHA(path.read_bytes()))));pins.append(dict(path=str(path),sha256=SHA(path.read_bytes())))
   pure={0:Pure(modules[1]),1:Pure(modules[2]),5:Pure(modules[3],True)}
   scene=out/'process';scene.mkdir();state=scene/'state';state.mkdir(mode=0o700);jobs=state/'jobs';jobs.mkdir(mode=0o700);(jobs/(job['id']+'.json')).write_bytes(record);(scene/'workspace').mkdir()
   cfg=copy.deepcopy(cfg0);cfg['state_dir']=str(state);cfg['controller_workspace_roots']=[str(scene/'workspace')];config=scene/'config.json';config.write_bytes(compact(cfg))
   s=Session(binary,scene/'native',config);sessions.append(s);assert s.query(6)[32:]==os.fsencode(state);initialize(s,a.controller,image)
   corpus=load('original_complete_process_cases_for109',ROOT/'tests/hia_native/process_public_params_native.py')
   selected=[];original_count=0;original_typed_errors=0
   for method,name,raw in corpus.cases():
    if method!=1:continue
    original_count+=1
    observed=sdk.call(dict(mode='typed',method=method,text=raw,modern=False))
    if 'value_error'in observed or 'upstream_object_domain'in observed:upstream+=1;continue
    if observed.get('typed_ok'):valid_typed+=1;continue
    original_typed_errors+=1
    for modern in [False,True]:selected.append((name,observed['canonical_value'].encode(),modern,observed, [0,1]))
   for key in [None,'',' ','\u2003','x'*257,'é'*129]:
    value=copy.deepcopy(params);value['idempotency_key']=key;raw=compact(value)
    want=policy.call(dict(params=raw.decode(),config=cfg,mode=1));assert 'Err'in want['result'],want
    for modern in [False,True]:selected.append(('key-policy-'+repr(key)[:24],raw,modern,sdk.call(dict(mode='result',ok=False,text=want['result']['Err'],modern=modern)),[0]))
   unknown=copy.deepcopy(params);unknown['host']='unconfigured'
   raw=compact(unknown);want=policy.call(dict(params=raw.decode(),config=cfg,mode=1));assert 'Err'in want['result']
   for modern in [False,True]:selected.append(('unknown-host',raw,modern,sdk.call(dict(mode='result',ok=False,text=want['result']['Err'],modern=modern)),[0,3]))
   for index,(name,raw,modern,want,targets)in enumerate(selected):
    request=Request(modules[0],pure,s,raw,3 if modern else 2,b'{}'if modern else None)
    folder=scene/('case-'+str(index).zfill(4))
    try:
     got=request.wait();assert got==(want['kind'],want['payload']),(name,got,want)
     assert [r['target']for r in request.calls]==targets and request.worker_calls==0
     request.save(folder)
    except BaseException:request.failure(folder);raise
    results.append(dict(name=name,modern=modern,status='PASS',targets=targets,result_sha256=SHA(request.raw_result),growths=len(request.growths),deliveries=request.deliveries))
   business_errors=[]
   mutations=[('empty-executable',{'executable':''}),('NUL-executable',{'executable':'/bin/\0sh'}),
    ('required-cwd',{'cwd':None}),('relative-cwd',{'cwd':'../tmp'}),('NUL-argument',{'args':['x\0y']}),
    ('invalid-environment-name',{'env':{'bad=name':'x'}}),('timeout-zero',{'timeout_seconds':0}),
    ('timeout-upper',{'timeout_seconds':604801}),('nice-upper',{'nice':20}),
    ('cpu-zero',{'cpu_quota_percent':0}),('cpu-upper',{'cpu_quota_percent':1001}),
    ('memory-lower',{'memory_max_bytes':(16<<20)-1}),('stdin-upper',{'stdin':'x'*((1<<20)+1)}),
    ('argument-count',{'args':['x']*257}),('environment-count',{'env':{'A'+str(i):'x'for i in range(129)}})]
   for name,changes in mutations:
    value=copy.deepcopy(params);value.update(changes);raw=compact(value)
    observed=policy.call(dict(params=raw.decode(),config=cfg,mode=1));assert 'Err'in observed['result'],(name,observed)
    for modern in [False,True]:
     want=sdk.call(dict(mode='result',ok=False,text=observed['result']['Err'],modern=modern))
     request=Request(modules[0],pure,s,raw,3 if modern else 2,b'{}'if modern else None)
     folder=scene/('business-'+name+'-'+str(int(modern)))
     try:
      got=request.wait();assert got==(want['kind'],want['payload']),(name,got,want)
      assert [r['target']for r in request.calls]==[0,3,3,4,5,3,2] and request.worker_calls==1
      assert (jobs/(job['id']+'.json')).read_bytes()==record and len(list(jobs.iterdir()))==1
      request.save(folder)
     except BaseException:request.failure(folder);raise
     row=dict(name=name,modern=modern,status='PASS',actual_native_policy=True,original_error=observed['result']['Err'],full_sdk_sha256=SHA(request.raw_result),calls=request.calls)
     business_errors.append(row);results.append(row)
   controls=interface_controls(modules[0],pure[0])
   # Each following call uses the same original terminal job/key and actual SSH
   # observation. The gate never creates a replacement remote job.
   retired=None
   for modern in [False,True]:
    want=sdk.call(dict(mode='value_result',value=baseline,modern=modern))
    request=Request(modules[0],pure,s,compact(params),3 if modern else 2,b'{"sampling":{}}'if modern else None)
    if retired is not None:request.w=retired.w;request.o=retired.o
    folder=scene/('actual-original-job-'+str(int(modern)))
    try:
     got=request.wait();assert got==(want['kind'],want['payload']),('whole actual original job response',got,want)
     assert [r['target']for r in request.calls]==[0,3,3,4,5,3,2,5] and request.worker_calls==1
     assert [r['query']for r in request.calls if r['target']==3]==[4,18,6]
     assert s.action(6)==((1<<64)-22,b'')
     request.save(folder)
    except BaseException:request.failure(folder);raise
    assert (jobs/(job['id']+'.json')).read_bytes()==record and len(list(jobs.iterdir()))==1
    retired=request
    results.append(dict(name='actual-original-job',modern=modern,status='PASS',reused_gateway_workspace=modern,full_original_sdk_equal=True,actual_owned_worker=True,result_sha256=SHA(request.raw_result),calls=request.calls,growths=request.growths,deliveries=request.deliveries))
   assert all(x['locked_by_other']for x in lease.lock_pair(state).values());s.close();assert not any(x['locked_by_other']for x in lease.lock_pair(state).values())
   # Complete Some/None/Mac/Linux configurations from the unchanged actual113
   # corpus, including the original 18MiB Host and 33MiB configuration frontier.
   for scene_name in ['ordinary','wide']:
    scene=out/('host-'+scene_name);scene.mkdir();state=scene/'state';state.mkdir(mode=0o700)
    cfg=json.loads((a.host_prior/scene_name/'initial-config.json').read_bytes());cfg['state_dir']=str(state)
    path=scene/'config.json';path.write_bytes(compact(cfg))
    original=host_oracle.call(dict(type=100,json=compact(cfg).decode()));assert original['typed_ok'] and original['validation']['ok'],original
    s=Session(binary,scene/'native',path);sessions.append(s);assert s.query(6)[32:]==os.fsencode(state);initialize(s,a.controller,image)
    for name,host in sorted(cfg['hosts'].items()):
     h=host_oracle.call(dict(type=101,json=compact(host).decode()));assert h['typed_ok'];expected=h['serialized'].encode()
     n=name.encode();selected=s.query(4,n);node=WORD(selected,48);projected=s.query(18,PACK(0,0,0,len(n),0)+n);pair=(WORD(projected,80),WORD(projected,88))
     code,body=s.action(7,b'HCFHBQ01'+b'HCFHPQ02'+PACK(node,*pair))
     assert code==64 and body==b'HCFHPR01'+PACK(0,len(expected),node,node,2,0,0)+expected,(scene_name,name,'complete113')
     original_compact,original_pretty=value_original(a.value_oracle,expected)
     code,formatted=pure[5].run(b'HJVJQ001'+PACK(1,0,len(expected),0,0,0,0)+expected)
     assert code==64 and formatted[:24]==b'HJVPRS01'+PACK(0,len(original_compact)) and formatted[32:64]==bytes(32)
     assert formatted[64:]==original_compact,(scene_name,name,'complete canonical Host Value')
     if scene_name=='wide' and name=='a-isolated':assert len(expected)>18<<20
     host_results.append(dict(scene=scene_name,name=name,status='PASS',complete_struct_bytes=len(expected),struct_sha256=SHA(expected),canonical_bytes=len(original_compact),canonical_sha256=SHA(original_compact),actual_parent_tokens=list(pair),native_jobs=host.get('native_jobs')is not None,platform=host.get('platform','linux')))
    assert all(x['locked_by_other']for x in lease.lock_pair(state).values());s.close();assert not any(x['locked_by_other']for x in lease.lock_pair(state).values())
   report.update(status='PASS',original_start_typed_value_cases=original_count,original_typed_error_cases=original_typed_errors,upstream_value_object_cases_preserved=upstream,typed_successes_retained_in_complete111_gate=valid_typed,
    sdk_cases=results,actual_business_errors=len(business_errors),interface_controls=controls,actual_complete_host_values=host_results,manifests=pins,actual_queries=sum(len(s.rows)for s in sessions),actual_elf_processes=len(sessions),
    all_parent_locks_released_after_eof=True,whole_SDK_result_objects_compared=True,full_original_job_response_equal=True,elapsed_seconds=time.monotonic()-began)
  for oracle in oracles:oracle.close()
 except BaseException as ex:
  report.update(status='FAILED',error=repr(ex),traceback=traceback.format_exc(),sdk_cases=results,actual_complete_host_values=host_results,manifests=pins,elapsed_seconds=time.monotonic()-began)
  raise
 finally:
  for s in sessions:
   if not s.closed:s.abort()
  for oracle in oracles:
   if oracle.p.poll()is None:oracle.abort()
  (out/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
  print(json.dumps({k:v for k,v in report.items()if k not in ['sdk_cases','actual_complete_host_values','traceback','manifests']},ensure_ascii=False),flush=True)
if __name__=='__main__':main()
