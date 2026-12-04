#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete original SDK domain and original Host frontier; SSH/effects are explicit fixtures."""
from pathlib import Path
from hashlib import sha256
import argparse,contextlib,copy,gc,importlib.util,json,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
support=load(ROOT/'tests/hia_native/host_public_gateway_native.py','retained_host_gateway_transport')
projection=load(ROOT/'tests/hia_native/host_typed_projection_native.py','qualified_host_projection')
q=support.q;words=support.words
def sha(raw):return sha256(raw).hexdigest()
def compact(v):return json.dumps(v,ensure_ascii=False,separators=(',',':'))
class Request(support.Request):
 def __init__(self,module,pure,row,want,typed):
  super().__init__(module,pure,want['canonical_value'].encode(),row['tool_method'],3 if row['modern']else 2,b'{}'if row['modern']else None,b'',b'/state/native-host',(2,3),want.get('business_text','').encode(),want.get('business_error',False))
  self.row=row;self.want=want;self.typed=typed;self.host_projection=None;self.actor_inputs=[]
 def config_call(self,raw):
  assert raw[:8]==b'HRCFGQ01';op=q(raw,8)
  if op==18:
   assert len(raw)>=64 and q(raw,16)==len(raw)-24 and q(raw,48)==len(raw)-64
   assert all(q(raw,i)==0 for i in [24,32,40,56])
   name=raw[64:].decode();assert name==self.typed['normalized_params']['host']
   hosts=self.want['normalized_hosts']
   if hosts is None:
    text=b'runtime tools are disabled; start with --runtime-config <file>'
    output=b'HRCFGM01'+struct.pack('<3Q',1,0,len(text))+text;return len(output),output
   if name not in hosts:return 32,b'HRCFGM01'+struct.pack('<3Q',2,0,0)
   h=hosts[name];target=h['ssh_target'].encode();remote=h['remote_state_dir'].encode()
   payload=b'HHCFT001'+struct.pack('<7Q',int(h['platform']=='macos'),int(h['execution_mode']=='operator'),int(h['allow_execute']),len(target),len(remote),*self.fds)+target+remote
   self.host_projection=payload
  else:
   assert op==6 and len(raw)==24 and q(raw,16)==0
   payload=self.path
  output=b'HRCFGM01'+struct.pack('<3Q',0,0,len(payload))+payload
  return len(output),output
 def actor(self,raw):
  expected=projection.expected(self.row['method'],self.typed['normalized_params'])
  header=b'HHPORQ01'+struct.pack('<11Q',2,len(self.wire),len(expected),len(self.host_projection),*self.fds,self.method,len(self.path),0,0,0)
  assert len(header)==96 and raw==header+self.wire+expected+self.host_projection+self.path
  self.actor_inputs.append(raw)
  return 64,b'HHPORS01'+struct.pack('<7Q',int(self.error),len(self.text),0,0,0,0,0)+self.text
def fixture():
 host={'ssh_target':'test-target','remote_state_dir':'/var/state','platform':'linux','execution_mode':'operator','allow_execute':True,
       'privileged_actions':{'act':{'executable':'/usr/bin/true','fixed_args':[],'allow_extra_args':False,'extra_arg_patterns':[],'timeout_seconds':30}}}
 return {'hosts':{'h':copy.deepcopy(host),'configured':copy.deepcopy(host)}}
def original_rows():
 oldpath=ROOT/'tests/hia_native/host_public_params_native.py';assert sha(oldpath.read_bytes())=='c63ec483b4ec881c1cdb60b0af7724f882c4aa6e943638f00d4ef05ef41f1c8a'
 old=load(oldpath,'complete_original_parameter_corpus');rows=[]
 for method,name,text in old.cases():
  for tool in ([1,3]if method==1 else [method if method==2 else method+1]):
   for modern in [False,True]:
    rows.append({'method':method,'tool_method':tool,'name':name,'text':text,'modern':modern,'configuration':fixture(),'remote_value':{'complete_fixture':len(rows),'text':'\0\t\n"\\中文🙂'}})
 assert len(rows)==1584
 baseline=len(rows)
 def add(tool,name,value,config='normal',**extra):
  method=1 if tool in [1,3]else tool if tool==2 else tool-1
  for modern in [False,True]:
   rows.append(dict(method=method,tool_method=tool,name=name,text=compact(value),modern=modern,configuration=fixture()if config=='normal'else copy.deepcopy(config),remote_value={'fixture':name,'text':'complete\n中文🙂'},**extra))
 bases={1:{'host':'h'},2:{'host':'h','services':['unit.service']},3:{'host':'h'},4:{'host':'h','action':'act','idempotency_key':'k','args':[]},5:{'host':'h'},6:{'host':'h','pid':1}}
 for tool,base in bases.items():
  for state in ['disabled','missing','isolated','denied','macos']:
   conf=fixture()
   if state=='disabled':conf=None
   elif state=='missing':conf['hosts']={}
   elif state=='isolated':conf['hosts']['h']['execution_mode']='isolated'
   elif state=='denied':conf['hosts']['h']['allow_execute']=False
   else:conf['hosts']['h']['platform']='macos'
   add(tool,'config-order-'+state,base,conf)
 for services in [[],['x']*64,['x']*65,[''],['x'*128],['x'*129],['a/b'],['é'],['中文'],['a\0b'],['-._@0AZaz']]:
  for config in ['normal',None,{'hosts':{}}]:
   add(2,'service-policy-'+str(len(services)),{'host':'h','services':services},config)
 for args in [[],['x']*32,['x']*33,['x'*8192],['x'*8193],['a\0b'],['é'*4096],['é'*4097]]:
  for config in ['normal',None,{'hosts':{}}]:
   add(4,'privileged-policy-'+str(len(args)),{'host':'h','action':'act','idempotency_key':'k','args':args},config)
 for pid in [0,1,2147483647,2147483648,4294967295]:
  add(6,'signal-pid-'+str(pid),{'host':'h','pid':pid})
 for signal in [None,-2147483648,-1,0,15,64,65,2147483647]:
  add(6,'signal-number-'+str(signal),{'host':'h','pid':1,'signal':signal})
 for identity in [None,'','x'*256,'x'*257,'é'*128,'é'*129,'\0']:
  add(6,'signal-identity-'+str(len(identity or '')),{'host':'h','pid':1,'signal':0,'expected_identity':identity})
 for tool in [1,2,3,4,5,6]:
  add(tool,'remote-error',bases[tool],remote_error=True)
 for event in ['host_signal_requested','host_signal_result']:
  add(6,'audit-'+event,bases[6],audit_fail=[event])
 for event in ['privileged_action_requested','privileged_action']:
  add(4,'audit-'+event,bases[4],audit_fail=[event])
 add(4,'ledger-failure',bases[4],ledger_fail=True)
 add(4,'ledger-reuse',bases[4],ledger_observed={'original_observed':True})
 add(4,'ledger-completion',bases[4],completion_fail=True)
 return rows,baseline
def originals(a,rows,out):
 wire=b''.join(compact(row).encode()+b'\n'for row in rows);(out/'original-inputs.jsonl').write_bytes(wire)
 r=subprocess.run([str(a.oracle)],input=wire,capture_output=True,timeout=300);(out/'original-results.jsonl').write_bytes(r.stdout);(out/'original.stderr').write_bytes(r.stderr);assert r.returncode==0 and not r.stderr
 wants=[json.loads(line)for line in r.stdout.splitlines()];assert len(wants)==len(rows)
 wire=b''.join(compact({'method':row['method'],'text':row['text']}).encode()+b'\n'for row in rows);(out/'typed-inputs.jsonl').write_bytes(wire)
 r=subprocess.run([str(a.typed_oracle)],input=wire,capture_output=True,timeout=300);(out/'typed-results.jsonl').write_bytes(r.stdout);(out/'typed.stderr').write_bytes(r.stderr);assert r.returncode==0 and not r.stderr
 typed=[json.loads(line)for line in r.stdout.splitlines()];assert len(typed)==len(rows)
 return wants,typed
def run_case(modules,pure,row,want,typed,folder):
 if 'value_error'in want or 'upstream_object_domain'in want:return {'status':'UPSTREAM_VALUE_OBJECT'}
 request=Request(modules[0],pure,row,want,typed)
 try:
  got=request.run();assert got==(want['kind'],want['payload']),(got,want)
  calls=[v['target']for v in request.calls]
  if want['kind']==1:assert calls==[0,1]
  else:
   assert calls in [[0],[0,3],[0,3,3,2]],calls
   if calls==[0]:assert want['business_error']and want['business_text']=='privileged action arguments exceed policy limits'
   if calls==[0,3]:assert want['business_error']and not request.actor_inputs
   if calls==[0,3,3,2]:assert [v['operation']for v in request.calls if v['target']==3]==[18,6]and len(request.actor_inputs)==1
   if row['tool_method']in [1,2,3,5]and any(v['boundary'].startswith('remote_')for v in want['events']):assert request.actor_inputs
  folder.mkdir();(folder/'request.bin').write_bytes(request.wire);(folder/'result.bin').write_bytes(request.raw_result)
  for i,raw in enumerate(request.actor_inputs):(folder/('actor-'+str(i)+'.bin')).write_bytes(raw)
  return {'status':'PASS','tool_method':row['tool_method'],'modern':row['modern'],'kind':got[0],'calls':request.calls,'whole_result_bytes':len(request.raw_result),'whole_result_sha256':sha(request.raw_result)}
 except Exception:
  folder.mkdir(exist_ok=True);(folder/'request.bin').write_bytes(request.wire);(folder/'output.bin').write_bytes(request.o.bytes());(folder/'workspace.bin').write_bytes(request.w.bytes());(folder/'calls.json').write_text(json.dumps(request.calls,indent=2)+'\n');raise
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['build','oracle','typed-oracle','output']:p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--gateway-module',default='host-public-gateway-v3b');p.add_argument('--wide',action='store_true')
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 if a.wide:
  maximum=134217696;rows=[]
  for i,(size,kind)in enumerate([(16777151,'host'),(16777152,'host'),(16777153,'host'),(maximum,'host'),(maximum,'unknown')]):
   raw='{"host":"'+'x'*(size-11)+'"}'if kind=='host'else'{"'+'z'*(size-6)+'":0}'
   assert len(raw.encode())==size
   rows.append({'method':1,'tool_method':1,'name':'wide-'+kind+'-'+str(size),'text':raw,'modern':bool(i%2),'configuration':fixture(),'remote_value':{}})
  baseline=5
 else:rows,baseline=original_rows()
 results=[];failures=[];pins=[]
 with contextlib.ExitStack()as stack:
  names=[a.gateway_module,'host-typed-projection-callable-v1','host-public-diagnostic-callable-wide-v1']
  modules=[]
  for name in names:
   path=a.build/'modules'/name/'manifest.json';metadata=json.loads(path.read_bytes());assert metadata['buffer_profile']=='batch-plan.v1'
   modules.append(stack.enter_context(NativeModule(path,manifest_sha256=sha(path.read_bytes()))));pins.append({'path':str(path),'sha256':sha(path.read_bytes()),'source_sha256':metadata['source_sha256'],'image_sha256':metadata['image_sha256']})
  if not a.wide:wants,typed=originals(a,rows,a.output)
  for i,row in enumerate(rows):
   if a.wide:
    origin=a.output/('original-'+str(i));origin.mkdir();want_list,typed_list=originals(a,[row],origin);want=want_list[0];typ=typed_list[0]
   else:want=wants[i];typ=typed[i]
   pure=[support.Pure(module)for module in modules[1:]]
   try:result=run_case(modules,pure,row,want,typ,a.output/str(i).zfill(4));results.append(dict(index=i,name=row['name'],**result))
   except Exception as error:
    failure={'index':i,'name':row['name'],'error':repr(error)[:4000]};failures.append(failure);print(json.dumps(failure,ensure_ascii=False),flush=True);break
   if a.wide:print(json.dumps(results[-1]),flush=True);del want_list,typed_list,want,typ,pure;gc.collect()
 report={'schema':'hepta.runtime.host-public-frontier.native.v1','passed':not failures,'baseline_complete_original_sdk_rows':baseline,'planned_cases':len(rows),'completed_cases':len(results),'cases':results,'failures':failures,'manifests':pins,'opaque_tokens_are_not_fds':True,'whole_original_business_functions':True,'captured_typed_and_host_projection_whole_bytes':True,'effect_boundaries_are_fixtures':True,'public_stdio_business_qualified':False,'elapsed_seconds':time.monotonic()-start}
 (a.output/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n');print(json.dumps({k:report[k]for k in ['passed','planned_cases','completed_cases','elapsed_seconds']}),flush=True);assert not failures
if __name__=='__main__':main()
