#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real installed HIA configuration behind the Host gateway; remote effect remains explicit."""
from pathlib import Path
from hashlib import sha256
import argparse,ast,contextlib,copy,importlib.util,json,os,struct,sys,textwrap,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
gate=load(ROOT/'tests/hia_native/host_public_gateway_v3_native.py','host_frontier_complete_gate')
original=load(ROOT/'tests/hia_native/host_config_projection_actual.py','frozen_host_config_actual_observer')
lease=load(ROOT/'tests/hia_native/config_span/lease.py','retained_original_config_lease')
from scripts.hia_native_loader import NativeModule
def sha(b):return sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['build','config-build','oracle','typed-oracle','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic();os.umask(0o077)
 # Reuse the complete unchanged real query class, including original 60-second reads.
 source=(ROOT/'tests/hia_native/host_config_projection_actual.py').read_text()
 node=next(n for n in ast.walk(ast.parse(source))if isinstance(n,ast.ClassDef)and n.name=='Session')
 body=textwrap.dedent(ast.get_source_segment(source,node));assert body
 ns=dict(original.__dict__,lease=lease);exec(compile(body,'<whole retained actual Session>','exec'),ns);Session=ns['Session']
 built=json.loads((a.config_build/'result.json').read_bytes());binary=Path(built['binary']);assert sha(binary.read_bytes())==built['binary_sha256']
 results=[];sessions=[];observations=[]
 try:
  with contextlib.ExitStack()as stack:
   modules=[stack.enter_context(NativeModule(path,manifest_sha256=sha(path.read_bytes())))for path in [a.build/'modules'/name/'manifest.json'for name in ['host-public-gateway-v3b','host-typed-projection-callable-v1','host-public-diagnostic-callable-wide-v1']]]
   for scene in ['ordinary','disabled','missing','isolated','denied','macos']:
    folder=a.output/scene;folder.mkdir();state=folder/'state';state.mkdir(mode=0o700);config=gate.fixture()
    for value in config['hosts'].values():value.update(allow_job_network=True,allow_detached_fallback=True)
    if scene=='disabled':config=None
    elif scene=='missing':config['hosts'].pop('h')
    elif scene=='isolated':config['hosts']['h']['execution_mode']='isolated'
    elif scene=='denied':config['hosts']['h']['allow_execute']=False
    elif scene=='macos':config['hosts']['h']['platform']='macos'
    path=folder/'config.json'
    if config is not None:config['state_dir']=str(state);path.write_text(gate.compact(config));(folder/'installed-config.json').write_bytes(path.read_bytes())
    s=Session(binary,folder/'owner',None if config is None else path);sessions.append(s)
    first=s.request(original.query18('h'));tokens=(original.WORD(first,80),original.WORD(first,88))if first[32:40]==b'HHCFT001'else(2,3)
    before=None
    if config is not None:
     before=lease.lock_pair(state);assert all(v['locked_by_other']for v in before.values());path.write_text('changed after installation; must not be read again')
    class Actual(gate.Request):
     def __init__(self,*args):
      super().__init__(*args);self.fds=tokens;self.path=str(state).encode()
     def config_call(self,raw):
      expected=super().config_call(raw);actual=s.request(raw);assert expected==(len(actual),actual);return len(actual),actual
    old=gate.Request;gate.Request=Actual
    rows=[];values={1:{'host':'h'},2:{'host':'h','services':['x.service']},3:{'host':'h'},4:{'host':'h','action':'act','idempotency_key':'k','args':[]},5:{'host':'h'},6:{'host':'h','pid':1,'signal':0}}
    for tool,value in values.items():
     for modern in [False,True]:
      rows.append({'method':1 if tool in [1,3]else tool if tool==2 else tool-1,'tool_method':tool,'name':'actual-'+scene+'-'+str(tool),'text':gate.compact(value),'modern':modern,'configuration':config,'remote_value':{'complete_effect_fixture':True}})
    for tool,value in [(2,{'host':'h','services':[]}),(2,{'host':'missing','services':[]}),(4,{'host':'h','action':'act','idempotency_key':'k','args':['\0']}),(6,{'host':'h','pid':0,'signal':65}),(6,{'host':'missing','pid':0})]:
     rows.append({'method':tool if tool==2 else tool-1,'tool_method':tool,'name':'actual-order-'+str(len(rows)),'text':gate.compact(value),'modern':False,'configuration':config,'remote_value':{}})
    if scene=='ordinary':
     size=134217696;text='{"host":"'+'x'*(size-11)+'"}';assert len(text)==size
     rows.append({'method':1,'tool_method':1,'name':'actual-whole-Value-unknown-host','text':text,'modern':True,'configuration':config,'remote_value':{}})
    wants,typed=gate.originals(a,rows,folder)
    try:
     for i,row in enumerate(rows):
      pure=[gate.support.Pure(m)for m in modules[1:]]
      result=gate.run_case(modules,pure,row,wants[i],typed[i],folder/str(i).zfill(2));assert result['status']=='PASS'
      results.append({'scene':scene,'name':row['name'],**result})
    finally:gate.Request=old
    if before is not None:assert lease.lock_pair(state)==before
    s.close()
    if before is not None:
     after=lease.lock_pair(state);assert all(not v['locked_by_other']for v in after.values())and all(after[k]['inode']==before[k]['inode']for k in before)
     observations.append({'scene':scene,'held':before,'released':after})
    print(json.dumps({'scene':scene,'cases':len(rows),'actual_config_queries':len(s.rows),'passed':True}),flush=True)
  report={'passed':True,'whole_original_comparisons':len(results),'actual_config_queries':sum(len(s.rows)for s in sessions),'actual_native_owner_processes':len(sessions),'complete_original_session_class_sha256':sha(body.encode()),'config_file_replacement_does_not_reload':True,'original_opaque_pair_held_until_eof':True,'whole_128MiB_Value_lookup':True,'effect_actor_fixture':True,'public_stdio_business_qualified':False,'cases':results,'lock_observations':observations,'elapsed_seconds':time.monotonic()-start}
  (a.output/'report.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items()if k not in ['cases','lock_observations']}),flush=True)
 finally:
  for s in sessions:s.abort()
if __name__=='__main__':main()
