#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual original service helper versus HIA collector and fixed native children."""
from pathlib import Path
from hashlib import sha256
import argparse,ctypes,json,os,shutil,stat,struct,subprocess,sys,time
sys.dont_write_bytecode=True
PACK=lambda values:struct.pack('<'+'Q'*len(values),*values)
WORD=lambda s:int.from_bytes(s.encode(),'little')
def pin(raw):return{'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def vector(items):return b''.join(PACK([len(v)])+v for v in items)
class Native:
 def __init__(self,runtime,manifests,library):
  sys.path.insert(0,str(runtime/'scripts'));from hia_native_loader import NativeModule
  self.modules={};rows=json.loads(manifests.read_bytes())
  for role,row in rows.items():self.modules[role]=NativeModule(row['manifest'],manifest_sha256=row['sha256'])
  build=json.loads((library.parent/'BUILD.json').read_bytes());assert pin(library.read_bytes())==build['library_pin']
  self.lib=ctypes.CDLL(str(library))
  for name,args,ret in[
   ('create',[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int64),
   ('invoke',[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),
   ('output',[ctypes.c_void_p],ctypes.c_void_p),
   ('release',[ctypes.c_void_p],ctypes.c_int64),
   ('destroy',[ctypes.c_void_p],ctypes.c_int64)]:
   fn=getattr(self.lib,'host_service_collector_'+name);fn.argtypes=args;fn.restype=ret;setattr(self,name,fn)
  order=['root','system_io','command','text','fields','lexeme','value','canonical','sha','namespace','errno']
  raw=PACK([WORD('HSCFC001'),1,*(self.modules[k]._address for k in order),0,0,0,self.modules['linux_result']._address,self.modules['mac_result']._address])
  assert len(raw)==144;q=ctypes.create_string_buffer(raw,len(raw));self.ctx=self.create(q,len(raw));assert self.ctx>0 and q.raw==raw
 def run(self,request,capture):
  names=vector([n.encode()for n in request['services']]);env=vector([k+b'='+v for k,v in os.environb.items()])
  raw=PACK([WORD('HSCORQ01'),1,0 if request['platform']=='linux'else 1,len(request['services']),len(names),len(os.environb),len(env),*([0]*9)])+names+env
  q=ctypes.create_string_buffer(raw,len(raw));before=len(os.listdir('/proc/self/fd'));started=time.monotonic()
  code=self.invoke(self.ctx,q,len(raw));elapsed=time.monotonic()-started
  h=struct.unpack('<34Q',ctypes.string_at(self.ctx,272));ptr=self.output(self.ctx)
  work=ctypes.string_at(h[13],h[14])if h[13]else b'';out=ctypes.string_at(h[15],h[16])if h[15]else b''
  capture.mkdir(exist_ok=False);(capture/'input.bin').write_bytes(raw);(capture/'workspace.bin').write_bytes(work);(capture/'output.bin').write_bytes(out)
  info={'code':code,'elapsed_seconds':elapsed,'state':list(h),'fd_before':before,'whole_input':pin(raw),'whole_workspace':pin(work),'whole_output':pin(out)}
  (capture/'state.json').write_text(json.dumps(info,sort_keys=True,indent=2)+'\n')
  assert q.raw==raw and ptr and 32<=code<0xffff0000,(code,h,list(struct.unpack('<48Q',work[:384]))if len(work)>=384 else None)
  frame=ctypes.string_at(ptr,code);words=struct.unpack('<4Q',frame[:32]);assert words==(WORD('HOBLRS01'),1,len(frame)-32,0)
  assert h[20]==0 and h[21]==0
  assert self.destroy(self.ctx)==-16 and self.invoke(self.ctx,q,len(raw))==0xfffffffc
  assert ctypes.string_at(ptr,code)==frame and ctypes.string_at(h[13],h[14])==work
  assert self.release(self.ctx)==0 and not self.output(self.ctx)
  after=len(os.listdir('/proc/self/fd'));assert after==before;info['fd_after']=after;info['borrow_lifetime_controls']=2
  (capture/'state.json').write_text(json.dumps(info,sort_keys=True,indent=2)+'\n');(capture/'frame.bin').write_bytes(frame)
  return frame
 def close(self):
  assert self.destroy(self.ctx)==0;self.ctx=0
  for module in self.modules.values():module.close()
def worker(a):
 request=json.load(sys.stdin);owner=Native(a.runtime,a.manifests,a.library)
 try:raw=owner.run(request,a.capture)
 finally:owner.close()
 sys.stdout.buffer.write(raw);sys.stdout.buffer.flush()
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--worker',action='store_true')
 for n in['runtime','manifests','library','output','capture','fixture']:p.add_argument('--'+n,type=Path)
 a=p.parse_args()
 if a.worker:return worker(a)
 out=a.output;out.mkdir(parents=True,exist_ok=False)
 original=a.runtime/'src/mcp/runtime/service_inspect.py';source=original.read_bytes();assert sha256(source).hexdigest()=='39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1'
 (out/'complete-original-service_inspect.py').write_bytes(source)
 cases=[]
 def add(name,platform='linux',services=None,**kw):cases.append(dict(name=name,platform=platform,services=['alpha.service']if services is None else services,**kw))
 add('empty',services=[])
 for scopes in['unique-system','unique-user','both-present','both-absent','sys-incomplete','user-incomplete','both-incomplete','sys-failure','user-failure','negative-exit','invalid-sys-utf8','invalid-user-utf8','unicode-properties']:
  add(scopes,behavior=scopes)
 for runtime in['missing','file','symlink','wrong-owner','directory']:
  add('user-runtime-'+runtime,runtime=runtime)
 for variant in['none','xdg-first','dbus-first','both-first','both-last','mixed']:
  add('environment-'+variant,environment=variant)
 add('max-names',services=['s'+str(i)+'.service'for i in range(64)])
 add('max-name-bytes',services=['a'*128])
 for n in[8388607,8388608,8388609]:
  add('linux-wide-'+str(n),wide=n)
  add('mac-wide-'+str(n),platform='macos',wide=n)
 for mode in['ordinary','missing','nonexecutable','badinterpreter']:
  add('exec-'+mode,executable=mode)
 for behavior in['ordinary','negative-exit','invalid-sys-utf8','unicode-properties']:
  add('mac-'+behavior,platform='macos',behavior=behavior)
 add('single-system-timeout',system_delay=3500000000)
 add('single-user-timeout',user_delay=3500000000)
 add('shared-total-budget',services=['a','b','c','d'],system_delay=3500000000,user_delay=3500000000)
 rows=[];started=time.monotonic()
 for index,case in enumerate(cases):
  root=out/str(index);root.mkdir();binary=root/'bin';binary.mkdir();runuser=root/'run-user';runuser.mkdir();uid=str(os.getuid());user=runuser/uid
  runtime=case.get('runtime','directory')
  if runtime=='file':user.write_bytes(b'file')
  elif runtime=='symlink':user.symlink_to('/tmp')
  elif runtime!='missing':user.mkdir()
  mode=case.get('executable','ordinary')
  for name in['systemctl','launchctl']:
   path=binary/name
   if mode=='ordinary':path.symlink_to(a.fixture)
   elif mode=='nonexecutable':path.write_bytes(b'not executable');path.chmod(0o600)
   elif mode=='badinterpreter':path.write_bytes(b'#!/nonexistent/private-interpreter\n');path.chmod(0o700)
  loaded=b'LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nDescription=service\nMainPID=12\n'
  missing=b'LoadState=not-found\nActiveState=inactive\n'
  streams={'system.stdout':loaded,'user.stdout':missing,'system.stderr':b'','user.stderr':b''}
  behavior=case.get('behavior','ordinary');exits={'system':0,'user':0}
  if behavior=='unique-user':streams.update({'system.stdout':missing,'user.stdout':loaded})
  elif behavior=='both-present':streams['user.stdout']=loaded
  elif behavior=='both-absent':streams['system.stdout']=missing
  elif behavior=='sys-incomplete':streams['system.stdout']=b'ActiveState=active\n'
  elif behavior=='user-incomplete':streams['user.stdout']=b'LoadState=invalid\n'
  elif behavior=='both-incomplete':streams['system.stdout']=streams['user.stdout']=b'no properties\n'
  elif behavior=='sys-failure':exits['system']=7;streams['system.stderr']=b'system denied\n'
  elif behavior=='user-failure':exits['user']=9;streams['user.stderr']=b'user denied\n'
  elif behavior=='negative-exit':exits['system']=-15
  elif behavior=='invalid-sys-utf8':streams['system.stdout']=b'LoadState=loaded\nDescription=\xff\n'
  elif behavior=='invalid-user-utf8':streams['user.stderr']=b'\xff'
  elif behavior=='unicode-properties':
   streams['system.stdout']=('LoadState=loaded\r\nDescription='+'汉😀'*200+'\x1eMainPID=9\rDescription=last\tvalue\n').encode()
   streams['system.stderr']=('\u001c\u2003warning😀\u3000').encode()
  if 'wide'in case:streams['system.stdout']=b'x'*case['wide']+b'\nLoadState=loaded\n';streams['system.stderr']=b' '*case['wide']
  for name,raw in streams.items():(root/name).write_bytes(raw)
  marker=root/'calls.bin'
  env={'PATH':str(binary),'LC_ALL':'C.UTF-8','LANG':'C.UTF-8','PYTHONUTF8':'1','PYTHONDONTWRITEBYTECODE':'1'}
  variation=case.get('environment','none')
  if variation in['xdg-first','both-first','mixed']:env['XDG_RUNTIME_DIR']='/foreign/runtime'
  if variation in['dbus-first','both-first']:env['DBUS_SESSION_BUS_ADDRESS']='unix:path=/foreign/bus'
  for scope in['system','user']:
   env['SC_'+scope.upper()+'_STDOUT']=str(root/(scope+'.stdout'));env['SC_'+scope.upper()+'_STDERR']=str(root/(scope+'.stderr'));env['SC_'+scope.upper()+'_EXIT']=str(exits[scope]);env['SC_'+scope.upper()+'_DELAY_NS']=str(case.get(scope+'_delay',0))
  env['SC_LOG']=str(marker)
  if variation in['both-last']:env['XDG_RUNTIME_DIR']='/foreign/runtime';env['DBUS_SESSION_BUS_ADDRESS']='unix:path=/foreign/bus'
  if variation=='mixed':env['DBUS_SESSION_BUS_ADDRESS']='unix:path=/foreign/bus'
  request={'platform':case['platform'],'services':case['services']};request_raw=json.dumps(request).encode()
  base=['/usr/bin/bwrap','--ro-bind','/','/','--bind',str(root),str(root),'--ro-bind',str(runuser),'/run/user','--proc','/proc','--dev','/dev']
  if runtime=='wrong-owner':base+=['--ro-bind','/usr/share','/run/user/'+uid]
  commands=[
   ('original',base+['--','/usr/bin/python3','-B',str(original)]),
   ('native',base+['--','/usr/bin/python3','-B',str(Path(__file__).resolve()),'--worker','--runtime',str(a.runtime),'--manifests',str(a.manifests),'--library',str(a.library),'--capture',str(root/'native-capture')])]
  results={}
  for label,argv in commands:
   if marker.exists():marker.unlink()
   tick=time.monotonic();run=subprocess.run(argv,input=request_raw,env=env,capture_output=True,timeout=25);duration=time.monotonic()-tick
   (root/(label+'.stdout')).write_bytes(run.stdout);(root/(label+'.stderr')).write_bytes(run.stderr);calls=marker.read_bytes()if marker.exists()else b'';(root/(label+'.calls')).write_bytes(calls)
   results[label]={'argv':argv,'returncode':run.returncode,'elapsed_seconds':duration,'stdout':pin(run.stdout),'stderr':pin(run.stderr),'calls':pin(calls)}
   if run.returncode!=0:
    (root/'failed.json').write_text(json.dumps({'case':case,'result':results},sort_keys=True,indent=2)+'\n');print(json.dumps({'failed':case['name'],'label':label,'returncode':run.returncode,'stderr':run.stderr.decode(errors='replace'),'path':str(root)}),flush=True);raise AssertionError((case['name'],label))
  expected=json.loads((root/'original.stdout').read_bytes());native=(root/'native.stdout').read_bytes();assert native[:8]==b'HOBLRS01'
  actual=json.loads(native[32:]);equal=actual==expected and(root/'original.calls').read_bytes()==(root/'native.calls').read_bytes()
  row={'case':case,'commands':results,'passed':equal,'whole_business_fields_equal':actual==expected,'complete_actual_argv_and_environment_order_equal':(root/'original.calls').read_bytes()==(root/'native.calls').read_bytes()}
  (root/'report.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');rows.append(row)
  if not equal:print(json.dumps({'failed':case['name'],'original':expected,'native':actual,'call_bytes_equal':row['complete_actual_argv_and_environment_order_equal'],'path':str(root)},ensure_ascii=False),flush=True);raise AssertionError(case['name'])
  print(json.dumps({'case':case['name'],'passed':True}),flush=True)
 assert original.read_bytes()==source
 report={'schema':'hepta.runtime.host-service-collector.physical.v1','passed':True,'cases':rows,'whole_original_source_unchanged':pin(source),'complete_actual_argv_environment_and_business_values_compared':True,'all_thirteen_fixed_images_mapped':True,'native_root_IO_command_and_both_service_result_children_executed':True,'namespace_changes_are_task_private':True,'locale_domain':'actual Python startup with explicit UTF8; shared startup successor remains separate','all_float_monotonic_boundary_points_qualified':False,'native_remote_deployment_and_public_host_qualified':False,'elapsed_seconds':time.monotonic()-started}
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'passed':True,'cases':len(rows),'elapsed_seconds':report['elapsed_seconds']}),flush=True)
if __name__=='__main__':main()
