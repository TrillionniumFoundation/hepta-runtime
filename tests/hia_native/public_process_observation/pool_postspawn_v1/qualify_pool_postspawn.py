#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original Waiting versus actual HIA/carrier with an explicit private test scheduler."""
import argparse,ast,ctypes,hashlib,json,os,shlex,shutil,struct,subprocess,sys,time,traceback
from pathlib import Path
from types import ModuleType
SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
PREFLIGHT='3fd9a1550d6095b291e8961ca3428218f9779dd7c05ada9c6cf147b22e49ea99'
IDENTITY_GATE='9b981319ce64edc571d731e9f8436fd62c759cd3d571b5d3cb3e3614030998c5'
U=ctypes.c_uint64;P=ctypes.c_void_p;IMAGE=ctypes.CFUNCTYPE(U,P,U,P,U,P,U)
WAIT=0xffffffdf;INVALID=0xffffffff;BUSY=0xfffffff9
class Map(ctypes.Structure):_fields_=[('base',P),('data',P),('mapped',U),('capacity',U)]
class Result(ctypes.Structure):_fields_=[('bytes',P)]+[(n,U) for n in ('extent','effects','reads','bytes_read','sha_calls','current_calls','live_handles_at_terminal')]+[('allocation',Map),('self',U),('magic',U)]
class IdentityImages(ctypes.Structure):_fields_=[(n,P) for n in ('identity','metadata','error_text')]
class Images(ctypes.Structure):_fields_=[('methods',P),('identity',IdentityImages)]
class Child(ctypes.Structure):_fields_=[('context',P),('pid',U)]+[(n,P) for n in ('lock_poll','cancel_lock','try_wait','poll_wait','start_kill','has_budget','timer_new','timer_poll','timer_drop')]
class Scheduler(ctypes.Structure):_fields_=[('context',P)]+[(n,P) for n in ('is_cancelled','is_stopped','selection_new','selection_drop','poll_budget','cancel_poll','stop_poll','timer_poll')]
MODES={'actual':0,'cancel-before':1,'stop-before':2,'anchor-argv':3,'anchor-uid':4,'anchor-dev':5,'anchor-ino':6,'empty-until-deadline':7,'wrong-birth':8,'wrong-uid':9,'wrong-dev':10,'wrong-ino':11,'wrong-argv':12,'cancel-observe':13,'stop-observe':14,'late-observe':15,'errno':16,'expired':17,'empty-expected':18,'already-terminal':19,'ownership-deadline':20,'zero-pid':21}
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def bind_helpers(path,guard,support):
 raw=guard.capture(path);assert pin(raw)['sha256']==IDENTITY_GATE
 text=raw.decode();tree=ast.parse(text);parts={}
 for name in ('typed_equal','bind_report','loaded_files'):
  nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name];assert len(nodes)==1
  parts[name]=ast.get_source_segment(text,nodes[0])
 m=support.module('postspawn_retained_custody',path,'\n\n'.join(parts.values())+'\n',dict(Path=Path,json=json,os=os,sys=sys,ctypes=ctypes))
 return m,dict(file=pin(raw),selected={k:pin(v.encode()) for k,v in parts.items()})
def live_fds():
 rows=[]
 for v in os.listdir('/proc/self/fd'):
  try:os.fstat(int(v))
  except OSError as e:
   if e.errno==9:continue
   raise
  rows.append(int(v))
 return set(rows)
def identity(raw,birth=None):
 assert len(raw)>=128 and raw[:8]==b'HPOIR001';q=struct.unpack_from('<16Q',raw)
 assert not any(q[1:4]) and not any(q[9:]) and q[8]==len(raw)-128
 return dict(birth_delta=(q[4]-birth)&((1<<64)-1) if birth is not None else q[4],uid=q[5],dev=q[6],ino=q[7],argv=list(raw[128:]))
def decode(raw,birth):
 assert len(raw)>=128 and raw[:8]==b'HPOPSR01';q=struct.unpack_from('<16Q',raw)
 assert q[1] in (0,1) and q[2] in (0,1) and not any(q[9:]) and len(raw)==128+q[3]+q[6]
 if q[1]==0:
  assert q[4]==q[5]==q[6]==q[8]==0
  return dict(ok=True,value=dict(identity=identity(raw[128:128+q[3]],birth) if q[3] else None,terminal=bool(q[2])),error=None,raw_errno=None)
 assert q[2]==q[3]==0 and q[4] in (1,2,3,4) and q[6]>0
 return dict(ok=False,value=None,error=raw[128:].decode(),raw_errno=q[5] or None)
def configure(lib,name,args):
 f=getattr(lib,name);f.argtypes=args;f.restype=U;return f
class Native:
 def __init__(self,library,backend,images):
  self.lib=ctypes.CDLL(str(library));self.test=ctypes.CDLL(str(backend));self.images=images
  self.anchor=(U*4)();f=self.lib.identity_test_anchor_init;f.argtypes=[P];f.restype=ctypes.c_int;assert f(ctypes.byref(self.anchor))==0
  self.owner_new=configure(self.lib,'runtime_pool_owned_child_new_native',[ctypes.POINTER(Images),P,ctypes.POINTER(Child),ctypes.POINTER(P)])
  self.owner_free=configure(self.lib,'runtime_pool_owned_child_free_native',[P])
  self.reaped=configure(self.lib,'runtime_pool_owned_child_postspawn_reaped_native',[P])
  self.observe=configure(self.lib,'runtime_pool_process_identity_native',[ctypes.POINTER(IdentityImages),P,U,ctypes.POINTER(Result)])
  self.result_free=configure(self.lib,'runtime_pool_process_identity_result_free_native',[ctypes.POINTER(Result)])
  self.test_new=configure(self.test,'owned_child_test_context_new',[U,ctypes.POINTER(Child)])
  self.test_reap=configure(self.test,'owned_child_test_reap',[P,ctypes.POINTER(U)])
  self.test_free=configure(self.test,'owned_child_test_context_free',[P])
  self.test_log=configure(self.test,'owned_child_test_log',[P,ctypes.POINTER(P),ctypes.POINTER(U)])
  self.make_anchor=configure(self.test,'postspawn_test_make_anchor',[ctypes.POINTER(Result),U,ctypes.POINTER(Result)])
  self.schedule_new=configure(self.test,'postspawn_test_scheduler_new',[P,U,U,U,U,U,ctypes.POINTER(Scheduler)])
  self.schedule_view=configure(self.test,'postspawn_test_scheduler_view',[P,ctypes.POINTER(U)])
  self.schedule_free=configure(self.test,'postspawn_test_scheduler_free',[P])
  self.schedule_budget=configure(self.test,'postspawn_test_scheduler_budget',[P,U])
  self.tables=Images(images['methods'],IdentityImages(*(images[n] for n in ('identity','metadata','error_text'))))
 def api(self,controlled):
  l=self.test if controlled else self.lib
  return {name:configure(l,'runtime_pool_postspawn_'+name+'_native',args) for name,args in {
   'new':[P,P,ctypes.POINTER(Scheduler),ctypes.POINTER(Result),P,U,U,U,U,U,ctypes.POINTER(P)],
   'poll':[P],'result':[P,ctypes.POINTER(P),ctypes.POINTER(U)],'drop':[P],'free':[P]}.items()}
class Session:
 def __init__(self,native,spec,commands,label,controlled=True,policy=None):
  self.n=native;self.spec=spec;self.commands=commands;self.label=label;self.api=native.api(controlled)
  self.cap=Child();self.owner=P();self.sched=Scheduler();self.request=P();self.held=False;self.key=ctypes.create_string_buffer(8);self.closed=False
  self.before=live_fds();self.child=subprocess.Popen(['/usr/bin/cat'],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  self.status=None
  try:
   status=Path(f'/proc/{self.child.pid}/status').read_text();assert f'PPid:\t{os.getpid()}\n' in status;assert status.split('Uid:\t',1)[1].split()[0]==str(os.getuid())
   assert native.test_new(self.child.pid,ctypes.byref(self.cap))==0
   if spec['mode']=='zero-pid':self.cap.pid=0
   assert native.owner_new(ctypes.byref(native.tables),ctypes.byref(native.anchor),ctypes.byref(self.cap),ctypes.byref(self.owner))==0
   actual=Result();until=time.monotonic()+5
   while True:
    assert native.observe(ctypes.byref(native.tables.identity),ctypes.byref(native.anchor),self.child.pid,ctypes.byref(actual))==0
    b=ctypes.string_at(actual.bytes,actual.extent)
    if b[128:]==b'/usr/bin/cat\0' and struct.unpack_from('<Q',b,8)[0]==0:break
    assert native.result_free(ctypes.byref(actual))==0;assert time.monotonic()<until;time.sleep(.002)
   self.actual=b;self.birth=struct.unpack_from('<Q',b,32)[0];self.initial=commands.evidence(label+'.actual-initial',b)
   anchor=Result();assert native.make_anchor(ctypes.byref(actual),MODES[spec['mode']],ctypes.byref(anchor))==0
   anchor_raw=ctypes.string_at(anchor.bytes,anchor.extent);self.anchor_evidence=commands.evidence(label+'.test-anchor',anchor_raw)
   dl=time.monotonic_ns()+(0 if spec['mode']=='expired' else spec.get('deadline_ms',5000)*1000000);self.deadline=dl
   assert native.schedule_new(self.cap.context,MODES[spec['mode']],spec.get('empty_samples',0),spec.get('errno',0),dl&((1<<64)-1),dl>>64,ctypes.byref(self.sched))==0
   if spec['mode']=='already-terminal':
    raw=U();assert native.test_reap(self.cap.context,ctypes.byref(raw))==0;self.status=ctypes.c_int64(raw.value).value
   if spec['mode']=='ownership-deadline':
    f=ctypes.CFUNCTYPE(U,P,P)(self.cap.lock_poll);assert f(self.cap.context,self.key)==0;self.held=True
   expected=b'' if spec['mode']=='empty-expected' else b'/usr/bin/cat\0';storage=ctypes.create_string_buffer(expected)
   dev,ino=struct.unpack_from('<2Q',b,48)
   try:assert self.api['new'](policy or native.images['postspawn'],self.owner,ctypes.byref(self.sched),ctypes.byref(anchor),storage,len(expected),dev,ino,dl&((1<<64)-1),dl>>64,ctypes.byref(self.request))==0
   finally:assert native.result_free(ctypes.byref(anchor))==0;assert native.result_free(ctypes.byref(actual))==0
  except BaseException:self.emergency();raise
 def run(self):
  start=time.monotonic();pending=0
  while True:
   rc=int(self.api['poll'](self.request))
   if rc!=WAIT:break
   pending+=1;assert time.monotonic()-start<10,'original fixture exchange budget';time.sleep(.0002)
  assert rc==128,(self.spec,hex(rc),self.logs())
  p=P();n=U();assert self.api['result'](self.request,ctypes.byref(p),ctypes.byref(n))==128
  raw=ctypes.string_at(p,n.value);answer=decode(raw,self.birth)
  assert self.api['poll'](self.request)==128
  assert self.api['result'](self.request,ctypes.byref(p),ctypes.byref(n))==128 and ctypes.string_at(p,n.value)==raw
  view=(U*5)();assert self.n.schedule_view(self.sched.context,view)==0 and view[1]==0
  result=dict(result=answer,samples=view[0],pending_polls=pending,elapsed_seconds=time.monotonic()-start,deadline_ns=self.deadline,
   response=self.commands.evidence(self.label+'.response',raw),initial_identity=self.initial,test_anchor=self.anchor_evidence,terminal_replay_byte_exact=True)
  assert self.api['free'](self.request)==0;self.request=P();return result
 def logs(self):
  p=P();n=U();assert self.n.test_log(self.cap.context,ctypes.byref(p),ctypes.byref(n))==0;return ctypes.string_at(p,n.value)
 def close(self):
  if self.closed:return
  if self.request.value:assert self.api['free'](self.request)==0;self.request=P()
  if self.held:
   assert ctypes.CFUNCTYPE(U,P,P)(self.cap.cancel_lock)(self.cap.context,self.key)==0;self.held=False
  if self.sched.context:assert self.n.schedule_free(self.sched.context)==0;self.sched=Scheduler()
  raw=U();assert self.n.test_reap(self.cap.context,ctypes.byref(raw))==0;self.status=ctypes.c_int64(raw.value).value
  # A temporary private loan permits recording the actual completed fixture
  # reap. No Core::release or activity/registry disposition is claimed here.
  loan=configure(self.n.lib,'runtime_pool_owned_child_postspawn_loan_native',[P,ctypes.POINTER(P),ctypes.POINTER(P),ctypes.POINTER(P),ctypes.POINTER(U)])
  release=configure(self.n.lib,'runtime_pool_owned_child_postspawn_release_native',[P]);im=P();an=P();ch=P();fd=U()
  assert loan(self.owner,ctypes.byref(im),ctypes.byref(an),ctypes.byref(ch),ctypes.byref(fd))==0
  assert self.n.reaped(self.owner)==0 and release(self.owner)==0
  logs=self.logs();ev=self.commands.evidence(self.label+'.events',logs)
  assert self.n.owner_free(self.owner)==0;self.owner=P();assert self.n.test_free(self.cap.context)==0;self.cap=Child()
  self.child.returncode=os.waitstatus_to_exitcode(self.status)
  if self.child.stdin and not self.child.stdin.closed:self.child.stdin.close()
  assert live_fds()==self.before
  self.closed=True;return dict(events=ev,event_rows=[list(v) for v in struct.iter_unpack('<4Q',logs)],fixture_reaped=True,FD_set_unchanged=True)
 def emergency(self):
  if self.closed:return
  try:
   if self.owner.value and self.cap.context:self.close();return
  except BaseException:pass
  try:self.child.kill();self.child.wait(timeout=3)
  except BaseException:pass
  if self.child.stdin and not self.child.stdin.closed:self.child.stdin.close()
def cases():
 result=[]
 def add(mode,**kw):result.append(dict(id=mode+'-'+str(len(result)),mode=mode,**kw))
 for mode in ('actual','anchor-argv','anchor-uid','anchor-dev','anchor-ino','empty-expected','cancel-before','stop-before','expired','zero-pid','already-terminal','wrong-birth','wrong-uid','wrong-dev','wrong-ino','wrong-argv','cancel-observe','stop-observe'):add(mode)
 for n in (1,2,5):add('actual',empty_samples=n)
 for n in (1,3,13,4,5,2):add('errno',errno=n)
 add('empty-until-deadline',deadline_ms=80);add('late-observe',deadline_ms=200);add('ownership-deadline',deadline_ms=80)
 return result
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('runtime','source','support','identity-gate','build','original','output'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args()
 for n,v in vars(a).items():setattr(a,n,v.absolute() if n=='output' else v.resolve(strict=True))
 a.output.mkdir(mode=0o700);tmp=a.output/'tmp';tmp.mkdir();os.environ['TMPDIR']=str(tmp)
 raw=a.support.read_bytes();assert pin(raw)['sha256']==SUPPORT
 s=ModuleType('postspawn_custody');s.__file__=str(a.support);exec(compile(raw,str(a.support),'exec',dont_inherit=True),s.__dict__)
 guard=s.Guard();commands=s.Commands(a.output,guard);began=time.monotonic();images={};sessions=[]
 report=dict(schema='hia.pool-postspawn.behavior.v2',status='FAIL',test_scheduler_and_Child_capability=True,production_Tokio_scheduler_qualified=False,
  production_UnixChild_qualified=False,Core_registry_activity_qualified=False,actual_empty_argv_race_qualified=False,public_pool_qualified=False,whole_runtime_qualified=False)
 try:
  for path in (Path(__file__),a.support,Path(sys.executable).resolve(strict=True)):guard.capture(path)
  guard.tree(a.source)
  retained=guard.capture(a.source/'RETAINED_QUALIFIER_V1.py');assert pin(retained)['sha256']=='21a6d4cd8d26ea5a8805ee03390354f909d5f9b9481bcdc76f1626abe7d4f89f'
  projection=json.loads(guard.capture(a.source/'QUALIFIER_PROJECTION.json'));actual=guard.capture(Path(__file__));assert pin(actual)==projection['executed']
  restored=actual.decode()
  for e in reversed(projection['edits']):
   assert restored.count(e['after'])==1;restored=restored.replace(e['after'],e['before'])
  assert restored.encode()==retained
  cp=json.loads(guard.capture(a.source/'pool_postspawn_test_capability_projection.json'));old_c=guard.capture(a.source/'RETAINED_TEST_CAPABILITY_V1.c');new_c=guard.capture(a.source/'pool_postspawn_test_capability.c')
  assert pin(old_c)==cp['old'] and pin(new_c)==cp['new'];restored_c=new_c.decode();assert restored_c.endswith(cp['append']);restored_c=restored_c.removesuffix(cp['append']);assert restored_c.count(cp['after'])==1 and restored_c.replace(cp['after'],cp['before']).encode()==old_c
  helpers,hproof=bind_helpers(a.identity_gate,guard,s)
  build,bpin=helpers.bind_report(a.build/'RESULT.json',guard,s);original,opin=helpers.bind_report(a.original/'RESULT.json',guard,s)
  assert build['schema']=='hia.pool-postspawn.native-build.v1' and original['source_projection']['complete_postspawn_module_unchanged']
  pre=a.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py';raw=guard.capture(pre);assert pin(raw)['sha256']==PREFLIGHT
  preflight=s.module('postspawn_preflight',pre,raw);closure=preflight.python_closure(a.runtime,[a.runtime/'scripts/public_hia_service_compiler.py'],guard)
  scope,loader=preflight.loader(a.runtime,guard);images=scope['load_images'](a.runtime,a.build/'native');assert set(images)=={'methods','identity','metadata','error_text','postspawn'}
  image_bytes={n:ctypes.string_at(i._address,i._size) for n,i in images.items()}
  for n,b in image_bytes.items():assert pin(b)==build['construction']['components'][n]['image_identity']
  entries={n:ctypes.cast(i._entry,P).value for n,i in images.items()}
  library=Path(build['libraries']['production']['path']);tools={n:Path(shutil.which(n)).resolve(strict=True) for n in ('cc','readelf','nm')}
  for n,t in tools.items():guard.capture(t);commands.run('version-'+n,[t,'--version'],timeout=30)
  for n in ('cc1','collect2'):
   t=commands.run('selected-'+n,[tools['cc'],'-print-prog-name='+n],timeout=30);guard.capture(Path(t.decode().strip()).resolve(strict=True))
  includes=['-I'+build['source'],'-I'+build['identity_source'],'-I'+build['postspawn_source']]
  flags=[*includes,'-std=c11','-O2','-ffreestanding','-fno-builtin','-fPIC','-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fno-tree-vectorize','-fno-tree-slp-vectorize','-fcf-protection=none','-Wall','-Wextra','-Werror','-Wno-unused-function']
  test_c=a.source/'pool_postspawn_test_capability.c';post_c=Path(build['postspawn_source'])/'pool_postspawn_native_bridge.c'
  for label,c in [('test',test_c),('postspawn',post_c)]:
   raw=commands.run('headers-'+label,[tools['cc'],*includes,'-M','-MT','hia_input',c],timeout=30).decode().replace('\\\n',' ');assert raw.startswith('hia_input:')
   for path in shlex.split(raw.split(':',1)[1]):guard.capture(Path(path).resolve(strict=True))
  obj=a.output/'postspawn-test-call.o';commands.run('test-only-identity-seam',[tools['cc'],*flags,'-Druntime_pool_process_identity_native=postspawn_test_identity','-c',post_c,'-o',obj],timeout=60);guard.capture(obj)
  backend=a.output/'postspawn-test-capability.so';commands.run('test-capability-link',[tools['cc'],*flags,'-shared','-nostdlib','-Wl,-Bsymbolic','-Wl,-z,noexecstack',test_c,obj,library,'-o',backend],timeout=60);guard.capture(backend)
  dynamic=commands.run('test-capability-dynamic',[tools['readelf'],'-dW',backend],timeout=30);assert dynamic.count(b'(NEEDED)')==1 and str(library).encode() in dynamic
  native=Native(library,backend,entries);loaded=helpers.loaded_files(guard,images)
  specs=cases();binary=Path(original['binary']['path']);body=b''.join(json.dumps(row).encode()+b'\n' for row in specs)
  raw=commands.run('complete-original-Waiting',[binary],body=body,timeout=30);wants=[json.loads(l) for l in raw.splitlines()];assert wants.pop(0)=={'ready':True} and len(wants)==len(specs)
  rows=[]
  for index,(spec,want) in enumerate(zip(specs,wants,strict=True)):
   assert want['id']==spec['id'] and 'transport_error' not in want,want
   session=Session(native,spec,commands,'case-'+str(index));sessions.append(session)
   try:
    answer=session.run();assert helpers.typed_equal(answer['result'],want['result']),(spec,want,answer,session.logs().hex())
    if spec['mode']=='empty-until-deadline':assert answer['samples']>0 and want['samples']>0
    else:assert answer['samples']==want['samples']
    assert want['all_observations_locked'] is True
    assert want['identity_published'] is False and want['approved'] is False
    assert want['activity_during_result']==want['activity_after_reap']==1 and want['activity_after_owner_drop']==0
    rows.append(dict(spec=spec,original=want,native=answer,cleanup=session.close()))
   finally:session.emergency()
  production=[]
  for index,spec in enumerate([dict(id='production-match',mode='actual'),dict(id='production-precondition',mode='anchor-argv'),dict(id='production-cancel',mode='cancel-before'),dict(id='production-terminal',mode='already-terminal')]):
   session=Session(native,spec,commands,'production-'+str(index),controlled=False);sessions.append(session)
   try:
    answer=session.run();want=next(w for sp,w in zip(specs,wants,strict=True) if sp['mode']==spec['mode'] and not sp.get('empty_samples'))
    assert helpers.typed_equal(answer['result'],want['result']),(spec,want,answer)
    production.append(dict(spec=spec,native=answer,cleanup=session.close(),production_carrier_identity_call_unmodified=True))
   finally:session.emergency()
  control_path=a.source/'postspawn_boundary_controls.py';control_module=s.module('postspawn_private_boundary_controls',control_path,guard.capture(control_path))
  boundary=control_module.run(globals(),native,commands)
  for n,i in images.items():assert ctypes.string_at(i._address,i._size)==image_bytes[n]
  assert helpers.loaded_files(guard,images)==loaded
  for n,t in tools.items():assert Path(shutil.which(n)).resolve(strict=True)==t
  s.write(a.output/'COMMANDS.json',commands.rows);assert json.loads(guard.capture(a.output/'COMMANDS.json'))==commands.rows
  guard.recheck();report.update(status='PASS',cases=rows,cases_count=len(rows),strict_result_comparisons=len(rows)+len(production),unmodified_production_cases=production,
   boundary_controls=boundary,qualifier_projection=projection,normal_build_report=bpin,original_report=opin,helpers=hproof,loader=loader,compiler_import_closure=closure,loaded_files=loaded,
   birth_normalization_predeclared=True,deadline_repetition_count_is_latency_dependent=True,
   deadline_count_exception_is_exact_mode_empty_until_deadline=True,qualification_inputs=guard.identities(),all_inputs_terminal_reread=True)
 except BaseException:report['traceback']=traceback.format_exc();raise
 finally:
  for session in sessions:session.emergency()
  for image in images.values():image.close()
  report['elapsed_seconds']=time.monotonic()-began;s.write(a.output/'RESULT.json',report)
  print(json.dumps({k:report.get(k) for k in ('status','cases_count','strict_result_comparisons','elapsed_seconds')}),flush=True)
if __name__=='__main__':sys.dont_write_bytecode=True;main()
