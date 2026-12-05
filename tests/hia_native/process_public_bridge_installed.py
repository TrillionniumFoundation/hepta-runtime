#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real installed configuration -> strict token pair -> owned slot110 -> native hub."""
from pathlib import Path
import argparse,fcntl,hashlib,importlib.util,json,os,shutil,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2]
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack('<'+'Q'*len(v),*v)
WORD=lambda b,n:struct.unpack_from('<Q',b,n)[0]
def compact(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['build','component','retained-source','controller','prior','parameters','baseline-report','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);os.umask(0o077);began=time.monotonic()
 built=json.loads((a.build/'result.json').read_bytes());binary=Path(built['binary']);assert SHA(binary.read_bytes())==built['binary_sha256'] and len(built['members'])==20
 component=json.loads((a.component/'component.json').read_bytes());image=(a.component/component['file']).read_bytes();assert SHA(image)==component['executable']['sha256']
 bank_binding=component['source_bindings']['bank_build'];bank_receipt=Path(bank_binding['path']);assert SHA(bank_receipt.read_bytes())==bank_binding['sha256']
 controller_identity=json.loads(bank_receipt.read_bytes())['controller_executable']
 assert SHA(Path(controller_identity['path']).read_bytes())==controller_identity['sha256']
 lease=load('original_installed_lease',a.retained_source/'tests/hia_native/config_span/lease.py')
 cfg0=json.loads((a.prior/'runtime-config.json').read_bytes());params=json.loads(a.parameters.read_bytes());prior=json.loads((a.prior/'report.json').read_bytes());job=prior['native']['response']['job']
 record=(a.prior/'native/controller-state/jobs'/(job['id']+'.json')).read_bytes();assert json.loads(record)==job
 baseline=json.loads(a.baseline_report.read_bytes())['original_single_call_response']['response']
 class Session(lease.Session):
  def wire(self,slot,request):
   wire=PACK(slot,len(request))+request;self.input.write(wire);self.input.flush();self.p.stdin.write(wire);self.p.stdin.flush()
   head=self.read(96);assert head[:8]==b'HRGFR002' and WORD(head,8)==slot
   code,size=WORD(head,16),WORD(head,24);body=self.read(size)
   if self.native_pid is None:
    children=Path('/proc',str(self.p.pid),'task',str(self.p.pid),'children').read_text().split();assert len(children)==1;self.native_pid=int(children[0])
   self.rows.append(dict(index=len(self.rows),slot=slot,input_sha256=SHA(wire),raw_return=code,body_bytes=len(body),body_sha256=SHA(body),header_hex=head.hex()))
   return code,body
  def query(self,op,payload=b''):
   code,body=self.wire(11,b'HRCFGQ01'+PACK(op,len(payload))+payload);assert code==len(body) and body[:8]==b'HRCFGM01' and WORD(body,24)==len(body)-32;return body
  def action(self,op,payload=b''):
   return self.wire(18,b'HPRFIX01'+PACK(op,len(payload),0)+payload)
 def descendants(pid):
  seen=set();pending=[pid]
  while pending:
   parent=pending.pop()
   try:tasks=list(Path('/proc',str(parent),'task').iterdir())
   except FileNotFoundError:continue
   for t in tasks:
    try:children=[int(v)for v in (t/'children').read_text().split()]
    except FileNotFoundError:continue
    for child in children:
     if child not in seen:seen.add(child);pending.append(child)
  return seen
 report=dict(schema='hepta.runtime.process-public-installed.actual.v1',status='RUNNING',public_process_business=False,new_remote_launches=0,scope='complete existing Linux Some-job reuse, real installed parent authority and slot110 lifetime')
 sessions=[];guard_fd=None;rows=[]
 try:
  for scene_name,pending_eof in [('complete',False),('pending-eof',True)]:
   scene=out/scene_name;scene.mkdir();state=scene/'state';state.mkdir(mode=0o700);jobs=state/'jobs';jobs.mkdir(mode=0o700);target=jobs/(job['id']+'.json');target.write_bytes(record);target.chmod(0o600)
   private=scene/'controller';private.mkdir(mode=0o700);admin=json.loads((a.controller/'hia-controller.json').read_bytes())
   for name,digest in admin['files'].items():
    raw=(a.controller/name).read_bytes();assert SHA(raw)==digest;shutil.copy2(a.controller/name,private/name)
   shutil.copy2(a.controller/'hia-controller.json',private/'hia-controller.json')
   cfg=json.loads(json.dumps(cfg0));cfg['state_dir']=str(state);cfg['controller_workspace_roots']=[str(scene/'workspace')];(scene/'workspace').mkdir()
   config=scene/'config.json';config.write_bytes(compact(cfg))
   s=Session(binary,scene/'native',config);sessions.append(s)
   name=params['host'].encode();host=cfg['hosts'][params['host']]
   selected=s.query(4,name);assert selected[32:40]==b'HRCFHOST' and WORD(selected,8)==0
   projected=s.query(18,PACK(0,0,0,len(name),0)+name);assert projected[32:40]==b'HHCFT001' and WORD(projected,8)==0
   pair=(WORD(projected,80),WORD(projected,88));assert pair[0] and pair[1] and pair[0]!=pair[1]
   assert all(x['locked_by_other']for x in lease.lock_pair(state).values())
   env=[k+b'='+v for k,v in {**os.environb,b'PATH':b'',b'LC_ALL':b'C'}.items()]
   envblob=b''.join(PACK(len(v))+v+b'\0'for v in env)
   path=os.fsencode(private/'hia-controller.json');pin=SHA((private/'hia-controller.json').read_bytes()).encode()
   init=b'HPRFIX01'+PACK(0,len(path),len(pin),len(image),len(env),len(envblob),0)+path+pin+image+envblob
   assert s.wire(18,init)==(0,b'')
   parts=[compact(params),compact(host),b'{}',os.fsencode(state)]
   request=b'HPRWQ001'+PACK(1,*map(len,parts),*pair,1,0)+b''.join(parts)
   # Every mismatch is checked by the original installed registry, before any
   # physical controller request is admitted.
   rejected=0
   for wrong in [(0,pair[1]),(pair[0],0),(pair[1],pair[0]),(pair[0],pair[0]),(pair[0]+100,pair[1])]:
    bad=request[:48]+PACK(*wrong)+request[64:]
    code,body=s.action(1,bad);assert code==0xffffffff and not body,(wrong,code,body[:64]);rejected+=1
   def settle(code,body):
    deadline=time.monotonic()+60
    while code==0xffffffdf:
     assert time.monotonic()<deadline;time.sleep(.002);code,body=s.action(2)
    return code,body
   if not pending_eof:
    code,body=settle(*s.action(1,request));assert code==32 and body[:8]==b'HPRBR001' and WORD(body,16)==len(body)-32,(code,body[:256])
    assert json.loads(body[32:])==baseline,(json.loads(body[32:]),baseline)
    # Terminal output still owns a cell reference through the future. Unbind
    # must refuse until reset, before close/destroy can invalidate that cell.
    assert s.action(6)==((1<<64)-22,b'')
    assert target.read_bytes()==record and len(list(jobs.iterdir()))==1
    held=scene/'captured-controller';private.rename(held);private.mkdir()
    config.write_bytes(b'changed after the complete configuration capture')
    # Replacing the configured path cannot promote the original locks into a
    # different directory authority. OWN03 refuses without creating its locks.
    held_state=scene/'held-state';state.rename(held_state);state.mkdir(mode=0o700)
    code,body=settle(*s.action(1,request));assert code==0xfffffffc and not body
    assert list(state.iterdir())==[] and all(x['locked_by_other']for x in lease.lock_pair(held_state).values())
    state.rmdir();held_state.rename(state)
    code,body=settle(*s.action(1,request));assert code==32 and json.loads(body[32:])==baseline
    assert target.read_bytes()==record and all(x['locked_by_other']for x in lease.lock_pair(state).values())
   # A genuinely independent POSIX owner blocks the original global transaction.
   guard_fd=os.open(state/'controller.owner.lock',os.O_RDWR|os.O_CLOEXEC);fcntl.lockf(guard_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
   code,body=s.action(1,request);assert code==0xffffffdf and not body
   until=time.monotonic()+15;children=set()
   while not children:
    code,body=s.action(2);assert code==0xffffffdf and not body and time.monotonic()<until
    children=descendants(s.native_pid);time.sleep(.002)
   # Waiting may still include the original bank loader; wait for a captured
   # controller actual executable before treating this as post-exec cancellation.
   controller=[]
   while not controller:
    for pid in descendants(s.native_pid):
     try:
      executable=Path('/proc',str(pid),'exe').read_bytes()
      if len(executable)==controller_identity['bytes'] and SHA(executable)==controller_identity['sha256']:controller.append(pid)
     except FileNotFoundError:pass
    if not controller:
     assert time.monotonic()<until;s.action(2);time.sleep(.002)
   for op in [4,5]:
    assert s.action(op)==(0xffffffff,b'')
   assert s.action(2)==(0xffffffdf,b'')
   assert s.action(6)==((1<<64)-22,b'')
   if pending_eof:
    s.close()
   else:
    code,body=s.action(3);deadline=time.monotonic()+15
    while code==0xffffffdf:
     assert time.monotonic()<deadline;time.sleep(.002);code,body=s.action(3)
    assert code==0xfffffff7 and not body
    assert not any(Path('/proc',str(pid)).exists()for pid in controller)
    assert all(x['locked_by_other']for x in lease.lock_pair(state).values())
    s.close()
   assert not Path('/proc',str(s.native_pid)).exists() and not any(Path('/proc',str(pid)).exists()for pid in children|set(controller))
   assert not any(x['locked_by_other']for x in lease.lock_pair(state).values())
   assert target.read_bytes()==record and len(list(jobs.iterdir()))==1
   fcntl.lockf(guard_fd,fcntl.LOCK_UN);os.close(guard_fd);guard_fd=None
   rows.append(dict(scene=scene_name,status='PASS',original_tokens=list(pair),mismatched_tokens_refused=rejected,actual_controller_pids=controller,actual_controller_image_sha256=controller_identity['sha256'],full_complete_response_equal=not pending_eof,parent_flocks_released_only_after_actual_close=True,all_actual_descendants_reaped=True,unbind_refuses_active_or_unreset_terminal=True,query_count=len(s.rows)))
  report.update(status='PASS',scenes=rows,elapsed_seconds=time.monotonic()-began)
 except BaseException as ex:
  report.update(status='FAILED',error=repr(ex),traceback=traceback.format_exc(),scenes=rows,elapsed_seconds=time.monotonic()-began);raise
 finally:
  if guard_fd is not None:os.close(guard_fd)
  for s in sessions:
   if not s.closed:s.abort()
  (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
  print(json.dumps({k:v for k,v in report.items()if k!='traceback'}),flush=True)
if __name__=='__main__':main()
