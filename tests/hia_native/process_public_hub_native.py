#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual persistent native role capture and owned controller futures."""
from pathlib import Path
import argparse,ctypes,fcntl,hashlib,json,os,shutil,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from tests.hia_native.process_controller_native import Controller,canonical,observed_policy,host_config
from scripts.hia_native_loader import NativeModule
SHA=lambda b:hashlib.sha256(b).hexdigest()
def qword(p,at):return ctypes.c_uint64.from_address(p+at).value
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 for name in ['hub-build','bank-build','frame-manifest','controller','controller-build','prior','parameters','policy-oracle','output']:parser.add_argument('--'+name,type=Path,required=True)
 a=parser.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False,mode=0o700)
 started=time.monotonic();report=dict(schema='hepta.runtime.process-public-hub.actual.v1',status='RUNNING',public_process_business=False,new_remote_launches=0)
 libpath=a.hub_build/'process-public-hub.so';build=json.loads((a.hub_build/'BUILD.json').read_bytes());assert SHA(libpath.read_bytes())==build['qualification_library']['sha256']
 lib=ctypes.CDLL(str(libpath),mode=ctypes.RTLD_LOCAL)
 def api(name,n):
  f=getattr(lib,'runtime_process_'+name);f.argtypes=[ctypes.c_void_p]*n;f.restype=ctypes.c_long;return f
 create=api('hub_create',2);ready=api('hub_ready',1);shutdown=api('hub_shutdown',1);destroy=api('hub_destroy',1)
 start=api('request_start',6);poll=api('request_poll',1);drop=api('request_drop',1);reset=api('request_reset',1)
 private=out/'controller';private.mkdir(mode=0o700)
 manifest=json.loads((a.controller/'hia-controller.json').read_bytes())
 for name,digest in manifest['files'].items():
  src=a.controller/name;assert SHA(src.read_bytes())==digest;shutil.copy2(src,private/name)
 shutil.copy2(a.controller/'hia-controller.json',private/'hia-controller.json')
 params=json.loads(a.parameters.read_bytes());prior=json.loads((a.prior/'report.json').read_bytes());prior_cfg=json.loads((a.prior/'runtime-config.json').read_bytes())
 cfg=host_config(private,Path(prior_cfg['hosts']['configured']['remote_state_dir']),prior_cfg['hosts']['configured']['ssh_target']);cfg['hosts']['configured']=prior_cfg['hosts']['configured']
 want,host=observed_policy(a.policy_oracle,params,cfg);assert want['result']=={'Ok':None}
 image=json.loads((a.controller_build/'build.receipt.json').read_bytes())['executable']
 client=Controller(image,private,out/'client')
 hub=0;module=None;futures=[];guard=None;closed=False
 def locks_held():
  for name in ['controller.owner.lock','controller.lock']:
   fd=os.open(client.state/name,os.O_RDWR|os.O_CLOEXEC)
   try:
    try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:pass
    else:raise AssertionError('original parent lock released')
   finally:os.close(fd)
 def future_request(data,owner=None,legacy=None):
  source=ctypes.create_string_buffer(data);future=ctypes.create_string_buffer(4096);fp=ctypes.addressof(future)
  ctypes.c_uint64.from_address(fp+456).value=0x1234567890
  code=start(fp,hub,ctypes.addressof(source),len(data),client.locks[0] if owner is None else owner,client.locks[1] if legacy is None else legacy)
  assert code==0,('start',code)
  assert qword(fp,8)==1 and qword(fp,432)!=0 and qword(fp,456)==0x1234567890
  assert reset(fp)==-16
  ctypes.memset(ctypes.addressof(source),0xa5,len(data))
  item=(future,source);futures.append(item);return item
 def finish(item,deadline=90):
  fp=ctypes.addressof(item[0]);until=time.monotonic()+deadline
  while True:
   code=poll(fp)
   if code==0:break
   assert code==1 and time.monotonic()<until,('poll',code,qword(fp,472),qword(hub,24));time.sleep(.001)
  extent=qword(fp,448);raw=ctypes.string_at(qword(fp,224),extent) if extent else b''
  return qword(fp,464),qword(fp,472),raw
 try:
  job=prior['native']['response']['job'];jobs=client.state/'jobs';jobs.mkdir(mode=0o700)
  record=(a.prior/'native/controller-state/jobs'/(job['id']+'.json')).read_bytes();assert json.loads(record)==job
  target=jobs/(job['id']+'.json');target.write_bytes(record);target.chmod(0o600)
  baseline=client.invoke(params,host)
  assert baseline['kind']==0 and baseline['response']['reused'] is True
  assert baseline['response']['status']['state']=='succeeded',baseline
  report['original_single_call_response']=baseline
  bankfile=a.bank_build/'hia-process-role-bank';bank=bankfile.read_bytes();bankmeta=json.loads((a.bank_build/'build.receipt.json').read_bytes());assert SHA(bank)==bankmeta['executable']['sha256']
  bankbuffer=ctypes.create_string_buffer(bank)
  module=NativeModule(a.frame_manifest,manifest_sha256=SHA(a.frame_manifest.read_bytes()))
  adminpath=os.fsencode(private/'hia-controller.json');pin=SHA((private/'hia-controller.json').read_bytes()).encode()
  pathbuffer=ctypes.create_string_buffer(adminpath);pinbuffer=ctypes.create_string_buffer(pin)
  env=[k+b'='+v for k,v in {**os.environb,b'PATH':b'',b'LC_ALL':b'C'}.items()]
  envp=(ctypes.c_char_p*(len(env)+1))(*env,None)
  config=(ctypes.c_uint64*16)(int.from_bytes(b'HPRHCF01','little'),1,ctypes.addressof(bankbuffer),len(bank),module._address,ctypes.addressof(envp),ctypes.addressof(pathbuffer),len(adminpath),ctypes.addressof(pinbuffer),64,*([0]*6))
  hub=create(ctypes.addressof(config),128);assert hub>0,('create',hub)
  loader_pid=qword(hub,40);assert loader_pid>0 and qword(hub,80)==0
  assert destroy(hub)==-16
  parts=[canonical(params),canonical(host),b'{}',str(client.state).encode()]
  public=struct.pack('<8s9Q',b'HPRWQ001',1,*map(len,parts),2,3,1,0)+b''.join(parts)
  first=future_request(public)
  # FD2 is a valid parent authority. Only the future's own duplicate is promoted.
  saved_stderr=os.dup(2)
  try:
   os.dup2(client.locks[0],2,inheritable=False)
   second=future_request(public,owner=2)
  finally:
   os.dup2(saved_stderr,2);os.close(saved_stderr)
  ctypes.memset(ctypes.addressof(config),0xce,ctypes.sizeof(config))
  ctypes.memset(ctypes.addressof(pathbuffer),0xd1,len(adminpath));ctypes.memset(ctypes.addressof(pinbuffer),0xd2,64);ctypes.memset(ctypes.addressof(bankbuffer),0xd3,len(bank))
  until=time.monotonic()+30
  while True:
   code=ready(hub)
   if code==0:break
   assert code==1 and time.monotonic()<until,('bank',code,qword(hub,24),qword(hub,80),qword(hub,88));time.sleep(.001)
  assert qword(hub,72)==qword(hub,80)==1 and qword(hub,88)==0 and qword(hub,216)==13
  try:os.waitpid(loader_pid,os.WNOHANG)
  except ChildProcessError:pass
  else:raise AssertionError('bank child was not already reaped')
  bank_fds=[qword(hub,2048+i*8) for i in range(13)]
  for i,fd in enumerate(bank_fds):
   assert fd>=3 and fcntl.fcntl(fd,fcntl.F_GET_SEALS)==15 and fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC
   size=qword(hub,512+64+i*64+16);digest=ctypes.string_at(hub+512+64+i*64+24,32).hex()
   assert os.fstat(fd).st_size==size and SHA(os.pread(fd,size,0))==digest
  held=out/'captured-controller-path';private.rename(held);private.mkdir(mode=0o700)
  responses=[]
  for item in [second,first]:
   code,error,raw=finish(item);assert code==32 and error==0 and raw[:8]==b'HPRBR001',(code,error)
   value=json.loads(raw[32:]);assert value==baseline['response'],(value,baseline['response'])
   responses.append(dict(bytes=len(raw),sha256=SHA(raw),response=value))
   assert qword(ctypes.addressof(item[0]),432)==0
   assert reset(ctypes.addressof(item[0]))==0 and qword(ctypes.addressof(item[0]),456)==0x1234567890
  assert target.read_bytes()==record and len(list(jobs.glob('*.json')))==1
  locks_held()
  # A complete invalid private frame is refused before a controller child starts.
  executor=qword(hub,32);spawned=qword(executor,216)
  bad=future_request(b'INVALID!'+public[8:]);code,error,raw=finish(bad)
  assert code==0xfffffffc and error and not raw and qword(executor,216)==spawned
  assert reset(ctypes.addressof(bad[0]))==0
  # The controller still proves that the actual inherited lock inodes match the path.
  wrongfd=os.open(out/'unrelated-owner-lock',os.O_RDWR|os.O_CREAT|os.O_CLOEXEC,0o600)
  try:
   wrong=future_request(public,owner=wrongfd);code,error,raw=finish(wrong)
   assert code==0xfffffffc and error and not raw
   assert reset(ctypes.addressof(wrong[0]))==0
  finally:os.close(wrongfd)
  assert target.read_bytes()==record;locks_held()
  # Hold the original global POSIX transaction in another real process. Drop
  # after actual controller exec must retain the future until actual reaping.
  guard_script='import fcntl,os,sys; fcntl.lockf(int(sys.argv[1]),fcntl.LOCK_EX); print("held",flush=True); sys.stdin.buffer.read(1)'
  guard=subprocess.Popen(['/usr/bin/python3','-u','-c',guard_script,str(client.locks[0])],pass_fds=[client.locks[0]],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  assert guard.stdout.readline()==b'held\n'
  pending=future_request(public);fp=ctypes.addressof(pending[0]);until=time.monotonic()+15;actual_pid=0
  while not actual_pid:
   assert poll(fp)==1 and time.monotonic()<until
   node=qword(fp,432);assert node
   request=qword(node,88)
   if request:actual_pid=qword(request,80)
   if not actual_pid:time.sleep(.001)
  assert actual_pid>0 and guard.poll() is None
  code=drop(fp);until=time.monotonic()+15
  while code==1:
   assert time.monotonic()<until;time.sleep(.001);code=drop(fp)
  assert code==0 and qword(fp,464)==0xfffffff7 and qword(fp,432)==0 and qword(fp,448)==0
  try:os.waitpid(actual_pid,os.WNOHANG)
  except ChildProcessError:pass
  else:raise AssertionError('dropped actual controller was not reaped')
  assert guard.poll() is None;guard.stdin.close();guard.wait(timeout=5);assert guard.returncode==0 and not guard.stderr.read();guard=None
  assert reset(fp)==0 and target.read_bytes()==record;locks_held()
  executor_stats={n:qword(executor,i)for n,i in [('allocated',200),('freed',208),('spawned',216),('reaped',224)]}
  until=time.monotonic()+15
  while shutdown(hub)==1:
   assert time.monotonic()<until;time.sleep(.001)
  assert qword(hub,176)==0 and qword(hub,200)==1 and qword(executor,48)==qword(executor,120)==0
  executor_stats={n:qword(executor,i)for n,i in [('allocated',200),('freed',208),('spawned',216),('reaped',224)]}
  assert executor_stats['allocated']==executor_stats['freed']==4 and executor_stats['spawned']==executor_stats['reaped']==4,executor_stats
  assert destroy(hub)==0;hub=0;closed=True
  for fd in bank_fds:
   try:os.fstat(fd)
   except OSError as ex:assert ex.errno==9
   else:raise AssertionError('captured bank FD survived hub destroy')
  locks_held();assert target.read_bytes()==record
  report.update(status='PASS',responses=responses,actual_native_bank_reaped=True,all_13_sealed_role_FDs_closed=True,owned_inputs_and_admin_captures=True,parent_FD2_admitted=True,private_manifest_path_replaced_after_capture=True,full_original_response_equal=True,real_inode_refusal_before_job_effect=True,drop_after_actual_exec_reaped=True,independent_POSIX_guard_retained=True,parent_flocks_retained=True,executor=executor_stats,elapsed_seconds=time.monotonic()-started)
 except BaseException as ex:
  report.update(status='FAILED',error=repr(ex),traceback=traceback.format_exc(),elapsed_seconds=time.monotonic()-started);raise
 finally:
  if guard is not None:
   try:guard.stdin.close();guard.wait(timeout=5)
   except Exception:guard.kill();guard.wait()
  if hub:
   until=time.monotonic()+20;code=shutdown(hub)
   while code==1 and time.monotonic()<until:time.sleep(.002);code=shutdown(hub)
   if code==0:
    for item in futures:reset(ctypes.addressof(item[0]))
    assert destroy(hub)==0;closed=True
  if module is not None and closed:module.close()
  client.close()
  (out/'report.json').write_text(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
  print(json.dumps({k:v for k,v in report.items()if k not in ('responses','original_single_call_response','traceback')},ensure_ascii=False),flush=True)
if __name__=='__main__':main()
