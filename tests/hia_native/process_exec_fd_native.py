#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise actual exec-FD, three pipes, captured capabilities and full OWN03 reuse."""
from pathlib import Path
import argparse,array,ctypes,fcntl,hashlib,json,os,socket,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from tests.hia_native.process_controller_native import Controller,canonical,observed_policy,host_config
SHA=lambda b:hashlib.sha256(b).hexdigest()
U64=lambda p,o:ctypes.c_uint64.from_address(p+o).value
def command(path,args,environment):
 parts=[x if isinstance(x,bytes)else os.fsencode(x)for x in args]
 env=[k+b'='+v for k,v in environment.items()]
 body=path+b'\0'+b''.join(struct.pack('<Q',len(x))+x+b'\0'for x in parts+env)
 return struct.pack('<8s7Q',b'HSDCMD01',len(path),len(parts),len(env),7,64+len(body),0,0)+body
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['owner-build','role-bank-build','controller-build','controller','prior','parameters','policy-oracle','child-fixture','output']:p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--frame-manifest',type=Path)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False,mode=0o700);start=time.monotonic();rows=[];fds=[];ctx=None;active=[];terminal=False
 owner=a.owner_build/'process-exec-owner.so';meta=json.loads((a.owner_build/'BUILD.json').read_bytes());assert SHA(owner.read_bytes())==meta['qualification_library']['sha256']
 lib=ctypes.CDLL(str(owner),mode=ctypes.RTLD_LOCAL)
 def api(name,count):
  fn=getattr(lib,'process_exec_direct_'+name);fn.argtypes=[ctypes.c_void_p]*count;fn.restype=ctypes.c_long;return fn
 start_owner=api('start',2);submit=api('submit_fd',6);result=api('capture_result',2);raw_result=api('result',2);cancel=api('cancel',1);release=api('request_release',1);shutdown=api('shutdown',1);joined=api('join_result',1)
 def stats():return {n:U64(ctx,i)for n,i in [('allocated',200),('freed',208),('spawned',216),('reaped',224),('owner_tid',48),('join_tid',120),('join_started',144),('join_done',152)]}
 def capture(path):
  raw=Path(path).read_bytes();fd=os.memfd_create('process-explicit-exec-capability',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING);fds.append(fd);at=0
  while at<len(raw):at+=os.write(fd,raw[at:])
  os.lseek(fd,0,os.SEEK_SET);fcntl.fcntl(fd,fcntl.F_ADD_SEALS,15);return fd
 def invoke(label,fd,args=(),data=b'',pass_fds=(),*,timeout_ns=5_000_000_000,mutation=None,cancel_after_spawn=False,frame_override=None,cap_override=None):
  before=stats();original_flags={x:fcntl.fcntl(x,fcntl.F_GETFD)for x in [fd,*pass_fds]if 0<=x<1000000}
  frame=command(b'/no-process-exec-path-fallback',[b'captured-native-entry',*args],{**os.environb,b'PATH':b'',b'LC_ALL':b'C'})
  cap=struct.pack('<8s3Q',b'HPEXFD01',fd,len(pass_fds),0)+struct.pack('<'+'Q'*len(pass_fds),*pass_fds)
  if frame_override is not None:frame=frame_override
  if cap_override is not None:assert cap_override==cap
  if mutation:cap=mutation(cap)
  ib=ctypes.create_string_buffer(data,max(1,len(data)));cb=ctypes.create_string_buffer(frame);fb=ctypes.create_string_buffer(cap,max(1,len(cap)))
  deadline=time.monotonic_ns()+timeout_ns if timeout_ns else 0
  options=(ctypes.c_uint64*8)(deadline,0,0,0,0,0,ctypes.addressof(fb),len(cap))
  request=submit(ctx,ctypes.addressof(cb),len(frame),ctypes.addressof(ib),len(data),ctypes.addressof(options))
  if request<0:
   row=dict(name=label,returned_errno=request,stats_before=before,stats_after=stats());rows.append(row);assert request==-22 and stats()==before,row;return row,b'',b''
  assert request>0;active.append(request)
  ctypes.memset(ctypes.addressof(cb),0xe3,len(frame));ctypes.memset(ctypes.addressof(fb),0xd2,len(cap));ctypes.memset(ctypes.addressof(ib),0xa1,len(data))
  if cancel_after_spawn:
   until=time.monotonic()+5
   while not U64(request,80):
    assert time.monotonic()<until and U64(request,240)==0,('no actual child before cancellation',label)
    time.sleep(.001)
   assert cancel(request)==0
  rb=(ctypes.c_uint64*12)();until=time.monotonic()+30
  while True:
   code=result(request,ctypes.addressof(rb))
   if code==0:break
   assert code==1 and time.monotonic()<until,(label,code);time.sleep(.001)
  words=list(rb);stdout=ctypes.string_at(words[6],words[7])if words[7]else b'';stderr=ctypes.string_at(words[8],words[9])if words[9]else b''
  assert words[0]==int.from_bytes(b'HSSRES01','little')and words[1]==96 and words[11]==0
  if words[2]:assert words[5]==words[6]==words[7]==words[8]==words[9]==0
  # A caller deadline/cancellation is not proof that the original child has
  # finished. Keep every FD capability and the request until actual cleanup.
  raw=(ctypes.c_uint64*12)()
  while raw_result(request,ctypes.addressof(raw))==1:
   assert time.monotonic()<until,(label,'owner still holds original child');time.sleep(.001)
  assert original_flags=={x:fcntl.fcntl(x,fcntl.F_GETFD)for x in original_flags}
  release(request);active.remove(request)
  until=time.monotonic()+5
  while stats()['freed']!=stats()['allocated']:
   assert time.monotonic()<until,(label,stats());time.sleep(.001)
  row=dict(name=label,kind=words[2],reason=words[3],errno=words[4],raw_status=words[5],stdout_bytes=len(stdout),stdout_sha256=SHA(stdout),stderr_bytes=len(stderr),stderr_sha256=SHA(stderr),generation=words[10],stats_before=before,stats_after=stats(),owned_input_and_capability_copies=True,parent_FD_flags_unchanged=True,actual_original_cleanup_confirmed=True)
  folder=out/str(len(rows));folder.mkdir();(folder/'stdout.bin').write_bytes(stdout);(folder/'stderr.bin').write_bytes(stderr);rows.append(row);print(json.dumps(row),flush=True);return row,stdout,stderr
 report=dict(schema='hepta.runtime.process-exec-fd.actual.v1',status='RUNNING',production_python=False,production_rust=False,public_process_business=False,new_remote_launches=0)
 try:
  baseline_fds=set(os.listdir('/proc/self/fd'));ctx=start_owner(None,None);assert ctx>0
  child_raw=a.child_fixture.read_bytes();assert SHA(child_raw)=='ba111ec083318cf88b76268a31f95a10e8e13270061cc897f5af6c22cf396f73'
  cat=capture(a.child_fixture)
  def child_args(label,*,err=0,status=0,delay=0,behavior=0,output=0):
   area=out/'child-effects'/label;area.mkdir(parents=True)
   return [str(area).encode(),b'0',str(behavior).encode(),str(output).encode(),str(err).encode(),str(status).encode(),str(delay).encode(),b'0',b'0']
  for size in [0,257,1048575,1048576,1048577,8388607,8388608,8388609]:
   label='captured-native-echo-'+str(size);data=(bytes(range(256))*(size//256+1))[:size]
   row,stdout,stderr=invoke(label,cat,child_args(label),data=data)
   if size<=8388608:assert row['kind']==0 and row['raw_status']==0 and stdout==data and not stderr
   else:assert row['kind']==1 and not stdout and not stderr
  data=b'three-pipe\x00\xff'*131072;label='captured-three-pipes'
  row,stdout,stderr=invoke(label,cat,child_args(label,err=1048577),data)
  wanted=(bytes(((i*37+2*29+11)&255)for i in range(256))*(1048577//256+1))[:1048577]
  assert row['kind']==row['raw_status']==0 and stdout==data and stderr==wanted
  row,stdout,stderr=invoke('captured-nonzero-exit',cat,child_args('nonzero',status=23))
  assert row['kind']==0 and row['raw_status']==23*256 and not stdout and not stderr
  extra=os.memfd_create('process-borrowed-data',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING);fds.append(extra);os.write(extra,b'full captured descriptor\x00\xff');fcntl.fcntl(extra,fcntl.F_ADD_SEALS,15)
  row,stdout,stderr=invoke('explicit-inherited-capability',cat,child_args('extra-fd'),b'copied input',pass_fds=[extra])
  assert row['kind']==row['raw_status']==0 and stdout==b'copied input'and not stderr
  row,_,_=invoke('closed-inherited-capability',cat,child_args('closed-extra-fd'),pass_fds=[2147483647]);assert row['kind']==1 and row['errno']==9
  row,_,_=invoke('deadline-before-exec',cat,child_args('expired'),timeout_ns=0);assert row['kind']==1 and row['stats_before']['spawned']==row['stats_after']['spawned']
  row,_,_=invoke('cancel-after-actual-exec',cat,child_args('cancel',delay=10000000),cancel_after_spawn=True);assert row['kind']==1 and row['stats_after']['spawned']==row['stats_after']['reaped']
  def change_word(at,value):
   def mutate(b):b=bytearray(b);struct.pack_into('<Q',b,at,value);return bytes(b)
   return mutate
  for label,mutate in [('wrong-capability-magic',lambda b:b'INVALID!'+b[8:]),('reserved',change_word(24,1)),('wrong-count',change_word(16,1)),('unframed-tail',lambda b:b+b'\0'),('short-capability',lambda b:b[:31]),('stdio-as-program',change_word(8,0)),('wide-program',change_word(8,1<<32))]:
   row,_,_=invoke(label,cat,mutation=mutate)
   assert row.get('returned_errno')==-22 or(row['kind']==1 and row['reason']==202 and row['errno']==22)
   assert row['stats_before']['spawned']==row['stats_after']['spawned']
  row,_,_=invoke('closed-exec-capability',2147483647);assert row['kind']==1 and row['errno']==9
  # Capture the actual normal HIA bank. The new owner executes the captured
  # controller directly, with all twelve original roles and borrowed locks.
  loader=a.role_bank_build/'hia-process-role-bank';bankreceipt=json.loads((a.role_bank_build/'build.receipt.json').read_bytes());assert SHA(loader.read_bytes())==bankreceipt['executable']['sha256']
  manifest=a.controller/'hia-controller.json';left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET);left.settimeout(30)
  child=subprocess.Popen([str(loader),str(manifest),SHA(manifest.read_bytes())],stdin=subprocess.DEVNULL,stdout=right,stderr=subprocess.PIPE,env={**os.environ,'PATH':''});right.close()
  wire,anc,flags,_=left.recvmsg(897,socket.CMSG_SPACE(13*4),socket.MSG_CMSG_CLOEXEC);left.close();_,err=child.communicate(timeout=30)
  assert child.returncode==0 and not err and len(wire)==896 and flags&~socket.MSG_CMSG_CLOEXEC==0
  bank=[]
  for level,kind,raw in anc:
   assert level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS
   v=array.array('i');v.frombytes(raw);bank.extend(v)
  fds.extend(bank);assert len(bank)==13 and wire[:32]==b'HPRBANK1'+struct.pack('<QQQ',1,13,64)
  for i,fd in enumerate(bank):
   at=64+i*64;size=struct.unpack_from('<Q',wire,at+16)[0];assert os.fstat(fd).st_size==size and fcntl.fcntl(fd,fcntl.F_GET_SEALS)==15 and fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC
   assert SHA(os.pread(fd,size,0))==wire[at+24:at+56].hex()
  params=json.loads(a.parameters.read_bytes());prior=json.loads((a.prior/'report.json').read_bytes());prior_cfg=json.loads((a.prior/'runtime-config.json').read_bytes())
  cfg=host_config(a.controller,Path(prior_cfg['hosts']['configured']['remote_state_dir']),prior_cfg['hosts']['configured']['ssh_target']);cfg['hosts']['configured']=prior_cfg['hosts']['configured']
  want,host=observed_policy(a.policy_oracle,params,cfg);assert want['result']=={'Ok':None}
  actor=json.loads((a.controller_build/'build.receipt.json').read_bytes())['executable'];client=Controller(actor,a.controller,out/'client')
  try:
   for fd in client.fds[4:]:os.close(fd)
   client.fds=client.fds[:4]
   job=prior['native']['response']['job'];jobs=client.state/'jobs';jobs.mkdir(mode=0o700);record=(a.prior/'native/controller-state/jobs'/(job['id']+'.json')).read_bytes();assert json.loads(record)==job
   target=jobs/(job['id']+'.json');target.write_bytes(record);target.chmod(0o600)
   roles=[wire[64+i*64:64+(i+1)*64]for i in range(1,13)]
   rows_fd=[]
   for i,row in enumerate(roles,1):q=bytearray(row);struct.pack_into('<Q',q,8,bank[i]);rows_fd.append(bytes(q))
   parts=[canonical(params),canonical(host),b'{}',b'{}',canonical('process_start'),str(client.state).encode(),client.catalog.encode()]
   business=struct.pack('<8s8Q',b'HPRJB001',*map(len,parts),1)+b''.join(parts)
   request=struct.pack('<8s7Q',b'HIAMBI01',len(business),os.getpid(),(1<<64)-1,12,0,0,14)+b''.join(rows_fd)+struct.pack('<8s3Q',b'HIAOWN03',*client.locks,client.cache)+business
   denied,empty_out,empty_err=invoke('controller-without-inherited-capabilities-refused',bank[0],data=request,timeout_ns=90_000_000_000)
   assert denied['kind']==0 and denied['raw_status']==65*256 and not empty_out and not empty_err and target.read_bytes()==record
   row,stdout,stderr=invoke('actual-native-controller-OWN03-same-job-reuse',bank[0],data=request,pass_fds=[*bank[1:],*client.locks,client.cache],timeout_ns=90_000_000_000)
   assert row['kind']==0 and row['raw_status']==0 and not stderr and stdout[:8]==b'HPRBR001'
   kind,size,zero=struct.unpack_from('<3Q',stdout,8);assert kind==zero==0 and size==len(stdout)-32
   value=json.loads(stdout[32:]);assert value['job']==job and value['reused']is True and value['retried_launch']is False and value['launch']is None and value['status']['state']=='succeeded'and value['status']['exit_code']==0 and value['status']['terminal_publication_confirmed']is True
   assert target.read_bytes()==record and len(list(jobs.glob('*.json')))==1
   for name in ['controller.owner.lock','controller.lock']:
    fd=os.open(client.state/name,os.O_RDWR|os.O_CLOEXEC)
    try:
     try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
     except BlockingIOError:pass
     else:raise AssertionError('parent lock released')
    finally:os.close(fd)
   row.update(response=value,parent_locks_retained=True,actual_directory_not_inherited=True,new_remote_launches=0)
   if a.frame_manifest:
    sys.path.insert(0,str(ROOT/'scripts'));from hia_native_loader import NativeModule
    env=[k+b'='+v for k,v in {**os.environb,b'PATH':b'',b'LC_ALL':b'C'}.items()]
    rawenv=b''.join(struct.pack('<Q',len(x))+x+b'\0'for x in env)
    public=struct.pack('<8s9Q',b'HPRWQ001',1,len(parts[0]),len(parts[1]),len(parts[3]),len(parts[5]),2,3,1,0)+parts[0]+parts[1]+parts[3]+parts[5]
    captured=bytearray(wire)
    for i,fd in enumerate(bank):struct.pack_into('<Q',captured,64+i*64+8,fd)
    source=struct.pack('<8s15Q',b'HPRFPQ01',1,os.getpid(),*client.locks,client.cache,len(public),len(env),len(rawenv),*([0]*7))+bytes(captured)+public+rawenv
    with NativeModule(a.frame_manifest,manifest_sha256=SHA(a.frame_manifest.read_bytes()))as producer:
     code,output,work=producer.invoke_raw(source,output_capacity=len(source)+512,workspace_capacity=0,output_fill=0xc7)
    assert code==64 and output[:8]==b'HPRFPR01'
    cmdlen,inlen,caplen,header,total,z1,z2=struct.unpack_from('<7Q',output,8);assert header==64 and caplen==152 and total==cmdlen+inlen+caplen and z1==z2==0
    command_wire=output[64:64+cmdlen];controller_wire=output[64+cmdlen:64+cmdlen+inlen];cap_wire=output[64+cmdlen+inlen:64+total]
    assert controller_wire==request and command_wire==command(b'hia-process-controller',[b'hia-process-controller'],{**os.environb,b'PATH':b'',b'LC_ALL':b'C'})
    (out/'actual-hia-frame.input').write_bytes(source);(out/'actual-hia-frame.output').write_bytes(output)
    again,whole,diag=invoke('actual-HIA-frames-to-controller-OWN03',bank[0],data=controller_wire,pass_fds=[*bank[1:],*client.locks,client.cache],timeout_ns=90_000_000_000,frame_override=command_wire,cap_override=cap_wire)
    assert again['kind']==again['raw_status']==0 and whole==stdout and not diag and target.read_bytes()==record
    again.update(native_HIA_frame_producer=True,complete_original_controller_wire_equal=True,whole_original_response_equal=True,new_remote_launches=0)

  finally:client.close()
  q=shutdown(ctx);until=time.monotonic()+15
  while q==1:
   assert time.monotonic()<until;time.sleep(.001);q=joined(ctx)
  assert q==0 and all(joined(ctx)==0 for _ in range(4));terminal=True
  final=stats();assert final['allocated']==final['freed']and final['spawned']==final['reaped']and final['owner_tid']==final['join_tid']==0 and final['join_started']==final['join_done']==1
  report.update(status='PASS',cases=rows,case_count=len(rows),final_owner=final,retained_original_five_policy_images=True,all_actual_children_reaped=True,original_same_job_reuse=True,elapsed_seconds=time.monotonic()-start,owner_image_sha256=SHA(owner.read_bytes()))
 except BaseException as e:
  report.update(status='FAILED',cases=rows,error=repr(e),traceback=traceback.format_exc(),elapsed_seconds=time.monotonic()-start);raise
 finally:
  if ctx and not terminal:
   for req in active:cancel(req)
   q=shutdown(ctx);until=time.monotonic()+15
   while q==1 and time.monotonic()<until:time.sleep(.001);q=joined(ctx)
   if q==0:
    for req in active:release(req)
  for fd in reversed(fds):os.close(fd)
  (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in report.items()if k!='cases'}),flush=True)
if __name__=='__main__':main()
