#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
"""One isolated research unit. Never starts/stops a production service."""
import argparse,hashlib,json,os,resource,stat,subprocess,time
from pathlib import Path

def encoded(v):return (json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def stat_id(s):return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_uid,s.st_gid,s.st_mode,s.st_nlink]
def new_file(p,b):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  view=memoryview(b)
  while view:
   n=os.write(fd,view)
   if n<=0:raise RuntimeError('WRITE_INCOMPLETE')
   view=view[n:]
  os.fsync(fd)
 finally:os.close(fd)
 fd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def limited(resource_id,values):
 current=resource.getrlimit(resource_id)
 if any(a!=resource.RLIM_INFINITY and a<b for a,b in zip(current,values)):raise RuntimeError('INHERITED_LIMIT_TOO_SMALL')
 resource.setrlimit(resource_id,values)
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--protocol',required=True);ap.add_argument('--sha256',required=True);a=ap.parse_args();os.umask(0o077)
 limited(resource.RLIMIT_AS,(268435456,268435456));limited(resource.RLIMIT_CPU,(10,11));limited(resource.RLIMIT_CORE,(0,0))
 b=Path(a.protocol).read_bytes()
 if len(b)>131072 or hashlib.sha256(b).hexdigest()!=a.sha256:raise RuntimeError('PROTOCOL_IDENTITY')
 p=json.loads(b)
 if not p.get('execution_authorized') or p.get('event_key')!='wsp4e1f-catchup-b05-frozen-snapshot-aggregate-20261221-v3':raise RuntimeError('NO_EXECUTION_RELEASE')
 root=Path(p['remote_root']);release=root/p['root_release']['path'];rb=release.read_bytes()
 if len(rb)!=p['root_release']['bytes'] or hashlib.sha256(rb).hexdigest()!=p['root_release']['sha256']:raise RuntimeError('RELEASE_IDENTITY')
 out=root/'launch_once';out.mkdir(mode=0o700)
 now=time.monotonic()
 new_file(out/'BEFORE_UNIT.json',encoded({'event_key':p['event_key'],'protocol_sha256':a.sha256,'live_financial_or_environment_file_reads':0,'attempt':1}))
 argv=['/usr/bin/systemd-run','--user','--wait','--pipe','--collect','--unit='+p['managed_unit']['name'],
       '--property=MemoryMax=1073741824','--property=CPUQuota=100%','--property=RuntimeMaxSec=190',
       '--property=TimeoutStopSec=10','--property=KillMode=control-group','--property=UMask=0077',
       '--property=NoNewPrivileges=yes',
       '--working-directory='+str(root),'--',p['python'],'-I','-B',str(root/'source/diagnostic_owner.py'),
       '--protocol',a.protocol,'--sha256',a.sha256]
 new_file(out/'EXACT_REQUEST.json',encoded({'argv':argv,'unit_attempts':1,'unit_RuntimeMaxSec':190,'unit_stop_timeout':10,'wait_client_timeout':220,'production_unit_actions':0}))
 result={'status':'UNKNOWN','event_key':p['event_key'],'unit_attempted':False,'unit_name':p['managed_unit']['name'],'production_unit_actions':0,'broker_calls':0,'financial_payload_stdout':False}
 proc=None
 with (out/'stdout').open('xb') as so,(out/'stderr').open('xb') as se:
  try:
   result['unit_attempted']=True
   proc=subprocess.Popen(argv,cwd=root,stdin=subprocess.DEVNULL,stdout=so,stderr=se)
   new_file(out/'LOCAL_WAIT_STARTED.json',encoded({'pid':proc.pid,'not_a_unit_stop_proof':True}))
   while proc.poll() is None:
    if time.monotonic()-now>220:raise RuntimeError('WAIT_CLIENT_TIMEOUT_UNIT_RECONCILIATION_REQUIRED')
    if max(os.fstat(so.fileno()).st_size,os.fstat(se.fileno()).st_size)>1048576:raise RuntimeError('WAIT_CLIENT_LOG_BOUND')
    time.sleep(.1)
   result['wait_client_exit_code']=proc.returncode
   result['status']='WAIT_CLIENT_RETURNED'
  except BaseException as e:
   result['status']='UNKNOWN_PRESERVE_ORIGINAL_UNIT_NO_RETRY';result['error_type']=type(e).__name__
   # Do not create another unit or alter a production service. The existing
   # research unit keeps its original RuntimeMax/KillMode hard fence.
   if proc is not None and proc.poll() is None:
    proc.terminate()
    try:proc.wait(timeout=2)
    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=2)
  so.flush();se.flush();os.fsync(so.fileno());os.fsync(se.fileno())
  result['stdout_bytes']=os.fstat(so.fileno()).st_size;result['stderr_bytes']=os.fstat(se.fileno()).st_size
 result['wall_seconds']=time.monotonic()-now
 if result['wall_seconds']>220 or max(result['stdout_bytes'],result['stderr_bytes'])>1048576:result['status']='UNKNOWN_FINAL_WAIT_BOUND'
 owner=Path(p['remote_output'])/'OWNER_RESULT.json'
 if owner.is_file() and owner.stat().st_size<=1048576:
  ob=owner.read_bytes();ov=json.loads(ob);result['owner_pin']={'bytes':len(ob),'sha256':hashlib.sha256(ob).hexdigest()};result['owner_status']=ov.get('status')
 new_file(out/'LAUNCH_RESULT.json',encoded(result));print(json.dumps(result,sort_keys=True))
 return 0 if result['status']=='WAIT_CLIENT_RETURNED' and result.get('wait_client_exit_code')==0 and result.get('owner_status')=='COMPLETE_FIXED_SNAPSHOT_B05_AGGREGATE' else 1
if __name__=='__main__':raise SystemExit(main())
