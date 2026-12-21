#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
"""One bounded O_RDONLY snapshot. Private file bytes never go to stdout."""
import argparse,hashlib,json,os,resource,stat,time
from pathlib import Path

KEYS=(
 'HEPTA_IB_EXECUTION_MODE','HEPTA_IB_PAPER_OBSERVATION_ONLY','HEPTA_IB_PAPER_USER_SCOPE',
 'HEPTA_IB_PAPER_CRYPTO_AGENT_ID','HEPTA_IB_PAPER_CRYPTO_SESSION_ID','HEPTA_IB_PAPER_ACCOUNT',
 'HEPTA_IB_PAPER_MAX_GROSS_POSITION','HEPTA_IB_PAPER_CLIENT_ID','HEPTA_IB_PAPER_QUOTE_CONTRACTS',
 'HEPTA_IB_EXECUTION_GATEWAY_AGENT_ID','HEPTA_IB_EXECUTION_DOMAIN_ID',
 'HEPTA_OMS_REPLAY_MAX_BYTES','HEPTA_OMS_REPLAY_MAX_RECORDS','HEPTA_OMS_REPLAY_MAX_RECORD_BYTES',
 'HEPTA_EXECUTION_EXTERNAL_P1_CANARY_LMT_DAY','HEPTA_EXECUTION_EXTERNAL_QUALIFICATION_LMT_DAY')

def enc(v):return (json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def stuple(s):return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_uid,s.st_gid,s.st_mode,s.st_nlink]
def syncdir(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def write_new(p,b,mode=0o600):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
 try:
  view=memoryview(b)
  while view:
   n=os.write(fd,view)
   if n<=0:raise RuntimeError('WRITE_INCOMPLETE')
   view=view[n:]
  os.fsync(fd)
 finally:os.close(fd)
 syncdir(p.parent)
def lower(which,pair):
 old=resource.getrlimit(which)
 if any(a!=resource.RLIM_INFINITY and a<b for a,b in zip(old,pair)):
  raise RuntimeError('INHERITED_LIMIT_TOO_SMALL')
 resource.setrlimit(which,pair)

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--protocol',required=True);ap.add_argument('--sha256',required=True);ap.add_argument('--output',required=True)
 a=ap.parse_args();start=time.monotonic();cpu=time.process_time();os.umask(0o077)
 lower(resource.RLIMIT_CPU,(30,31));lower(resource.RLIMIT_AS,(268435456,268435456));lower(resource.RLIMIT_FSIZE,(67108864,67108864));lower(resource.RLIMIT_CORE,(0,0))
 pb=Path(a.protocol).read_bytes()
 if len(pb)>131072 or hashlib.sha256(pb).hexdigest()!=a.sha256:raise RuntimeError('PROTOCOL_IDENTITY')
 p=json.loads(pb);out=Path(a.output)
 out.mkdir(mode=0o700);syncdir(out.parent)
 receipt={'schema':'hepta.catchup.snapshot-once.v1','status':'STARTED','atomic_across_files':False,'financial_payload_exported':False,'items':[],'external_bytes_read':0,'attempts':1,'broker_calls':0,'production_writes':0}
 code=1
 try:
  if len(p['snapshot_inputs'])!=4:raise RuntimeError('INPUT_COUNT')
  for item in p['snapshot_inputs']:
   if time.monotonic()-start>60:raise RuntimeError('SNAPSHOT_WALL')
   src=Path(item['path']);dest=out/item['snapshot_name'];entry={'name':item['snapshot_name'],'complete':False};receipt['items'].append(entry)
   fd=os.open(src,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC);writefd=-1
   try:
    before=os.fstat(fd);entry['before']=stuple(before)
    if not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid() or before.st_nlink!=1 or before.st_size<=0 or before.st_size>item['maximum_bytes'] or stat.S_IMODE(before.st_mode)!=item['source_mode']:
     raise RuntimeError('INPUT_METADATA')
    if before.st_size!=item['expected_bytes']:raise RuntimeError('INPUT_SIZE_CHANGED')
    writefd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,item['snapshot_mode'])
    h=hashlib.sha256();left=before.st_size
    while left:
     if time.monotonic()-start>60:raise RuntimeError('SNAPSHOT_WALL')
     b=os.read(fd,min(65536,left))
     if not b:raise RuntimeError('INPUT_TRUNCATED')
     h.update(b);left-=len(b);receipt['external_bytes_read']+=len(b)
     view=memoryview(b)
     while view:
      n=os.write(writefd,view)
      if n<=0:raise RuntimeError('WRITE_INCOMPLETE')
      view=view[n:]
    os.fsync(writefd)
    after=os.fstat(fd);path_after=os.stat(src,follow_symlinks=False)
    entry['after']=stuple(after);entry['path_after']=stuple(path_after);entry['sha256']=h.hexdigest();entry['bytes']=before.st_size
    if stuple(before)!=stuple(after) or stuple(after)!=stuple(path_after):raise RuntimeError('INPUT_CHANGED_DURING_SINGLE_READ')
    if h.hexdigest()!=item['expected_sha256']:raise RuntimeError('INPUT_SHA_CHANGED')
    entry['complete']=True
   finally:
    if writefd>=0:os.close(writefd)
    os.close(fd)
   syncdir(out)
  if receipt['external_bytes_read']>67158016:raise RuntimeError('SNAPSHOT_TOTAL')
  context='HCTX1\n';presence=[]
  for key in KEYS:
   value=os.getenv(key);presence.append({'key':key,'present':value is not None})
   context+=key+('|0|' if value is None else '|1|'+value.encode('utf-8').hex())+'\n'
  b=context.encode('ascii')
  if len(b)>16384:raise RuntimeError('CONTEXT_SIZE')
  write_new(out/'CONTEXT.private.txt',b,0o400)
  receipt['context']={'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'whitelist_presence':presence,'source':'new_isolated_user_manager_unit_same_EnvironmentFile','historical_service_process_environment_proven':False}
  receipt['status']='COMPLETE_SINGLE_READ_SNAPSHOT';code=0
 except BaseException as e:
  receipt['status']='FAILED_NO_RETRY';receipt['error_type']=type(e).__name__
  # Only locally defined uppercase codes are public; never exception path/data.
  msg=str(e);receipt['error_code']=msg if msg and len(msg)<=96 and all(c.isupper() or c.isdigit() or c=='_' for c in msg) else 'DETAIL_SUPPRESSED'
 receipt['CPU_seconds']=time.process_time()-cpu;receipt['wall_seconds']=time.monotonic()-start
 if receipt['wall_seconds']>60 or receipt['CPU_seconds']>30:receipt['status']='FAILED_RESOURCE_BOUND';code=1
 write_new(out/'SNAPSHOT_RECEIPT.json',enc(receipt))
 print(json.dumps({'status':receipt['status'],'bytes_read':receipt['external_bytes_read'],'payload_exported':False},sort_keys=True));return code
if __name__=='__main__':raise SystemExit(main())
