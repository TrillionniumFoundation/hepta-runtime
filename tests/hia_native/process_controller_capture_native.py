#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual controller-only growing capture; complete old bounded APIs stay separate."""
from pathlib import Path
import argparse,ctypes,fcntl,hashlib,json,os,struct,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from tests.hia_native.process_exec_fd_native import command,U64
SHA=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['owner-build','child-fixture','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);start=time.monotonic();rows=[]
 receipt=json.loads((a.owner_build/'BUILD.json').read_bytes());image=a.owner_build/'process-exec-owner.so';assert SHA(image.read_bytes())==receipt['qualification_library']['sha256']
 lib=ctypes.CDLL(str(image),mode=ctypes.RTLD_LOCAL)
 def api(n,c):
  f=getattr(lib,'process_exec_direct_'+n);f.argtypes=[ctypes.c_void_p]*c;f.restype=ctypes.c_long;return f
 begin=api('start',2);submit=api('submit_controller',6);result=api('capture_result',2);actual=api('result',2);release=api('request_release',1);shutdown=api('shutdown',1);join=api('join_result',1);cancel=api('cancel',1)
 ctx=begin(None,None);assert ctx>0
 def stats():return {n:U64(ctx,i)for n,i in [('allocated',200),('freed',208),('spawned',216),('reaped',224),('owner_tid',48),('join_tid',120),('join_started',144),('join_done',152)]}
 raw=a.child_fixture.read_bytes();assert SHA(raw)=='ba111ec083318cf88b76268a31f95a10e8e13270061cc897f5af6c22cf396f73'
 fd=os.memfd_create('controller-capture-fixture',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING);os.write(fd,raw);os.lseek(fd,0,os.SEEK_SET);fcntl.fcntl(fd,fcntl.F_ADD_SEALS,15);flags=fcntl.fcntl(fd,fcntl.F_GETFD);active=[]
 def pattern(n,stream):return (bytes((i*37+stream*29+11)&255 for i in range(256))*(n//256+1))[:n]
 def launch(label,stdout_bytes,stderr_bytes,data=b'',echo=False):
  area=out/label;area.mkdir();args=[b'fixture',os.fsencode(area),b'0',b'0'if echo else b'1',str(stdout_bytes).encode(),str(stderr_bytes).encode(),b'0',b'0',b'0',b'0']
  cmd=command(b'/no-path-fallback',args,{**os.environb,b'PATH':b'',b'LC_ALL':b'C'})
  cap=struct.pack('<8s3Q',b'HPEXFD01',fd,0,0)
  cb=ctypes.create_string_buffer(cmd);ib=ctypes.create_string_buffer(data,max(1,len(data)));fb=ctypes.create_string_buffer(cap);opts=(ctypes.c_uint64*8)(time.monotonic_ns()+20_000_000_000,0,0,0,0,0,ctypes.addressof(fb),len(cap))
  q=submit(ctx,ctypes.addressof(cb),len(cmd),ctypes.addressof(ib),len(data),ctypes.addressof(opts));assert q>0;active.append(q)
  ctypes.memset(ctypes.addressof(cb),0xcc,len(cmd));ctypes.memset(ctypes.addressof(ib),0xdd,len(data));ctypes.memset(ctypes.addressof(fb),0xee,len(cap))
  return (q,label,stdout_bytes,stderr_bytes,data if echo else None)
 def finish(item):
  q,label,n,e,echo=item;buf=(ctypes.c_uint64*12)();limit=time.monotonic()+30
  while result(q,ctypes.addressof(buf))==1:
   assert time.monotonic()<limit,(label,'future pending');time.sleep(.001)
  words=list(buf);assert words[:6]==[int.from_bytes(b'HSSRES01','little'),96,0,0,0,0],(label,words)
  one=ctypes.string_at(words[6],words[7])if words[7]else b'';two=ctypes.string_at(words[8],words[9])if words[9]else b''
  assert one==(echo if echo is not None else pattern(n,1)),(label,'stdout',len(one),n)
  assert two==pattern(e,2),(label,'stderr',len(two),e)
  raw_result=(ctypes.c_uint64*12)()
  while actual(q,ctypes.addressof(raw_result))==1:
   assert time.monotonic()<limit;(time.sleep(.001))
  assert fcntl.fcntl(fd,fcntl.F_GETFD)==flags
  row=dict(name=label,stdout_bytes=len(one),stdout_sha256=SHA(one),stderr_bytes=len(two),stderr_sha256=SHA(two),stdout_capacity=U64(q,184),stderr_capacity=U64(q,208),actual_child_reaped=True,parent_flags_unchanged=True)
  release(q);active.remove(q);rows.append(row);print(json.dumps(row),flush=True)
 try:
  for size in [0,8191,8192,8193,8388607,8388608,8388609,16777219,33554433]:
   finish(launch('stdout-'+str(size),size,0))
  for size in [8388609,16777219]:
   finish(launch('stderr-'+str(size),0,size))
  data=(bytes(range(256))*4097)[:1048577];finish(launch('three-pipes-wide',0,8388613,data,True))
  cohort=[launch('concurrent-'+str(i),(9+i)*1048576+1,(i+1)*8192+1)for i in range(4)]
  for item in reversed(cohort):finish(item)
  until=time.monotonic()+5
  while stats()['allocated']!=stats()['freed']:
   assert time.monotonic()<until,stats();time.sleep(.001)
  while shutdown(ctx)==1:
   assert time.monotonic()<until;time.sleep(.001)
  assert join(ctx)==0 and join(ctx)==0
  final=stats();assert final['allocated']==final['freed']==16 and final['spawned']==final['reaped']==16 and final['owner_tid']==final['join_tid']==0,final
  report=dict(schema='hepta.runtime.process-controller-capture.actual.v1',status='PASS',controls=len(rows),cases=rows,final_owner=final,whole_stream_bytes_compared=True,original_bounded_APIs_retained=True,public_process_business=False,elapsed_seconds=time.monotonic()-start)
  (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items()if k!='cases'}),flush=True)
 finally:
  for q in active:
   cancel(q)
  limit=time.monotonic()+5
  while shutdown(ctx)==1 and time.monotonic()<limit:time.sleep(.002)
  if not active:os.close(fd)
if __name__=='__main__':main()
