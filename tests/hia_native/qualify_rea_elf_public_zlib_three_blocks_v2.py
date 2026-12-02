# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare admitted repeated empty fixed, stored and dynamic DEFLATE blocks under original child limits."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,os,re,resource,signal,subprocess,threading,time,traceback
SHA=lambda b:hashlib.sha256(b).hexdigest()
PRODUCT='c03e270f5fc6f51731e8142cf22f534cb22f3363ac768380cd17e68733a59909'
ORIGINAL='c4209b83bf3940713b2283afb9cc7424a0dd49077ca7ec316cbc00bded4ef876'
def observe(pid,stop,samples):
 ticks=os.sysconf('SC_CLK_TCK')
 while not stop.is_set():
  try:
   kids=Path('/proc',str(pid),'task',str(pid),'children').read_text().split()
   for kid in kids:
    fields=Path('/proc',kid,'stat').read_text().rsplit(')',1)[1].split()
    status=Path('/proc',kid,'status').read_text()
    mem={line.split(':',1)[0]:line.split(':',1)[1].strip()for line in status.splitlines()if line.split(':',1)[0]in('VmPeak','VmHWM','VmRSS')}
    samples.append({'monotonic':time.monotonic(),'pid':int(kid),'user_seconds':int(fields[11])/ticks,'system_seconds':int(fields[12])/ticks,'memory':mem})
  except (FileNotFoundError,ProcessLookupError):pass
  stop.wait(.025)
def run(label,command,frame,out):
 out.mkdir(mode=0o700);argv=['/usr/bin/strace','-f','-qq','-ttt','-T','-s','64','-e','trace=execve,execveat,read,write,mmap,mprotect,munmap,prlimit64,getrlimit,setrlimit,prctl,seccomp,clone,clone3,fork,vfork,open,openat,openat2,socket,connect','-o',str(out/'process.strace')]+command
 parent=os.getpid();libc=ctypes.CDLL(None)
 def death():
  if libc.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(119)
 tick=time.monotonic();p=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,preexec_fn=death)
 (out/'pid.json').write_text(json.dumps({'pid':p.pid,'argv':argv,'wall_seconds':30,'cpu_seconds':20})+'\n')
 stop=threading.Event();samples=[];watch=threading.Thread(target=observe,args=(p.pid,stop,samples),daemon=True);watch.start();timed=False
 try:stdout,stderr=p.communicate(frame,timeout=30)
 except subprocess.TimeoutExpired:
  timed=True;os.killpg(p.pid,signal.SIGKILL);stdout,stderr=p.communicate()
 elapsed=time.monotonic()-tick;stop.set();watch.join(timeout=1);assert not watch.is_alive();adopted=[]
 while True:
  try:pid,status=os.waitpid(-1,os.WNOHANG)
  except ChildProcessError:break
  if not pid:raise AssertionError('live adopted child after original deadline')
  adopted.append({'pid':pid,'status':status})
 (out/'stdout.gz').write_bytes(gzip.compress(stdout,compresslevel=1,mtime=0));(out/'stderr').write_bytes(stderr)
 (out/'process-samples.json').write_text(json.dumps(samples,sort_keys=True,indent=2)+'\n')
 trace=(out/'process.strace').read_text()
 row={'label':label,'returncode':p.returncode,'timed_out':timed,'seconds':elapsed,'stdout_bytes':len(stdout),'stdout_sha256':SHA(stdout),'stderr_bytes':len(stderr),'stderr_sha256':SHA(stderr),'adopted':adopted,'observed_user_cpu_seconds':max([r['user_seconds']for r in samples]or[0]),'observed_system_cpu_seconds':max([r['system_seconds']for r in samples]or[0]),'trace_sha256':SHA(trace.encode())}
 (out/'terminal.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');print(json.dumps(row),flush=True);return row,stdout,stderr
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 for key in('product','original','fixtures','output'):ap.add_argument('--'+key,type=Path,required=True)
 args=ap.parse_args();out=args.output;out.mkdir(mode=0o700,exist_ok=False);(out/'driver.py').write_bytes(Path(__file__).read_bytes());resource.setrlimit(resource.RLIMIT_CORE,(0,0));libc=ctypes.CDLL(None);assert libc.prctl(36,1,0,0,0)==0 and libc.prctl(4,0,0,0,0)==0
 product=args.product.read_bytes();original=args.original.read_bytes();assert SHA(product)==PRODUCT and SHA(original)==ORIGINAL
 index_raw=(args.fixtures/'index.json').read_bytes();index=json.loads(index_raw);assert len(index['cases'])==3
 rows=[];report={};start=time.monotonic()
 try:
  for case in index['cases']:
   folder=out/case['label'];folder.mkdir(mode=0o700);frame=(args.fixtures/case['frame']).read_bytes();assert len(frame)==case['frame_bytes']and SHA(frame)==case['frame_sha256']
   (folder/'input.bin.gz').write_bytes(gzip.compress(frame,compresslevel=1,mtime=0));(folder/'fixture.json').write_text(json.dumps(case,sort_keys=True,indent=2)+'\n')
   old,oldout,olderr=run('original',[str(args.original),'rea-elf-notes-worker'],frame,folder/'original')
   assert old['returncode']==0 and not old['timed_out']and not olderr and not old['adopted']and oldout.endswith(b'\n')
   gold=json.loads(oldout);assert 'report'in gold and gold['report']['entries'],gold
   new,newout,newerr=run('native',[str(args.product)],frame,folder/'native')
   ok=new['returncode']==0 and not new['timed_out']and not newerr and not new['adopted']and newout.endswith(b'\n')
   semantic=ok and json.loads(newout)==gold
   row={'label':case['label'],'status':'PASS'if semantic else'DIFFERENCE','declared_decoded_bytes':case['declared_decoded_bytes'],'decoded_limit':536870912,'input_bytes':case['snapshot_bytes'],'full_bytes_equal':newout==oldout,'full_json_equal':semantic,'original':old,'native':new}
   rows.append(row);(folder/'comparison.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');print(json.dumps(row),flush=True)
  assert args.product.read_bytes()==product and args.original.read_bytes()==original and(args.fixtures/'index.json').read_bytes()==index_raw
  report={'status':'PASS'if all(r['status']=='PASS'for r in rows)else'DIFFERENCE','cases':rows,'seconds':time.monotonic()-start,'original_cpu_seconds':20,'original_parent_seconds':30,'source_unchanged':True,'public_parent_qualified':False,'complete_compression_input_domain_qualified':False}
  assert report['status']=='PASS',report
 except BaseException as e:
  if not report:report={'status':'FAILED_OBSERVER','error':repr(e),'traceback':traceback.format_exc(),'cases':rows,'seconds':time.monotonic()-start}
  raise
 finally:
  (out/'terminal.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
if __name__=='__main__':main()
