"""One local qualification process, durable intent before spawn, never replay."""
import argparse,hashlib,json,os,resource,signal,stat,subprocess,sys,threading,time,traceback
from pathlib import Path

def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def read(path,identity=None):
 path=Path(path);assert path.resolve(strict=True)==path and not path.is_symlink()
 data=path.read_bytes();assert identity is None or pin(data)==identity;return data
def save(path,value):
 b=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
 with path.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
 fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
 return pin(b)
def proc_identity(pid):
 rest=Path('/proc/'+str(pid)+'/stat').read_text().rsplit(')',1)[1].split()
 return {'pid':pid,'start_ticks':rest[19],'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--protocol',type=Path,required=True);ap.add_argument('--protocol-sha256',required=True);ap.add_argument('--request-key',required=True);a=ap.parse_args()
 os.umask(0o077);raw=read(a.protocol);assert pin(raw)['sha256']==a.protocol_sha256;p=json.loads(raw)
 assert p['schema']=='hepta.finite-binary64-linear-native-qualification.v1' and a.request_key==p['operation_key']
 assert str(a.protocol)==p['root']+'/NATIVE_PROTOCOL.json' and p['execution_host']=='local-cp312-independent'
 assert sys.flags.isolated and sys.flags.no_site and __debug__ and sys.executable==p['python']['executable'] and sys.version==p['python']['version']
 assert pin(read(Path(__file__).resolve()))==p['launcher']['identity']
 for name,identity in p['sources'].items():assert Path(name).name==name;read(Path(p['root'])/name,identity)
 control=Path(p['durable_root']);assert control.parent.resolve(strict=True)==control.parent
 try:control.mkdir(mode=0o700)
 except FileExistsError:
  print(json.dumps({'state':'ORIGINAL_CONTROL_EXISTS_NO_REPLAY','request_key':a.request_key,'new_qualification_processes':0,'inspect':str(control)}));return 3
 (control/'mirror').mkdir(mode=0o700)
 cmd=[p['python']['executable'],'-I','-S','-B',p['root']+'/qualify_native.py','--protocol',str(a.protocol),'--protocol-sha256',a.protocol_sha256]
 save(control/'LAUNCH_INTENT.json',{'schema':'hepta.f64-local-launch-intent.v1','protocol':pin(raw),'request_key':a.request_key,'launcher':proc_identity(os.getpid()),'argv':cmd,'source':p['launcher'],'ROG_q2_dispatched':False,'rule':'unfinished intent never permits another process, key or host'})
 r=p['resources'];cpu=p['machine']['cpu_affinity_one_id'];assert cpu in os.sched_getaffinity(0);os.sched_setaffinity(0,{cpu})
 nice=os.getpriority(os.PRIO_PROCESS,0)
 if nice<r['nice']:os.nice(r['nice']-nice)
 resource.setrlimit(resource.RLIMIT_AS,(r['address_space_bytes'],)*2);resource.setrlimit(resource.RLIMIT_CPU,(r['CPU_soft_seconds'],r['CPU_hard_seconds']));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 terminal={'schema':'hepta.f64-local-launch-terminal.v1','request_key':a.request_key,'protocol':pin(raw),'state':'UNKNOWN','actual_result_received':False,'timed_out':False,'native_calls_if_unknown':None}
 proc=None;threads=[];logs={};started=time.monotonic()
 def drain(stream,name):
  h=hashlib.sha256();seen=stored=0
  try:
   with (control/(name+'.log')).open('xb') as f:
    while True:
     chunk=stream.read(65536)
     if not chunk:break
     seen+=len(chunk);h.update(chunk);keep=chunk[:max(0,r['log_bytes_per_stream_max']-stored)]
     if keep:f.write(keep);stored+=len(keep)
    f.flush();os.fsync(f.fileno())
   logs[name]={'seen':seen,'stored':stored,'complete':seen==stored,'all_stream_sha256':h.hexdigest()}
  except BaseException as e:logs[name]={'seen':seen,'stored':stored,'complete':False,'error':repr(e)}
 try:
  proc=subprocess.Popen(cmd,cwd=p['root'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
  save(control/'CHILD_START.json',proc_identity(proc.pid))
  for stream,name in [(proc.stdout,'stdout'),(proc.stderr,'stderr')]:
   t=threading.Thread(target=drain,args=(stream,name),daemon=True);t.start();threads.append(t)
  try:exit_code=proc.wait(timeout=r['supervisor_timeout_seconds'])
  except subprocess.TimeoutExpired:
   terminal['timed_out']=True
   try:os.killpg(proc.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   try:exit_code=proc.wait(timeout=r['kill_grace_seconds'])
   except subprocess.TimeoutExpired:
    try:os.killpg(proc.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    exit_code=proc.wait(timeout=r['kill_grace_seconds'])
  for t in threads:t.join(r['log_drain_seconds'])
  terminal.update(exit_code=exit_code,original_child_waited=True,logs=logs,logs_threads_complete=not any(t.is_alive() for t in threads))
  result_path=Path(p['root'])/'run_local/RESULT.json'
  if result_path.is_file():
   data=read(result_path);value=json.loads(data);terminal.update(actual_result_received=True,result=pin(data),Core_observed=value.get('Core_observed'),native_observed=value.get('native_observed'),result_passed=value.get('passed'))
  completed=terminal['actual_result_received'] and not terminal['timed_out'] and terminal['logs_threads_complete'] and set(logs)=={'stdout','stderr'} and all(x['complete'] for x in logs.values())
  terminal['state']='succeeded' if completed and exit_code==0 and terminal.get('result_passed') is True else 'failed' if completed else 'UNKNOWN'
 except BaseException as e:terminal.update(error=repr(e),traceback=traceback.format_exc())
 finally:
  terminal['supervisor_wall_seconds']=time.monotonic()-started
  save(control/'TERMINAL.json',terminal)
  print(json.dumps({'state':terminal['state'],'request_key':a.request_key,'Core_observed':terminal.get('Core_observed'),'native_observed':terminal.get('native_observed'),'control':str(control)},sort_keys=True),flush=True)
 return 0 if terminal['state']=='succeeded' else 1
if __name__=='__main__':raise SystemExit(main())
