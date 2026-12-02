"""Once-only curated private native qualification under the unchanged P_ALL owner."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import stat
import sys
import time

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def read(path,cap):
 p=Path(path);before=p.lstat()
 if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size>cap:raise ValueError('bounded regular owned source')
 with p.open('rb') as f:raw=f.read(cap+1)
 after=p.lstat()
 if len(raw)>cap or (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):raise ValueError('unchanged complete file')
 return raw
def put(path,raw):
 with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
 return pin(raw)
def record(path,value):return put(path,(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode())

def main():
 started=time.monotonic();source=Path(__file__).resolve().parent
 protocol_raw=read(sys.argv[1],65536);request_raw=read(sys.argv[3],16384)
 if pin(protocol_raw)['sha256']!=sys.argv[2] or pin(request_raw)['sha256']!=sys.argv[4]:raise ValueError('frozen complete protocol and unique request')
 p=json.loads(protocol_raw);request=json.loads(request_raw)
 if p['schema']!='hepta-original-incremental-actual-protocol-v1' or p['status']!='FROZEN_ONE_ORIGINAL_CALL' or set(request)!={'schema','executable','input','output'} or request['schema']!='hepta-original-incremental-owned-request-v1':raise ValueError('closed frozen inputs')
 for name,spec in p['launcher_source_files'].items():
  if name not in ('owner.py','entry.py','owned_process.py') or pin(read(source/name,32768))!=spec:raise ValueError('frozen launcher source')
 if p['launcher_source_files']['owned_process.py']['sha256']!='1d7f22368b547c8bdf573502e53c019b8f64453de64394904d87de87dbfd9e1a':raise ValueError('unchanged qualified owner')
 elf=read(request['executable'],2<<20);capsule=read(request['input'],8<<20)
 if pin(elf)!=p['executable'] or pin(capsule)!=p['input_capsule']:raise ValueError('complete original private pins')
 hard=resource.getrlimit(resource.RLIMIT_CPU)[1]
 if hard!=resource.RLIM_INFINITY and hard<485:raise ValueError('unchanged supervisor inherited hard ceiling')
 spec=importlib.util.spec_from_file_location('original_incremental_owned_process',source/'owned_process.py')
 supervisor=importlib.util.module_from_spec(spec);spec.loader.exec_module(supervisor)
 if not supervisor.no_children():raise ValueError('fresh owner has no inherited child')
 out=Path(request['output']);out.mkdir(mode=0o700,parents=False,exist_ok=False)
 put(out/'PROTOCOL.original.json',protocol_raw);put(out/'REQUEST.original.json',request_raw)
 put(out/'INPUT.original.json',capsule);put(out/'native_incremental_probe',elf)
 os.chmod(out/'native_incremental_probe',0o500)
 for name in p['launcher_source_files']:put(out/name,read(source/name,32768))
 record(out/'CLAIM_BEFORE_EXEC.json',{'schema':'hepta-original-incremental-claim-v1','request':pin(request_raw),'protocol':pin(protocol_raw),'input':pin(capsule),'executable':pin(elf),'new_native_calls_planned':1,'automatic_retry':False})
 launch,process=supervisor.supervise([sys.executable,'-B',str(out/'entry.py'),str(out),sys.argv[2]],out/'process',
  {'request_sha256':pin(request_raw)['sha256'],'protocol_sha256':sys.argv[2],'scientific_identity':p['scientific_identity']},run_wall=40,cleanup_wall=3)
 final={'schema':'hepta-original-incremental-owner-final-v1','status':'FAILED','protocol':pin(protocol_raw),
  'request':pin(request_raw),'process':process,'new_native_calls_attempted':1,'model_calls':0,
  'new_full_baseline_DP':0,'new_event_planning':0,'original_scientific_retry':False,'production_adoption':False}
 try:
  if not process['cleanup_certain']:
   final['status']='UNKNOWN_CLEANUP_NO_TRAVERSAL_NO_RETRY'
  elif process['terminal']=='SUCCEEDED' and process['scientific_cost_complete']:
   raw=read(out/'native/RESULT.json',4<<20)
   final['native_result']=put(out/'NATIVE_RESULT.original.json',raw)
   result=json.loads(raw);final['native_status']=result['status']
   if (result['input']==p['input_capsule'] and result['numeric_source_sha256']==p['numeric_source_sha256']
     and result['status']=='PASS_ALL_ORIGINAL_EVENTS' and result['complete_rays']==4 and result['complete_cells']==2579
     and process['waited_cpu_seconds']<=30 and process['scientific_wall_seconds']<=40):final['status']='COMPLETE_NUMERIC_QUALIFICATION'
 except BaseException as exc:
  final['status']='POSTPROCESSING_FAILED'
  final['postprocessing_error']={'type':type(exc).__name__,'message':str(exc)[:1024]}
 finally:
  u=resource.getrusage(resource.RUSAGE_SELF);final['owner_self_cpu_before_final']=u.ru_utime+u.ru_stime
  observed=u.ru_utime+u.ru_stime+process['waited_cpu_seconds']
  final['whole_waited_cpu_prefix_before_final']=observed
  final['whole_cpu_before_final']=observed if process['scientific_cost_complete'] else None
  final['whole_cpu_cost_complete_before_final']=process['scientific_cost_complete']
  final['whole_wall_before_final']=time.monotonic()-started
  final['cost_tail']='Owner starts main after imports; final record and interpreter exit require separate external wait4. Unknown descendants make complete whole CPU null.'
  if observed>40 or final['whole_wall_before_final']>50:final['status']='WHOLE_BUDGET_FAILED'
  record(out/'OWNER_FINAL.json',final)
 print(json.dumps({'status':final['status'],'native_status':final.get('native_status'),'whole_cpu':final['whole_cpu_before_final']}),flush=True)
 return 0 if final['status']=='COMPLETE_NUMERIC_QUALIFICATION' else 1

if __name__=='__main__':raise SystemExit(main())
