"""Once-only local owner; separate child process group, not a cgroup claim."""
from pathlib import Path
import json
import os
import resource
import signal
import subprocess
import sys
import time
import traceback
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'source'))
from event_runtime import EVENT,need,load,identity,lower,pin

def put(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    need(len(raw)<=4*1024*1024,'owner receipt limit')
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return pin(path)

def check_inherited(p):
    r=p['resources']
    for kind,soft,hard in ((resource.RLIMIT_CPU,r['worker_CPU_soft_seconds'],r['worker_CPU_hard_seconds']),
                            (resource.RLIMIT_AS,r['worker_AS_bytes'],r['worker_AS_bytes']),
                            (resource.RLIMIT_FSIZE,r['single_output_bytes'],r['single_output_bytes'])):
        old=resource.getrlimit(kind)
        need(all(x==resource.RLIM_INFINITY or x>=y for x,y in zip(old,(soft,hard))),
             'inherited worker limits sufficient; no raising hard limits')

def main(expected):
    start,cpu=time.monotonic(),time.process_time()
    used0=resource.getrusage(resource.RUSAGE_CHILDREN)
    p=load(expected);r=p['resources'];identity(p);check_inherited(p)
    os.umask(0o077)
    out=ROOT/'owner';out.mkdir(mode=0o700,exist_ok=False)
    put(out/'RUN_STARTED.json',{'event_key':EVENT,'protocol_sha256':expected,
        'pid':os.getpid(),'unix_time':time.time(),'worker_attempted':False})
    child=None;error=None;worker=None;returncode=None;attempted=False
    child_wall=None;reaped=False
    paths={k:out/k for k in ('stdout','stderr')}
    try:
        child_start=time.monotonic()
        attempted=True
        put(out/'WORKER_INTENT.json',{'event_key':EVENT,'protocol_sha256':expected,
            'argv':[p['python'],'-I','-B',str(ROOT/'source/worker_once.py'),expected,str(os.getpid())]})
        with paths['stdout'].open('xb') as stdout,paths['stderr'].open('xb') as stderr:
            child=subprocess.Popen([p['python'],'-I','-B',str(ROOT/'source/worker_once.py'),expected,str(os.getpid())],
                cwd=str(ROOT),stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8',
                     'PYTHONDONTWRITEBYTECODE':'1'},start_new_session=True,close_fds=True)
            put(out/'CHILD_STARTED.json',{'event_key':EVENT,'pid':child.pid,'process_group':child.pid})
            # The child already inherited the original hard limits.
            lower(resource.RLIMIT_CPU,r['owner_CPU_soft_seconds'],r['owner_CPU_hard_seconds'])
            lower(resource.RLIMIT_AS,r['owner_AS_bytes'],r['owner_AS_bytes'])
            lower(resource.RLIMIT_FSIZE,r['per_log_bytes'],r['per_log_bytes'])
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            while child.poll() is None:
                need(time.monotonic()-child_start<=r['child_supervision_seconds'],'owned worker wall bound')
                need(time.monotonic()-start<=r['owner_wall_seconds'],'owner wall bound')
                for path in paths.values():need(path.stat().st_size<=r['per_log_bytes'],'periodic log cap')
                time.sleep(.05)
            returncode=child.wait();reaped=True;child_wall=time.monotonic()-child_start
            need(child_wall<=r['child_supervision_seconds'],'reaped worker terminal wall bound')
        for path in paths.values():need(path.stat().st_size<=r['per_log_bytes'],'final log cap')
        need(returncode==0,'worker exit0 required')
        result_path=ROOT/'run/RESULT.json';worker=json.loads(result_path.read_bytes())
        complete=json.loads((ROOT/'run/COMPLETE.json').read_bytes())
        need(worker['status']=='COMPLETE' and worker['claim_admission']is True
             and worker['event_key']==EVENT and worker['protocol_sha256']==expected
             and worker['final_identity_and_resources_passed']is True
             and complete=={'event_key':EVENT,'protocol_sha256':expected,'result':pin(result_path)},
             'complete worker identity and final gates')
    except BaseException as e:
        error={'type':type(e).__name__,'message':str(e),'traceback':traceback.format_exc(limit=12)}
    finally:
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:returncode=child.wait(timeout=5);reaped=True
            except BaseException as e:
                error={'cleanup_error':repr(e),'original_error':error}
        logs={}
        try:
            for key,path in paths.items():
                if path.exists():
                    need(path.stat().st_size<=r['per_log_bytes'],'terminal log byte cap')
                    logs[key]=pin(path)
            final_identity=identity(p)
            for a in p['archives'].values():
                need(pin(a['path'])=={k:a[k] for k in ('bytes','sha256')},'original archive unchanged')
        except BaseException as e:
            error={'terminal_identity_or_log_error':repr(e),'original_error':error}
            final_identity=None
        worker_result_pin=None if not (ROOT/'run/RESULT.json').exists() else pin(ROOT/'run/RESULT.json')
        used=resource.getrusage(resource.RUSAGE_CHILDREN)
        owner_cpu=time.process_time()-cpu;wall=time.monotonic()-start
        rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024
        child_cpu=(used.ru_utime+used.ru_stime)-(used0.ru_utime+used0.ru_stime)
        terminal_ok=(wall<=r['owner_wall_seconds'] and owner_cpu<=r['owner_CPU_soft_seconds']
                     and rss<=r['owner_RSS_bytes'])
        if not terminal_ok:error={'terminal_resource_gate':False,'original_error':error}
        result={'event_key':EVENT,'protocol_sha256':expected,
            'passed':error is None and reaped and returncode==0 and worker is not None,
            'worker_attempted':attempted,'worker_started':child is not None,'child_reaped':reaped,
            'child_pid':None if child is None else child.pid,'returncode':returncode,'error':error,
            'worker_result':worker_result_pin,
            'worker_decision':None if worker is None else worker['decision'],
            'logs':logs,'final_identity':final_identity,'child_wall_seconds':child_wall,
            'owner_self_CPU_seconds':owner_cpu,'reaped_child_CPU_seconds':child_cpu,
            'additive_CPU_seconds':owner_cpu+child_cpu,'owner_wall_seconds':wall,'owner_RSS_bytes':rss,
            'cost_sample_after_final_log_and_identity_hashes':True,
            'final_receipt_serialization_fsync_print_excluded_from_cost':True,
            'not_a_cgroup_or_aggregate_host_resource_claim':True}
        put(out/'OWNER_RESULT.json',result)
        print(json.dumps({'event_key':EVENT,'passed':result['passed'],'decision':result['worker_decision']}),flush=True)
    return 0 if result['passed'] else 2

if __name__=='__main__':
    need(len(sys.argv)==2,'one frozen protocol hash')
    raise SystemExit(main(sys.argv[1]))
