"""Create-only existing-e6 owner interop with durable terminal refusal."""
from pathlib import Path
import ctypes,json,os,resource,signal,sys,time,traceback
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'source'))
from io_support import canonical,need,parse,pin_read,sha,stable_read
from native_driver import persist
from actual_control import read_worker_terminal as verify, terminal_admissible as admissible,check_closure

def save(root,name,value):persist(root/name,canonical(value)+b'\n')

def main():
    need(not sys.flags.optimize and sys.flags.isolated==sys.flags.no_site==1,'isolated unoptimized launcher')
    need(len(sys.argv)==3,'protocol and independent-review SHA')
    raw=stable_read(ROOT/'PROTOCOL_FROZEN.json',1<<20);protocol_sha=sha(raw)
    need(protocol_sha==sys.argv[1],'fixed protocol SHA');p=parse(raw)
    need(str(ROOT)==p['frozen_root'] and sys.executable==p['python_executable'],'fixed host paths')
    review_raw=stable_read(ROOT/'INDEPENDENT_REVIEW.json',65536)
    need(sha(review_raw)==sys.argv[2],'independent review pin');review=parse(review_raw)
    need(review['review_status']=='PASS' and review['protocol_sha256']==protocol_sha
         and review['execution_key']==p['execution_key'],'independent actual-chain pre-admission')
    check_closure(ROOT,p)
    libc=ctypes.CDLL(None,use_errno=True)
    libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
    libc.prctl.restype=ctypes.c_int
    need(libc.prctl(36,1,0,0,0)==0,'parent subreaper for owned MCP cleanup')
    need(set(p['cpu_affinity'])<=os.sched_getaffinity(0),'fixed CPU available')
    for limit,wanted in [(resource.RLIMIT_CPU,p['worker_cpu_seconds']),(resource.RLIMIT_AS,p['worker_address_space_bytes'])]:
        inherited=resource.getrlimit(limit)[1]
        need(inherited==resource.RLIM_INFINITY or inherited>=wanted,'worker limit can be set without privilege')
    v=os.statvfs(ROOT);need(v.f_bavail*v.f_frsize>=p['minimum_free_bytes'],'evidence space')
    out=Path(p['execution_root']);need(out.parent==ROOT.parent,'isolated sibling execution root')
    os.umask(0o077);out.mkdir(mode=0o700,exist_ok=False)
    save(out,'ONCE_CLAIM.json',{'schema':'hepta.e6-owner.actual-claim.v1','execution_key':p['execution_key'],
        'protocol_sha256':protocol_sha,'review_sha256':sha(review_raw),'unix_ns':time.time_ns(),
        'native_work_before_claim':0,'retry_forbidden':True})
    fd=os.open(out.parent,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    start=time.monotonic();parent_cpu_start=time.process_time()
    pid=None;status=None;usage=None;reaped=False;timed=False;remaining=False;failure=None;adopted=[];adopted_pending=False
    try:
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        pid=os.fork()
        if pid==0:
            try:
                os.setsid();os.sched_setaffinity(0,set(p['cpu_affinity']));os.setpriority(os.PRIO_PROCESS,0,p['nice'])
                resource.setrlimit(resource.RLIMIT_CPU,(p['worker_cpu_seconds'],)*2)
                resource.setrlimit(resource.RLIMIT_AS,(p['worker_address_space_bytes'],)*2)
                resource.setrlimit(resource.RLIMIT_FSIZE,(p['worker_maximum_file_bytes'],)*2)
                for descriptor,name in [(1,'worker.stdout'),(2,'worker.stderr')]:
                    f=os.open(out/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.dup2(f,descriptor);os.close(f)
                os.execv(sys.executable,[sys.executable,'-I','-S',str(ROOT/'actual_worker.py'),protocol_sha,str(out/'worker')])
            except BaseException:os._exit(125)
        resource.setrlimit(resource.RLIMIT_CPU,(p['parent_cpu_seconds'],)*2)
        resource.setrlimit(resource.RLIMIT_AS,(p['parent_address_space_bytes'],)*2)
        save(out,'CHILD_LAUNCH.json',{'pid':pid,'protocol_sha256':protocol_sha,'native_cap':4,'existing_artifact_only':True})
        while True:
            ended,status,usage=os.wait4(pid,os.WNOHANG)
            if ended:reaped=True;break
            if time.monotonic()-start>=p['worker_wall_seconds']:
                timed=True
                try:os.killpg(pid,signal.SIGKILL)
                except ProcessLookupError:os.kill(pid,signal.SIGKILL)
                _,status,usage=os.wait4(pid,0);reaped=True;break
            time.sleep(.05)
    except BaseException as exc:
        failure={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
    finally:
        if pid is not None and pid>0 and not reaped:
            try:
                try:os.killpg(pid,signal.SIGKILL)
                except ProcessLookupError:os.kill(pid,signal.SIGKILL)
                _,status,usage=os.wait4(pid,0);reaped=True
            except BaseException as exc:failure={'prior':failure,'cleanup_error':str(exc)}
        if pid is not None and pid>0:
            try:os.killpg(pid,0)
            except ProcessLookupError:pass
            else:
                remaining=True
                try:os.killpg(pid,signal.SIGKILL)
                except ProcessLookupError:pass
    cleanup_deadline=time.monotonic()+p['adopted_reap_wait_seconds']
    while True:
        try:
            child_id,child_status,child_usage=os.wait4(-1,os.WNOHANG)
        except ChildProcessError:break
        except BaseException as exc:
            failure={'prior':failure,'adopted_reap_error':str(exc)};break
        if child_id:
            adopted.append({'pid':child_id,'exit_code':os.waitstatus_to_exitcode(child_status),
                'CPU_seconds':child_usage.ru_utime+child_usage.ru_stime,'maxrss_KiB':child_usage.ru_maxrss})
        elif time.monotonic()>=cleanup_deadline:
            adopted_pending=True;break
        else:time.sleep(.05)
    remaining=remaining or adopted_pending
    code=os.waitstatus_to_exitcode(status) if reaped else None
    worker=None;parse_error=None;worker_pin=None
    try:
        b=stable_read(out/'worker/RESULT.json',65536);worker_pin={'bytes':len(b),'sha256':sha(b)}
        worker=verify(b,p,protocol_sha)
    except BaseException as exc:parse_error={'type':type(exc).__name__,'message':str(exc)}
    passed=admissible(worker,code,reaped,timed,remaining,parse_error,failure)
    result={'schema':'hepta.e6-owner.actual-launch.v1','execution_key':p['execution_key'],
        'protocol_sha256':protocol_sha,'review_sha256':sha(review_raw),'pid':pid,'reaped':reaped,
        'child_exit_code':code,'timed_out':timed,'group_remaining_at_exit':remaining,
        'parent_error':failure,'parse_error':parse_error,'worker_result':worker_pin,
        'worker_status':worker.get('status') if worker else None,'passed':passed,
        'work_accounting':'complete' if passed else 'UNKNOWN_OR_FAILED_RETAINED_INTENTS',
        'configured_unknown_work_caps':{'native_calls':4,'ELF_loads':4,'worker_cpu_seconds':p['worker_cpu_seconds'],
             'parent_cpu_seconds':p['parent_cpu_seconds'],'not_a_measurement_of_remaining_work':True},
        'wait4_cpu_seconds':usage.ru_utime+usage.ru_stime if usage else None,
        'wait4_maxrss_KiB':usage.ru_maxrss if usage else None,'wall_seconds':time.monotonic()-start,
        'parent_CPU_seconds_after_claim':time.process_time()-parent_cpu_start,
        'adopted_children':adopted,'adopted_children_unreaped':adopted_pending,
        'adopted_CPU_not_in_worker_wait4':sum(x['CPU_seconds'] for x in adopted),
        'worker_and_MCP_have_individual_CPU_limits':True,
        'normal_path_CPU_budget_upper_bound':2*p['worker_cpu_seconds']+p['parent_cpu_seconds'],
        'forks':int(pid is not None),'retry_count':0,'model_calls':0,'owner_call_cap':2}
    save(out,'LAUNCH_RESULT.json',result);print(json.dumps(result),flush=True)
    return 0 if passed else 1

if __name__=='__main__':raise SystemExit(main())
