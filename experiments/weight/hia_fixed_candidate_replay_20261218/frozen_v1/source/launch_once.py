"""One frozen eight-call saved-candidate run. No build, redraw, replacement or retry key."""
from pathlib import Path
import datetime,json,os,resource,signal,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parent;sys.dont_write_bytecode=True;sys.path.insert(0,str(ROOT))
from io_support import need,sha,canonical,parse,stable_read,write_new,pin_read

BOOTSTRAP=r"""
import ctypes,os,resource,runpy,signal,sys
parent=int(sys.argv[1]);cpu=int(sys.argv[2]);worker=sys.argv[3];protocol=sys.argv[4];digest=sys.argv[5];out=sys.argv[6]
libc=ctypes.CDLL(None,use_errno=True)
if libc.prctl(1,signal.SIGKILL,0,0,0)!=0:raise OSError(ctypes.get_errno(),'PR_SET_PDEATHSIG')
if os.getppid()!=parent:raise RuntimeError('original supervisor exited before guard')
os.sched_setaffinity(0,{cpu})
resource.setrlimit(resource.RLIMIT_CPU,(60,60))
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,16777216))
sys.dont_write_bytecode=True;sys.argv=[worker,protocol,digest,out]
runpy.run_path(worker,run_name='__main__')
"""

def main():
    need(len(sys.argv)==3,'reviewed protocol path and SHA')
    started=time.monotonic();began=datetime.datetime.now(datetime.timezone.utc).isoformat()
    raw=stable_read(sys.argv[1],65536);need(sha(raw)==sys.argv[2],'frozen protocol SHA')
    p=parse(raw);run=Path(p['execution_root']);run.mkdir(mode=0o700,exist_ok=False)
    child=None;timed_out=False;code=None;result=None;error=None;result_raw=None
    try:
        need(p['schema']=='hepta.fixed-candidate-unresolved-native-replay.v1','fixed candidate schema')
        need(p['native_call_cap']==8 and p['wall_seconds']==90 and p['worker_cpu_seconds']==60,'fixed bounded experiment')
        need(p['supervisor_cpu_seconds']==10 and p['process_tree_cpu_upper_bound_seconds']==70,'explicit supervisor CPU allowance')
        need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'no compiler dispatch')
        need(p['cpu'] in os.sched_getaffinity(0),'pinned CPU available');os.sched_setaffinity(0,{p['cpu']})
        need(resource.getrlimit(resource.RLIMIT_CPU)[1]==resource.RLIM_INFINITY or resource.getrlimit(resource.RLIMIT_CPU)[1]>=60,'inherited CPU hard cap permits child60')
        resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
        resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,16777216))
        for role,pin in p['host_files'].items():
            data=stable_read(pin['path'],64<<20)
            need((len(data),sha(data))==(pin['bytes'],pin['sha256']),'host identity '+role)
        write_new(run/'PROTOCOL_FROZEN.json',raw)
        source=run/'source';source.mkdir(mode=0o700)
        for pin in p['source_files']:
            data=pin_read(Path(p['source_root']),pin)
            target=source/pin['path'];target.parent.mkdir(parents=True,exist_ok=True,mode=0o700);write_new(target,data)
            need(time.monotonic()-started<89,'source preparation wall bound')
        kernels=run/'kernels';kernels.mkdir(mode=0o700)
        for role,pin in p['kernels'].items():
            data=pin_read(Path(p['kernel_root']),pin,1<<20);write_new(kernels/pin['path'],data)
        command=[p['host_files']['python']['path'],'-I','-S','-c',BOOTSTRAP,str(os.getpid()),str(p['cpu']),
            str(source/'replay_unresolved.py'),str(run/'PROTOCOL_FROZEN.json'),sha(raw),str(run/'output')]
        need(time.monotonic()-started<89,'preparation leaves bounded worker window')
        with (run/'WORKER.stdout').open('xb') as stdout,(run/'WORKER.stderr').open('xb') as stderr:
            child=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True)
            # Child has its own limit state after fork. Setting the parent's hard
            # cap here cannot prevent the bootstrap from installing hardCPU60.
            resource.setrlimit(resource.RLIMIT_CPU,(10,10))
            write_new(run/'WORKER_GROUP.json',canonical({'pid':child.pid,'pgid':child.pid,'parent_pid':os.getpid(),
                'protocol_sha256':sha(raw),'worker_cpu_soft_hard':[60,60],'supervisor_cpu_soft_hard':[10,10],
                'AS_bytes':536870912,'parent_total_wall_seconds':90,'external_job_wall_seconds':105,
                'start_new_session':True,'preexec_fn_used':False,'parent_death_signal':'SIGKILL'})+b'\n')
            try:code=child.wait(timeout=max(0.001,90-(time.monotonic()-started)))
            except subprocess.TimeoutExpired:
                timed_out=True;os.killpg(child.pid,signal.SIGKILL);code=child.wait(timeout=5)
        rp=run/'output/RESULT.json'
        if rp.is_file():result_raw=stable_read(rp,65536);result=parse(result_raw)
        need(not timed_out and code==0 and result is not None and result.get('passed') is True,'complete positive retained result')
        need(result['native_calls']==result['native_calls_returned']==8 and result['native_head_calls']==result['native_argmax_calls']==4,'complete8 native calls')
        need(result['assembly_calls']==result['emission_calls']==result['link_calls']==0,'no recompilation')
        need(result['saved_states_read']==71433 and result['native_output_argmax_checks']==6293 and result['integer_dot_oracle_calls']==0,'complete saved-policy and bounded native scope')
        passed=True
    except BaseException as exc:
        passed=False;error={'repr':repr(exc),'traceback':traceback.format_exc()}
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:code=child.wait(timeout=5)
            except subprocess.TimeoutExpired:code=None
        rp=run/'output/RESULT.json'
        if rp.is_file():result_raw=stable_read(rp,65536);result=parse(result_raw)
    receipt={'schema':'hepta.fixed-candidate-unresolved-native-supervisor.v1','passed':passed,'protocol_sha256':sha(raw),
        'started_utc':began,'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'wall_seconds':time.monotonic()-started,'supervisor_CPU_seconds':time.process_time(),
        'exit_code':code,'timed_out':timed_out,'error':error,'result':result,
        'result_sha256':None if result_raw is None else sha(result_raw),
        'new_Actor_calls':0,'new_optimizer_calls':0,'new_value_DP_passes':0,'production_mutations':0,
        'retry_after_negative_or_timeout':False,'partial_check_counters_are_completed_work_lower_bounds':True}
    for name in ('WORKER.stdout','WORKER.stderr'):
        path=run/name
        if path.is_file():
            data=stable_read(path,16<<20);receipt[name]={'bytes':len(data),'sha256':sha(data)}
    write_new(run/'SUPERVISOR_RESULT.json',canonical(receipt)+b'\n')
    print(json.dumps(receipt,sort_keys=True),flush=True);raise SystemExit(0 if passed else 1)

if __name__=='__main__':main()
