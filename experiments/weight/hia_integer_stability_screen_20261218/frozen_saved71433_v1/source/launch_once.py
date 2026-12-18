"""One frozen36-call saved-data screen, with an independent bounded worker."""
from pathlib import Path
import datetime,json,os,resource,signal,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parent;sys.dont_write_bytecode=True;sys.path.insert(0,str(ROOT))
from io_support import need,sha,canonical,parse,stable_read,write_new,pin_read

BOOTSTRAP=r"""
import ctypes,os,resource,runpy,signal,sys
signal.setitimer(signal.ITIMER_PROF,0)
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
        need(p['schema']=='hepta.gamma34.saved71433_protocol.v1','fixed complete saved-screen schema')
        need(p['native_call_cap']==36 and p['batch_rows']==4096 and p['wall_seconds']==90,'fixed native batches and wall')
        need(p['worker_cpu_seconds']==60 and p['supervisor_cpu_seconds']==10,'fixed per-process CPU limits')
        need(p['process_tree_cpu_upper_bound_seconds']==70 and p['outer_wall_seconds']==105,'separate aggregate/outer limits')
        need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'no compiler dispatch')
        need(p['cpu']==0 and p['cpu'] in os.sched_getaffinity(0),'pinned CPU available');os.sched_setaffinity(0,{p['cpu']})
        hard=resource.getrlimit(resource.RLIMIT_CPU)[1]
        need(hard==resource.RLIM_INFINITY or hard>=60,'inherited CPU hard cap permits child60')
        resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
        resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,16777216))
        need(os.statvfs(run).f_bavail*os.statvfs(run).f_frsize>=p['minimum_free_bytes']==67108864,'64MiB free disk gate')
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
        data=pin_read(Path(p['kernel_root']),p['kernel'],1<<20);write_new(kernels/p['kernel']['path'],data)
        command=[p['host_files']['python']['path'],'-I','-S','-c',BOOTSTRAP,str(os.getpid()),str(p['cpu']),
            str(source/'native_saved_screen.py'),str(run/'PROTOCOL_FROZEN.json'),sha(raw),str(run/'output')]
        need(time.monotonic()-started<89,'preparation leaves bounded worker window')
        with (run/'WORKER.stdout').open('xb') as stdout,(run/'WORKER.stderr').open('xb') as stderr:
            child=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True)
            # The child has separate rlimits after fork. Only now may the parent
            # install its smaller hard cap without preventing childCPU60.
            resource.setrlimit(resource.RLIMIT_CPU,(10,10))
            write_new(run/'WORKER_GROUP.json',canonical({'pid':child.pid,'pgid':child.pid,'parent_pid':os.getpid(),
                'protocol_sha256':sha(raw),'worker_cpu_soft_hard':[60,60],'supervisor_cpu_soft_hard':[10,10],
                'AS_bytes':536870912,'parent_total_wall_seconds':90,'outer_process_alarm_seconds':105,
                'start_new_session':True,'preexec_fn_used':False,'parent_death_signal':'SIGKILL'})+b'\n')
            try:code=child.wait(timeout=max(0.001,90-(time.monotonic()-started)))
            except subprocess.TimeoutExpired:
                timed_out=True;os.killpg(child.pid,signal.SIGKILL);code=child.wait(timeout=5)
        rp=run/'output/RESULT.json'
        if rp.is_file():result_raw=stable_read(rp,65536);result=parse(result_raw)
        need(not timed_out and code==0 and result is not None and result.get('passed') is True,'complete positive retained result')
        need(result['native_calls']==result['native_calls_returned']==36 and result['native_rows']==142866,'complete36 native calls')
        need(result['saved_worlds_read']==161 and result['saved_score_rows_read']==71433,'complete original saved corpus')
        need(result['native_mask_bytes_compared']==result['native_parent_action_bytes_compared']==142866,'both full outputs compared')
        for key in ('assembly_calls','emission_calls','link_calls','new_Actor_calls','new_value_DP_passes',
                    'new_optimizer_calls','new_dot_oracle_calls','new_host_stability_margin_comparisons','new_host_argmax_checks','new_H_reads','model_weight_writes'):
            need(result[key]==0,'no extra work '+key)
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
    own=resource.getrusage(resource.RUSAGE_SELF);children=resource.getrusage(resource.RUSAGE_CHILDREN)
    receipt={'schema':'hepta.gamma34.saved71433_supervisor.v1','passed':passed,'protocol_sha256':sha(raw),
        'started_utc':began,'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'wall_seconds':time.monotonic()-started,'own_CPU_seconds':own.ru_utime+own.ru_stime,'own_maxrss_KiB':own.ru_maxrss,
        'completed_child_CPU_seconds':children.ru_utime+children.ru_stime,'completed_child_maxrss_KiB':children.ru_maxrss,
        'exit_code':code,'timed_out':timed_out,'error':error,'result':result,'result_sha256':None if result_raw is None else sha(result_raw),
        'new_Actor_calls':0,'new_optimizer_calls':0,'new_value_DP_passes':0,'production_mutations':0,
        'retry_after_negative_or_timeout':False,'partial_check_counters_are_completed_work_lower_bounds':True}
    for name in ('WORKER.stdout','WORKER.stderr'):
        path=run/name
        if path.is_file():
            data=stable_read(path,16<<20);receipt[name]={'bytes':len(data),'sha256':sha(data)}
    write_new(run/'SUPERVISOR_RESULT.json',canonical(receipt)+b'\n')
    print(json.dumps(receipt,sort_keys=True),flush=True);raise SystemExit(0 if passed else 1)

if __name__=='__main__':main()
