"""One create-only KKT qualification; no automatic retry or new proof search."""
from pathlib import Path
import datetime,json,os,resource,signal,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT))
from io_support import need,sha,canonical,parse,stable_read,write_new,pin_read
BOOTSTRAP=r"""
import ctypes,os,resource,runpy,signal,sys
parent=int(sys.argv[1]);cpu=int(sys.argv[2]);worker=sys.argv[3];protocol=sys.argv[4];digest=sys.argv[5];out=sys.argv[6]
libc=ctypes.CDLL(None,use_errno=True)
if libc.prctl(1,signal.SIGKILL,0,0,0)!=0:raise OSError(ctypes.get_errno(),'PR_SET_PDEATHSIG')
if os.getppid()!=parent:raise RuntimeError('supervisor identity changed')
os.sched_setaffinity(0,{cpu})
resource.setrlimit(resource.RLIMIT_CPU,(120,120))
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_FSIZE,(33554432,33554432))
sys.dont_write_bytecode=True
sys.argv=[worker,protocol,digest,out]
runpy.run_path(worker,run_name='__main__')
"""

def free_bytes(path):
    info=os.statvfs(path);return info.f_bavail*info.f_frsize

def main():
    need(len(sys.argv)==3,'frozen protocol path and SHA')
    started=time.monotonic();began=datetime.datetime.now(datetime.timezone.utc).isoformat()
    raw=stable_read(sys.argv[1],131072);need(sha(raw)==sys.argv[2],'frozen protocol SHA')
    p=parse(raw);run=Path(p['execution_root'])
    need(run.is_absolute() and run.parent.resolve()==run.parent,'absolute run parent')
    free_before=free_bytes(run.parent)
    need(free_before>=67108864,'existing 64MiB filesystem floor')
    run.mkdir(mode=0o700,exist_ok=False)
    write_new(run/'EXECUTION_INTENT.json',canonical({'protocol_sha256':sha(raw),'pid':os.getpid(),
        'started_utc':began,'single_attempt':True,'execution_key':p['execution_key'],
        'free_bytes_before':free_before})+b'\n')
    child=None;timed_out=False;code=None;result=None;result_raw=None;error=None
    def timeout_handler(signum,frame):raise TimeoutError('total180s qualification wall deadline')
    prior_handler=signal.signal(signal.SIGALRM,timeout_handler)
    signal.setitimer(signal.ITIMER_REAL,max(.001,180-(time.monotonic()-started)))
    try:
        need(p['schema']=='hepta.hia-exact-kkt.qualification-protocol.v1','protocol schema')
        need(p['native_call_cap']==59 and p['wall_seconds']==180 and p['assembly_call_cap']==1,'frozen call and wall caps')
        need(p['CPU_hard_seconds']==120 and p['parent_CPU_hard_seconds']==10 and
             p['AS_bytes']==536870912 and p['FSIZE_bytes']==33554432,'fixed limits')
        need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'compiler selected owners absent')
        old_cpu=resource.getrlimit(resource.RLIMIT_CPU);old_as=resource.getrlimit(resource.RLIMIT_AS)
        need(old_cpu[1]==resource.RLIM_INFINITY or old_cpu[1]>=120,'inherited child CPU hard limit')
        need(old_as[1]==resource.RLIM_INFINITY or old_as[1]>=536870912,'inherited child AS hard limit')
        for name,pin in p['host_files'].items():
            value=stable_read(pin['path'],64<<20)
            need((len(value),sha(value))==(pin['bytes'],pin['sha256']),'host identity '+name)
        need(p['cpu'] in os.sched_getaffinity(0),'pinned CPU available')
        os.sched_setaffinity(0,{p['cpu']})
        write_new(run/'PROTOCOL_FROZEN.json',raw)
        for name,origin,pins in [
            ('source',Path(p['source_root']),p['source_files']),
            ('compiler',Path(p['compiler_root']),p['compiler_files']),
            ('retained',Path(p['retained_root']),p['retained_files']),
            ('inputs',Path(p['evidence_root']),[
                {'path':x['name'],'bytes':x['bytes'],'sha256':x['sha256']} for x in p['evidence_files']])]:
            destination=run/name;destination.mkdir(mode=0o700)
            for pin in pins:
                value=pin_read(origin,pin);target=destination/pin['path']
                target.parent.mkdir(parents=True,exist_ok=True,mode=0o700);write_new(target,value)
        command=[p['host_files']['python']['path'],'-I','-S','-c',BOOTSTRAP,str(os.getpid()),str(p['cpu']),
                 str(run/'source/kkt_worker.py'),str(run/'PROTOCOL_FROZEN.json'),sha(raw),str(run/'output')]
        need(time.monotonic()-started<179,'bounded remaining child window')
        with (run/'WORKER.stdout').open('xb') as stdout,(run/'WORKER.stderr').open('xb') as stderr:
            child=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True)
            # Lower the parent's limits only after the child can inherit its own budget.
            resource.setrlimit(resource.RLIMIT_CPU,(10,10))
            resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
            resource.setrlimit(resource.RLIMIT_FSIZE,(33554432,33554432))
            write_new(run/'WORKER_GROUP.json',canonical({'pid':child.pid,'pgid':child.pid,'parent_pid':os.getpid(),
                'protocol_sha256':sha(raw),'child_CPU_hard_seconds':120,'parent_CPU_hard_seconds':10,
                'CPU_limits_scope':'per_process; linker inherits worker limits',
                'AS_bytes_per_process':536870912,'wall_seconds':180,'termination_collection_seconds':5,
                'single_affinity_CPU':p['cpu'],'aggregate_CPU_bound_basis':'one CPU and total wall; not sum of per-process CPU caps',
                'start_new_session':True,'preexec_fn_used':False,'parent_death_signal':'SIGKILL',
                'inherited_cpu_limits':old_cpu,'inherited_AS_limits':old_as})+b'\n')
            code=child.wait(timeout=max(.001,180-(time.monotonic()-started)))
        rp=run/'output/RESULT.json'
        if rp.is_file():result_raw=stable_read(rp,131072);result=parse(result_raw)
        need(code==0 and result is not None and result.get('passed') is True,'complete passed child')
        need(result['native_calls']==result['native_calls_returned']==59 and
             result['native_control_calls']==54 and result['native_evidence_calls']==5,'all fixed native calls')
        need(result['assembly_calls']==result['emission_calls']==result['compile_wrapper_calls']==1,'one assembly/emit/link')
        need(result['synthetic_oracle_calls']==0 and result['fixture_constructor_calls']==0 and
             result['retained_control_expectations_reused']==54 and result['retained_native_wires_reused']==59,'reuse prior frozen oracle/wires without reevaluation')
        need(result['actual_host_KKT_checks']==0 and result['new_exact_solves']==0 and
             result['new_optimizer']==result['new_Actor']==result['new_DP']==result['new_weight_edits']==0,'scope accounting')
        passed=True
    except BaseException as exc:
        passed=False;timed_out=isinstance(exc,(TimeoutError,subprocess.TimeoutExpired))
        error={'repr':repr(exc),'traceback':traceback.format_exc()}
        signal.setitimer(signal.ITIMER_REAL,0)
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:code=child.wait(timeout=5)
            except subprocess.TimeoutExpired:code=None
        rp=run/'output/RESULT.json'
        if rp.is_file():result_raw=stable_read(rp,131072);result=parse(result_raw)
    finally:
        signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,prior_handler)
    own=resource.getrusage(resource.RUSAGE_SELF);children=resource.getrusage(resource.RUSAGE_CHILDREN)
    receipt={'schema':'hepta.hia-exact-kkt.supervisor.v1','passed':passed,'protocol_sha256':sha(raw),
        'execution_key':p['execution_key'],'started_utc':began,
        'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'wall_seconds':time.monotonic()-started,'exit_code':code,'timed_out':timed_out,'error':error,
        'result':result,'result_sha256':None if result_raw is None else sha(result_raw),
        'own_CPU_seconds':own.ru_utime+own.ru_stime,'completed_child_CPU_seconds':children.ru_utime+children.ru_stime,
        'own_maxrss_KiB':own.ru_maxrss,'completed_child_maxrss_KiB':children.ru_maxrss,
        'CPU_measurement_scope':'process and reaped children, not cgroup peak or aggregate live RSS',
        'cpu_affinity':sorted(os.sched_getaffinity(0)),'rlimit_cpu':resource.getrlimit(resource.RLIMIT_CPU),
        'rlimit_as':resource.getrlimit(resource.RLIMIT_AS),'free_bytes_before':free_before,'free_bytes_after':free_bytes(run.parent),
        'new_Actor_calls':0,'new_optimizer_calls':0,'new_value_DP_passes':0,
        'historical_D_planning_gate_changed':False,'quality_admission':False,'production_mutations':0}
    for name in ('WORKER.stdout','WORKER.stderr'):
        path=run/name
        if path.is_file():
            value=stable_read(path,32<<20);receipt[name]={'bytes':len(value),'sha256':sha(value)}
    write_new(run/'SUPERVISOR_RESULT.json',canonical(receipt)+b'\n')
    print(json.dumps(receipt,sort_keys=True),flush=True)
    raise SystemExit(0 if passed else 1)

if __name__=='__main__':main()

