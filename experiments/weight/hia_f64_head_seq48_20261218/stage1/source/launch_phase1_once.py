"""Single local stage1; independent supervisor, no preexec_fn, no retry."""
from pathlib import Path
import ctypes,datetime,hashlib,json,os,signal,subprocess,sys,time,traceback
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
resource.setrlimit(resource.RLIMIT_CPU,(60,60))
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,16777216))
sys.dont_write_bytecode=True
sys.argv=[worker,protocol,digest,out]
runpy.run_path(worker,run_name='__main__')
"""
def main():
    need(len(sys.argv)==3,'reviewed protocol path and SHA')
    started=time.monotonic();began=datetime.datetime.now(datetime.timezone.utc).isoformat()
    raw=stable_read(sys.argv[1],65536);need(sha(raw)==sys.argv[2],'reviewed protocol SHA')
    p=parse(raw);run=Path(p['execution_root']);run.mkdir(mode=0o700,exist_ok=False)
    child=None;timed_out=False;code=None;result=None;error=None
    try:
        need(p['schema']=='hepta.FP64_head_stage1_protocol.v1','exact protocol schema')
        need(p['native_call_cap']==141 and p['wall_seconds']==90,'fixed call and wall cap')
        need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'compiler owners unselected')
        for key,pin in p['host_files'].items():
            data=stable_read(pin['path'],64<<20)
            need((len(data),sha(data))==(pin['bytes'],pin['sha256']),'host pin '+key)
        need(p['cpu'] in os.sched_getaffinity(0),'pinned CPU available')
        os.sched_setaffinity(0,{p['cpu']})
        write_new(run/'PROTOCOL_FROZEN.json',raw)
        for name,source_root,pins in [('source',Path(p['source_root']),p['source_files']),('compiler',Path(p['compiler_root']),p['compiler_files'])]:
            destination=run/name;destination.mkdir(mode=0o700)
            for pin in pins:
                data=pin_read(source_root,pin)
                target=destination/pin['path'];target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
                write_new(target,data)
        command=[p['host_files']['python']['path'],'-I','-S','-c',BOOTSTRAP,str(os.getpid()),str(p['cpu']),
            str(run/'source/phase1_worker.py'),str(run/'PROTOCOL_FROZEN.json'),sha(raw),str(run/'output')]
        need(time.monotonic()-started<89,'preparation leaves a bounded execution window')
        with (run/'WORKER.stdout').open('xb') as stdout,(run/'WORKER.stderr').open('xb') as stderr:
            child=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True)
            write_new(run/'WORKER_GROUP.json',canonical({'pid':child.pid,'pgid':child.pid,'parent_pid':os.getpid(),
                'protocol_sha256':sha(raw),'CPU_cap_seconds':60,'AS_bytes':536870912,'wall_seconds':90,
                'start_new_session':True,'preexec_fn_used':False,'parent_death_signal':'SIGKILL'})+b'\n')
            try:code=child.wait(timeout=max(0.001,90-(time.monotonic()-started)))
            except subprocess.TimeoutExpired:
                timed_out=True
                os.killpg(child.pid,signal.SIGKILL);code=child.wait(timeout=5)
        rp=run/'output/RESULT.json'
        if rp.is_file():
            result_raw=stable_read(rp,65536);result=parse(result_raw)
        else:result_raw=None
        need(not timed_out and code==0 and result is not None and result.get('passed') is True,'complete passed child result')
        need(result['native_calls']==result['native_calls_returned']==141 and result['expected_schema_refusals']==1,'fixed completed inventory')
        need(result['assembly_calls']==2 and result['emission_calls']==result['compile_wrapper_calls']==1,'one actual build plus explicit legacy refusal')
        passed=True
    except BaseException as exc:
        passed=False;error={'repr':repr(exc),'traceback':traceback.format_exc()}
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:code=child.wait(timeout=5)
            except subprocess.TimeoutExpired:code=None
        rp=run/'output/RESULT.json'
        if rp.is_file():
            result_raw=stable_read(rp,65536);result=parse(result_raw)
        else:result_raw=None
    receipt={'schema':'hepta.FP64_head_stage1_supervisor.v1','passed':passed,'protocol_sha256':sha(raw),
        'started_utc':began,'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'wall_seconds':time.monotonic()-started,'exit_code':code,'timed_out':timed_out,'error':error,
        'result':result,'result_sha256':None if result_raw is None else sha(result_raw),
        'new_Actor_calls':0,'new_optimizer_calls':0,'new_value_DP_passes':0,'production_mutations':0}
    for filename in ('WORKER.stdout','WORKER.stderr'):
        path=run/filename
        if path.is_file():
            data=stable_read(path,16<<20)
            receipt[filename]={'bytes':len(data),'sha256':sha(data)}
    write_new(run/'SUPERVISOR_RESULT.json',canonical(receipt)+b'\n')
    print(json.dumps(receipt,sort_keys=True),flush=True)
    raise SystemExit(0 if passed else 1)
if __name__=='__main__':main()
