"""Bounded ROG owner/watchdog for a first Mac->configured rog-ts transport."""
from pathlib import Path
import datetime,hashlib,json,math,os,resource,signal,stat,sys,time,traceback

BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1")
OWN=BASE/"label_retention_full90_outer_v1"
ROUTE=BASE/"label_retention_full90_mac_rogts_v1"
PYTHON="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PYTHON_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
SCIENCE_SHA="077e9743dd55ae55d81b07f0291c27257f840a3b22a7a35e4e6b6ed5bf6d3563"
STAGE_SHA="77c7bf334a316ab8b6b3b8bcb251e6de7b6843d3130aaa3f071e16d1db11efae"
PHASES={
 "stage":{"wall":150,"grace":3,"alarm":158,"child_cpu":150,"parent_cpu":10,"memory":536870912,
          "owner_id":"wsp31-full90-mac-rogts-stage-20261214-5177-v1"},
 "science":{"wall":2360,"grace":5,"alarm":2370,"child_cpu":2350,"parent_cpu":20,"memory":4294967296,
            "owner_id":"wsp31-full90-mac-rogts-science-20261214-5177-v1"}}
THREAD_ENV={k:"1" for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS")}

def need(ok,message):
    if not ok:raise RuntimeError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def read(path,cap):
    path=Path(path);need(path.is_absolute() and path.resolve(strict=True)==path,"Noncanonical owner/input path")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<=before.st_size<=cap,"Regular metadata input bounds")
        with os.fdopen(os.dup(fd),"rb") as stream:raw=stream.read(cap+1)
        after=os.fstat(fd)
        need(len(raw)==before.st_size and all(getattr(before,k)==getattr(after,k) for k in
             ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"Metadata input changed")
        return raw
    finally:os.close(fd)
def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def save_raw(path,raw):
    with path.open("xb") as stream:
        need(stream.write(raw)==len(raw),"Owner file short write")
        stream.flush();os.fsync(stream.fileno())
    sync(path.parent)
    need(read(path,len(raw))==raw,"Owner file readback")
    return {"name":path.name,"bytes":len(raw),"sha256":sha(raw)}
def save(path,value):
    return save_raw(path,(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode())
def event(value):
    try:
        raw=(json.dumps(value,sort_keys=True,allow_nan=False)+"\n").encode()
        need(len(raw)<=65536,"Bounded transport event")
        os.write(1,raw)
    except (BrokenPipeError,OSError):pass
def pid_identity(pid):
    text=Path("/proc/%d/stat"%pid).read_text()
    rest=text[text.rfind(")")+2:].split()
    return {"pid":pid,"boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "start_ticks":rest[19]}
def kill_group(pid,sig):
    try:os.killpg(pid,sig)
    except ProcessLookupError:pass
def wait_bounded(pid,seconds):
    stop=time.monotonic()+seconds
    while True:
        done,status=os.waitpid(pid,os.WNOHANG)
        if done:return status
        if time.monotonic()>=stop:return None
        time.sleep(0.05)

def child_exec(envelope,phase,cfg,owner,core,stdin_path,out_path,err_path):
    os.setsid()
    need(os.getpgrp()==os.getpid(),"Private child process group")
    for name,path,flags in ((0,stdin_path,os.O_RDONLY),(1,out_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL),
                            (2,err_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL)):
        fd=os.open(path,flags,0o600)
        os.dup2(fd,name)
        if fd>2:os.close(fd)
    os.sched_setaffinity(0,{core})
    resource.setrlimit(resource.RLIMIT_AS,(cfg["memory"],cfg["memory"]))
    resource.setrlimit(resource.RLIMIT_CPU,(cfg["child_cpu"],cfg["child_cpu"]))
    need(os.sched_getaffinity(0)=={core},"Remote single-core affinity readback")
    need(resource.getrlimit(resource.RLIMIT_AS)==(cfg["memory"],cfg["memory"]),"Remote AS limit readback")
    need(resource.getrlimit(resource.RLIMIT_CPU)==(cfg["child_cpu"],cfg["child_cpu"]),"Remote CPU limit readback")
    for key,value in THREAD_ENV.items():os.environ[key]=value
    signal.signal(signal.SIGHUP,signal.SIG_IGN)
    signal.signal(signal.SIGALRM,signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL,cfg["fallback_remaining"])
    cwd=BASE if phase=="stage" else OWN
    os.chdir(cwd);need(Path.cwd()==cwd,"Exact original child cwd")
    save(owner/"CHILD_ADMISSION.json",{"phase":phase,"identity":pid_identity(os.getpid()),
        "executable":PYTHON,"argv":envelope["program_args"],"cwd":str(cwd),
        "CPU_affinity":[core],"RLIMIT_AS":list(resource.getrlimit(resource.RLIMIT_AS)),
        "RLIMIT_CPU":list(resource.getrlimit(resource.RLIMIT_CPU)),
        "fallback_alarm_seconds":cfg["fallback_remaining"],"independent_parent_watchdog_seconds":cfg["wall"],
        "scientific_inner_alarm_seconds":1800 if phase=="science" else None,
        "thread_environment_overrides":THREAD_ENV,"other_environment":"inherited configured SSH environment",
        "sys_orig_argv_modified":False,"execv_intent":True})
    # Genuine execv: original executable and exact argv; sys.orig_argv is never rewritten.
    os.execv(PYTHON,[PYTHON]+envelope["program_args"])

def main():
    os.umask(0o077);started=time.monotonic();owner=None;pid=None;status=None
    failure=None;watchdog=False;stop_requested=False;go_received=False;envelope=None;cfg=None
    def alarm(signum,frame):raise TimeoutError("Fixed remote owner hard deadline")
    def stop(signum,frame):
        nonlocal stop_requested
        stop_requested=True
    signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,45)
    signal.signal(signal.SIGHUP,signal.SIG_IGN)
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    # Bound guard setup without reducing inherited hard limits before the child applies its own fixed limits.
    old_as_hard=resource.getrlimit(resource.RLIMIT_AS)[1]
    old_cpu_hard=resource.getrlimit(resource.RLIMIT_CPU)[1]
    resource.setrlimit(resource.RLIMIT_AS,(134217728,old_as_hard))
    resource.setrlimit(resource.RLIMIT_CPU,(20,old_cpu_hard))
    try:
        need(len(sys.argv)==2 and len(sys.argv[1])==64,"Exact envelope SHA required")
        raw=sys.stdin.buffer.readline(1048577)
        need(len(raw)<=1048576 and raw.endswith(b"\n") and sha(raw)==sys.argv[1],"Framed envelope identity")
        envelope=json.loads(raw);phase=envelope["phase"];need(phase in PHASES,"Fixed phase")
        cfg=dict(PHASES[phase])
        resource.setrlimit(resource.RLIMIT_CPU,(cfg["parent_cpu"],old_cpu_hard))
        need(envelope["schema"]=="wsp31-full90-mac-rogts-envelope-v1" and
             envelope["owner_id"]==cfg["owner_id"],"Fixed remote owner")
        need(envelope["program_executable"]==PYTHON,"Original interpreter path")
        need(sha(read(PYTHON,33554432))==PYTHON_SHA,"Original interpreter ELF")
        argv=envelope["program_args"];stdin=envelope["program_stdin"].encode()
        need(len(stdin)<=1048576 and sha(stdin)==envelope["program_stdin_sha256"],"Original stdin binding")
        if phase=="stage":
            need(len(argv)==5 and argv[:3]==["-I","-B","-c"] and
                 sha(argv[3].encode())==STAGE_SHA and argv[4]==sha(stdin),"Exact original staging argv")
            need(envelope["program_cwd"]==str(BASE) and not OWN.exists(),"First source staging only")
        else:
            expected=["-I","-B",str(OWN/"full_head_once.py"),"--source-sha256",SCIENCE_SHA]
            need(argv==expected and envelope["program_cwd"]==str(OWN) and stdin==b"","Exact original scientific argv/cwd/stdin")
            need(sha(read(OWN/"full_head_once.py",65536))==SCIENCE_SHA,"Scientific entry source identity")
            need(sha(read(OWN/"SOURCE_SEAL.json",65536))==envelope["core_source_seal_sha256"],"Core source seal")
            admission=json.loads(read(OWN/"STAGING_RECEIPT.json",1048576))
            need(admission["status"]=="SOURCE_AND_METADATA_ADMISSION_PASS" and
                 admission["bundle_sha256"]==envelope["stage_bundle_sha256"],"Original metadata admission required")
            stage_owner=json.loads(read(ROUTE/"stage"/"OWNER_FINAL.json",1048576))
            need(stage_owner["status"]=="CHILD_EXITED" and stage_owner["failure"] is None and
                 stage_owner["child_exit_code"]==0 and stage_owner["child_status_observed"]
                 and not stage_owner["watchdog_fired"],"Original route stage owner did not succeed")
            need(not (OWN/"attempt_v1").exists(),"Unique scientific attempt already exists")
        need(BASE.resolve(strict=True)==BASE,"Canonical retained task root")
        ROUTE.mkdir(mode=0o700,exist_ok=True)
        need(ROUTE.resolve(strict=True)==ROUTE,"Canonical transport root")
        owner=ROUTE/phase;owner.mkdir(mode=0o700,exist_ok=False);sync(ROUTE)
        available=os.sched_getaffinity(0);need(bool(available),"Remote CPU available")
        core=min(available);os.sched_setaffinity(0,{core})
        save_raw(owner/"ENVELOPE.json",raw)
        save_raw(owner/"PROGRAM_STDIN_PUBLIC.bin",stdin)
        save(owner/"OWNER_CLAIM.json",{"owner_id":cfg["owner_id"],"phase":phase,
            "envelope_sha256":sha(raw),"parent_identity":pid_identity(os.getpid()),
            "UTC":datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "child_not_forked":True,"one_dispatch_max":1,"no_retry":True,
            "source_argv_cwd_unchanged":True,"original_scientific_OUT":str(OWN/"attempt_v1")})
        event({"event":"READY_FOR_SINGLE_EXEC","owner_id":cfg["owner_id"],"phase":phase,
               "envelope_sha256":sha(raw),"owner_path":str(owner),"child_not_forked":True})
        # A late SSH connection cannot start science. Mac sends this line only within its fixed 15-second readiness window.
        line=sys.stdin.buffer.readline(129)
        need(line==("GO "+sha(raw)+"\n").encode() and not stop_requested,"No valid single-execution release")
        go_received=True;run_start=started
        cfg["fallback_remaining"]=cfg["wall"]-(time.monotonic()-started)
        need(cfg["fallback_remaining"]>=(1860 if phase=="science" else 1),"Insufficient remote budget before exec")
        save(owner/"GO_RECEIVED.json",{"envelope_sha256":sha(raw),"go_received":True,
            "parent_identity":pid_identity(os.getpid()),"wall_budget_seconds":cfg["wall"],
            "guard_deadline_origin":"remote entry; release does not reset it",
            "remaining_guard_wall_seconds":cfg["fallback_remaining"]})
        signal.setitimer(signal.ITIMER_REAL,max(0.01,cfg["alarm"]-(time.monotonic()-started)))
        pid=os.fork()
        if pid==0:
            try:
                child_exec(envelope,phase,cfg,owner,core,owner/"PROGRAM_STDIN_PUBLIC.bin",
                           owner/"child.stdout.log",owner/"child.stderr.log")
            except BaseException as error:
                try:save(owner/"CHILD_EXEC_FAILED.json",{"type":type(error).__name__,"message":str(error),
                    "traceback":traceback.format_exc(),"execv_failed":True})
                except BaseException:pass
                os._exit(125)
        # Guard resources are separately reported; this is not a cgroup MemoryMax assertion.
        resource.setrlimit(resource.RLIMIT_AS,(134217728,134217728))
        resource.setrlimit(resource.RLIMIT_CPU,(cfg["parent_cpu"],cfg["parent_cpu"]))
        save(owner/"CHILD_DISPATCH.json",{"child_identity":pid_identity(pid),
            "child_process_group_expected":pid,"original_argv":argv,"original_cwd":envelope["program_cwd"],
            "child_RLIMIT_AS":cfg["memory"],"child_RLIMIT_CPU":cfg["child_cpu"],"single_CPU_affinity":[core],
            "guard_RLIMIT_AS":134217728,"guard_RLIMIT_CPU":cfg["parent_cpu"],
            "collective_cgroup_memory_limit_claim":False})
        next_event=run_start+30
        while status is None:
            done,value=os.waitpid(pid,os.WNOHANG)
            if done:status=value;break
            elapsed=time.monotonic()-run_start
            if stop_requested or elapsed>=cfg["wall"]:
                watchdog=True;kill_group(pid,signal.SIGTERM)
                status=wait_bounded(pid,cfg["grace"])
                if status is None:
                    kill_group(pid,signal.SIGKILL);status=wait_bounded(pid,1)
                break
            if time.monotonic()>=next_event:
                event({"event":"REMOTE_CHILD_STILL_OBSERVED","owner_id":cfg["owner_id"],
                    "elapsed_seconds":elapsed,"same_original_child":True})
                next_event+=30
            time.sleep(0.1)
    except BaseException as error:
        failure={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    finally:
        if pid is not None and pid>0 and status is None:
            try:
                kill_group(pid,signal.SIGTERM)
                status=wait_bounded(pid,PHASES[envelope["phase"]]["grace"])
                if status is None:
                    kill_group(pid,signal.SIGKILL);status=wait_bounded(pid,1)
            except BaseException as error:
                failure=failure or {"type":type(error).__name__,"message":str(error)}
        # Final evidence has the same independent hard deadline.
        signal.signal(signal.SIGALRM,signal.SIG_DFL)
        hard=cfg["alarm"] if cfg is not None else 45
        signal.setitimer(signal.ITIMER_REAL,max(0.01,hard-(time.monotonic()-started)))
    child_exit=os.waitstatus_to_exitcode(status) if status is not None else None
    final={"schema":"wsp31-full90-remote-owner-final-v1","status":
        "CHILD_EXITED" if child_exit is not None and failure is None else "REMOTE_OWNER_INCOMPLETE",
        "owner_id":envelope["owner_id"] if envelope else None,"phase":envelope["phase"] if envelope else None,
        "go_received":go_received,"child_forked":pid is not None and pid>0,
        "child_status_observed":status is not None,"child_exit_code":child_exit,
        "watchdog_fired":watchdog,"stop_requested":stop_requested,"failure":failure,
        "wall_seconds":time.monotonic()-started,
        "counter_interpretation":"Transport does not infer science success or counters; inspect the original RESULTS and owner receipts.",
        "accepted_repair_claim":False,"scientific_OUT_unchanged":str(OWN/"attempt_v1"),
        "collective_cgroup_memory_limit_claim":False,"no_retry":True}
    if owner is not None:
        logs=[]
        for name in ("child.stdout.log","child.stderr.log","CHILD_ADMISSION.json","CHILD_EXEC_FAILED.json"):
            path=owner/name
            if path.exists():
                try:
                    body=read(path,33554432)
                    logs.append({"name":name,"bytes":len(body),"sha256":sha(body)})
                except BaseException as error:
                    logs.append({"name":name,"hash_unresolved":True,"reason":str(error)})
        final["retained_files"]=logs
        identity=save(owner/"OWNER_FINAL.json",final)
        event({"event":"REMOTE_OWNER_FINAL","owner_id":final["owner_id"],"status":final["status"],
               "child_exit_code":child_exit,"watchdog_fired":watchdog,"receipt":identity,"owner_path":str(owner)})
    else:
        event({"event":"REMOTE_OWNER_BEFORE_CLAIM_FAILURE","failure":failure,"go_received":False,
               "child_forked":False,"no_retry":True})
    return 0 if child_exit==0 and failure is None and not watchdog else 1

if __name__=="__main__":
    try:raise SystemExit(main())
    except SystemExit:raise
    except BaseException as error:
        event({"event":"REMOTE_OWNER_FINALIZATION_FAILED","type":type(error).__name__,
               "message":str(error),"existing_owner_preserved":True,"no_retry":True})
        raise SystemExit(2)
