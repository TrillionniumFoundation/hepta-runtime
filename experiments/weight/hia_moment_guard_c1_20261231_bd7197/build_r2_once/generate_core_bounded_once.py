"""One admitted, bounded, pure-stdlib Core-source generation; no HIA import/build/load."""
import argparse,hashlib,json,os,platform,resource,signal,subprocess,sys,time,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
RUN_ID="bd719729-moment-guard-c1-generate-r2-once"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def need(v,m):
    if not v:raise ValueError(m)
def durable(path,raw):
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    d=os.open(str(path.parent),os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(d)
    finally:os.close(d)
def js(path,obj):durable(path,(json.dumps(obj,indent=2,sort_keys=True)+"\n").encode())
def fixed(desc):
    rel=Path(desc["path"])
    need(not rel.is_absolute() and ".." not in rel.parts,"Relative input")
    p=ROOT/rel
    need(p.is_file() and not p.is_symlink(),"Regular input")
    raw=p.read_bytes()
    need(len(raw)==desc["bytes"] and sha(raw)==desc["sha256"],"Input identity "+str(rel))
    return raw
def main():
    started=time.monotonic();deadline=started+10;hard_deadline=started+12
    def alarm(sig,frame):raise TimeoutError("Generation absolute deadline")
    signal.signal(signal.SIGALRM,alarm);signal.signal(signal.SIGTERM,alarm)
    signal.setitimer(signal.ITIMER_REAL,max(.001,deadline-time.monotonic()))
    resource.setrlimit(resource.RLIMIT_CPU,(5,5))
    resource.setrlimit(resource.RLIMIT_AS,(128*1024**2,128*1024**2))
    resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024**2,2*1024**2))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    terminal=dict(schema="hepta.moment-guard-c1.generation-terminal.v1",run_id=RUN_ID,
        status="running",generation_attempts=0,generation_returns=0,returncode=None,
        process_started=False,child_reaped=False,cleanup_attempted=False,cleanup_confirmed=False,
        generation_pass=False,compiler_calls=0,elf_loads=0,native_calls=0,model_calls=0)
    out=None;proc=None
    try:
        ap=argparse.ArgumentParser(allow_abbrev=False)
        ap.add_argument("--admission",type=Path,required=True)
        ap.add_argument("--admission-sha256",required=True)
        args=ap.parse_args()
        ar=args.admission.read_bytes();need(sha(ar)==args.admission_sha256,"Admission digest")
        a=json.loads(ar)
        need(a["schema"]=="hepta.moment-guard-c1.generation-admission.v1" and a["generation_admitted"] is True,"New explicit generation admission")
        need(a["run_id"]==RUN_ID and a["compiler_calls_allowed"]==a["native_calls_allowed"]==0,"Generation-only identity")
        need(a["wall_seconds"]==10 and a["cleanup_seconds"]==2,"Fixed deadlines")
        need(sys.version==a["python_version"] and sys.executable==a["python_executable"],"Actual interpreter binding")
        need(platform.system()=="Linux" and platform.machine().lower() in ("amd64","x86_64") and sys.byteorder=="little","Declared environment")
        need(sha(Path(sys.executable).read_bytes())==a["python_executable_sha256"],"Interpreter bytes")
        fr=(ROOT/"SOURCE_FREEZE.json").read_bytes()
        need(sha(fr)==a["source_freeze_sha256"],"Source freeze")
        freeze=json.loads(fr)
        need(freeze["schema"]=="hepta.moment-guard-c1.draft-source-freeze.v1","Freeze schema")
        need(len({d["path"] for d in freeze["files"]})==len(freeze["files"]),"Unique frozen paths")
        for desc in freeze["files"]:fixed(desc)
        rv=json.loads(fixed(a["independent_source_review"]))
        need(rv["schema"]=="hepta.moment-guard-c1.draft-source-review.v1" and rv["review_pass"] is True and rv["source_freeze_sha256"]==sha(fr),"Reviewed source")
        need(signal.getsignal(signal.SIGCHLD)==signal.SIG_DFL and callable(getattr(os,"waitid",None)),"Owned non-reaping child observation")
        core=ROOT/"source/moment_guard_c1.core.json"
        need(not core.exists(),"No previous generated Core")
        pending=ROOT/"generation_once";pending.mkdir(exist_ok=False);out=pending
        js(out/"INTENT.json",dict(run_id=RUN_ID,admission_sha256=sha(ar),source_freeze_sha256=sha(fr),
            generator_path="source/generate_core.py",planned_attempts=1,root_pid=os.getpid(),native_calls=0))
        need(time.monotonic()<deadline,"Deadline before dispatch")
        def child_limits():
            resource.setrlimit(resource.RLIMIT_CPU,(5,5))
            resource.setrlimit(resource.RLIMIT_AS,(128*1024**2,128*1024**2))
            resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024**2,2*1024**2))
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            signal.pthread_sigmask(signal.SIG_UNBLOCK,{signal.SIGALRM,signal.SIGTERM})
        argv=[sys.executable,"-I","-B",str(ROOT/"source/generate_core.py"),"--output",str(core)]
        with (out/"stdout.txt").open("xb") as stdout,(out/"stderr.txt").open("xb") as stderr:
            try:
                blocked=signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGALRM,signal.SIGTERM})
                try:
                    terminal["generation_attempts"]+=1
                    proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                        cwd=ROOT,env={"PATH":os.defpath,"LANG":"C.UTF-8","LC_ALL":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"},
                        start_new_session=True,preexec_fn=child_limits)
                    terminal.update(process_started=True,pid=proc.pid,pgid=proc.pid)
                finally:signal.pthread_sigmask(signal.SIG_SETMASK,blocked)
                while True:
                    need(time.monotonic()<deadline,"Absolute generation deadline")
                    observed=os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOWAIT|os.WNOHANG)
                    if observed is not None:
                        need(observed.si_pid==proc.pid,"Owned child identity")
                        if observed.si_code in (os.CLD_EXITED,os.CLD_KILLED,os.CLD_DUMPED):break
                    time.sleep(min(.01,max(.001,deadline-time.monotonic())))
            finally:
                # Hold the leader unreaped until one final group signal; no PID reuse.
                cleanup_deadline=min(hard_deadline,time.monotonic()+2)
                signal.setitimer(signal.ITIMER_REAL,max(.001,cleanup_deadline-time.monotonic()))
                terminal["cleanup_attempted"]=proc is not None
                if proc is None:raise RuntimeError("Generator creation did not return an owned child")
                observed=os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOWAIT|os.WNOHANG)
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:
                    need(observed is not None and observed.si_pid==proc.pid and
                        observed.si_code in (os.CLD_EXITED,os.CLD_KILLED,os.CLD_DUMPED),"Missing group while leader not terminal")
                terminal["returncode"]=proc.wait(timeout=1)
                terminal["child_reaped"]=True;terminal["cleanup_confirmed"]=True
                terminal["generation_returns"]+=1
                signal.setitimer(signal.ITIMER_REAL,max(.001,deadline-time.monotonic()))
            stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
        need(terminal["returncode"]==0,"Generator did not exit zero")
        need(core.is_file() and not core.is_symlink(),"Generated Core regular output")
        raw=core.read_bytes();need(0<len(raw)<=2*1024**2,"Generated Core byte budget")
        for desc in freeze["files"]:fixed(desc)
        fixed(a["independent_source_review"])
        need((ROOT/"SOURCE_FREEZE.json").read_bytes()==fr and args.admission.read_bytes()==ar,"Frozen manifests unchanged")
        need(time.monotonic()<deadline,"Generation including output/source checks")
        terminal.update(status="completed",generation_pass=True,source_freeze_sha256=sha(fr),
            source_freeze_before_after_identity_pass=True,generated_core=dict(path="source/moment_guard_c1.core.json",bytes=len(raw),sha256=sha(raw)),
            core_parsed_or_verified=False,external_exit_zero_required=True)
    except BaseException as exc:
        terminal.update(status="failed",generation_pass=False,error_type=type(exc).__name__,
            error=str(exc),traceback=traceback.format_exc())
        # A failure receipt gets bounded cleanup time; it never becomes success.
        signal.setitimer(signal.ITIMER_REAL,max(.001,min(2,hard_deadline-time.monotonic())))
    finally:
        terminal["elapsed_before_receipt_fsync_seconds"]=time.monotonic()-started
        if time.monotonic()>=deadline:
            terminal.update(status="failed",generation_pass=False,deadline_exceeded=True)
        if out is not None:js(out/"GENERATION_TERMINAL.json",terminal)
    elapsed=time.monotonic()-started
    passed=bool(terminal["generation_pass"] and terminal["child_reaped"]
        and terminal["returncode"]==0 and elapsed<10)
    signal.setitimer(signal.ITIMER_REAL,0)
    print(json.dumps(dict(run_id=RUN_ID,generation_pass=passed,
        elapsed_including_receipt_fsync_seconds=elapsed,generation_returns=terminal["generation_returns"],
        child_reaped=terminal["child_reaped"],compiler_calls=0,native_calls=0),sort_keys=True))
    return 0 if passed else 1
if __name__=="__main__":sys.exit(main())
