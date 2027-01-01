"""Source-only external owner for the fixed 101-call C=1 suite; never loads the ELF."""
import time
ENTRY_MONOTONIC=time.monotonic()
import argparse,hashlib,json,os,platform,resource,signal,subprocess,sys,traceback
from pathlib import Path
HERE=Path(__file__).resolve().parent
RUN_ID="bd719729-moment-guard-c1-native-v1-once"
EXPECTED_FREEZE="895f70ef72d8ef320663f56c24dbd741319f0219303d73809c17a9b4d4af5e27"
def need(value,message):
    if not value:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def durable(path,raw):
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    fd=os.open(str(path.parent),os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def js(path,obj):durable(path,(json.dumps(obj,indent=2,sort_keys=True,allow_nan=False)+"\n").encode())
def fixed(root,desc):
    rel=Path(desc["path"])
    need(not rel.is_absolute() and ".." not in rel.parts,"Relative descriptor path")
    p=root/rel;need(p.is_file() and not p.is_symlink(),"Regular descriptor input")
    raw=p.read_bytes()
    need(len(raw)==desc["bytes"] and sha(raw)==desc["sha256"],"Descriptor mismatch "+str(rel))
    return raw
def observe(proc):
    need(proc.returncode is None,"Retain unreaped leader until final group signal")
    value=os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOWAIT|os.WNOHANG)
    need(value is None or value.si_pid==proc.pid,"Owned leader observation")
    return value
def exited(value):
    return value is not None and value.si_code in (os.CLD_EXITED,os.CLD_KILLED,os.CLD_DUMPED)
def cleanup_owned(proc,hard_deadline,terminal):
    need(not terminal["cleanup_attempted"],"One cleanup transaction only")
    terminal["cleanup_attempted"]=True
    blocked=signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGTERM})
    problems=[]
    try:
        info=observe(proc)
        if not exited(info):
            terminal["term_group_attempts"]+=1
            try:os.killpg(proc.pid,signal.SIGTERM);terminal["term_group_delivered"]+=1
            except OSError as exc:
                if not isinstance(exc,ProcessLookupError) or not exited(observe(proc)):
                    problems.append("TERM group: "+repr(exc))
            grace=min(time.monotonic()+.75,hard_deadline-1.0)
            while not exited(info) and time.monotonic()<grace:
                time.sleep(min(.005,max(.001,grace-time.monotonic())))
                info=observe(proc)
        # This is the only final group signal. The original leader is still owned.
        info=observe(proc)
        terminal["final_kill_group_attempts"]+=1
        try:os.killpg(proc.pid,signal.SIGKILL);terminal["final_kill_group_delivered"]+=1
        except OSError as exc:
            if not isinstance(exc,ProcessLookupError) or not exited(info):
                problems.append("Final group kill: "+repr(exc))
        # Numeric group permission is consumed. Direct child cleanup may now reap.
        terminal["direct_kill_requests"]+=1
        try:proc.kill()
        except ProcessLookupError:pass
        left=hard_deadline-time.monotonic()
        need(left>0,"Hard cleanup deadline before wait")
        terminal["returncode"]=proc.wait(timeout=min(.5,left))
        terminal["child_reaped"]=True
        terminal["process_return_observations"]+=1
        terminal["cleanup_problems"]=problems
        terminal["cleanup_confirmed"]=not problems
        need(not problems,"Owned cleanup reported an error")
    finally:signal.pthread_sigmask(signal.SIG_SETMASK,blocked)
def main():
    success_deadline=ENTRY_MONOTONIC+20
    hard_deadline=ENTRY_MONOTONIC+22
    terminal=dict(schema="hepta.moment-guard-c1.external-terminal.v1",execution_id=RUN_ID,
        status="running",scientific_pass=False,process_launch_attempts=0,process_started=False,
        process_return_observations=0,returncode=None,child_reaped=False,cleanup_attempted=False,
        cleanup_confirmed=False,term_group_attempts=0,term_group_delivered=0,
        final_kill_group_attempts=0,final_kill_group_delivered=0,direct_kill_requests=0,
        timeout=False,external_sigterm_observed=False,worker_result_present=False,
        worker_host_emergency_restores=None,supervisor_host_emergency_restores=0,
        supervisor_target_elf_loads=0,supervisor_native_calls=0,production_adoption_count=0)
    def alarm(sig,frame):
        terminal["timeout"]=True
        if sig==signal.SIGTERM:terminal["external_sigterm_observed"]=True
        raise TimeoutError("External owner deadline or cancellation")
    signal.signal(signal.SIGALRM,alarm);signal.signal(signal.SIGTERM,alarm)
    signal.setitimer(signal.ITIMER_REAL,max(.001,hard_deadline-time.monotonic()))
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,256*1024**2))
    resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024**2,2*1024**2))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    out=None;proc=None;root=None;args=None
    consumed=[];outer_consumed=[]
    try:
        parser=argparse.ArgumentParser(allow_abbrev=False)
        parser.add_argument("--admission",type=Path,required=True)
        parser.add_argument("--admission-sha256",required=True)
        args=parser.parse_args()
        need(args.admission.is_absolute(),"Absolute outer admission path")
        ar=args.admission.read_bytes();need(sha(ar)==args.admission_sha256,"Outer admission bytes")
        a=json.loads(ar)
        need(a["schema"]=="hepta.moment-guard-c1.external-admission.v1" and a["admitted"] is True,"New outer admission")
        need(a["execution_id"]==RUN_ID and a["production_adoption_count"]==0,"Isolated execution identity")
        need(a["maximum_native_calls"]==101 and a["success_wall_seconds"]==20 and a["cleanup_seconds"]==2,"Fixed call and time contract")
        need(a["source_freeze_sha256"]==EXPECTED_FREEZE,"Only frozen r2 source")
        root=Path(a["target_root"])
        need(root.is_absolute() and root.resolve(strict=True)==root and root.is_dir(),"Resolved target root")
        need(platform.system()=="Linux" and platform.machine().lower() in ("amd64","x86_64") and sys.byteorder=="little","Native host domain")
        need(signal.getsignal(signal.SIGCHLD)==signal.SIG_DFL and callable(getattr(os,"waitid",None)),"Non-reaping child ownership")
        outer_raw=(HERE/"OUTER_SOURCE_FREEZE.json").read_bytes()
        need(sha(outer_raw)==a["outer_source_freeze_sha256"],"Outer freeze")
        outer_freeze=json.loads(outer_raw)
        need(outer_freeze["schema"]=="hepta.moment-guard-c1.external-source-freeze.v1","Outer freeze schema")
        need(len({d["path"] for d in outer_freeze["files"]})==len(outer_freeze["files"]),"Unique outer frozen paths")
        for d in outer_freeze["files"]:outer_consumed.append((d,fixed(HERE,d)))
        self_raw=Path(__file__).read_bytes()
        need(any(d["path"]==Path(__file__).name and raw==self_raw for d,raw in outer_consumed),"Supervisor itself frozen")
        wr=fixed(root,a["worker_admission"]);consumed.append((a["worker_admission"],wr))
        w=json.loads(wr)
        need(w["schema"]=="hepta.moment-guard-c1.execution-admission.v1" and w["admitted"] is True,"Worker admission")
        need(w["execution_id"]==RUN_ID and w["native_calls"]==101 and w["production_adoption_count"]==0,"Worker scope")
        need(w["worker_seconds"]==15 and w["outer_seconds"]==20 and w["kill_grace_seconds"]==2,"Original worker budget")
        fr=(root/"SOURCE_FREEZE.json").read_bytes();need(sha(fr)==EXPECTED_FREEZE==w["source_freeze_sha256"],"Original r2 freeze")
        freeze=json.loads(fr)
        for d in freeze["files"]:consumed.append((d,fixed(root,d)))
        for role in ("environment_metadata","library","build_receipt","final_independent_review"):
            d=w[role];consumed.append((d,fixed(root,d)))
        env=json.loads(fixed(root,w["environment_metadata"]))
        need(env["schema"]=="hepta.moment-guard-c1.environment.v1" and env["python_version"]==sys.version,"Actual Python version")
        need(env["system"]==platform.system() and env["machine"].lower()==platform.machine().lower() and env["byteorder"]==sys.byteorder,"Actual platform")
        need(env["python_executable"]==sys.executable and sha(Path(sys.executable).read_bytes())==env["python_executable_sha256"],"Actual interpreter bytes")
        cpu=env["selected_cpu"];need(type(cpu) is int and cpu in os.sched_getaffinity(0),"Bound available CPU")
        review=json.loads(fixed(root,w["final_independent_review"]))
        need(review["schema"]=="hepta.moment-guard-c1.final-source-review.v1" and review["review_pass"] is True,"Final review")
        need(review["source_freeze_sha256"]==EXPECTED_FREEZE and review["outer_source_freeze_sha256"]==sha(outer_raw)
            and review["outer_supervisor_sha256"]==sha(self_raw) and review["execution_id"]==RUN_ID,"Review binds this whole execution source")
        need(review["library_sha256"]==w["library"]["sha256"] and review["environment_metadata_sha256"]==w["environment_metadata"]["sha256"],"Review binds library/environment")
        guard=a["os_deadline_guard"];parent_pid=os.getppid()
        parent_exe=Path("/proc")/str(parent_pid)/"exe"
        parent_raw=parent_exe.read_bytes()
        need(len(parent_raw)==guard["bytes"] and sha(parent_raw)==guard["sha256"],"Actual GNU timeout parent executable")
        need(str(parent_exe.resolve(strict=True))==str(Path(guard["executable"]).resolve(strict=True)),"Actual timeout executable path")
        expected_parent=[guard["executable"],"--signal=TERM","--kill-after=2s","20s",sys.executable,"-I","-B",str(Path(__file__).resolve()),
            "--admission",str(args.admission),"--admission-sha256",args.admission_sha256]
        parent_argv=(Path("/proc")/str(parent_pid)/"cmdline").read_bytes().rstrip(b"\0").decode().split("\0")
        need(parent_argv==expected_parent,"Actual parent must bound Python startup and the entire owner")
        terminal["actual_os_deadline_parent"]=dict(pid=parent_pid,executable_sha256=sha(parent_raw),argv=parent_argv)
        need(not (root/"actual_once").exists(),"Original worker lease has not run")
        pending=HERE/"actual_once";pending.mkdir(exist_ok=False);out=pending
        unique={str((root/d["path"]).resolve()):len(raw) for d,raw in consumed}
        need(sum(unique.values())<=8*1024**2,"Original input byte budget")
        js(out/"DISPATCH_INTENT.json",dict(execution_id=RUN_ID,planned_native_calls=101,worker_admission_sha256=sha(wr),
            source_freeze_sha256=EXPECTED_FREEZE,outer_source_freeze_sha256=sha(outer_raw),outer_admission_sha256=sha(ar),
            root_pid=os.getpid(),python_executable=sys.executable,cpu=cpu,production_adoption_count=0))
        durable(out/"OUTER_ADMISSION_CONSUMED.json",ar)
        durable(out/"WORKER_ADMISSION_CONSUMED.json",wr)
        need(time.monotonic()<success_deadline,"All startup/admission work is inside 20 seconds")
        def child_limits():
            resource.setrlimit(resource.RLIMIT_CPU,(10,10))
            resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,256*1024**2))
            resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024**2,2*1024**2))
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            os.sched_setaffinity(0,{cpu})
            signal.pthread_sigmask(signal.SIG_UNBLOCK,{signal.SIGALRM,signal.SIGTERM})
        argv=[sys.executable,"-I","-B",str(root/"source/run_native_once.py"),
            "--admission",str(root/a["worker_admission"]["path"]),"--admission-sha256",sha(wr)]
        with (out/"stdout.txt").open("xb") as stdout,(out/"stderr.txt").open("xb") as stderr:
            try:
                blocked=signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGALRM,signal.SIGTERM})
                try:
                    terminal["process_launch_attempts"]+=1
                    proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                        cwd=root,env={"PATH":os.defpath,"LANG":"C.UTF-8","LC_ALL":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"},
                        start_new_session=True,preexec_fn=child_limits)
                    terminal.update(process_started=True,pid=proc.pid,pgid=proc.pid,worker_argv=argv,
                        elapsed_at_child_registration_seconds=time.monotonic()-ENTRY_MONOTONIC)
                finally:signal.pthread_sigmask(signal.SIG_SETMASK,blocked)
                js(out/"PROCESS_STARTED.json",dict(pid=proc.pid,pgid=proc.pid,argv=argv,execution_id=RUN_ID))
                while True:
                    if time.monotonic()>=success_deadline:
                        terminal["timeout"]=True;raise TimeoutError("20-second complete owner deadline")
                    need(os.fstat(stdout.fileno()).st_size<=65536 and os.fstat(stderr.fileno()).st_size<=65536,"Bounded child stdout/stderr")
                    info=observe(proc)
                    if exited(info):
                        terminal["unreaped_terminal_observation"]=dict(si_code=info.si_code,si_status=info.si_status)
                        break
                    time.sleep(min(.01,max(.001,success_deadline-time.monotonic())))
            finally:
                if proc is not None:cleanup_owned(proc,hard_deadline,terminal)
                stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
                need(os.fstat(stdout.fileno()).st_size<=65536 and os.fstat(stderr.fileno()).st_size<=65536,"Final reaped-child stdout/stderr byte budgets")
        need(terminal["child_reaped"] and terminal["cleanup_confirmed"] and terminal["returncode"]==0,"Actual child exit and cleanup")
        need(not terminal["timeout"],"No deadline cancellation")
        result_path=root/"actual_once/RESULT.json"
        result_raw=result_path.read_bytes();value=json.loads(result_raw)
        terminal.update(worker_result_present=True,worker_result_sha256=sha(result_raw),
            worker_result_bytes=len(result_raw),worker_status=value.get("status"),
            native_call_attempts=value.get("native_call_attempts"),native_call_returns=value.get("native_call_returns"),
            target_elf_load_attempts=value.get("target_elf_load_attempts"),target_elf_loads_completed=value.get("target_elf_loads_completed"),
            worker_host_emergency_restores=value.get("host_emergency_restores"))
        need(value["status"]=="completed" and value["qualification_pass"] is True,"Worker qualification")
        need(value["native_call_attempts"]==value["native_call_returns"]==101,"Exactly 101 observed native calls")
        need(value["target_elf_load_attempts"]==value["target_elf_loads_completed"]==1,"Exactly one observed target ELF load")
        need(value["candidate_certificates"]==53 and value["coordinate_certificates"]==106,"Fixed certificate counts")
        need(value["host_emergency_restores"]==0 and value["production_adoption_count"]==0,"All planned same-target restores completed")
        need(value["source_freeze_before_after_identity_pass"] is True,"Worker final freeze identity")
        all_paths=list((root/"actual_once").iterdir())
        need(all(p.is_file() and not p.is_symlink() for p in all_paths),"Regular flat child artifact set")
        expected={f"CALL_{i:03d}_{role}.json" for i in range(101) for role in ("INTENT","RETURN")}
        expected|={"ADMISSION_CONSUMED.json","SOURCE_FREEZE_CONSUMED.json","INTENT.json","RESULT.json"}
        certificates={p.name for p in all_paths if p.name.startswith("CALL_") and p.name.endswith("_CERTIFICATE.json")}
        need(len(certificates)==53 and all(name in {f"CALL_{i:03d}_CERTIFICATE.json" for i in range(101)} for name in certificates),"Fixed certificate namespace")
        need({p.name for p in all_paths}==expected|certificates and len(all_paths)==259,"Complete prescribed artifact set")
        inventory=[]
        for p in sorted(all_paths):
            raw=p.read_bytes();inventory.append(dict(path=p.name,bytes=len(raw),sha256=sha(raw)))
        need(sum(d["bytes"] for d in inventory)<=2*1024**2,"Original worker artifact budget")
        js(out/"WORKER_ARTIFACT_MANIFEST.json",dict(schema="hepta.moment-guard-c1.worker-artifact-manifest.v1",
            file_count=len(inventory),total_bytes=sum(d["bytes"] for d in inventory),files=inventory))
        for d,raw in consumed:need(fixed(root,d)==raw,"Worker input changed")
        for d,raw in outer_consumed:need(fixed(HERE,d)==raw,"Outer source changed")
        need((root/"SOURCE_FREEZE.json").read_bytes()==fr and (HERE/"OUTER_SOURCE_FREEZE.json").read_bytes()==outer_raw,"Both freeze manifests unchanged")
        need(args.admission.read_bytes()==ar,"Outer admission unchanged")
        need(time.monotonic()<success_deadline,"Final inputs/artifacts inside total wall budget")
        terminal.update(status="completed",scientific_pass=True,source_identity_pass=True,
            worker_artifact_count=259,worker_artifact_sha256=sha((out/"WORKER_ARTIFACT_MANIFEST.json").read_bytes()))
    except BaseException as exc:
        terminal.update(status="failed",scientific_pass=False,error_type=type(exc).__name__,
            error=str(exc),traceback=traceback.format_exc())
    finally:
        # No second numeric-PGID cleanup attempt is allowed after cleanup_owned.
        # Worker-private bytes cannot be read/restored by this separate process.
        if root is not None and terminal["child_reaped"]:
            result_path=root/"actual_once/RESULT.json"
            if result_path.is_file():
                try:
                    rr=result_path.read_bytes();v=json.loads(rr)
                    terminal.update(worker_result_present=True,worker_result_bytes=len(rr),worker_result_sha256=sha(rr),
                        worker_status=v.get("status"),native_call_attempts=v.get("native_call_attempts"),
                        native_call_returns=v.get("native_call_returns"),target_elf_load_attempts=v.get("target_elf_load_attempts"),
                        target_elf_loads_completed=v.get("target_elf_loads_completed"),
                        worker_host_emergency_restores=v.get("host_emergency_restores"))
                except (ValueError,OSError) as exc:terminal["worker_result_read_error"]=repr(exc)
        usage=resource.getrusage(resource.RUSAGE_SELF)
        children=resource.getrusage(resource.RUSAGE_CHILDREN)
        terminal["resource_usage"]=dict(owner_user_cpu_seconds=usage.ru_utime,owner_system_cpu_seconds=usage.ru_stime,
            child_user_cpu_seconds=children.ru_utime,child_system_cpu_seconds=children.ru_stime,
            owner_maxrss_kib=usage.ru_maxrss,children_maxrss_kib=children.ru_maxrss,
            child_usage_observed_after_reap=terminal["child_reaped"],
            process_cpu_hard_limit_sum_seconds=20,process_address_space_limit_sum_bytes=512*1024**2)
        terminal["elapsed_before_terminal_fsync_seconds"]=time.monotonic()-ENTRY_MONOTONIC
        terminal["success_wall_seconds"]=20;terminal["absolute_cleanup_wall_seconds"]=22
        terminal["whole_python_startup_guard"]="Observed hash-bound GNU timeout parent: 20s TERM, +2s KILL"
        terminal["requires_root_observed_os_wrapper_exit_zero"]=True
        terminal["worker_private_buffer_fate_if_killed"]="Process exit discards private address space; successful native restore is not inferred."
        if time.monotonic()>=success_deadline:
            terminal.update(status="failed",scientific_pass=False,timeout=True)
        if out is not None:js(out/"EXTERNAL_TERMINAL.json",terminal)
    elapsed=time.monotonic()-ENTRY_MONOTONIC
    passed=bool(terminal["scientific_pass"] and terminal["child_reaped"] and terminal["returncode"]==0 and elapsed<20)
    signal.setitimer(signal.ITIMER_REAL,0)
    print(json.dumps(dict(execution_id=RUN_ID,scientific_pass=passed,returncode=terminal["returncode"],
        elapsed_including_terminal_fsync_seconds=elapsed,child_reaped=terminal["child_reaped"],
        native_call_returns=terminal.get("native_call_returns"),production_adoption_count=0),sort_keys=True))
    return 0 if passed else 1
if __name__=="__main__":sys.exit(main())
