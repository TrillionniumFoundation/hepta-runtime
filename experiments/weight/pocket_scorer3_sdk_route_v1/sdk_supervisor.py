# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One worker, absolute deadlines and one cleanup; never replay a failed stage."""
import time
START_NS=time.monotonic_ns()
import argparse,ctypes,hashlib,json,os,resource,signal,stat,subprocess,sys
from pathlib import Path
LIMITS={"metadata":(30,20),"qualification":(60,45),"transactions":(40,30)}
LOG_LIMIT=65536
def need(v,code):
    if not v:raise ValueError(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def wire(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def pinned(path,expected,size=None):
    p=Path(path);need(p.is_absolute() and p.resolve()==p,"ABSOLUTE_NO_SYMLINK_INPUT")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_size<=16*1024*1024,"BOUNDED_OWNER_INPUT")
        with os.fdopen(fd,"rb",closefd=False) as f:raw=f.read(16*1024*1024+1)
        after=os.fstat(fd)
        need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==
             (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"OWNER_INPUT_MUTATION")
    finally:os.close(fd)
    need(sha(raw)==expected and len(raw)==st.st_size and (size is None or size==len(raw)),"OWNER_INPUT_SHA")
    return raw
def create(p,raw):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    fd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def identity(p):
    raw=p.read_bytes();return {"path":str(p),"bytes":len(raw),"sha256":sha(raw)}
def now():return time.monotonic_ns()
def main():
    parser=argparse.ArgumentParser()
    for key in ("phase","config","config_sha256","admission","admission_sha256"):
        parser.add_argument("--"+key,required=True)
    a=parser.parse_args();need(a.phase in LIMITS,"PHASE");seconds,cpu=LIMITS[a.phase]
    success_deadline=START_NS+seconds*1_000_000_000;hard_deadline=success_deadline+4_000_000_000
    def absolute_alarm(*_):raise TimeoutError("outer absolute deadline")
    signal.signal(signal.SIGALRM,absolute_alarm)
    signal.setitimer(signal.ITIMER_REAL,max(.001,(hard_deadline-now())/1e9))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_CPU,(10,61))
    resource.setrlimit(resource.RLIMIT_AS,(268435456,4294967296))
    os.umask(0o077)
    config=json.loads(pinned(a.config,a.config_sha256));need(config["phase"]==a.phase,"CLI_AND_BOUND_PHASE")
    admission=json.loads(pinned(a.admission,a.admission_sha256))
    need(admission["run_config_sha256"]==a.config_sha256 and admission["phase"]==a.phase,"ROOT_PHASE_ADMISSION")
    sf=config["source_freeze"];freeze=json.loads(pinned(sf["path"],sf["sha256"],sf["bytes"]))
    source_root=Path(config["source_root"])
    need(source_root.is_absolute() and source_root.resolve()==source_root,"SOURCE_ROOT")
    rows=freeze["files"];need(len({x["path"] for x in rows})==len(rows),"UNIQUE_SOURCE_CLOSURE")
    for row in rows:pinned(str(source_root/row["path"]),row["sha256"],row["bytes"])
    need(Path(__file__).resolve()==source_root/"sdk_supervisor.py","ACTUAL_OUTER_SOURCE_PATH")
    worker=source_root/"phase_worker.py";need(any(x["path"]=="phase_worker.py" for x in rows),"WORKER_SOURCE_IN_FREEZE")
    need(now()<success_deadline,"NO_SPAWN_AFTER_DEADLINE")
    output=Path(config["output_root"])
    need(output.is_absolute() and output.resolve()==output,"OUTPUT_ROOT")
    outer=Path(str(output)+".external");outer.mkdir(mode=0o700,parents=False,exist_ok=False)
    proc=None;spawn_attempted=False;popen_completed=False;reaped=False;cleanup_called=False
    returncode=None;terminal=None;observed_exit=False;started=None;error=None;result_descriptor=None
    deadline_pass=False;stdout=stderr=None;owner_pid=os.getpid()
    libc=ctypes.CDLL(None,use_errno=True)
    libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
    libc.prctl.restype=ctypes.c_int
    def child_limits():
        if libc.prctl(1,signal.SIGKILL,0,0,0)!=0:os._exit(120)
        if os.getppid()!=owner_pid:os._exit(121)
        resource.setrlimit(resource.RLIMIT_CPU,(cpu,61 if a.phase=="qualification" else cpu+1))
        resource.setrlimit(resource.RLIMIT_AS,(4294967296,4294967296))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
    def cleanup_once():
        nonlocal cleanup_called,reaped,returncode
        if proc is None or cleanup_called:return
        cleanup_called=True
        need(os.getpgid(proc.pid)==proc.pid,"ORIGINAL_UNREAPED_WORKER_PGID")
        try:os.killpg(proc.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        remaining=(hard_deadline-now())/1e9;need(remaining>0,"NO_CLEANUP_DEADLINE_RESET")
        returncode=proc.wait(timeout=remaining);reaped=True
    try:
        stdout=(outer/"worker.stdout").open("xb");stderr=(outer/"worker.stderr").open("xb")
        create(outer/"DISPATCH_INTENT.json",wire({"schema":"hepta.pocket768.sdk-external-intent.v1",
          "phase":a.phase,"config_sha256":a.config_sha256,"admission_sha256":a.admission_sha256,
          "source_freeze":sf,"owner_pid":owner_pid,"owner_pgid":os.getpgrp(),
          "success_deadline_ns":str(success_deadline),"hard_cleanup_deadline_ns":str(hard_deadline),
          "automatic_retry":False,"native_grandchildren_use_original_SDK_PDEATHSIG":True}))
        need(now()<success_deadline,"INTENT_FSYNC_WITHIN_BUDGET")
        command=[sys.executable,"-I","-B",str(worker),"--config",a.config,"--config_sha256",a.config_sha256,
          "--admission",a.admission,"--admission_sha256",a.admission_sha256,
          "--deadline_ns",str(success_deadline)]
        spawn_attempted=True
        proc=subprocess.Popen(command,cwd=source_root,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
          start_new_session=True,preexec_fn=child_limits,close_fds=True)
        popen_completed=True;started=now();need(os.getpgid(proc.pid)==proc.pid,"WORKER_NEW_OWNED_GROUP")
        create(outer/"PROCESS_STARTED.json",wire({"pid":proc.pid,"pgid":proc.pid,"ppid":owner_pid,"argv":command,
          "started_observed_ns":str(started),"parent_death_signal":"SIGKILL",
          "worker_limit_CPU_seconds":cpu,"worker_RLIMIT_AS_bytes":4294967296,
          "task_cgroup_MemoryMax_required":1073741824}))
        while True:
            need(now()<success_deadline,"SUCCESS_DEADLINE")
            need(os.fstat(stdout.fileno()).st_size<=LOG_LIMIT and os.fstat(stderr.fileno()).st_size<=LOG_LIMIT,
                 "LOG_CAP")
            seen=os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
            if seen is not None and seen.si_pid==proc.pid:observed_exit=True;break
            time.sleep(min(.02,max(0,(success_deadline-now())/1e9)))
        cleanup_once()
        need(os.fstat(stdout.fileno()).st_size<=LOG_LIMIT and os.fstat(stderr.fileno()).st_size<=LOG_LIMIT,
             "FINAL_REAPED_LOG_CAP")
        for stream in (stdout,stderr):stream.flush();os.fsync(stream.fileno())
        need(returncode==0,"WORKER_NONZERO_EXIT")
        for row in rows:pinned(str(source_root/row["path"]),row["sha256"],row["bytes"])
        result_path=output/"RESULT.json";result_descriptor=identity(result_path)
        need(result_descriptor["bytes"]<=16*1024*1024,"RESULT_CAP")
        result=json.loads(pinned(str(result_path),result_descriptor["sha256"],result_descriptor["bytes"]))
        status={"metadata":"completed_source_environment_metadata","qualification":"completed_isolated_code_qualification",
                "transactions":"completed_native_factor_transactions"}[a.phase]
        need(result["status"]==status and result["counts_finalized"] is True
             and result["source_input_environment_postcheck"] is True,"REAL_PHASE_SUCCESS_RESULT")
        need(now()<success_deadline,"RESULT_AND_POSTCHECK_IN_WALL_BUDGET");deadline_pass=True
    except BaseException as exc:error={"type":type(exc).__name__,"message":str(exc)}
    finally:
        try:cleanup_once()
        except BaseException as cleanup_error:
            error={"prior":error,"cleanup_type":type(cleanup_error).__name__,"cleanup_message":str(cleanup_error)}
        for stream in (stdout,stderr):
            if stream is not None:
                try:stream.flush();os.fsync(stream.fileno());stream.close()
                except BaseException as io_error:error={"prior":error,"log_close":type(io_error).__name__}
        success=bool(error is None and returncode==0 and reaped and deadline_pass and now()<success_deadline)
        terminal={"schema":"hepta.pocket768.sdk-external-terminal.v1","phase":a.phase,
          "status":"completed" if success else "failed_or_unknown_not_retried",
          "exit_code":returncode,"owner_success_exit_planned":0 if success else 1,
          "worker_spawn_attempted":spawn_attempted,"worker_popen_completed":popen_completed,
          "worker_observed_with_WNOWAIT":observed_exit,"worker_reaped":reaped,
          "owned_worker_group_cleanup_once":cleanup_called,"deadline_pass":success,
          "result":result_descriptor,"source_freeze":sf,"run_config_sha256":a.config_sha256,
          "root_admission_sha256":a.admission_sha256,"error":error,"success_wall_seconds":seconds,
          "cleanup_absolute_extra_seconds":4,"elapsed_before_terminal_fsync_seconds":(now()-START_NS)/1e9,
          "all_target_subprocesses_known_terminal":True if success else None,
          "failure_native_cleanup_requires_original_SDK_or_host_cgroup_evidence":not success,
          "UNKNOWN_replayed_or_retired":False,"production_adoption_count":0}
        create(outer/"EXTERNAL_TERMINAL.json",wire(terminal))
        if not success:need(now()<hard_deadline,"FAILURE_RECEIPT_WITHIN_ABSOLUTE_CLEANUP")
        else:need(now()<success_deadline,"TERMINAL_FSYNC_WITHIN_SUCCESS_DEADLINE")
    return 0 if terminal["status"]=="completed" else 1
if __name__=="__main__":raise SystemExit(main())
