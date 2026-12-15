"""Single direct-child owner, adapted from the frozen PG3 owner; no retry."""
from pathlib import Path
import argparse, hashlib, json, os, resource, subprocess, sys, time
from catalog_common import (LIMITS, THREAD_KEYS, need, identity, checked_file, parse,
                            put, verify_source, syncdir, child_limits)

def process_identity(pid):
    try:
        tail=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
        return dict(pid=pid,start_ticks=int(tail[19]),
                    pid_namespace=os.readlink(f"/proc/{pid}/ns/pid"),observed=True)
    except OSError as e:
        return dict(pid=pid,observed=False,error_type=type(e).__name__)

def main():
    started=time.monotonic()
    p=argparse.ArgumentParser()
    p.add_argument("--request",type=Path,required=True)
    p.add_argument("--bytes",type=int,required=True)
    p.add_argument("--sha256",required=True)
    a=p.parse_args(); raw=checked_file(a.request,dict(bytes=a.bytes,sha256=a.sha256),1024**2)
    r=parse(raw); need(r["schema"]=="history-exposure-one-attempt-request-v1","owner request")
    need(r["limits"]==LIMITS,"one frozen resource profile")
    source=Path(r["source_directory"])
    need(source==Path(__file__).resolve().parent,"bound owner source")
    verify_source(source,r["source_seal"])
    checked_file(source/"INPUT_PINS.json",r["input_pins"],1024**2)
    py=Path(r["python"]["path"])
    checked_file(py,r["python"],64*1024**2)
    need(Path(sys.executable).resolve()==py.resolve()
         and tuple(sys.version_info[:3])==tuple(r["python"]["version"]),"bound actual interpreter")
    affinity=r["cpu_affinity"]
    need(type(affinity) is list and len(affinity)==1 and
         set(affinity)<=os.sched_getaffinity(0),"one allowed CPU")
    os.sched_setaffinity(0,set(affinity))
    root=Path(r["run_root"])
    need(root.is_absolute() and r["evidence_directory"]==str(root/"evidence"),"owned output")
    vfs=os.statvfs(root.parent)
    need(vfs.f_frsize*vfs.f_bavail>=LIMITS["free_bytes"],"256MiB output reserve")
    root.mkdir(mode=0o700,exist_ok=False); syncdir(root.parent)
    put(root/"OWNER_INTENT.json",dict(request=identity(raw),owner=process_identity(os.getpid()),
        child_limit=1,launch_attempted_upper_bound=1,no_retry=True,limits=LIMITS))
    env=dict(os.environ)
    for key in THREAD_KEYS:env[key]="1"
    env["PYTHONDONTWRITEBYTECODE"]="1"
    bootstrap="import sys;sys.path.insert(0,sys.argv[1]);sys.argv=['run_once','--request',sys.argv[2],'--bytes',sys.argv[3],'--sha256',sys.argv[4]];from run_once import main;main()"
    argv=[str(py),"-I","-B","-c",bootstrap,str(source),str(a.request),str(a.bytes),a.sha256]
    child=None; rc=None; error=None; killed=False; result_pin=None
    try:
        with (root/"audit.stdout").open("xb") as out,(root/"audit.stderr").open("xb") as err:
            child=subprocess.Popen(argv,cwd=root,env=env,stdout=out,stderr=err,
                                   start_new_session=False,preexec_fn=child_limits)
            put(root/"CHILD_STARTED.json",dict(identity=process_identity(child.pid),
                argv=argv,elapsed=time.monotonic()-started))
            try:
                rc=child.wait(timeout=max(0.,started+LIMITS["owner_wait_seconds"]-time.monotonic()))
            except subprocess.TimeoutExpired:
                child.kill(); killed=True
                rc=child.wait(timeout=LIMITS["owner_reap_seconds"])
                error="OWNED_CHILD_DEADLINE"
            out.flush(); err.flush(); os.fsync(out.fileno()); os.fsync(err.fileno())
        if time.monotonic()>started+LIMITS["owner_wait_seconds"]+LIMITS["owner_reap_seconds"]:
            error="OWNER_COMPLETION_LATE"
        if rc==0 and error is None:
            complete=parse((root/"evidence/COMPLETE.json").read_bytes())
            result=checked_file(root/"evidence/RESULTS.json",complete["results"],1024**2)
            need(complete["status"]==parse(result)["status"]=="COMPLETE_BOUND_HISTORY_CATALOGUE"
                 and complete["work_completed"],"zero-exit complete catalogue receipt")
            result_pin=identity(result)
    except BaseException as exc:
        error=type(exc).__name__+": "+str(exc)
        if child is not None and child.poll() is None:
            child.kill(); killed=True
            try:rc=child.wait(timeout=LIMITS["owner_reap_seconds"])
            except BaseException:pass
    result=dict(status="CHILD_SUCCEEDED" if rc==0 and error is None else "CHILD_FAILED_OR_INDETERMINATE",
       request=identity(raw),exit_code=rc,error=error,child_started=child is not None,
       child_pid=None if child is None else child.pid,reaped=bool(child is not None and child.poll() is not None),
       owned_child_killed=killed,only_owned_direct_child_signalled=True,
       owner_wall_seconds=time.monotonic()-started,results=result_pin,
       partial_files_retained=True,new_key_retry=False,
       child_maxrss_KiB=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
       child_user_CPU_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,
       child_system_CPU_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime)
    put(root/"OWNER_RESULT.json",result); print(json.dumps(result),flush=True)
    if result["status"]!="CHILD_SUCCEEDED":raise SystemExit(1)

if __name__=="__main__":main()
