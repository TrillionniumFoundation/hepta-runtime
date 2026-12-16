"""Single-owned-process launcher; no provider allocation and no retry."""
from pathlib import Path
import argparse,hashlib,json,os,resource,signal,subprocess,sys,time,traceback
from common import need,read,parse,identity,canonical,source_verify,syncdir

def put(root,name,obj):
    b=canonical(obj)+b"\n"
    with (root/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(root);return identity(b)

def process_identity(pid):
    try:
        tail=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
        return {"pid":pid,"start_ticks":int(tail[19]),"pid_namespace":os.readlink(f"/proc/{pid}/ns/pid"),
                "observed":True}
    except OSError as e:return {"pid":pid,"observed":False,"error_type":type(e).__name__}
def main():
    begin=time.monotonic()
    p=argparse.ArgumentParser();p.add_argument("--request",type=Path,required=True)
    p.add_argument("--sha256",required=True);p.add_argument("--bytes",type=int,required=True)
    a=p.parse_args();raw=read(str(a.request),{"bytes":a.bytes,"sha256":a.sha256},2*1024*1024)
    r=parse(raw);need(r["schema"]=="joint-three-bias-finite12-phase-request-v1" and r["stage"] in ("VALIDATE","QUALIFY"),"phase request")
    root=Path(r["run_root"]);source=Path(r["source_directory"])
    need(root.is_absolute() and source==Path(__file__).resolve().parent
         and r["evidence_directory"]==str(root/"evidence"),"bound owned paths")
    source_verify(source,r["source_seal"])
    py=Path(r["python"]["path"])
    read(str(py),{k:r["python"][k] for k in ("bytes","sha256")},64*1024*1024)
    need(Path(sys.executable).resolve()==py.resolve(),"owner uses actual bound Python")
    need(all(Path(x).is_absolute() and Path(x).is_dir() for x in r["dependency_paths"]),"explicit dependency paths")
    vfs=os.statvfs(root.parent)
    reserve=(16 if r["stage"]=="QUALIFY" else 640)*1024**2
    need(vfs.f_bavail*vfs.f_frsize>=reserve,"owned phase output filesystem reserve before child")
    root.mkdir(mode=0o700,parents=False,exist_ok=False);syncdir(root.parent);syncdir(root)
    child=None;rc=None;error=None
    from limits import PHASE_LIMITS
    lim=PHASE_LIMITS[r["stage"]]
    wait,reap=lim["owner_wait_seconds"],lim["owner_reap_seconds"]
    # Persist possible launch accounting before Popen. A failure here launches nothing.
    put(root,"OWNER_INTENT.json",{"request":identity(raw),"stage":r["stage"],"pid":os.getpid(),
       "owner_identity":process_identity(os.getpid()),"launch_attempted_upper_bound":1,"maximum_children":1,"no_retry":True,
       "child_evidence_directory":r["evidence_directory"],"owner_wall_bound_seconds":wait+reap})
    env=dict(os.environ)
    for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS","BLIS_NUM_THREADS"):env[k]="1"
    env["PYTHONDONTWRITEBYTECODE"]="1"
    boot="import sys,json;sys.path[:0]=json.loads(sys.argv[1]);sys.argv=['run_phase','--request',sys.argv[2],'--request-sha256',sys.argv[3],'--request-bytes',sys.argv[4]];from run_phase import main;main()"
    cmd=[str(py),"-I","-B","-c",boot,json.dumps([str(source),*r["dependency_paths"]]),
         str(a.request),a.sha256,str(a.bytes)]
    try:
        with (root/"science.stdout").open("xb") as stdout,(root/"science.stderr").open("xb") as stderr:
            child=subprocess.Popen(cmd,stdout=stdout,stderr=stderr,env=env,cwd=root,start_new_session=True)
            put(root,"CHILD_STARTED.json",{"identity":process_identity(child.pid),"stage":r["stage"],"started_elapsed":time.monotonic()-begin})
            remaining=max(0.,begin+wait-time.monotonic())
            try:
                rc=child.wait(timeout=remaining)
                if time.monotonic()>begin+wait:error="CHILD_SUCCESS_OBSERVED_AFTER_WAIT_DEADLINE"
            except subprocess.TimeoutExpired:
                os.killpg(child.pid,signal.SIGKILL);rc=child.wait(timeout=reap)
                error="OWNED_CHILD_DEADLINE"
            stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
        if time.monotonic()>begin+wait+reap:error="OWNER_COMPLETION_LATE"
        complete=root/"evidence/COMPLETE.json"
        if rc==0 and error is None:
            need(complete.is_file(),"zero exit must retain COMPLETE")
            cb=complete.read_bytes();cc=parse(cb)
            result=read(str(root/"evidence/RESULTS.json"),cc["results"],16*1024*1024)
            need(parse(result)["status"]==cc["status"],"COMPLETE/result status")
    except BaseException as exc:
        error=type(exc).__name__+": "+str(exc)
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL)
            try:rc=child.wait(timeout=reap)
            except BaseException:pass
    result={"status":"CHILD_SUCCEEDED" if rc==0 and error is None else "CHILD_FAILED_OR_INDETERMINATE",
       "stage":r["stage"],"request":identity(raw),"execution_context":r["execution_context"],"exit_code":rc,
       "child_started":child is not None,"reaped":bool(child is not None and child.poll() is not None),
       "child_pid":None if child is None else child.pid,"owner_wall_seconds":time.monotonic()-begin,
       "error":error,"child_evidence_directory":r["evidence_directory"],
       "partial_files_retained":True,"new_key_retry":False,
       "child_maxrss_KiB":resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
       "child_user_CPU_seconds":resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,
       "child_system_CPU_seconds":resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime}
    put(root,"OWNER_RESULT.json",result);print(json.dumps(result),flush=True)
    if result["status"]!="CHILD_SUCCEEDED":raise SystemExit(1)
if __name__=="__main__":main()
