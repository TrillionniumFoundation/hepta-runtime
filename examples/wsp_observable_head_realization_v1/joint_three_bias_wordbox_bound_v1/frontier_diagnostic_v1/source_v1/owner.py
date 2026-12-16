"""One direct child; fixed timeout, owned-group kill and reap, no retry."""
from pathlib import Path
import argparse,json,os,resource,signal,subprocess,sys,time
from common import need,read,parse,identity,canonical,source_verify,syncdir
from limits import FREE_OUTPUT_BYTES,THREAD_KEYS,RESOURCES
OWNER_WAIT_SECONDS=RESOURCES["owner_wait"]
OWNER_REAP_SECONDS=RESOURCES["owner_reap"]

def put(root,name,obj):
    b=canonical(obj)+b"\n"
    with (root/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(root);return identity(b)
def process_identity(pid):
    try:
        tail=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
        return {"pid":pid,"start_ticks":int(tail[19]),"pid_namespace":os.readlink(f"/proc/{pid}/ns/pid"),"observed":True}
    except OSError as e:return {"pid":pid,"observed":False,"error_type":type(e).__name__}
def main():
    begin=time.monotonic()
    ap=argparse.ArgumentParser();ap.add_argument("--request",required=True)
    ap.add_argument("--sha256",required=True);ap.add_argument("--bytes",type=int,required=True)
    a=ap.parse_args();raw=read(a.request,{"bytes":a.bytes,"sha256":a.sha256},1024*1024)
    r=parse(raw);need(r["schema"]=="joint3-existing31-frontier-diagnostic-request-v1"
                     and r["stage"]=="READONLY_FRONTIER_STATS" and r["limits"]==RESOURCES,
                     "unique read-only diagnostic request and limits")
    root=Path(r["run_root"]);source=Path(r["source_directory"])
    need(root.is_absolute() and source==Path(__file__).resolve().parent
         and r["evidence_directory"]==str(root/"evidence"),"frozen owned paths")
    source_verify(source,r["source_seal"])
    py=Path(r["python"]["path"])
    need(py.stat().st_size==r["python"]["bytes"] and r["python"]["identity_scope"]=="historically_hashed_AI395_interpreter_size_version_checked_here","observed interpreter extent; prior whole SHA is inherited, not rehashed here")
    need(Path(sys.executable).resolve()==py.resolve(),"bound original CPython owner")
    need(r["dependency_paths"]==[],"stdlib-only runtime, no numerical dependency import")
    vfs=os.statvfs(root.parent)
    need(vfs.f_bavail*vfs.f_frsize>=FREE_OUTPUT_BYTES,"fixed output-space admission")
    root.mkdir(mode=0o700,parents=False,exist_ok=False);syncdir(root.parent);syncdir(root)
    put(root,"OWNER_INTENT.json",{"request":identity(raw),"owner":process_identity(os.getpid()),
       "stage":r["stage"],"launch_attempted_upper_bound":1,"no_retry":True,
       "child_evidence_directory":r["evidence_directory"],"outer_wall_seconds":RESOURCES["outer"],
       "wait_deadline_seconds":OWNER_WAIT_SECONDS,"kill_reap_seconds":OWNER_REAP_SECONDS})
    env=dict(os.environ)
    for k in THREAD_KEYS:env[k]="1"
    env["PYTHONDONTWRITEBYTECODE"]="1"
    boot="import sys,json;sys.path[:0]=json.loads(sys.argv[1]);sys.argv=['run_diagnostic','--request',sys.argv[2],'--sha256',sys.argv[3],'--bytes',sys.argv[4]];from run_diagnostic import main;main()"
    cmd=[str(py),"-I","-B","-c",boot,json.dumps([str(source),*r["dependency_paths"]]),
         a.request,a.sha256,str(a.bytes)]
    child=None;rc=None;error=None;kill_attempted=False
    try:
        with (root/"science.stdout").open("xb") as stdout,(root/"science.stderr").open("xb") as stderr:
            child=subprocess.Popen(cmd,cwd=root,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
            put(root,"CHILD_STARTED.json",{"identity":process_identity(child.pid),
                "elapsed_seconds":time.monotonic()-begin,"argv":cmd})
            try:rc=child.wait(timeout=max(0.,begin+OWNER_WAIT_SECONDS-time.monotonic()))
            except subprocess.TimeoutExpired:
                kill_attempted=True;os.killpg(child.pid,signal.SIGKILL)
                rc=child.wait(timeout=OWNER_REAP_SECONDS);error="OWNED_CHILD_DEADLINE"
            stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
        if rc==0 and error is None:
            complete=Path(r["evidence_directory"])/"COMPLETE.json"
            cr=complete.read_bytes();need(len(cr)<=1024*1024,"bounded COMPLETE")
            cc=parse(cr);rr=read(str(complete.parent/"RESULTS.json"),cc["results"],16*1024*1024)
            need(cc["status"]==parse(rr)["status"] and cc["status"]=="COMPLETE_READONLY_FRONTIER_DIAGNOSTIC",
                 "complete read-only diagnostic result")
        if time.monotonic()>begin+RESOURCES["owner_complete"]:error="OWNER_COMPLETION_LATE"
    except BaseException as exc:
        error=type(exc).__name__+": "+str(exc)
        if child is not None and child.poll() is None:
            kill_attempted=True
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:rc=child.wait(timeout=OWNER_REAP_SECONDS)
            except BaseException:pass
    usage=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={"status":"CHILD_SUCCEEDED" if rc==0 and error is None else "CHILD_FAILED_OR_INDETERMINATE",
        "stage":r["stage"],"request":identity(raw),"exit_code":rc,"child_started":child is not None,
        "child_pid":None if child is None else child.pid,"kill_attempted":kill_attempted,
        "reaped":bool(child is not None and child.poll() is not None),
        "owner_wall_seconds":time.monotonic()-begin,"error":error,
        "child_evidence_directory":r["evidence_directory"],"partial_files_retained":True,
        "new_key_retry":False,"child_maxrss_KiB":usage.ru_maxrss,
        "child_user_CPU_seconds":usage.ru_utime,"child_system_CPU_seconds":usage.ru_stime}
    put(root,"OWNER_RESULT.json",result);print(json.dumps(result),flush=True)
    if result["status"]!="CHILD_SUCCEEDED":raise SystemExit(1)
if __name__=="__main__":main()
