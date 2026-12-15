"""One owned arithmetic audit child, source-bound, no scientific retry."""
from pathlib import Path
import argparse,json,os,resource,signal,subprocess,sys,time
from audit_io import need,equal,identity,parse,read,save,syncdir
def main():
    start=time.monotonic();p=argparse.ArgumentParser()
    p.add_argument("--request",required=True);p.add_argument("--bytes",type=int,required=True);p.add_argument("--sha256",required=True)
    a=p.parse_args();raw=read(a.request,{"bytes":a.bytes,"sha256":a.sha256},1024**2);r=parse(raw)
    equal(r["schema"],"axis-subsets-independent-audit-request-v1","original request schema")
    here=Path(__file__).resolve().parent;equal(str(here),r["source_directory"],"exact source path")
    sb=read(str(here/"SOURCE_SEAL.json"),r["source_seal"],1024**2);seal=parse(sb)
    equal(set(x.name for x in here.iterdir()),set(seal["files"])|{"SOURCE_SEAL.json"},"sealed source directory")
    for n,pin in seal["files"].items():read(str(here/n),pin,2*1024**2)
    py=Path(r["python"]["path"]);read(str(py),{k:r["python"][k] for k in ("bytes","sha256")},64*1024**2)
    equal(Path(sys.executable).resolve(),py.resolve(),"bound original Python")
    root=Path(r["run_root"]);need(root.is_absolute() and r["evidence_directory"]==str(root/"evidence"),"owned path")
    need(type(r["CPU"]) is int and r["CPU"] in os.sched_getaffinity(0),"single available CPU")
    os.sched_setaffinity(0,{r["CPU"]});resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,)*2);os.umask(0o077)
    st=os.statvfs(root.parent);need(st.f_bavail*st.f_frsize>=32*1024**2,"bounded output space")
    root.mkdir(mode=0o700,parents=False,exist_ok=False);syncdir(root.parent)
    save(root,"OWNER_INTENT.json",{"request":identity(raw),"source_seal":r["source_seal"],"owner_pid":os.getpid(),
         "maximum_child_starts":1,"no_retry":True,"wall_limit_seconds":40,"only_owned_process_group":True})
    boot="import sys;sys.path.insert(0,sys.argv[1]);sys.argv=['audit','--request',sys.argv[2],'--bytes',sys.argv[3],'--sha256',sys.argv[4]];from run_audit import main;main()"
    cmd=[str(py),"-I","-B","-c",boot,str(here),a.request,str(a.bytes),a.sha256]
    child=None;rc=None;error=None
    try:
        with (root/"audit.stdout").open("xb") as stdout,(root/"audit.stderr").open("xb") as stderr:
            child=subprocess.Popen(cmd,cwd=root,stdout=stdout,stderr=stderr,start_new_session=True)
            save(root,"CHILD_STARTED.json",{"pid":child.pid,"owner_pid":os.getpid(),"request":identity(raw)})
            try:rc=child.wait(timeout=max(0,start+35-time.monotonic()))
            except subprocess.TimeoutExpired:
                os.killpg(child.pid,signal.SIGKILL);rc=child.wait(timeout=5);error="OWNED_CHILD_TIMEOUT"
            stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
        if time.monotonic()>start+40:error="OWNER_LATE"
        if rc==0 and error is None:
            c=parse((root/"evidence/COMPLETE.json").read_bytes())
            result=parse(read(str(root/"evidence/RESULTS.json"),c["results"],4*1024**2))
            equal(result["status"],c["status"],"original child COMPLETE/result")
            equal(c["status"],"PASS_INDEPENDENT_AXIS_AND_ALL_EIGHT_PG4_CORNERS","completed audit")
    except BaseException as exc:
        error=type(exc).__name__+": "+str(exc)
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL)
            try:rc=child.wait(timeout=5)
            except BaseException:pass
    if time.monotonic()>start+40:error=error or "OWNER_LATE_FINALIZATION"
    result={"status":"CHILD_SUCCEEDED" if rc==0 and error is None else "CHILD_FAILED_OR_INDETERMINATE",
        "request":identity(raw),"exit_code":rc,"child_pid":None if child is None else child.pid,
        "child_started":child is not None,"reaped":bool(child is not None and child.poll() is not None),
        "owner_wall_seconds":time.monotonic()-start,"error":error,"partial_files_retained":True,
        "new_key_retry":False,"new_models_DP_candidates":0,"maxrss_KiB":resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}
    save(root,"OWNER_RESULT.json",result);print(json.dumps(result),flush=True)
    if result["status"]!="CHILD_SUCCEEDED":raise SystemExit(1)
if __name__=="__main__":main()
