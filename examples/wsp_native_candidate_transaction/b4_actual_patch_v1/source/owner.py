"""Single child with a fixed deadline; no scientific retry."""
from pathlib import Path
import hashlib,json,os,resource,signal,subprocess,sys,time
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def need(v,m):
    if not v:raise ValueError(m)
def put(root,name,v):
    with (root/name).open("xb") as f:f.write((json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode());f.flush();os.fsync(f.fileno())
def main(path,expected):
    begin=time.monotonic();raw=Path(path).read_bytes();need(ident(raw)==expected,"frozen request")
    c=json.loads(raw);src=Path(__file__).resolve().parent
    need(c["schema"]=="b4-native-patch-two-call-v1","schema")
    for name,pin in c["sources"].items():need(ident((src/name).read_bytes())==pin,"source "+name)
    need(Path(sys.executable).resolve()==Path(c["python"]["path"]).resolve(),"Python path")
    need(ident(Path(sys.executable).read_bytes())=={k:c["python"][k] for k in ("bytes","sha256")},"Python bytes")
    root=Path(c["run_root"]);need(c["output"]==str(root/"evidence"),"owned output")
    st=os.statvfs(root.parent);need(st.f_bavail*st.f_frsize>=64*1024**2,"reserve")
    root.mkdir(mode=0o700,parents=False,exist_ok=False)
    put(root,"INTENT.json",{"config":ident(raw),"maximum_children":1,"maximum_native_calls":2,"no_retry":True,"owner_pid":os.getpid()})
    child=None;rc=None;error=None
    cmd=[c["python"]["path"],"-I","-B","-c","import sys,json;sys.path.insert(0,sys.argv[1]);from run_native import main;main(sys.argv[2],json.loads(sys.argv[3]))",str(src),path,json.dumps(expected)]
    try:
        with (root/"science.stdout").open("xb") as out,(root/"science.stderr").open("xb") as err:
            child=subprocess.Popen(cmd,stdout=out,stderr=err,cwd=root,env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1"),start_new_session=True)
            put(root,"CHILD_STARTED.json",{"pid":child.pid,"elapsed_seconds":time.monotonic()-begin})
            try:rc=child.wait(timeout=max(0.,begin+20-time.monotonic()))
            except subprocess.TimeoutExpired:
                os.killpg(child.pid,signal.SIGKILL);rc=child.wait(timeout=5);error="CHILD_DEADLINE"
            out.flush();err.flush();os.fsync(out.fileno());os.fsync(err.fileno())
        if rc==0 and error is None:
            d=json.loads((root/"evidence/COMPLETE.json").read_bytes())
            need(d["native_calls"]==2 and d["status"]=="PASS_EXACT_EDIT_AND_INVERSE","complete success")
            need(ident((root/"evidence/RESULTS.json").read_bytes())==d["result"],"result binding")
        if time.monotonic()-begin>25:error="OWNER_COMPLETION_LATE"
    except BaseException as e:
        error=type(e).__name__+": "+str(e)
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL)
            try:rc=child.wait(timeout=5)
            except BaseException:pass
    r={"status":"CHILD_SUCCEEDED" if rc==0 and error is None else "CHILD_FAILED_OR_INDETERMINATE","config":ident(raw),"child_pid":None if child is None else child.pid,"exit_code":rc,"reaped":child is not None and child.poll() is not None,"error":error,"wall_seconds":time.monotonic()-begin,"child_CPU_user_seconds":resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,"child_CPU_system_seconds":resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,"child_maxrss_KiB":resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,"no_retry":True,"production_adoption":False}
    put(root,"OWNER_RESULT.json",r);print(json.dumps(r),flush=True)
    if r["status"]!="CHILD_SUCCEEDED":raise SystemExit(1)
