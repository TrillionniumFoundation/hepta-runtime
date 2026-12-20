"""Single local saved-array event. This owner never constructs a model."""
from pathlib import Path
import argparse,hashlib,json,os,resource,signal,subprocess,sys,time
def sha(b):return hashlib.sha256(b).hexdigest()
def pinned(root,p):
    q=root/p["relative_path"]
    if q.is_symlink():raise ValueError("SYMLINK")
    b=q.read_bytes()
    if len(b)!=p["bytes"] or sha(b)!=p["sha256"]:raise ValueError("PIN")
    return b
def put(p,d):
    with p.open("xb") as f:f.write((json.dumps(d,sort_keys=True,indent=2,allow_nan=False)+"\n").encode());f.flush();os.fsync(f.fileno())
def live(pid):
    p=Path("/proc")/str(pid);s=(p/"stat").read_text();s=s[s.rfind(")")+2:].split()
    cpu=(int(s[11])+int(s[12]))/os.sysconf("SC_CLK_TCK");rss=0
    for s in (p/"status").read_text().splitlines():
        if s.startswith("VmRSS:"):rss=int(s.split()[1])*1024
    return cpu,rss
def main(a):
    t=time.monotonic();own=time.process_time();r0=resource.getrusage(resource.RUSAGE_CHILDREN);root=Path(a.root)
    pb=(root/"PROTOCOL_FROZEN.json").read_bytes();p=json.loads(pb)
    if sha(pb)!=a.protocol_sha256 or p["approval"]!="ROOT_APPROVED_SAVED_ARRAY_DESCRIPTION_ONLY":raise ValueError("APPROVAL")
    cb=pinned(root,p["contract_pin"]);c=json.loads(cb);rel=json.loads(pinned(root,p["release_pin"]))
    if rel["event_key"]!=p["event_key"] or rel["contract_sha256"]!=sha(cb) or rel["execution_authorized"] is not True:raise ValueError("RELEASE")
    if p["event_key"]!="wsp4e1f-price-saved-marker-description-v1":raise ValueError("EVENT")
    sm=json.loads(pinned(root,c["source_manifest_pin"]))
    for f in sm["files"]:pinned(root,f)
    prof=json.loads(pinned(root,c["numeric_profile_pin"]))
    if c["resources"]!={"CPU_seconds":45,"wall_seconds":60,"AS_bytes":1073741824,"RSS_bytes":536870912,"output_bytes":2097152,"threads":1}:raise ValueError("RESOURCES")
    if (root/"run").exists() or (root/"EXECUTION_INTENT.json").exists():raise ValueError("ALREADY_STARTED")
    if os.statvfs(root).f_bavail*os.statvfs(root).f_frsize<64*1024**2:raise ValueError("FREE_SPACE")
    # Do not lower inherited hard limits below the child's fixed contract.
    resource.setrlimit(resource.RLIMIT_CPU,(45,46));resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    put(root/"EXECUTION_INTENT.json",{"event_key":p["event_key"],"protocol_sha256":sha(pb),"owner_pid":os.getpid(),"unix_ns":time.time_ns(),"science_not_yet_started":True})
    out=root/"run";out.mkdir(mode=0o700);env=os.environ.copy();env.update(prof["thread_env"])
    env.update({"CUDA_VISIBLE_DEVICES":"","HIP_VISIBLE_DEVICES":"","ROCR_VISIBLE_DEVICES":"","PYTHONDONTWRITEBYTECODE":"1"})
    proc=None;reason=None;peak=0;rc=None;identity_error=None
    try:
        with (out/"stdout.txt").open("xb") as stdout,(out/"stderr.txt").open("xb") as stderr:
            argv=[prof["python_executable"],"-I","-B",str(root/"source/describe_saved_markers.py"),"--root",str(root),"--protocol-sha256",sha(pb),"--expected-parent",str(os.getpid())]
            proc=subprocess.Popen(argv,stdout=stdout,stderr=stderr,env=env,cwd=root,start_new_session=True)
            put(root/"WORKER_DISPATCH.json",{"pid":proc.pid,"protocol_sha256":sha(pb)})
            while proc.poll() is None:
                try:cpu,rss=live(proc.pid);peak=max(peak,rss)
                except (FileNotFoundError,ProcessLookupError):cpu=rss=0
                size=sum(f.stat().st_size for f in out.rglob("*") if f.is_file())
                if time.monotonic()-t>60:reason="WALL"
                elif rss>536870912:reason="RSS"
                elif cpu+time.process_time()-own>45:reason="CPU"
                elif size>2097152-65536:reason="OUTPUT"
                if reason:
                    os.killpg(proc.pid,signal.SIGTERM)
                    try:proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL)
                    break
                time.sleep(.025)
            rc=proc.wait(timeout=5)
    except Exception as e:
        reason=type(e).__name__+":"+str(e)
        if proc is not None and proc.poll() is None:os.killpg(proc.pid,signal.SIGKILL);rc=proc.wait(timeout=5)
    try:
        if (root/"PROTOCOL_FROZEN.json").read_bytes()!=pb:raise ValueError("PROTOCOL_CHANGED")
        for f in sm["files"]:pinned(root,f)
        for q in [c["input_manifest_pin"],c["numeric_profile_pin"],p["release_pin"]]:pinned(root,q)
    except Exception as e:identity_error=type(e).__name__+":"+str(e)
    worker=None;parse_error=None
    try:
        worker=json.loads((out/"RESULT.private.json").read_bytes())
        if type(worker) is not dict:raise ValueError("NONOBJECT")
    except Exception as e:parse_error=type(e).__name__+":"+str(e)
    rr=resource.getrusage(resource.RUSAGE_CHILDREN);child=rr.ru_utime+rr.ru_stime-r0.ru_utime-r0.ru_stime
    own_cpu=time.process_time()-own;cpu=own_cpu+child;wall=time.monotonic()-t
    size=sum(f.stat().st_size for f in out.rglob("*") if f.is_file())
    ok=(rc==0 and reason is None and identity_error is None and parse_error is None and worker["status"]=="DESCRIPTIVE_DIAGNOSTIC_COMPLETE" and cpu<=45 and wall<=60 and size<2097152-32768 and max(peak,worker["worker_peak_RSS_bytes"])<=536870912)
    result={"status":"COMPLETE" if ok else "FAILED_NO_RETRY","event_key":p["event_key"],"protocol_sha256":sha(pb),"returncode":rc,"monitor_reason":reason,"identity_recheck_error":identity_error,"worker_result_parse_error":parse_error,"combined_CPU_seconds_before_terminal":cpu,"owner_CPU_seconds":own_cpu,"child_reaped_CPU_seconds":child,"wall_seconds_before_terminal":wall,"peak_worker_RSS_observed_bytes":peak,"worker_ru_maxrss_bytes":worker.get("worker_peak_RSS_bytes") if isinstance(worker,dict) else None,"output_bytes_before_owner_terminal":size,"terminal_receipt_write_cost_excluded":True,"counts":worker.get("counts") if isinstance(worker,dict) else None,"quality_admission":False,"resource_scope":"Worker hard AS/CPU rlimits plus own-child sampled RSS/wall/output; not a whole-cgroup peak claim."}
    put(root/"OWNER_RESULT.json",result)
    fs=[f for f in sorted(out.rglob("*")) if f.is_file()]+[root/n for n in ["EXECUTION_INTENT.json","WORKER_DISPATCH.json","OWNER_RESULT.json"] if (root/n).exists()]
    put(root/"OUTPUT_MANIFEST.json",{"status":result["status"],"files":[{"relative_path":f.relative_to(root).as_posix(),"bytes":f.stat().st_size,"sha256":sha(f.read_bytes())} for f in fs],"manifest_self_excluded":True})
    print(json.dumps(result,sort_keys=True));return 0 if ok else 1
if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--root",required=True);ap.add_argument("--protocol-sha256",required=True);sys.exit(main(ap.parse_args()))

