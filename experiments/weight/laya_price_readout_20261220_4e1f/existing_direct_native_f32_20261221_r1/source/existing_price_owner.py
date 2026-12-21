"""One isolated apply/undo worker. Requires frozen protocol, root release, Library receipt.
No model or runtime service is launched; no automatic retry. Source files are immutable.
"""
from pathlib import Path
import argparse,hashlib,json,os,resource,signal,subprocess,sys,time,traceback

EVENT="wsp4e1f-price-existing-direct-f32-apply-undo-20261221-r1"
def need(x,m):
    if not x:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(o):return (json.dumps(o,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def put(p,b):
    need(len(b)<=1<<20,"one output size")
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def checked(path,spec):
    p=Path(path);a=p.lstat();need(p.is_file() and not p.is_symlink() and a.st_nlink==1,"regular unique dependency")
    need(a.st_size==spec["bytes"] and a.st_size<=32<<20,"bounded expected file")
    b=p.read_bytes();s=p.stat()
    need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns),"stable file stat")
    need(len(b)==spec["bytes"] and sha(b)==spec["sha256"],"exact dependency bytes")
    return b
def verify_all(p):
    r=Path(p["preparation_root"])
    for x in p["source_files"]+p["input_files"]:
        rel=Path(x["path"]);need(not rel.is_absolute() and ".." not in rel.parts,"relative dependency")
        checked(r/rel,x)
    for x in p["host_files"].values():checked(x["path"],x)
def output_usage(root):
    total=0;count=0
    for p in root.rglob("*"):
        if p.is_symlink():raise ValueError("output symlink")
        if p.is_file():total+=p.stat().st_size;count+=1
    need(total<=4<<20 and count<=40,"whole event bounded output")
    return total,count
def rss_bytes(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):return int(line.split()[1])*1024
    except FileNotFoundError:return None
    return None
def run(protocol,expected,release,release_sha,library,library_sha):
    pb=Path(protocol).read_bytes();need(sha(pb)==expected,"frozen protocol")
    p=json.loads(pb);rb=Path(release).read_bytes();lb=Path(library).read_bytes()
    need(sha(rb)==release_sha and sha(lb)==library_sha,"separate root release and persistence receipt")
    r=json.loads(rb);saved=json.loads(lb)
    need(p["event_key"]==EVENT and p["status"]=="FROZEN_REQUIRES_SEPARATE_RELEASE","exact single event")
    need(r["approved"] is True and r["event_key"]==EVENT and r["protocol_sha256"]==expected,"explicit approval")
    need(saved["saved"] is True and saved["preparation_archive_sha256"]==r["preparation_archive_sha256"],"prior Library preservation")
    need(str(Path(sys.executable).resolve())==p["host_files"]["python"]["path"],"fixed owner interpreter")
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"owner isolated no-site no-bytecode")
    need(p["cpu"] in os.sched_getaffinity(0),"pinned CPU allowed")
    for name,pair in [("CPU",(10,11)),("AS",(256<<20,256<<20)),("FSIZE",(1<<20,1<<20)),("CORE",(0,0))]:
        key=getattr(resource,"RLIMIT_"+name);old=resource.getrlimit(key)
        need(all(o==resource.RLIM_INFINITY or n<=o for n,o in zip(pair,old)),"no owner resource limit raise")
        resource.setrlimit(key,pair)
    verify_all(p)
    root=Path(p["execution_root"]);root.mkdir(mode=0o700,exist_ok=False)
    put(root/"PROTOCOL.json",pb);put(root/"ROOT_RELEASE.json",rb);put(root/"LIBRARY_PREPARATION.json",lb)
    argv=[p["host_files"]["python"]["path"],"-I","-S","-B",str(Path(p["preparation_root"])/"source/apply_existing_price_once.py"),
          "--protocol",str(Path(protocol).resolve()),"--expected",expected,"--release",str(Path(release).resolve()),
          "--release-sha",release_sha,"--parent",str(os.getpid())]
    env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","PYTHONDONTWRITEBYTECODE":"1"}
    def limits():
        os.sched_setaffinity(0,{p["cpu"]})
        priority=os.getpriority(os.PRIO_PROCESS,0)
        if priority<15:os.nice(15-priority)
        for name,pair in [("CPU",(10,11)),("AS",(256<<20,256<<20)),("FSIZE",(1<<20,1<<20)),("CORE",(0,0))]:
            k=getattr(resource,"RLIMIT_"+name);old=resource.getrlimit(k)
            need(all(o==resource.RLIM_INFINITY or n<=o for n,o in zip(pair,old)),"no resource limit raise")
            resource.setrlimit(k,pair)
    wall=time.monotonic();cpu=time.process_time();prior=resource.getrusage(resource.RUSAGE_CHILDREN)
    put(root/"LAUNCH_INTENT.json",enc({"event_key":EVENT,"protocol_sha256":expected,"one_worker_planned":1,"native_calls_planned":2,"model_calls_planned":0,"automatic_retry":False,"argv":argv,"env":env}))
    proc=None;error=None;cleanup=[];peak=0;rc=None
    try:
        with (root/"worker.stdout").open("xb") as so,(root/"worker.stderr").open("xb") as se:
            proc=subprocess.Popen(argv,cwd=root,env=env,stdin=subprocess.DEVNULL,stdout=so,stderr=se,start_new_session=True,close_fds=True,preexec_fn=limits)
            put(root/"CHILD_STARTED.json",enc({"pid":proc.pid,"parent_pid":os.getpid(),"unix_ns":time.time_ns()}))
            while proc.poll() is None:
                need(time.monotonic()-wall<=30,"owner wait wall30")
                observed=rss_bytes(proc.pid)
                if observed is not None:peak=max(peak,observed);need(observed<=128<<20,"worker observed RSS128MiB")
                output_usage(root)
                try:proc.wait(timeout=0.05)
                except subprocess.TimeoutExpired:pass
            rc=proc.returncode
    except BaseException as e:error={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
    finally:
        if proc is not None and proc.poll() is None:
            for sig,wait in [(signal.SIGTERM,2),(signal.SIGKILL,3)]:
                if proc.poll() is not None:break
                try:os.killpg(proc.pid,sig);cleanup.append(signal.Signals(sig).name)
                except ProcessLookupError:pass
                try:proc.wait(timeout=wait)
                except subprocess.TimeoutExpired:pass
        if proc is not None:rc=proc.poll()
    wait_elapsed=time.monotonic()-wall
    result=None;parse_error=None;identity_error=None
    try:
        rp=root/"worker/RESULT.json";need(rp.is_file(),"missing worker RESULT")
        b=rp.read_bytes();need(len(b)<=1<<20,"bounded worker terminal");result=json.loads(b)
        need(isinstance(result,dict) and result["event_key"]==EVENT and result["protocol_sha256"]==expected,"worker terminal binding")
        need(result.get("status") in {"COMPLETE_EXISTING_PRICE_BYTES_ONLY","FAILED_PRESERVED_NO_RETRY"}
             and isinstance(result.get("counts"),dict) and isinstance(result.get("peak_RSS_bytes"),int)
             and "input_identity_recheck_error" in result and all(isinstance(result["counts"].get(k),int)
             for k in ["native_calls_returned","model_forwards"]),"complete bounded worker schema")
    except BaseException as e:parse_error=type(e).__name()+":"+str(e);result=None
    try:verify_all(p)
    except BaseException as e:identity_error=type(e).__name()+":"+str(e)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    output_bytes=None;output_count=None;output_error=None
    try:output_bytes,output_count=output_usage(root)
    except BaseException as e:output_error=type(e).__name()+":"+str(e)
    passed=(error is None and rc==0 and result is not None and result["status"]=="COMPLETE_EXISTING_PRICE_BYTES_ONLY"
            and result["input_identity_recheck_error"] is None and identity_error is None and wait_elapsed<=30
            and result["counts"]["native_calls_returned"]==2 and result["counts"]["model_forwards"]==0
            and result["peak_RSS_bytes"]<=128<<20 and output_error is None)
    terminal={"schema":"hepta.price.existing-F32-owned-terminal.v1","event_key":EVENT,"protocol_sha256":expected,"passed":passed,
      "worker_started":proc is not None,"worker_reaped":rc is not None,"exit_code":rc,"error":error,"parse_error":parse_error,
      "identity_recheck_error":identity_error,"cleanup_signals":cleanup,"worker_wait_seconds":wait_elapsed,
      "owner_wall_before_receipt":time.monotonic()-wall,"owner_CPU_before_receipt":time.process_time()-cpu,
      "fully_reaped_child_CPU_seconds":after.ru_utime+after.ru_stime-prior.ru_utime-prior.ru_stime,
      "worker_peak_RSS_observed_bytes":peak,"max_child_RSS_wait_bytes":after.ru_maxrss*1024,
      "output_bytes_before_owner_terminal":output_bytes,"output_files_before_owner_terminal":output_count,
      "output_error":output_error,
      "counts":result["counts"] if result is not None else "UNKNOWN_NOT_ZERO","automatic_retry":False,
      "quality_admission":False,"production_eligible":False,"source_or_live_model_changed":False,
      "supervision":"one local child process group and parent-death guard; no cgroup claim",
      "timing_excludes_terminal_manifest_and_exit":True,"nested_CPU_and_wall_are_not_additional":True}
    put(root/"OWNER_TERMINAL.json",enc(terminal))
    files=[]
    for q in sorted(root.rglob("*")):
        if q.is_file():files.append({"path":str(q.relative_to(root)),"bytes":q.stat().st_size,"sha256":sha(q.read_bytes())})
    put(root/"OUTPUT_MANIFEST.json",enc({"self_excluded":True,"files":files}))
    output_usage(root);print(json.dumps(terminal),flush=True)
    return 0 if passed else 2
if __name__=="__main__":
    ap=argparse.ArgumentParser()
    for k in ["protocol","expected","release","release-sha","library","library-sha"]:ap.add_argument("--"+k,required=True)
    a=ap.parse_args();sys.exit(run(a.protocol,a.expected,a.release,a.release_sha,a.library,a.library_sha))

