"""One local child; bounded observation/reap; no retries, providers, model imports or edits."""
import argparse,hashlib,json,os,resource,signal,stat,subprocess,sys,time,traceback
from pathlib import Path
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def read(p,pin=None,limit=16777216):
    p=Path(p);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or a.st_size>limit:raise ValueError("bounded regular source")
        with os.fdopen(os.dup(fd),"rb") as h:b=h.read(limit+1)
        z=os.fstat(fd)
        if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns):raise ValueError("input changed")
        if pin is not None and ident(b)!=pin:raise ValueError("identity mismatch: "+str(p))
        return b
    finally:os.close(fd)
def save(p,x):
    b=(json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    with p.open("xb") as h:h.write(b);h.flush();os.fsync(h.fileno())
    d=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(d)
    finally:os.close(d)
def proc(pid):
    try:
        text=Path(f"/proc/{pid}/stat").read_text();tail=text[text.rfind(")")+2:].split()
        return {"pid":pid,"start_ticks":tail[19],"pid_namespace":os.readlink(f"/proc/{pid}/ns/pid")}
    except (OSError,IndexError):return {"pid":pid,"observed_start_identity":None}
def main():
    start=time.monotonic();ap=argparse.ArgumentParser();ap.add_argument("--request",required=True);a=ap.parse_args()
    rr=read(a.request,limit=131072);r=json.loads(rr)
    if r["schema"]!="q-bias-axis-local-single-owner-request-v1" or r["source_commit"]!="66c8474bbea0ec1ea9a03957f401ae801aebcfbd":
        raise ValueError("source publication owner")
    read(__file__,r["owner_source"],131072)
    source=Path(r["source_directory"]);sr=read(source/"SOURCE_SEAL.json",r["source_seal"],131072)
    seal=json.loads(sr);expected=set(seal["files"])|{"SOURCE_SEAL.json"}
    if set(p.name for p in source.iterdir())!=expected:raise ValueError("exact sealed source directory")
    for n,pin in seal["files"].items():
        if "/" in n or n in (".",".."):raise ValueError("source leaf")
        read(source/n,pin,131072)
    br=read(r["binding_path"],r["binding"],131072);binding=json.loads(br)
    if binding["source_seal"]!=r["source_seal"] or binding["protocol"]!=r["protocol"]:
        raise ValueError("source/binding crosslink")
    if binding["production_effects"] is not False or binding["execution_context"]["kind"]!="local":
        raise ValueError("local reference-only purpose")
    read(r["python_path"],binding["execution_context"]["python_executable"],33554432)
    claim=Path(r["owner_directory"]);claim.mkdir(mode=0o700)
    d=os.open(claim.parent,os.O_RDONLY|os.O_DIRECTORY);os.fsync(d);os.close(d)
    if Path(r["scientific_output"]).exists():raise ValueError("scientific output already exists")
    counts={"child_launch_intent":0,"child_launch_attempted":0,"Popen_returned":0,"child_reaped":0,
            "scientific_launch_lower":0,"scientific_launch_upper":0}
    report={"request_identity":ident(rr),"owner_process":proc(os.getpid()),"counts":counts,
            "production_effects":False,"retries":0,"owner_observation_seconds":240,
            "child_wait_cutoff_seconds":235,"reap_reserve_seconds":5,
            "source_scope":"R=1/16 box, three fixed-H Q-bias axes only"}
    child=None
    def limited():
        os.sched_setaffinity(0,{binding["execution_context"]["cpu"]})
        resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824))
        resource.setrlimit(resource.RLIMIT_CPU,(180,180))
    bootstrap="import runpy,sys;sys.path.insert(0,"+repr(str(source))+");runpy.run_path("+repr(str(source/"run_reference.py"))+",run_name='__main__')"
    argv=[r["python_path"],"-I","-B","-c",bootstrap,"--binding",r["binding_path"],"--output",r["scientific_output"]]
    try:
        if time.monotonic()-start>5:raise TimeoutError("prelaunch budget; no child launched")
        counts["child_launch_intent"]=1;counts["scientific_launch_upper"]=1
        save(claim/"INTENT.json",{**report,"argv":argv,"source_seal":r["source_seal"]})
        with (claim/"stdout.log").open("xb") as out,(claim/"stderr.log").open("xb") as err:
            counts["child_launch_attempted"]=1;counts["scientific_launch_upper"]=1
            child=subprocess.Popen(argv,stdout=out,stderr=err,stdin=subprocess.DEVNULL,
                                   start_new_session=True,preexec_fn=limited)
            counts["Popen_returned"]=1
            report["child_process"]=proc(child.pid);report["child_process_group"]=child.pid
            save(claim/"POPEN_RETURNED.json",{"process":report["child_process"],"counts":dict(counts)})
            try:
                rc=child.wait(timeout=max(0,235-(time.monotonic()-start)))
                observed=time.monotonic()-start
                timely=observed<=235
            except subprocess.TimeoutExpired:
                os.killpg(child.pid,signal.SIGKILL)
                rc=child.wait(timeout=max(0,240-(time.monotonic()-start)))
                observed=time.monotonic()-start;timely=False
            counts["child_reaped"]=1
            out.flush();err.flush();os.fsync(out.fileno());os.fsync(err.fileno())
        report.update(child_exit_code=rc,child_observed_seconds=observed,timely=timely,
            child_peak_RSS_KiB=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
        if rc!=0 or not timely:raise RuntimeError("child nonzero or late; preserve original evidence")
        result_raw=read(Path(r["scientific_output"])/"RESULTS.json",limit=2097152)
        complete=json.loads(read(Path(r["scientific_output"])/"COMPLETE.json",limit=131072))
        result=json.loads(result_raw)
        if complete["RESULTS"]!=ident(result_raw) or complete["status"]!=result["status"]:
            raise ValueError("result completion identity")
        if result["scientific_acceptance_elapsed_seconds"]>210 or time.monotonic()-start>240:
            raise TimeoutError("late scientific or owner acceptance")
        for n,pin in seal["files"].items():read(source/n,pin,131072)
        report.update(status="COMPLETE_REFERENCE_EXECUTION",result_status=result["status"],
            result_identity=ident(result_raw),observed_end_seconds=time.monotonic()-start,
            original_Actor_or_DP_or_solver_or_native_calls=0,source_after_unchanged=True)
        counts["scientific_launch_lower"]=1
        save(claim/"OWNER_RESULT.json",report)
        print(json.dumps({"status":report["status"],"result_status":result["status"],
              "RESULTS":ident(result_raw),"child_exit_code":rc,"reaped":True},sort_keys=True))
        return 0
    except BaseException as e:
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=max(0,240-(time.monotonic()-start)));counts["child_reaped"]=1
            except BaseException:pass
        report.update(status="FAILED_OR_UNRESOLVED_ORIGINAL_ATTEMPT",exception_type=type(e).__name__,
                      message=str(e),observed_end_seconds=time.monotonic()-start)
        try:save(claim/"OWNER_FAILURE.json",report)
        except BaseException:pass
        traceback.print_exc();return 1
if __name__=="__main__":sys.exit(main())
