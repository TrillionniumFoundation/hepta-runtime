"""One owned bounded I/O qualification. This never starts model code."""
import sys
sys.dont_write_bytecode=True
import argparse,hashlib,json,os,resource,signal,subprocess,time,traceback
from pathlib import Path
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,v):
    with p.open("x") as f:json.dump(v,f,sort_keys=True,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
def main():
    wall=time.monotonic();cpu=time.process_time();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--sha256",required=True);a=ap.parse_args()
    proto=Path(a.protocol);assert proto.stat().st_size<=65536 and digest(proto)==a.sha256;p=json.loads(proto.read_bytes())
    assert p["status"]=="APPROVED_ONCE" and p["event_key"]=="wsp-qwen-evidence-volumes-qualification-4e1f-20261220-v1"
    assert str(Path(sys.executable).resolve())==p["python"]["path"] and sys.version==p["python"]["version"]
    assert digest(Path(p["python"]["path"]))==p["python"]["sha256"]
    assert sys.flags.isolated==1 and sys.flags.dont_write_bytecode==1
    for pin in p["source_pins"]+[p["root_release_pin"]]:
        q=Path(pin["path"]);assert q.stat().st_size==pin["bytes"] and digest(q)==pin["sha256"]
    saved=json.loads(Path(p["prelaunch_saved_path"]).read_bytes());archive=Path(saved["path"])
    assert archive.stat().st_size==saved["bytes"] and digest(archive)==saved["sha256"]
    assert os.getxattr(archive,"user.library-file-id").decode()==saved["library_id"]
    assert os.getxattr(archive,"user.library-file-version").decode()=="0"
    assert not Path(p["output_root"]).exists()
    root=Path(p["owner_root"]);root.mkdir(exist_ok=False)
    statv=os.statvfs(root);assert statv.f_bavail*statv.f_frsize>=268435456
    for kind,soft,hard in [("CPU",10,11),("AS",268435456,268435456),("FSIZE",33554432,33554432)]:
        old=resource.getrlimit(getattr(resource,"RLIMIT_"+kind))
        assert all(x==resource.RLIM_INFINITY or x>=want for x,want in zip(old,(soft,hard)))
        resource.setrlimit(getattr(resource,"RLIMIT_"+kind),(soft,hard))
    argv=[sys.executable,"-I","-B",p["worker_path"],"--protocol",str(proto),"--sha256",a.sha256,"--parent",str(os.getpid())]
    save(root/"LAUNCH_INTENT.json",{"event_key":p["event_key"],"protocol_sha256":a.sha256,"argv":argv,"automatic_retry":False,"worker_launches_planned":1,"budget":p["resources"]})
    child=None;failure=None;signals=[];max_output=0;max_rss=0
    try:
        with (root/"stdout.log").open("xb") as stdout,(root/"stderr.log").open("xb") as stderr:
            child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True,close_fds=True)
            save(root/"CHILD_STARTED.json",{"pid":child.pid,"original_parent_pid":os.getpid(),"at_unix_ns":time.time_ns()})
            while child.poll() is None:
                if time.monotonic()-wall>30:raise TimeoutError("OUTER_WALL30")
                try:
                    text=Path(f"/proc/{child.pid}/status").read_text()
                    rss=next((int(x.split()[1])*1024 for x in text.splitlines() if x.startswith("VmRSS:")),0)
                    max_rss=max(max_rss,rss)
                    if rss>268435456:raise MemoryError("RSS256MiB")
                except FileNotFoundError:pass
                count=sum(q.stat().st_size for base in [root,Path(p["output_root"])] if base.exists() for q in base.rglob("*") if q.is_file())
                max_output=max(max_output,count)
                if count>134217728:raise ValueError("OUTPUT128MiB")
                try:child.wait(timeout=.05)
                except subprocess.TimeoutExpired:pass
    except BaseException as e:failure={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
    finally:
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL);signals.append("SIGKILL")
            except ProcessLookupError:pass
            child.wait()
    elapsed=time.monotonic()-wall;after=resource.getrusage(resource.RUSAGE_CHILDREN)
    parent_cpu=time.process_time()-cpu;child_cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    total_cpu=parent_cpu+child_cpu
    result=None;result_pin=None;parse_error=None
    try:
        q=Path(p["output_root"])/"RESULT.json"
        assert q.stat().st_size<=2097152;result=json.loads(q.read_bytes())
        assert result["protocol_sha256"]==a.sha256 and result["event_key"]==p["event_key"]
        result_pin={"path":str(q),"bytes":q.stat().st_size,"sha256":digest(q)}
        for pin in p["source_pins"]+[p["root_release_pin"]]:assert digest(Path(pin["path"]))==pin["sha256"]
        assert digest(proto)==a.sha256 and digest(Path(p["python"]["path"]))==p["python"]["sha256"]
    except BaseException as e:parse_error=type(e).__name__+":"+str(e)
    passed=child is not None and child.returncode==0 and failure is None and parse_error is None and elapsed<=30 and total_cpu<=10 and result is not None and result["status"]=="COMPLETE"
    receipt={"event_key":p["event_key"],"protocol_sha256":a.sha256,"status":"COMPLETE" if passed else "FAILED_PRESERVED_NO_RETRY",
      "child_exit_code":child.returncode if child is not None else None,"worker_launches_actual":int(child is not None),"failure":failure,"parse_error":parse_error,
      "outer_wall_launch_through_reaped_seconds":elapsed,"combined_parent_and_reaped_child_CPU_seconds":total_cpu,
      "parent_CPU_seconds":parent_cpu,"reaped_child_CPU_seconds":child_cpu,"nested_times_do_not_add":True,
      "sampled_RSS_peak_bytes":max_rss,"reaped_child_max_RSS_bytes":after.ru_maxrss*1024,"sampled_output_peak_bytes":max_output,
      "cleanup_signals":signals,"result_pin":result_pin,"limits_lowered_only":True,"automatic_retry":False,
      "network_calls":0,"model_calls":0,"framework_imports":0,"qualifies_model_backend":False}
    save(root/"RECEIPT.json",receipt);print(json.dumps(receipt,sort_keys=True),flush=True)
    return 0 if passed else 1
if __name__=="__main__":raise SystemExit(main())
