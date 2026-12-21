"""One outer launch and complete child-exit resource receipt, no retry."""
import sys
sys.dont_write_bytecode=True
import argparse,hashlib,json,os,resource,signal,subprocess,time
from pathlib import Path
def digest(q):return hashlib.sha256(q.read_bytes()).hexdigest()
def put(q,v):
    with q.open("x") as f:json.dump(v,f,sort_keys=True,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
def main():
    start=time.monotonic();cpu=time.process_time();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--sha256",required=True);a=ap.parse_args()
    path=Path(a.protocol);assert digest(path)==a.sha256;p=json.loads(path.read_bytes())
    assert p["status"]=="APPROVED_ONCE" and p["event_key"]=="wsp-qwen-evidence-volumes-qualification-4e1f-20261220-v1"
    for pin in p["source_pins"]+[p["root_release_pin"]]:
        q=Path(pin["path"]);assert q.stat().st_size==pin["bytes"] and digest(q)==pin["sha256"]
    for name,soft,hard in [("CPU",10,11),("AS",268435456,268435456),("FSIZE",33554432,33554432)]:
        which=getattr(resource,"RLIMIT_"+name);old=resource.getrlimit(which)
        assert all(v==resource.RLIM_INFINITY or v>=w for v,w in zip(old,(soft,hard)))
        resource.setrlimit(which,(soft,hard))
    root=Path(p["outer_root"]);root.mkdir(exist_ok=False)
    argv=[sys.executable,"-I","-B",p["owner_path"],"--protocol",str(path),"--sha256",a.sha256]
    put(root/"LAUNCH_INTENT.json",{"event_key":p["event_key"],"protocol_sha256":a.sha256,"argv":argv,"automatic_retry":False,"model_calls":0})
    child=None;failure=None
    try:
        with (root/"stdout.log").open("xb") as out,(root/"stderr.log").open("xb") as err:
            child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True,close_fds=True)
            child.wait(timeout=max(.001,30-(time.monotonic()-start)))
    except BaseException as e:
        failure=type(e).__name__+":"+str(e)
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            child.wait()
    wall=time.monotonic()-start;after=resource.getrusage(resource.RUSAGE_CHILDREN)
    total=time.process_time()-cpu+after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    owner=None
    q=Path(p["owner_root"])/"RECEIPT.json"
    if q.is_file() and q.stat().st_size<2097152:owner=json.loads(q.read_bytes())
    passed=child is not None and child.returncode==0 and failure is None and owner is not None and owner["status"]=="COMPLETE" and wall<=30 and total<=10
    result={"event_key":p["event_key"],"protocol_sha256":a.sha256,"status":"COMPLETE" if passed else "FAILED_PRESERVED_NO_RETRY",
      "owner_exit_code":child.returncode if child is not None else None,"failure":failure,"outer_launches":1,
      "complete_launch_through_child_exit_wall_seconds":wall,"combined_outer_owner_worker_CPU_seconds":total,
      "nested_CPU_counters_overlap_do_not_add":True,"owner_receipt_pin":{"path":str(q),"bytes":q.stat().st_size,"sha256":digest(q)} if q.is_file() else None,
      "network_calls":0,"framework_imports":0,"model_calls":0,"automatic_retry":False}
    put(root/"TERMINAL.json",result);print(json.dumps(result,sort_keys=True),flush=True);return 0 if passed else 1
if __name__=="__main__":raise SystemExit(main())
