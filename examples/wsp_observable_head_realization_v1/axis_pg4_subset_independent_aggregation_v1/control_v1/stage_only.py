"""Create-only exact text staging. No original outputs decoded or audited."""
from pathlib import Path
import hashlib,json,os,resource,signal,sys,time,traceback
ROOT=Path("/home/qian-qi/wsp_axis_subsets_independent_audit_20261215_5177_v1")
CARRIER=Path("/home/qian-qi/wsp_axis_subsets_independent_audit_20261215_5177_v1.carrier.json")
PIN={"bytes":177660,"sha256":"d68e4a9031c6c037b8eac5e2d3e324a40395e10393eb52301ce824a69026061b"}
SEAL={"bytes":3831,"sha256":"6bf93c1c61e289cece99ea74b2dc7017ded4033cdc834426f509049134d560d9"}
PY=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
def need(x,n):
    if not x:raise ValueError(n)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def sync(p):
    f=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(f)
    finally:os.close(f)
def put(path,b):
    with path.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    sync(path.parent)
def dump(path,x):put(path,(json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode())
def parse(b):
    def pairs(xs):
        d={}
        for k,v in xs:need(k not in d,"duplicate JSON key");d[k]=v
        return d
    return json.loads(b,object_pairs_hook=pairs)
def main():
    start=time.monotonic();os.umask(0o077)
    need(sys.version_info[:3]==(3,12,16) and Path(sys.executable).resolve()==PY.resolve(),"original Python path/version")
    need(0 in os.sched_getaffinity(0),"fixed CPU0");os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,)*2);resource.setrlimit(resource.RLIMIT_CPU,(5,6))
    def alarm(*_):raise TimeoutError("source staging deadline")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(10)
    need(not CARRIER.is_symlink() and CARRIER.stat().st_size==PIN["bytes"],"exact regular carrier size")
    raw=CARRIER.read_bytes();need(ident(raw)==PIN,"whole source carrier")
    c=parse(raw);need(c["schema"]=="axis-subsets-independent-audit-source-carrier-v1" and c["root"]==str(ROOT) and c["source_seal"]==SEAL,"carrier binding")
    fs=c["files"];need(len(fs)==28 and len({x["path"] for x in fs})==28,"all28 unique text files")
    prepared={}
    for f in fs:
        p=Path(f["path"]);need(len(p.parts)==2 and p.parts[0] in ("source_v1","control_v1") and ".." not in p.parts,"fixed text locations")
        need(len(f["content"])<262144,"bounded source text");b=f["content"].encode()
        need(ident(b)=={"bytes":f["bytes"],"sha256":f["sha256"]},"exact source text")
        prepared[f["path"]]=b
    need(ident(prepared["source_v1/SOURCE_SEAL.json"])==SEAL,"source seal")
    seal=parse(prepared["source_v1/SOURCE_SEAL.json"])
    need(set(prepared)=={"source_v1/"+n for n in seal["files"]}|{"source_v1/SOURCE_SEAL.json","control_v1/AUDIT_REQUEST_FROZEN.json"},"complete exact carrier member set")
    for n,p in seal["files"].items():need(ident(prepared["source_v1/"+n])==p,"sealed source identity")
    need(os.statvfs(ROOT.parent).f_bavail*os.statvfs(ROOT.parent).f_frsize>=32*1024**2,"output space")
    ROOT.mkdir(mode=0o700,parents=False,exist_ok=False);sync(ROOT.parent)
    written={}
    try:
        for d in ("source_v1","control_v1"):(ROOT/d).mkdir(mode=0o700);sync(ROOT)
        for n,b in prepared.items():put(ROOT/n,b);written[n]=ident(b)
        dump(ROOT/"STAGED.json",{"status":"STAGED_NO_AUDIT_EXECUTION","files":written,"carrier":PIN,"source_seal":SEAL,
              "wall_seconds":time.monotonic()-start,"original_result_reads":0,"audit_runs":0,"model_DP_native":0,"no_retry":True})
        print(json.dumps({"status":"STAGED_NO_AUDIT_EXECUTION","written_files":len(written),"source_seal":SEAL}),flush=True)
    except BaseException as e:
        try:dump(ROOT/"STAGING_FAILURE.json",{"error":type(e).__name__,"message":str(e),"written":written,"no_retry":True})
        except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
