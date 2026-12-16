"""Source-byte staging only. No model, data-role reads, qualification or child."""
from pathlib import Path
import ast,hashlib,json,os,resource,signal,sys,time
MAX_PACKET=2*1024*1024
ROOT=Path("/home/qian-qi/wsp_joint3_finite_candidates12_20261215_5177_v1")
def need(ok,msg):
    if not ok:raise ValueError(msg)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def put(p,b):
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    sync(p.parent)
def encode(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()+b"\n"
def main(packet_raw,expected):
    begin=time.monotonic();need(ident(packet_raw)==expected and len(packet_raw)<=MAX_PACKET,"exact bounded packet")
    os.umask(0o077);need({0}<=os.sched_getaffinity(0),"available CPU0");os.sched_setaffinity(0,{0})
    for which,n in ((resource.RLIMIT_AS,256*1024**2),(resource.RLIMIT_CPU,10)):
        inherited=resource.getrlimit(which)
        need(all(v==resource.RLIM_INFINITY or v>=n for v in inherited),"enough inherited staging budget")
        resource.setrlimit(which,(n,n))
    def timeout(*_):raise TimeoutError("source stage alarm")
    signal.signal(signal.SIGALRM,timeout);signal.alarm(30)
    p=json.loads(packet_raw);need(p["schema"]=="joint12-source-stage-packet-v1" and
        p["task_root"]==str(ROOT) and p["source_directory"]==str(ROOT/"source_v1"),"fixed source namespace")
    files=p["files"];need(type(files) is dict and 20<=len(files)<=64,"bounded source set")
    for name,row in files.items():
        need(Path(name).name==name and name not in (".","..") and "/" not in name,"flat source names")
        raw=row["content"].encode();need(ident(raw)==row["identity"] and len(raw)<=1024*1024,"exact source member")
        if name.endswith(".py"):ast.parse(raw,filename=name)
    seal=json.loads(files["SOURCE_SEAL.json"]["content"])
    need(set(files)==set(seal["files"])|{"SOURCE_SEAL.json"} and
         files["SOURCE_SEAL.json"]["identity"]==p["source_seal"],"whole complete frozen source")
    need(all(files[k]["identity"]==v for k,v in seal["files"].items()),"all member seals")
    need(files["PROTOCOL_FROZEN.json"]["identity"]==p["protocol"],"frozen protocol byte pin")
    ROOT.mkdir(mode=0o700,parents=False,exist_ok=False);sync(ROOT.parent);sync(ROOT)
    put(ROOT/"STAGE_INTENT.json",encode({"packet":expected,"source_seal":p["source_seal"],
        "files":len(files),"scientific_dispatch":False,"no_retry":True}))
    target=ROOT/"source_v1";target.mkdir(mode=0o700);sync(ROOT)
    done={}
    try:
        for name,row in files.items():
            raw=row["content"].encode();put(target/name,raw)
            back=(target/name).read_bytes();need(back==raw,"source byte readback")
            done[name]=ident(back)
        result={"status":"SOURCE_STAGED_NO_EXECUTION","source_seal":p["source_seal"],
            "protocol":p["protocol"],"files":done,"source_directory":str(target),
            "elapsed":time.monotonic()-begin,"scientific_dispatch":False,
            "qualification_calls":0,"NumPy_imports":0,"original_array_reads":0,"model_DP_native_solver":0}
        put(ROOT/"STAGED_RESULT.json",encode(result));print(json.dumps(result),flush=True)
    except BaseException as e:
        try:put(ROOT/"STAGE_FAILURE.json",encode({"error":type(e).__name__,"message":str(e),
            "completed":done,"partial_retained":True,"no_retry":True}))
        except BaseException:pass
        raise
    finally:signal.alarm(0)
