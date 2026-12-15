"""Create-only CB85 source staging; parse syntax, never import scientific code."""
from pathlib import Path
import ast,hashlib,json,os,resource,signal,stat,sys,time
ROOT=Path("/home/qian-qi/wsp_belief_cb85_capture_20261215_5177_v1")
CARRIER=Path("/home/qian-qi/wsp_belief_cb85_capture_20261215_5177_v1.carrier.json")
PIN={"bytes":141373,"sha256":"123e8565e917c7a5998145d0528958667ed3415d318daaf5fc11d43c52985501"}
SEAL={"bytes":2762,"sha256":"6553ec92f5a75f187b57cc048e26185b24e227b8c551d22176a0430809d6637b"}
REQUEST={"bytes":3242,"sha256":"60ab445f696679115bc5f1a9ae2a926513423380e5c36a2005685c4d11c215fb"}
EXTRAS={
 "control_v1/REQUEST.json":REQUEST,
 "control_v1/H_REQUEST_PENDING_GO.json":{"bytes":985,"sha256":"0fcac40eb12ec449e1c4869df89f80c9ecbdd38696a7a2c8ce6eef556d52d680"},
 "preparation/PREPARATION_STATUS.json":{"bytes":1738,"sha256":"f217ae07a55dd3421d5b4737cb4b76df12e42280d9138fe1f9e4863047970e38"}}
PY=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
PY_PIN={"bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"}
PREFIX="examples/wsp_observable_head_realization_v1/belief_cb85_original_capture_v1"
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
    def bad(_):raise ValueError("nonfinite JSON constant")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def sid(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read_exact(path,pin,cap,retain):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size==pin["bytes"]<=cap,
             "bounded pinned regular file")
        h=hashlib.sha256();n=0;chunks=[]
        while True:
            b=os.read(fd,65536)
            if not b:break
            n+=len(b);need(n<=pin["bytes"],"exact extent during read");h.update(b)
            if retain:chunks.append(b)
        need(sid(before)==sid(os.fstat(fd))==sid(path.lstat()),"stable pinned input")
        need({"bytes":n,"sha256":h.hexdigest()}==pin,"whole pinned input")
        return b"".join(chunks) if retain else None
    finally:os.close(fd)
def main():
    start=time.monotonic();cpu0=time.process_time();os.umask(0o077)
    need(sys.version_info[:3]==(3,12,16) and Path(sys.executable).resolve()==PY.resolve(),
         "original Python path/version")
    need(0 in os.sched_getaffinity(0),"fixed CPU0");os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(5,6))
    resource.setrlimit(resource.RLIMIT_FSIZE,(1024*1024,)*2)
    def alarm(*_):raise TimeoutError("source staging deadline")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(10)
    claimed=False;written={}
    try:
        need(ROOT.parent==CARRIER.parent and ROOT.parent.is_dir()
             and not ROOT.parent.is_symlink(),"fixed existing parent directory")
        read_exact(PY,PY_PIN,64*1024*1024,False)
        raw=read_exact(CARRIER,PIN,1024*1024,True);c=parse(raw)
        need(set(c)=={"schema","repository","proposed_prefix","scope","files"}
             and c["schema"]=="immutable-source-part-v1"
             and c["repository"]=="TrillionniumFoundation/hepta-runtime"
             and c["proposed_prefix"]==PREFIX,"whole original source-part binding")
        fs=c["files"];need(type(fs) is list and len(fs)==22,"all22 original text files")
        prepared={};json_files={};python_files=[]
        for f in fs:
            need(type(f) is dict and set(f)=={"path","content"}
                 and type(f["path"]) is str and type(f["content"]) is str,"original text file fields")
            n=f["path"];p=Path(n)
            need(not p.is_absolute() and str(p)==n and len(p.parts)==2
                 and p.parts[0] in ("source_v1","control_v1","preparation")
                 and ".." not in p.parts and n not in prepared,"unique fixed text location")
            b=f["content"].encode("utf-8")
            need(len(b)<262144,"bounded original source text");prepared[n]=b
            if n.endswith(".py"):
                need(p.parts[0]=="source_v1","scientific Python text stays source only")
                ast.parse(f["content"],filename=n);python_files.append(n)
            elif n.endswith(".json"):json_files[n]=parse(b)
            else:need(n=="source_v1/METHOD_AND_SCOPE.zh-CN.md","only original text explanation")
        need(sum(len(b) for b in prepared.values())==130934
             and len(python_files)==11 and len(json_files)==10,"exact original package extent")
        need(ident(prepared["source_v1/SOURCE_SEAL.json"])==SEAL,"unchanged scientific seal")
        seal=json_files["source_v1/SOURCE_SEAL.json"]
        need(len(seal["files"])==18
             and all(Path(n).name==n and n not in ("",".","..") for n in seal["files"]),
             "flat original sealed members")
        need(set(prepared)=={"source_v1/"+n for n in seal["files"]}
             |{"source_v1/SOURCE_SEAL.json"}|set(EXTRAS),"complete exact original22 members")
        for n,p in seal["files"].items():need(ident(prepared["source_v1/"+n])==p,"sealed source identity")
        for n,p in EXTRAS.items():need(ident(prepared[n])==p,"original control/preparation bytes")
        req=json_files["control_v1/REQUEST.json"]
        need(req["schema"]=="belief-CB85-one-parent-capture-request-v1"
             and req["stage"]=="CAPTURE_A_ONLY" and req["source_directory"]==str(ROOT/"source_v1")
             and req["run_root"]==str(ROOT/"capture_attempt_v1")
             and req["evidence_directory"]==str(ROOT/"capture_attempt_v1/evidence")
             and req["source_seal"]==SEAL,"same scientific request and uncreated attempt paths")
        need(req["python"]==dict(PY_PIN,path=str(PY)),"same original interpreter request")
        hreq=json_files["control_v1/H_REQUEST_PENDING_GO.json"]
        need(hreq["host"]=="rog" and hreq["executable"]==str(PY)
             and hreq["cwd"]==str(ROOT) and str(ROOT/"control/REQUEST.json") in hreq["args"][3]
             and hreq["idempotency_key"]=="wsp-belief-cb85-capture-20261215-5177-v1",
             "explicit unchanged control_v1 to control directory mapping")
        statv=os.statvfs(ROOT.parent)
        need(statv.f_bavail*statv.f_frsize>=32*1024**2,"bounded staging disk reserve")
        ROOT.mkdir(mode=0o700,parents=False,exist_ok=False);claimed=True;sync(ROOT.parent)
        for d in ("source_v1","control","preparation"):(ROOT/d).mkdir(mode=0o700);sync(ROOT)
        mappings={}
        for n,b in prepared.items():
            target="control/"+Path(n).name if n.startswith("control_v1/") else n
            put(ROOT/target,b);written[target]=ident(b);mappings[n]=target
        need({p.name for p in (ROOT/"source_v1").iterdir()}==set(seal["files"])|{"SOURCE_SEAL.json"},
             "exact sealed source directory after write")
        for target,pin in written.items():read_exact(ROOT/target,pin,1024*1024,False)
        need(not (ROOT/"capture_attempt_v1").exists(),"science attempt remains uncreated")
        need(time.monotonic()-start<10,"staging finishes inside alarm bound")
        result={"status":"STAGED_EXACT_CB85_SOURCE_NO_CAPTURE_EXECUTION",
          "carrier":PIN,"source_seal":SEAL,"scientific_request":REQUEST,
          "files":written,"source_to_target_mapping":mappings,
          "written_files":len(written),"written_payload_bytes":sum(x["bytes"] for x in written.values()),
          "python_AST_parsed_files":python_files,"JSON_parsed_files":sorted(json_files),
          "Python_source_imports":0,"Python_source_execution":0,"children_created":0,
          "original_model_input_reads":0,"models_decoded":0,"forward_calls":0,"capture_runs":0,
          "new_world_seed_DP_native_solver_training":0,"ref_updates":0,"no_retry":True,
          "wall_seconds":time.monotonic()-start,"cpu_seconds":time.process_time()-cpu0}
        dump(ROOT/"STAGED.json",result)
        print(json.dumps({"status":result["status"],"written_files":len(written),
             "source_seal":SEAL,"scientific_request":REQUEST,"children_created":0}),flush=True)
    except BaseException as e:
        if claimed:
            try:dump(ROOT/"STAGING_FAILURE.json",{"error":type(e).__name__,"message":str(e),
                 "written":written,"no_retry":True,"science_dispatched":False})
            except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
