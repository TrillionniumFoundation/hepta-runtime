"""Create-only frozen Belief projection source stage. No scientific imports or child."""
from pathlib import Path
import ast,hashlib,json,os,resource,signal,stat,sys,time
ROOT=Path("/home/qian-qi/wsp_belief_projection_t6_actual_20261215_5177_v1")
CARRIER={"bytes":323642,"sha256":"861b4a27911f25f2246a0cd67ba0e818c1a5946cd8e7960fc123ec40942352b8"}
SEAL={"bytes":5673,"sha256":"4fd985c5c8f4a9abd7e7c58346c2f749e3a0340988fe94ad2f379fdc3454d00d"}
EXTRAS={
  "control/QUALIFY_REQUEST.json": {
    "bytes": 1314,
    "sha256": "cbaf68abeb49109afb326c3f41e93ae774a5bf9357711a8f440b4ec681785246"
  },
  "control/ACTUAL_REQUEST.json": {
    "bytes": 4242,
    "sha256": "068e3dd81d5372280b433b3e2f0e2eddbe3ae09f785d5d2ccf4c060462de6dce"
  },
  "control/H_QUALIFY_PENDING_GO.json": {
    "bytes": 1036,
    "sha256": "9eab7ac32f6193a0a7b02f2e4c65d86189db71f29cfa942c037c551441f049db"
  },
  "control/H_ACTUAL_PENDING_GO.json": {
    "bytes": 1036,
    "sha256": "b5eecf103fb31498e2e213a678f48d94299c94e842c3547ab7de4829db029cce"
  },
  "preparation/PREPARATION_STATUS.json": {
    "bytes": 1363,
    "sha256": "3fe9921fab0ef36fc8830500c60eec0c45d856d2a827795ce1180bf8156893c9"
  }
}
PY=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
PY_PIN={"bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"}
PREFIX="examples/wsp_observable_head_realization_v1/belief_projection_t6_actual_v1"
def need(x,message):
    if not x:raise ValueError(message)
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def parse(b):
    def pairs(items):
        d={}
        for k,v in items:need(k not in d,"duplicate JSON key");d[k]=v
        return d
    def bad(_):raise ValueError("nonfinite JSON constant")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def sid(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read_exact(p,pin,cap):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_size==pin["bytes"]<=cap,
                            "bounded pinned regular file")
        h=hashlib.sha256();n=0
        while True:
            b=os.read(fd,65536)
            if not b:break
            n+=len(b);need(n<=pin["bytes"],"bounded exact read");h.update(b)
        need(sid(st)==sid(os.fstat(fd))==sid(p.lstat()),"stable exact input")
        need({"bytes":n,"sha256":h.hexdigest()}==pin,"whole exact file SHA")
    finally:os.close(fd)
def put(path,b):
    with path.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    sync(path.parent)
def dump(path,obj):put(path,(json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode())
def main():
    begin=time.monotonic();cpu0=time.process_time();os.umask(0o077)
    need(sys.version_info[:3]==(3,12,16) and Path(sys.executable).resolve()==PY.resolve(),
         "prebound original CPython")
    need(0 in os.sched_getaffinity(0),"fixed existing CPU0");os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_AS,(256*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(5,6))
    resource.setrlimit(resource.RLIMIT_FSIZE,(1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    def alarm(*_):raise TimeoutError("source stage deadline")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(10)
    claimed=False;written={}
    try:
        read_exact(PY,PY_PIN,64*1024*1024)
        raw=sys.stdin.buffer.read(1024*1024+1)
        need(identity(raw)==CARRIER,"exact immutable source carrier stdin")
        carrier=parse(raw)
        need(set(carrier)=={"schema","repository","proposed_prefix","scope","files"}
             and carrier["schema"]=="immutable-source-part-v1"
             and carrier["repository"]=="TrillionniumFoundation/hepta-runtime"
             and carrier["proposed_prefix"]==PREFIX,"complete exact source carrier namespace")
        rows=carrier["files"];need(type(rows) is list and len(rows)==45,"all45 frozen files")
        prepared={};jsons={};python=[];markdown=[]
        for row in rows:
            need(type(row) is dict and set(row)=={"path","content"}
                 and type(row["path"]) is str and type(row["content"]) is str,"text source member fields")
            name=row["path"];p=Path(name)
            need(not p.is_absolute() and str(p)==name and len(p.parts)==2
                 and p.parts[0] in ("source_v1","control","preparation") and ".." not in p.parts
                 and name not in prepared,"fixed unique relative source member")
            b=row["content"].encode("utf-8")
            need(0<len(b)<262144,"bounded source member");prepared[name]=b
            if name.endswith(".py"):
                need(p.parts[0]=="source_v1","Python stays within source")
                ast.parse(row["content"],filename=name);python.append(name)
            elif name.endswith(".json"):jsons[name]=parse(b)
            else:
                need(name in ("source_v1/README.md","source_v1/THEOREMS.zh-CN.md",
                     "source_v1/ABLATION_DESIGN.zh-CN.md","source_v1/EXECUTION.zh-CN.md"),
                     "exact four explanatory markdown files")
                markdown.append(name)
        need(sum(map(len,prepared.values()))==301601 and len(python)==19
             and len(jsons)==22 and len(markdown)==4,"exact source payload and syntax counts")
        need(identity(prepared["source_v1/SOURCE_SEAL.json"])==SEAL,"whole new source seal")
        seal=jsons["source_v1/SOURCE_SEAL.json"]
        need(seal["schema"]=="CB85-executable-two-phase-source-seal-v1"
             and len(seal["files"])==39 and all(Path(n).name==n for n in seal["files"]),
             "complete flat scientific source seal")
        need(set(prepared)=={"source_v1/"+n for n in seal["files"]}
             |{"source_v1/SOURCE_SEAL.json"}|set(EXTRAS),"exact source and control closure")
        for n,pin in seal["files"].items():
            need(identity(prepared["source_v1/"+n])==pin,"sealed source member SHA")
        for n,pin in EXTRAS.items():need(identity(prepared[n])==pin,"frozen control/preparation SHA")
        q=jsons["control/QUALIFY_REQUEST.json"];a=jsons["control/ACTUAL_REQUEST.json"]
        for phase,r,suffix in (("QUALIFY",q,"qualification_attempt_v1"),("ACTUAL",a,"actual_attempt_v1")):
            need(r["schema"]=="CB85-Belief-projection-one-phase-request-v1" and r["phase"]==phase
                 and r["source_directory"]==str(ROOT/"source_v1")
                 and r["source_seal"]==SEAL and r["run_root"]==str(ROOT/suffix)
                 and r["evidence_directory"]==str(ROOT/suffix/"evidence")
                 and r["python"]==dict(PY_PIN,path=str(PY)) and r["cpu_affinity"]==[0],
                 "fixed one-phase executable source and owned output paths")
            h=jsons["control/H_"+phase+"_PENDING_GO.json"]
            need(h["host"]=="rog" and h["executable"]==str(PY) and h["cwd"]==str(ROOT)
                 and h["idempotency_key"]==r["request_id"]
                 and h["timeout_seconds"]==r["limits"]["outer_seconds"]
                 and h["memory_max_bytes"]==r["limits"]["memory_bytes"]
                 and h["cpu_quota_percent"]==100
                 and h["args"][:3]==["-I","-B","-c"]
                 and str(ROOT/"control"/(phase+"_REQUEST.json")) in h["args"][3],
                 "unchanged pending H request")
        need(a["qualification"]["request"]==EXTRAS["control/QUALIFY_REQUEST.json"]
             and a["qualification"]["expected_qualification"]==
                 identity(prepared["source_v1/QUALIFICATION_EXPECTED.json"])
             and a["qualification"]["run_root"]==q["run_root"] and q["dependency_paths"]==[],
             "prebound distinct qualification phase and deterministic expected artifact")
        need(ROOT.parent.is_dir() and not ROOT.parent.is_symlink(),"existing fixed parent")
        v=os.statvfs(ROOT.parent);need(v.f_bavail*v.f_frsize>=32*1024*1024,"staging disk reserve")
        ROOT.mkdir(mode=0o700,parents=False,exist_ok=False);claimed=True;sync(ROOT.parent)
        for n in ("source_v1","control","preparation"):(ROOT/n).mkdir(mode=0o700);sync(ROOT)
        put(ROOT/"ORIGINAL_CARRIER.json",raw);written["ORIGINAL_CARRIER.json"]=identity(raw)
        for name,b in prepared.items():put(ROOT/name,b);written[name]=identity(b)
        for name,pin in written.items():read_exact(ROOT/name,pin,1024*1024)
        need(set(p.name for p in (ROOT/"source_v1").iterdir())==set(seal["files"])|{"SOURCE_SEAL.json"}
             and not (ROOT/"qualification_attempt_v1").exists()
             and not (ROOT/"actual_attempt_v1").exists(),"exact source and both unlaunched phase roots")
        need(time.monotonic()-begin<10,"bounded staging completion")
        result={"status":"STAGED_EXACT_CB85_BELIEF_EXECUTABLE_SOURCE_NO_PHASE_EXECUTED",
          "carrier":CARRIER,"carrier_Git_blob":"fbea7681e09b97d46ea5eab26b02dcb1102b938a",
          "source_seal":SEAL,"files":written,"original_bundle_files":45,"written_files":46,
          "original_bundle_payload_bytes":301601,"written_payload_bytes":625243,
          "python_AST_files":python,"JSON_parsed_files":sorted(jsons),"markdown_files":markdown,
          "qualification_request":EXTRAS["control/QUALIFY_REQUEST.json"],
          "actual_request":EXTRAS["control/ACTUAL_REQUEST.json"],
          "scientific_source_imports":0,"scientific_source_execution":0,
          "original_model_or_data_reads":0,"head_or_Actor_calls":0,"children_created":0,
          "phase_requests_dispatched":0,"ref_updates":0,"no_retry":True,
          "wall_seconds":time.monotonic()-begin,"cpu_seconds":time.process_time()-cpu0}
        dump(ROOT/"STAGED.json",result)
        print(json.dumps({"status":result["status"],"source_seal":SEAL,
          "written_files":46,"children_created":0,"phase_requests_dispatched":0}),flush=True)
    except BaseException as exc:
        if claimed:
            try:dump(ROOT/"STAGING_FAILURE.json",{"status":"SOURCE_STAGE_FAILED_OR_INDETERMINATE",
               "error_type":type(exc).__name__,"error":str(exc),"files_written":written,
               "no_retry":True,"scientific_source_execution":0,"children_created":0})
            except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
