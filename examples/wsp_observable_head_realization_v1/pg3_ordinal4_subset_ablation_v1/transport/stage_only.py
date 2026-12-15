"""Create-only six-subset source/control/retention staging and byte identities. No scientific imports."""
from pathlib import Path
import argparse,hashlib,json,os,resource,signal,stat,sys,time,traceback

ROOT=Path("/home/qian-qi/wsp_pg3_ordinal4_subsets_20261215_5177_v1")
SEAL={"bytes":3970,"sha256":"b82bbb13b08de5bb86d21e8e543e705791941f628c1c991458020a7b3be6c4c3"}
PYTHON={"path":"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12",
        "bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"}
INPUT_CHECKS=275
INPUT_BYTES=244295248
STAGED_FILES=35
START=time.monotonic()
COST={"scientific_imports":0,"numpy_imports":0,"input_array_decodes":0,"qualification_runs":0,
      "training_steps":0,"model_calls":0,"value_risk_DP":0,"solver_calls":0,"provider_calls":0,
      "children_spawned":0,"old_owner_restarts":0,"bytes_hashed":0,"identity_checks_started":0,
      "identity_checks_completed":0,"source_control_files_written":0}

def need(ok,message):
    if not ok: raise ValueError(message)
def clock():
    need(time.monotonic()-START<=50,"fixed byte-stage acceptance deadline")
def identity(b): return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def js(b):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON metadata key");d[k]=v
        return d
    def bad(_):raise ValueError("nonfinite JSON metadata")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def stable(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def stream_check(path,pin,limit,keep=False):
    clock();p=Path(path);need(p.is_absolute(),"absolute bounded input")
    need(type(pin["bytes"]) is int and 0<=pin["bytes"]<=limit<=64*1024**2,"input cap")
    COST["identity_checks_started"]+=1;COST["last_checked_path"]=str(p)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    pieces=[];n=0;h=hashlib.sha256()
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size==pin["bytes"],"regular exact input size")
        while True:
            clock();block=os.read(fd,65536)
            if not block:break
            n+=len(block);need(n<=limit,"stream cap");h.update(block)
            COST["bytes_hashed"]+=len(block)
            if keep:pieces.append(block)
        after=os.fstat(fd)
        need(stable(before)==stable(after)==stable(p.lstat()),"independently stable original file")
        need({"bytes":n,"sha256":h.hexdigest()}=={"bytes":pin["bytes"],"sha256":pin["sha256"]},
             "whole original identity")
        COST["identity_checks_completed"]+=1
        record={"path":str(p),"bytes":n,"sha256":h.hexdigest(),
                "dev":str(after.st_dev),"inode":str(after.st_ino),
                "mtime_ns":str(after.st_mtime_ns),"ctime_ns":str(after.st_ctime_ns)}
        return record,(b"".join(pieces) if keep else None)
    finally:os.close(fd)
def fsyncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def put(name,b):
    rel=Path(name)
    need(not rel.is_absolute() and ".." not in rel.parts and len(b)<=1024**2,"owned bounded output")
    p=ROOT/rel;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    fsyncdir(p.parent);return identity(b)
def save(name,obj):return put(name,canonical(obj)+b"\n")

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--carrier",required=True,type=Path)
    ap.add_argument("--bytes",required=True,type=int);ap.add_argument("--sha256",required=True)
    a=ap.parse_args()
    os.umask(0o077)
    need(sys.version_info[:3]==(3,12,16) and Path(sys.executable).resolve()==Path(PYTHON["path"]).resolve(),
         "bound existing Python path/version")
    need(0 in os.sched_getaffinity(0),"fixed CPU0 available")
    os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,256*1024**2))
    resource.setrlimit(resource.RLIMIT_CPU,(20,20))
    def alarm(*_):raise TimeoutError("byte-stage alarm55")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(55)
    made=False;records=[];written={}
    try:
        carrier_pin={"bytes":a.bytes,"sha256":a.sha256}
        _,raw=stream_check(a.carrier,carrier_pin,1024**2,True);c=js(raw)
        need(c["schema"]=="pg3-six-subsets-create-only-staging-v1" and
             c["root"]==str(ROOT) and c["source_seal"]==SEAL and c["python"]==PYTHON,
             "exact staging contract/root/ELF/seal")
        need(len(c["files"])==STAGED_FILES and len({f["path"] for f in c["files"]})==STAGED_FILES,
             "all35 unique source/control/retention files")
        need(len(c["original_file_checks"])==INPUT_CHECKS and
             len({r["path"] for r in c["original_file_checks"]})==INPUT_CHECKS and
             sum(r["bytes"] for r in c["original_file_checks"])==INPUT_BYTES,
             "exact275 original/support byte checks")
        filemap={}
        for f in c["files"]:
            rel=Path(f["path"]);need(len(rel.parts)==2 and rel.parts[0] in ("source_v1","control_v1","retention_v1")
                and ".." not in rel.parts,"only fixed new source/control/retention leaves")
            b=f["content"].encode()
            need(identity(b)=={"bytes":f["bytes"],"sha256":f["sha256"]},"carrier text identity")
            filemap[f["path"]]=b
        need(identity(filemap["source_v1/SOURCE_SEAL.json"])==SEAL,"fixed29-file subset source seal")
        seal=js(filemap["source_v1/SOURCE_SEAL.json"])
        expected_source={"source_v1/"+n for n in seal["files"]}|{"source_v1/SOURCE_SEAL.json"}
        need({p for p in filemap if p.startswith("source_v1/")}==expected_source
             and len(expected_source)==29,"source directory exact sealed set")
        for n,pin in seal["files"].items():need(identity(filemap["source_v1/"+n])==pin,"sealed source bytepin")
        need(c["all_current_scientific_runs"]==0,"stage creates no scientific claim")
        fs=os.statvfs(ROOT.parent);need(fs.f_bavail*fs.f_frsize>=384*1024**2,"phase reserve before staging")
        ROOT.mkdir(mode=0o700,parents=False,exist_ok=False);made=True;fsyncdir(ROOT.parent)
        save("STAGE_STARTED.json",{"carrier":carrier_pin,"source_seal":SEAL,"counts":dict(COST),
             "pid":os.getpid(),"no_science_or_child":True,"no_retry":True,
             "maximum_wall_seconds":60,"elapsed_seconds":time.monotonic()-START})
        observed_profile=None
        input_bytes_before=COST["bytes_hashed"]
        for r in c["original_file_checks"]:
            take=r["path"]==c["profile_original_path"]
            rec,b=stream_check(r["path"],r,r["read_cap_bytes"],take);rec["roles"]=r["roles"];records.append(rec)
            if take:observed_profile=js(b)
        need(len(records)==INPUT_CHECKS and COST["bytes_hashed"]-input_bytes_before==INPUT_BYTES,
             "all input/support hash reads complete")
        need(observed_profile==c["expected_profile"],"retained exact original numerical metadata")
        need(any(r["path"]==PYTHON["path"] and r["sha256"]==PYTHON["sha256"] for r in records),
             "current bound interpreter ELF hashed")
        for name,b in filemap.items():
            clock();pin=put(name,b);written[name]=pin
            readback,_=stream_check(ROOT/name,pin,1024**2)
            COST["source_control_files_written"]+=1
        need(COST["source_control_files_written"]==STAGED_FILES and
             set(p.name for p in (ROOT/"source_v1").iterdir())==
             {Path(p).name for p in expected_source},"all source files exact and read back")
        for n in ("qualify_attempt_v1","subsets_attempt_v1","original_retention_attempt_v1"):
            need(not (ROOT/n).exists(),"no qualification or scientific attempt created")
        audit=save("INPUT_IDENTITY_AUDIT.json",{"files":records,"snapshot_scope":"per-file stable whole SHA, not atomic across files",
             "no_array_or_source_import":True,"total_original_and_support_bytes":INPUT_BYTES})
        clock();accepted=time.monotonic()-START
        receipt={"schema":"pg3-six-subsets-byte-stage-receipt-v1",
          "status":"SOURCE_CONTROL_AND_ORIGINAL_BYTES_READY_NEW_SCIENCE_ZERO","carrier":carrier_pin,
          "source_seal":SEAL,"root":str(ROOT),"files":written,"input_audit":audit,
          "role_counts":c["role_counts"],"original_support_identity_checks":INPUT_CHECKS,
          "original_support_bytes":INPUT_BYTES,"counts":dict(COST),"CPU_affinity":sorted(os.sched_getaffinity(0)),
          "scientific_dispatch_performed":False,"qualification_request_only_staged":True,
          "no_current_numpy_import_or_model_ready_claim":True,
          "wall_seconds_before_receipt":accepted,"CPU_seconds":time.process_time(),
          "required_next":"root reviews stage; QUALIFY, SUBSETS and archive retention each need their own explicit GO"}
        pin=save("STAGE_RECEIPT.json",receipt)
        print(json.dumps({"status":receipt["status"],"receipt":pin,"root":str(ROOT)}),flush=True)
    except BaseException as err:
        failure={"status":"STAGE_FAILED_OR_INTERRUPTED","error":type(err).__name__,"message":str(err),
          "traceback":traceback.format_exc(),"counts":dict(COST),"files_written":written,
          "input_checks_completed":len(records),"elapsed_seconds":time.monotonic()-START,
          "scientific_dispatch_performed":False,"no_retry":True}
        if made:
            try:save("STAGE_FAILURE.json",failure)
            except BaseException:pass
        print(json.dumps(failure),flush=True);raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
