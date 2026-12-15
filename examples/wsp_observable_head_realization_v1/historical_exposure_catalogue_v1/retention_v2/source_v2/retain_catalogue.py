"""Copy original exposure-catalogue records/manifests; never recompute a signature."""
from pathlib import Path,PurePosixPath
import argparse,hashlib,json,os,resource,signal,stat,sys,time,traceback,zipfile
MAX_FILE=4*1024**2
ROOT=Path("/home/qian-qi/wsp_history_catalogue_retention_20261215_5177_v2")
def need(ok,msg):
    if not ok:raise ValueError(msg)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def parse(b):
    def pairs(xs):
        d={}
        for k,v in xs:need(k not in d,"duplicate JSON metadata key");d[k]=v
        return d
    def bad(x):raise ValueError("nonfinite JSON metadata")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def stable(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read(path,pin,cap=MAX_FILE):
    p=Path(path);need(p.is_absolute(),"absolute original path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_size==pin["bytes"]<=cap,
                              "bounded regular exact original file")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        need(stable(before)==stable(os.fstat(fd))==stable(p.lstat()),"stable retained original")
        need(identity(b)=={"bytes":pin["bytes"],"sha256":pin["sha256"]},"complete original SHA")
        return b
    finally:os.close(fd)
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def save(root,name,obj):
    b=canonical(obj)+b"\n"
    with (root/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(root);return identity(b)
def main():
    p=argparse.ArgumentParser();p.add_argument("--request",required=True,type=Path)
    p.add_argument("--bytes",required=True,type=int);p.add_argument("--sha256",required=True);a=p.parse_args()
    raw=read(a.request,{"bytes":a.bytes,"sha256":a.sha256},1024**2);r=parse(raw)
    need(r["schema"]=="history-catalogue-retention-request-v2" and Path(r["root"])==ROOT,"fixed archive request")
    need(list(sys.version_info[:3])==[3,12,16] and Path(sys.executable).resolve()==Path(r["python"]["path"]).resolve(),
         "existing pinned CPython")
    read(r["python"]["path"],r["python"],64*1024**2)
    need(r["cpu_affinity"]==[0] and 0 in os.sched_getaffinity(0),"fixed available CPU0")
    os.sched_setaffinity(0,{0});os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_AS,(128*1024**2,128*1024**2))
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024**2,16*1024**2))
    def expire(*_):raise TimeoutError("byte-retention alarm25")
    signal.signal(signal.SIGALRM,expire);signal.alarm(25)
    start=time.monotonic();cpu=time.process_time()
    here=Path(__file__).resolve().parent
    need(here==ROOT/"source_v2" and set(r["source_files"])=={"retain_catalogue.py","PINS.json","PLAN.json"}
         and set(x.name for x in here.iterdir())==set(r["source_files"]),"exact isolated source set")
    for n,pin in r["source_files"].items():read(here/n,pin,1024**2)
    pins=parse(read(here/"PINS.json",r["source_files"]["PINS.json"],1024**2));files=pins["files"]
    need(len(files)==pins["summary"]["members"]==17 and
         sum(p["bytes"] for p in files.values())==pins["summary"]["bytes"]==4427610,"frozen exact byte extent")
    out=Path(r["out"]);need(out==ROOT/"attempt_v1","single new archive attempt")
    v=os.statvfs(ROOT);need(v.f_bavail*v.f_frsize>=32*1024**2,"32MiB reserve")
    out.mkdir(mode=0o700,parents=False,exist_ok=False);syncdir(ROOT)
    counts={"original_members_copied":0,"original_member_bytes":0,"ZIP_members_verified":0,
            "original91_objects_read":0,"HTTP":0,"catalogue_signature_calls":0,"new_world":0,
            "new_seed":0,"model":0,"DP":0,"solver":0}
    def check():need(time.monotonic()-start<=20,"archive work deadline20")
    save(out,"STARTED.json",{"request":identity(raw),"pid":os.getpid(),"source_files":r["source_files"],
          "scope":"copy17 original records/manifests only; no original input91 recovery or signature scan"})
    metadata={}
    try:
        zip_path=out/"ORIGINAL_CATALOGUE_EVIDENCE.zip"
        with zip_path.open("xb") as f:
            with zipfile.ZipFile(f,"w",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
                for name,pin in sorted(files.items()):
                    check();rel=PurePosixPath(name)
                    need(not rel.is_absolute() and ".." not in rel.parts and str(rel)==name,"fixed safe member")
                    b=read(pin["path"],pin)
                    zi=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));zi.create_system=3
                    zi.external_attr=(stat.S_IFREG|0o600)<<16;z.writestr(zi,b)
                    counts["original_members_copied"]+=1;counts["original_member_bytes"]+=len(b)
                    if "/catalogue/" not in name:metadata[name]=b
            f.flush();os.fsync(f.fileno())
        syncdir(out)
        # Only these original control records are parsed, not any catalogue line.
        pre="original_attempt/evidence/"
        result=parse(metadata[pre+"RESULTS.json"]);proof=parse(metadata[pre+"CATALOGUE_CERTIFICATE.json"])
        complete=parse(metadata[pre+"COMPLETE.json"]);owner=parse(metadata["original_attempt/OWNER_RESULT.json"])
        manifest=parse(metadata[pre+"RETAINED_INPUT_AND_CATALOGUE_MANIFEST.json"])
        inpin=parse(metadata["original_source/INPUT_PINS.json"]);seal=parse(metadata["original_source/SOURCE_SEAL.json"])
        original_request=parse(metadata["original_control/REQUEST_FROZEN.json"])
        result_pin={k:files[pre+"RESULTS.json"][k] for k in ("bytes","sha256")}
        request_pin={k:files["original_control/REQUEST_FROZEN.json"][k] for k in ("bytes","sha256")}
        need(complete["status"]==result["status"]=="COMPLETE_BOUND_HISTORY_CATALOGUE" and
             complete["work_completed"] is True and complete["results"]==result_pin,"complete original result")
        need(owner["status"]=="CHILD_SUCCEEDED" and owner["reaped"] is True and owner["exit_code"]==0 and
             owner["results"]==result_pin and owner["request"]==request_pin and
             result["request"]==request_pin,"original successful owner/result/request chain")
        need(result["schema"]=="history-exposure-catalogue-result-v1" and
             proof["schema"]=="complete-bound-history-catalogue-v1","exact original metadata schemas")
        need(result["original_public_occurrences"]==proof["original_occurrences"]==4160,
             "separate original result/proof occurrence keys agree")
        for obj in (result,proof):
            need(obj["unique_physical_signatures"]==3376 and obj["duplicate_occurrences"]==784 and
                 obj["arbitrary_external_history_coverage"] is False,
                 "original recorded source-union-only counts")
        need(result["source_union_complete"] is True and result["new_holdout_generated"] is False and
             result["new_seed_draws"]==result["forward_calls"]==result["DP_calls"]==0,"no new original holdout/science claim")
        for n,pin in result["catalogue_outputs"].items():
            copied={k:files[pre+"catalogue/"+n][k] for k in ("bytes","sha256")}
            need(pin==proof["outputs"][n]==copied and manifest["files"]["catalogue/"+n]==pin,
                 "three original catalogue artifact identity chain")
        need(manifest["file_count"]==len(manifest["files"]) and
             manifest["total_bytes"]==sum(p["bytes"] for p in manifest["files"].values()),
             "full original manifest accounting")
        for n in ("CATALOGUE_CERTIFICATE.json","SIGNATURE_SOURCE_AUDIT.json","STARTED.json"):
            need(manifest["files"][n]==identity(metadata[pre+n]),"retained proof member in complete original manifest")
        need(identity(metadata["original_source/INPUT_PINS.json"])==result["input_pins"]==
             original_request["input_pins"],"complete original input manifest copied unchanged")
        need(identity(metadata["original_source/SOURCE_SEAL.json"])==original_request["source_seal"],
             "complete original source seal copied unchanged")
        source_input=next(x for x in seal["files"] if x["path"]=="INPUT_PINS.json")
        need(source_input["bytes"]==result["input_pins"]["bytes"] and
             source_input["sha256"]==result["input_pins"]["sha256"],"original source seal binds original input pins")
        check()
        with zipfile.ZipFile(zip_path,"r") as z:
            need(len(z.infolist())==17 and set(z.namelist())==set(files),"exact ZIP members no duplicate")
            for name,pin in sorted(files.items()):
                check();need(identity(z.read(name))=={k:pin[k] for k in ("bytes","sha256")},"all ZIP original bytes verified")
                counts["ZIP_members_verified"]+=1
        need(counts["original_members_copied"]==counts["ZIP_members_verified"]==17 and
             counts["original_member_bytes"]==4427610,"complete original byte retention")
        h=hashlib.sha256()
        with zip_path.open("rb") as f:
            while b:=f.read(65536):check();h.update(b)
        check();res={"status":"COMPLETE_ORIGINAL_EXPOSURE_CATALOGUE_RETENTION",
           "archive":{"path":str(zip_path),"bytes":zip_path.stat().st_size,"sha256":h.hexdigest()},
           "members":files,"counts":counts,"original_recorded_counts":pins["expected_recorded_counts"],
           "independent_signature_or_association_audit_performed":False,
           "all91_original_inputs_referenced_not_recopied":True,"request":identity(raw),
           "wall_seconds":time.monotonic()-start,"CPU_seconds":time.process_time()-cpu,
           "old_attempt_modified":False,"no_ref_update":True,"partial_outputs_preserved":True}
        pin=save(out,"RESULTS.json",res);save(out,"COMPLETE.json",{"status":res["status"],"RESULTS":pin,"counts":counts})
        print(json.dumps({"status":res["status"],"RESULTS":pin,"archive":res["archive"]}),flush=True)
    except BaseException as e:
        try:save(out,"FAILURE.json",{"status":"FAILED_OR_PARTIAL_RETENTION","error":type(e).__name__,
             "message":str(e),"traceback":traceback.format_exc(),"counts":counts,"no_retry":True})
        except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
