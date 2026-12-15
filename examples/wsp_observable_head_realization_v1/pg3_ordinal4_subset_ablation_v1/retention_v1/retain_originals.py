"""Create-only byte-for-byte retention of completed PG3 A/B phase directories."""
from pathlib import Path
import argparse,datetime,hashlib,json,os,resource,signal,stat,sys,time,traceback,zipfile
MAX_INPUT=16*1024**2
MAX_SOURCE=1024**2
MAX_ARCHIVE=32*1024**2
MAX_FILES=451
OUTPUT_RESERVE=64*1024**2
def need(ok,msg):
    if not ok:raise ValueError(msg)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def parse(b):
    def pairs(xs):
        d={}
        for k,v in xs:need(k not in d,"duplicate JSON key");d[k]=v
        return d
    def bad(x):raise ValueError("nonfinite JSON constant")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def stable(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read(path,pin,cap=MAX_INPUT):
    p=Path(path);need(p.is_absolute(),"absolute original path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_size==pin["bytes"]<=cap,"bounded exact regular file")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        need(stable(a)==stable(os.fstat(fd))==stable(p.lstat()) and ident(b)==pin,"whole stable original bytes")
        return b
    finally:os.close(fd)
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def save(root,name,obj):
    b=canonical(obj)+b"\n";p=root/name
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(root);return ident(b)
def full_file_set(root):
    need(root.is_absolute() and not root.is_symlink() and root.is_dir(),"fixed original phase directory")
    found=set();dirs=0
    for path,ds,fs in os.walk(root,followlinks=False):
        dirs+=1;need(dirs<=256,"bounded original directories")
        for name in ds:
            p=Path(path)/name;need(not p.is_symlink(),"no original directory symlink")
        for name in fs:
            p=Path(path)/name
            need(not p.is_symlink() and stat.S_ISREG(p.lstat().st_mode),"no symlink/special original member")
            found.add(p.relative_to(root).as_posix());need(len(found)<=MAX_FILES,"bounded original regular files")
    return found
def main():
    p=argparse.ArgumentParser();p.add_argument("--request",required=True,type=Path)
    p.add_argument("--sha256",required=True);p.add_argument("--bytes",required=True,type=int);a=p.parse_args()
    rr=read(a.request,{"bytes":a.bytes,"sha256":a.sha256},MAX_SOURCE);r=parse(rr)
    need(r["schema"]=="completed-PG3-original-retention-request-v1","retention request")
    need(list(sys.version_info[:3])==[3,12,16],"frozen existing Python")
    read(r["python"]["path"],{k:r["python"][k] for k in ("bytes","sha256")},64*1024**2)
    need(Path(sys.executable).resolve()==Path(r["python"]["path"]).resolve(),"actual original Python executable")
    need(len(r["cpu_affinity"])==1 and set(r["cpu_affinity"])<=os.sched_getaffinity(0),"one existing CPU")
    os.sched_setaffinity(0,set(r["cpu_affinity"]));os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,256*1024**2))
    resource.setrlimit(resource.RLIMIT_CPU,(20,20))
    def alarm(*_):raise TimeoutError("retention alarm55")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(55)
    start=time.monotonic();cpu=time.process_time()
    here=Path(__file__).resolve().parent
    need(set(x.name for x in here.iterdir())=={"retain_originals.py","RETENTION_PINS.json","RETENTION_PLAN.json"},
         "exact isolated retention source directory")
    need(set(r["source_files"])=={"retain_originals.py","RETENTION_PINS.json","RETENTION_PLAN.json"},"complete retention source pins")
    for name,pin in r["source_files"].items():read(here/name,pin,MAX_SOURCE)
    pins=parse(read(here/"RETENTION_PINS.json",r["source_files"]["RETENTION_PINS.json"],MAX_SOURCE))
    need(set(pins["phases"])=={"A","B"} and pins["summary"]["files"]==451,"complete fixed old phase extent")
    out=Path(r["out"]);need(out.is_absolute() and str(out)==r["allowed_unique_out"],"unique independent retention output")
    vfs=os.statvfs(out.parent);need(vfs.f_bavail*vfs.f_frsize>=OUTPUT_RESERVE,"64MiB output reserve")
    out.mkdir(mode=0o700,parents=False,exist_ok=False);syncdir(out.parent)
    counts={"original_files_read":0,"original_bytes_read":0,"zip_members_verified":0,"zip_bytes_verified":0,
            "archive_files":0,"control_metadata_reads":0,"control_metadata_bytes":0,"model":0,"DP":0,"training":0,"new_world":0,"new_seed":0}
    def check():need(time.monotonic()-start<=50,"retention work deadline50")
    save(out,"STARTED.json",{"request":ident(rr),"utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
         "pid":os.getpid(),"counts":dict(counts),"scope":"original bytes only; no scientific replay"})
    try:
        archives={}
        for phase in ("A","B"):
            check();entry=pins["phases"][phase];root=Path(entry["root"]);files=entry["files"]
            need(full_file_set(root)==set(files),"complete original directory equals frozen whitelist")
            complete=parse(read(root/"evidence/COMPLETE.json",files["evidence/COMPLETE.json"]))
            manifest=parse(read(root/"evidence/MANIFEST.json",files["evidence/MANIFEST.json"]))
            owner=parse(read(root/"OWNER_RESULT.json",files["OWNER_RESULT.json"]))
            counts["control_metadata_reads"]+=3
            counts["control_metadata_bytes"]+=sum(files[n]["bytes"] for n in ("evidence/COMPLETE.json","evidence/MANIFEST.json","OWNER_RESULT.json"))
            need(complete["manifest"]==files["evidence/MANIFEST.json"] and
                 complete["results"]==files["evidence/RESULTS.json"] and
                 manifest["files"]["RESULTS.json"]==complete["results"],"old complete manifest chain")
            need(set("evidence/"+n for n in manifest["files"])|{"evidence/MANIFEST.json",
                 "evidence/COMPLETE.json","OWNER_INTENT.json","CHILD_STARTED.json","science.stdout",
                 "science.stderr","OWNER_RESULT.json"}==set(files),"all original members plus exact owned logs")
            need(owner["status"]=="CHILD_SUCCEEDED" and owner["exit_code"]==0 and
                 owner["reaped"] is True and owner["stage"]==phase and
                 owner["child_evidence_directory"]==str(root/"evidence"),"authoritative old phase success")
            zp=out/entry["archive_name"]
            with zp.open("xb") as file:
                with zipfile.ZipFile(file,"w",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
                    for name,pin in sorted(files.items()):
                        check();b=read(root/name,pin)
                        need(not Path(name).is_absolute() and ".." not in Path(name).parts,"safe fixed member")
                        zi=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));zi.create_system=3
                        zi.external_attr=(stat.S_IFREG|0o600)<<16
                        z.writestr(zi,b);counts["original_files_read"]+=1;counts["original_bytes_read"]+=len(b)
                file.flush();os.fsync(file.fileno())
            syncdir(out);need(zp.stat().st_size<=MAX_ARCHIVE,"fixed archive byte cap")
            with zipfile.ZipFile(zp,"r") as z:
                need(len(z.infolist())==len(files) and set(z.namelist())==set(files),"exact archive coverage no duplicates")
                for name,pin in sorted(files.items()):
                    check();b=z.read(name);need(ident(b)==pin,"original archive member readback")
                    counts["zip_members_verified"]+=1;counts["zip_bytes_verified"]+=len(b)
            need(full_file_set(root)==set(files),"original complete set still present after copy")
            h=hashlib.sha256()
            with zp.open("rb") as f:
                while b:=f.read(1024**2):h.update(b)
            archives[phase]={"path":str(zp),"bytes":zp.stat().st_size,"sha256":h.hexdigest(),
                  "members":files,"original_root":str(root),"compression":"ZIP_STORED"}
            counts["archive_files"]+=1
        need(counts["original_files_read"]==counts["zip_members_verified"]==pins["summary"]["files"] and
             counts["original_bytes_read"]==counts["zip_bytes_verified"]==pins["summary"]["bytes"],
             "complete byte retention totals")
        check();result={"status":"COMPLETE_ORIGINAL_PG3_A_B_RETENTION","request":ident(rr),
            "archives":archives,"counts":counts,"elapsed_seconds":time.monotonic()-start,
            "CPU_seconds":time.process_time()-cpu,"originals_modified":False,
            "old_science_reexecuted":False,"not_provider_service_logs":True,
            "partial_files_retained_on_failure":True,"no_retry":True}
        pin=save(out,"RESULTS.json",result)
        save(out,"COMPLETE.json",{"status":result["status"],"RESULTS":pin,"counts":counts})
        print(json.dumps({"status":result["status"],"RESULTS":pin,"archives":{k:{n:v[n] for n in
              ("path","bytes","sha256")} for k,v in archives.items()}}),flush=True)
    except BaseException as e:
        try:save(out,"FAILURE.json",{"status":"RETENTION_FAILED_OR_PARTIAL","error":type(e).__name__,
             "message":str(e),"traceback":traceback.format_exc(),"counts":counts,"no_retry":True})
        except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
