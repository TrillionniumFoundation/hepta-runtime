"""Retain one actual transfer; original target receipts copied without target imports."""
from pathlib import Path
import hashlib,json,os,resource,signal,stat,time,zipfile
SELF=Path(__file__).resolve()
QUALIFIED=SELF.parent
ROOT=QUALIFIED.parent/"quantized13452_preparation_v1"
OUT=Path("/tmp/wsp601614-quantized13452-actual-custody-20261220-v1")
NAME="HeptaRuntime_Quantized13452_Native_Policy_Transfer_Full_Evidence_20261220_v1.private.zip"
START=time.monotonic();CPU=time.process_time()
def need(v,label):
    if not v:raise ValueError(label)
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(v):return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()+b"\n"
def read(p,limit=32<<20):
    p=Path(p);need(p.is_absolute() and p.resolve()==p,"absolute plain source")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=limit,"bounded single link")
        data=[];n=0
        while True:
            q=os.read(fd,min(65536,limit+1-n))
            if not q:break
            n+=len(q);need(n<=limit,"bounded read");data.append(q)
        b=os.fstat(fd);need(all(getattr(a,k)==getattr(b,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_nlink")),"read stability")
        raw=b"".join(data);need(len(raw)==a.st_size,"complete read");return raw
    finally:os.close(fd)
def write(p,raw):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        v=memoryview(raw)
        while v:
            n=os.write(fd,v);need(n>0,"write progress");v=v[n:]
        os.fsync(fd)
    finally:os.close(fd)
def main():
    resource.setrlimit(resource.RLIMIT_CPU,(20,20));resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));signal.alarm(45)
    p_raw=read(ROOT/"PROTOCOL_FROZEN.json",131072);p=json.loads(p_raw)
    need(sha(p_raw)=="e4bc7052dc5476f71cde0009cf03abed937e41b3f7af510e80776828d158d568","frozen protocol")
    run=Path(p["execution_root"]);claim=Path(p["durable_claim_root"])
    need(run.is_dir() and claim.is_dir(),"original executed key required; absent output requires read-only reconciliation")
    OUT.mkdir(mode=0o700,exist_ok=False)
    write(OUT/"CUSTODY_INTENT.json",enc({"protocol_sha256":sha(p_raw),"new_native_calls":0,"archive_name":NAME}))
    sources=[]
    for q in sorted(ROOT.rglob("*")):
        need(not q.is_symlink(),"no symlink")
        if q.is_file():sources.append(("preparation/"+str(q.relative_to(ROOT)),q,None))
    for i,pin in enumerate(p["original_sources"]):
        q=Path(pin["path"]);sources.append(("original_sources/%02d_%s"%(i,q.name),q,pin))
    for prefix,base in (("execution",run),("persistent_claim",claim)):
        for q in sorted(base.rglob("*")):
            need(not q.is_symlink(),"no execution symlink")
            if q.is_file():sources.append((prefix+"/"+str(q.relative_to(base)),q,None))
    sources.append(("custody_source/retain_execution_once.py",SELF,None))
    need(len(sources)<256 and len({x[0] for x in sources})==len(sources),"bounded complete actual evidence")
    files=[];archive=OUT/NAME
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name,q,pin in sources:
            raw=read(q)
            if pin is not None:need((len(raw),sha(raw))==(pin["bytes"],pin["sha256"]),"bound original source")
            meta={"path":name,"bytes":len(raw),"sha256":sha(raw),"original_path":str(q)}
            info=zipfile.ZipInfo(name,(2026,12,20,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o600<<16
            z.writestr(info,raw);files.append(meta)
        manifest={"schema":"hepta.quantized13452.actual.complete-byte-archive.v1",
                  "protocol_sha256":sha(p_raw),"files":files,"file_count":len(files),
                  "host_files_pinned_but_not_archived":p["host_files"],"new_native_calls":0,
                  "original_scientific_runs_repeated":0}
        z.writestr("MANIFEST.json",enc(manifest))
    fd=os.open(archive,os.O_RDONLY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    with zipfile.ZipFile(archive) as z:
        need(len(z.namelist())==len(files)+1 and len(set(z.namelist()))==len(files)+1,"exact archive members")
        need(json.loads(z.read("MANIFEST.json"))==manifest,"exact manifest")
        for item in files:
            raw=z.read(item["path"]);need((len(raw),sha(raw))==(item["bytes"],item["sha256"]),"every archived file full bytes")
    for _,q,pin in sources:
        raw=read(q);match=next(x for x in files if x["original_path"]==str(q))
        need((len(raw),sha(raw))==(match["bytes"],match["sha256"]),"all sources unchanged after archive")
    full=read(archive,64<<20)
    result={"status":"COMPLETE_ACTUAL_ARCHIVE_VERIFIED","archive":{"path":str(archive),"bytes":len(full),"sha256":sha(full)},
            "protocol_sha256":sha(p_raw),"manifest_files":len(files),"ZIP_members":len(files)+1,
            "uncompressed_source_bytes":sum(x["bytes"] for x in files),"all_manifest_files_full_byte_verified":True,
            "all_original_sources_preserved":True,"new_native_calls":0,"new_compiler_calls":0,
            "data_binding_repeated":False,"CPU_seconds":time.process_time()-CPU,"wall_seconds":time.monotonic()-START}
    for role,path in (("launcher",run/"LAUNCH_RESULT.json"),("worker",run/"worker/RESULT.json")):
        if path.is_file():
            data=read(path,8<<20)
            try:value=json.loads(data)
            except BaseException as error:value={"parse_error":repr(error)}
            result[role+"_receipt"]={"bytes":len(data),"sha256":sha(data),"value":value}
        else:result[role+"_receipt"]=None
    result["custody_does_not_repeat_science"]=True
    write(OUT/"ARCHIVE_RECEIPT.json",enc(result));write(QUALIFIED/"ACTUAL_ARCHIVE_RECEIPT.json",enc(result))
    signal.alarm(0);print(json.dumps(result,sort_keys=True),flush=True)
if __name__=="__main__":main()

