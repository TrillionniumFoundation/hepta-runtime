"""Byte transport only; 47 roles, <=2MiB stored ZIP. Original226 untouched."""
from pathlib import Path,PurePosixPath
import hashlib,io,json,os,resource,signal,stat,struct,sys,time,zipfile
def need(x,m):
    if not x:raise ValueError(m)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def enc(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()+b"\n"
def parse(b):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON key");d[k]=v
        return d
    return json.loads(b,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
def stable(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read(p,pin,cap):
    p=Path(p);need(p.is_absolute(),"absolute bound path")
    for d in p.parents:need(stat.S_ISDIR(d.lstat().st_mode),"real original parent")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_size==pin["bytes"]<=cap,"bounded regular exact input")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        need(stable(a)==stable(os.fstat(fd))==stable(p.lstat()),"stable original")
        need(ident(b)==pin,"whole input SHA");return b
    finally:os.close(fd)
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def put(p,b):
    need(len(b)<=2*1024**2,"bounded metadata/member output")
    with Path(p).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    sync(Path(p).parent);return ident(b)
def fresh(root):
    need(root.is_absolute(),"absolute owned root")
    for d in root.parents:need(stat.S_ISDIR(d.lstat().st_mode),"real existing parent")
    root.mkdir(mode=0o700,parents=False,exist_ok=False);sync(root.parent);sync(root)
def member(role):
    p=PurePosixPath(role)
    need(role==str(p) and not p.is_absolute() and role.isascii() and
         all(x not in ("",".","..") for x in p.parts),"safe canonical member")
    return "roles/"+role
def prepare(p,mode):
    os.umask(0o077);lim=p["limits"]
    obs={str(k):list(resource.getrlimit(k)) for k in (resource.RLIMIT_AS,resource.RLIMIT_CPU,resource.RLIMIT_FSIZE)}
    for k,lo,hi in ((resource.RLIMIT_AS,lim["memory_bytes"],lim["memory_bytes"]),
       (resource.RLIMIT_CPU,lim["CPU_soft_seconds"],lim["CPU_hard_seconds"]),
       (resource.RLIMIT_FSIZE,lim["FSIZE_bytes"],lim["FSIZE_bytes"])):
        a,b=resource.getrlimit(k)
        need((a==resource.RLIM_INFINITY or a>=lo) and (b==resource.RLIM_INFINITY or b>=hi),"no inherited-limit raise")
        resource.setrlimit(k,(lo,hi))
    need(0 in os.sched_getaffinity(0),"available CPU0");os.sched_setaffinity(0,{0})
    def alarm(*_):raise TimeoutError("transport20s alarm")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(lim["alarm_seconds"])
    py=p["pack_python"] if mode=="pack" else p["restore_runtime"]["python"]
    need(Path(sys.executable).resolve()==Path(py["path"]).resolve(),"bound Python path")
    read(str(Path(sys.executable).resolve()),{k:py[k] for k in ("bytes","sha256")},32*1024**2)
    if mode=="pack":need(list(sys.version_info[:3])==py["version"],"observed AI version")
    need(sys.byteorder=="little" and struct.calcsize("P")==8,"64bit little endian")
    return obs
def manifest(p,pin):
    files={member(r["role"]):r["identity"] for r in p["transfers"]}
    need(len(files)==47 and sum(x["bytes"] for x in files.values())==1680853,"fixed47 bytes")
    return {"schema":"joint12-original47-zip-v1","plan":pin,"files":files,
            "original_bytes":1680853,"original226_opened":0,"numeric_execution":False}
def verify_zip(raw,p,pin):
    need(len(raw)<=p["archive_limit_bytes"],"ZIP<=2MiB")
    m=manifest(p,pin);mb=enc(m);need(len(mb)<=65536,"small manifest")
    with zipfile.ZipFile(io.BytesIO(raw),"r",allowZip64=False) as z:
        xs=z.infolist();names=[x.filename for x in xs]
        need(len(names)==len(set(names))==48 and set(names)==set(m["files"])|{"MANIFEST.json"},"exact48 members")
        got={}
        for x in xs:
            need(not x.is_dir() and stat.S_ISREG(x.external_attr>>16) and
                 x.compress_type==zipfile.ZIP_STORED and not(x.flag_bits&1) and
                 x.file_size==x.compress_size,"stored regular unencrypted member")
            cap=65536 if x.filename=="MANIFEST.json" else p["member_limit_bytes"]
            need(x.file_size<=cap,"bounded member");b=z.read(x)
            if x.filename=="MANIFEST.json":need(b==mb,"bound original manifest")
            else:need(ident(b)==m["files"][x.filename],"whole member CRC/SHA");got[x.filename]=b
        need(sum(map(len,got.values()))==1680853,"complete original byte count")
    return got
def pack(p,pin,root,cost):
    mb=enc(manifest(p,pin));need(len(mb)<=65536,"small manifest")
    archive=root/p["archive_basename"]
    def zi(name):
        z=zipfile.ZipInfo(name,(1980,1,1,0,0,0));z.create_system=3
        z.external_attr=(stat.S_IFREG|0o600)<<16;z.compress_type=zipfile.ZIP_STORED
        return z
    with archive.open("xb+") as f:
        with zipfile.ZipFile(f,"w",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
            for r in p["transfers"]:
                cost["role_reads_started"]+=1;b=read(r["source_path"],r["identity"],p["member_limit_bytes"])
                cost["role_reads_completed"]+=1;cost["role_bytes_read"]+=len(b)
                z.writestr(zi(member(r["role"])),b)
            z.writestr(zi("MANIFEST.json"),mb)
        f.flush();os.fsync(f.fileno());need(f.tell()<=p["archive_limit_bytes"],"ZIP bound")
    sync(root);raw=archive.read_bytes();verify_zip(raw,p,pin)
    return {"status":"COMPLETE_ORIGINAL47_STORED_ZIP","archive_path":str(archive),
        "archive":ident(raw),"members":48,"roles":47,"original_bytes":1680853,"full_CRC_SHA_readback":True}
def restore(p,pin,root,archivepin,cost):
    raw=read(p["uploaded_archive_path"],archivepin,p["archive_limit_bytes"]);files=verify_zip(raw,p,pin)
    b=p["restore_runtime"];profile=read(b["profile_file"]["path"],{k:b["profile_file"][k] for k in ("bytes","sha256")},1024**2)
    receipt=read(b["profile_receipt"]["path"],{k:b["profile_receipt"][k] for k in ("bytes","sha256")},1024**2)
    rr=parse(receipt)
    need(parse(profile)==b["numeric_profile"] and rr["profile"]=={k:b["profile_file"][k] for k in ("bytes","sha256")}
         and rr["status"]=="COMPLETE_OFFICIAL_ISOLATED_METADATA","original profile bytes")
    s=b["official_support"]
    need(rr["support_files"]==s["files"] and rr["new_support_directory"]==s["directory"] and
         rr["upstream_commit"]==s["upstream_commit"],"official support binding")
    for n,h in s["files"].items():read(str(Path(s["directory"])/n),h,1024**2)
    roles=root/"roles";roles.mkdir(mode=0o700);sync(root);done={}
    for r in p["transfers"]:
        dest=Path(r["destination_path"]);need(dest==root/member(r["role"]),"fixed destination")
        cur=roles
        for part in PurePosixPath(r["role"]).parts[:-1]:
            cur=cur/part
            if cur.exists():need(stat.S_ISDIR(cur.lstat().st_mode),"owned real member directory")
            else:cur.mkdir(mode=0o700);sync(cur.parent)
        cost["role_writes_started"]+=1;h=put(dest,files[member(r["role"])])
        need(h==r["identity"] and read(str(dest),h,p["member_limit_bytes"])==files[member(r["role"])],"whole destination readback")
        cost["role_writes_completed"]+=1;done[r["role"]]={"path":str(dest),**h}
    vf=os.statvfs(root);free=vf.f_bavail*vf.f_frsize
    need(free>=p["limits"]["ROG_free_after_bytes"],"reserve640MiB after staging")
    return {"status":"COMPLETE_47_RESTORED_PROFILE_BYTES_DISK_CHECKED","archive":archivepin,
        "archive_path":p["uploaded_archive_path"],"created":done,"roles":47,"original_bytes":1680853,
        "free_bytes_after":free,"original226_opened":0,
        "profile_file":b["profile_file"],"profile_receipt":b["profile_receipt"],
        "historical_profile_exact_bytes_verified":True,"current_NumPy_import_profile_observed":False,
        "unmodified273_readiness_still_required":True,
        "future_actual_before_after_numeric_profile_and_all_A_word_gates_still_required":True}
def main(planraw,pin,mode,archivepin=None):
    begin=time.monotonic();need(ident(planraw)==pin and len(planraw)<=65536,"exact small plan")
    p=parse(planraw);need(p["schema"]=="joint12-only47-byte-transfer-v1" and mode in ("pack","restore"),"transport only")
    rows=p["transfers"]
    need(p["summary"]=={"files":47,"bytes":1680853} and len(rows)==47 and len({r["role"] for r in rows})==47
         and all(r["source_host"]=="ai395" and r["destination_host"]=="rog" for r in rows),"fixed role route")
    observed=prepare(p,mode);root=Path(p["pack_root"] if mode=="pack" else p["restore_root"])
    free=None
    if mode=="restore":
        need(root==Path(p["task_root"])/"prepared" and archivepin is not None,"fixed new prepared root")
        vf=os.statvfs(root.parent);free=vf.f_bavail*vf.f_frsize
        need(free>=p["limits"]["ROG_free_before_bytes"],"reserve644MiB before staging")
    fresh(root);cost=dict(role_reads_started=0,role_reads_completed=0,role_bytes_read=0,role_writes_started=0,role_writes_completed=0)
    put(root/"TRANSPORT_INTENT.json",enc({"plan":pin,"mode":mode,"inherited_limits":observed,
        "free_bytes_before":free,"original226_opened":0,"no_retry":True,"numeric_execution":False}))
    try:
        r=pack(p,pin,root,cost) if mode=="pack" else restore(p,pin,root,archivepin,cost)
        r.update(plan=pin,counts=cost,wall_seconds=time.monotonic()-begin,original_sources_unchanged=True,
                 no_retry=True,model_DP_native_solver=0)
        rp=put(root/"TRANSPORT_RECEIPT.json",enc(r));cp=put(root/"COMPLETE.json",enc({
            "status":r["status"],"receipt":rp,"archive":r["archive"],"plan":pin}))
        print(json.dumps({"status":r["status"],"root":str(root),"receipt":rp,"complete":cp,
                          "archive":r["archive"],"model_DP_native_solver":0}),flush=True)
    except BaseException as e:
        try:put(root/"FAILURE.json",enc({"error":type(e).__name__,"message":str(e),"counts":cost,
                                       "partial_retained":True,"no_retry":True,"numeric_execution":False}))
        except BaseException:pass
        raise
    finally:signal.alarm(0)
