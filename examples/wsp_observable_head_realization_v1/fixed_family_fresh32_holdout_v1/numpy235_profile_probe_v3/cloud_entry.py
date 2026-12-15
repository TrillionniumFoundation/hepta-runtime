"""Managed-route entry: one bounded metadata child, no SDK allocation or scientific phase."""
from pathlib import Path,PurePosixPath
import hashlib,json,os,signal,stat,subprocess,sys,time,traceback,zipfile,zlib
PACKET_PIN={"bytes":46427,"sha256":"bc21754c1dee1f46a41d6ab469cfa8a8463cc9f73ce25f923706d44be0742c5e"}
SEAL_PIN={"bytes":1175,"sha256":"d5937b528ffc2ab2d690a0185a09ab052f7f97b6277d060a6fd0319cd4ce3a54"}
PYTHON_PIN={"bytes":6536120,"sha256":"dc9c6efba6e3583b8a2570140928b5278d8d39858dfcfe3792ca39daba7e045f"}
TASK="wsp_fresh_numpy235_profile_20261215_5177_v3"
ARTIFACT_ZIP="FRESH_NUMPY235_PROFILE_EVIDENCE.zip"
ARTIFACT_RECEIPT="FRESH_NUMPY235_PROFILE_RECEIPT.json"
def need(x,m):
    if not x:raise ValueError(m)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def canon(x):return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def parse(b):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON key");d[k]=v
        return d
    return json.loads(b,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
def tok(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read(p,cap,pin=None):
    p=Path(p);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_size<=cap,"bounded stable regular input")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        need(len(b)==st.st_size and tok(st)==tok(os.fstat(fd))==tok(p.lstat()),"stable input bytes")
        if pin is not None:need(ident(b)==pin,"fixed original input SHA")
        return b
    finally:os.close(fd)
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def put(p,b):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(p.parent)
def safe(n):
    p=PurePosixPath(n)
    need(n and "\\" not in n and "\x00" not in n and not p.is_absolute()
         and all(x not in (".","..","") for x in p.parts) and str(p)==n,"safe source member")
    return n
def main():
    t0=time.monotonic();cwd=Path.cwd().resolve()
    for n in (ARTIFACT_ZIP,ARTIFACT_RECEIPT):need(not (cwd/n).exists(),"artifacts create-only")
    root=cwd/TASK;root.mkdir(mode=0o700,exist_ok=False);syncdir(cwd)
    owner={"schema":"isolated-numpy235-single-child-owner-v3","task":TASK,"status":"STARTED",
      "source_packet":PACKET_PIN,"seal":SEAL_PIN,"child_launch_attempts":0,
      "child_started":False,"child_reaped":False,"child_returncode":None,
      "timed_out":False,"kill_sent":False,"accepted_metadata_only":False,
      "seed":0,"world":0,"model":0,"DP":0,"WSP_native":0,"SDK_dispatch_calls_in_this_source":0}
    put(root/"OWNER_STARTED.json",canon(owner));child=None;error=None
    try:
        mount=Path(os.environ["HEPTA_PRIVATE_INPUT_ROOT"])
        need(mount.is_absolute() and mount.is_dir() and not mount.is_symlink(),"existing managed input mount")
        managed=read(mount/"OWNER.json",1024*1024);obj=parse(managed);need(isinstance(obj,dict),"managed owner metadata object")
        put(root/"MANAGED_INPUT_OWNER_IDENTITY.json",canon({"identity":ident(managed),
           "top_level_keys":sorted(obj),"authority":"existing managed private-input guard; this probe neither allocates nor changes owner",
           "metadata_values_not_duplicated":True}))
        raw=read(mount/"SOURCE_PACKET.json",262144,PACKET_PIN);put(root/"SOURCE_PACKET.json",raw)
        packet=parse(raw);need(packet["schema"]=="fresh-numpy235-source-packet-v3" and len(packet["files"])==9,"exact nine-file probe closure")
        sources=root/"source";sources.mkdir(mode=0o700)
        seen=set()
        for row in packet["files"]:
            need(set(row)=={"path","content","bytes","sha256"},"source record schema")
            n=safe(row["path"]);need(n not in seen,"unique source member");seen.add(n)
            b=row["content"].encode("utf-8")
            need(ident(b)=={k:row[k] for k in ("bytes","sha256")},"whole source identity")
            put(sources/n,b)
        seal=parse(read(sources/"SOURCE_SEAL.json",1048576,SEAL_PIN))
        need(seen==set(seal["files"])|{"SOURCE_SEAL.json"},"exact source seal members")
        for n,p in seal["files"].items():read(sources/n,1048576,p)
        executable=Path(sys.executable).resolve()
        need(ident(read(executable,32*1024**2))==PYTHON_PIN,"fixed CPython ELF")
        work=root/"attempt_v1";work.mkdir(mode=0o700);syncdir(root)
        env=dict(os.environ)
        env.pop("PYTHONPATH",None);env.pop("PYTHONHOME",None)
        for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS","BLIS_NUM_THREADS"):env[k]="1"
        argv=[str(executable),"-I","-S","-B",str(sources/"run_probe.py"),"--work",str(work),
               "--seal-bytes",str(SEAL_PIN["bytes"]),"--seal-sha256",SEAL_PIN["sha256"]]
        put(root/"EXEC_INTENT.json",canon({"argv":argv,"CPU":0,"AS_bytes":1024**3,
              "CPU_soft_seconds":30,"CPU_hard_seconds":31,"FSIZE_ceiling_bytes":67108864,"FSIZE_inherited_soft_and_hard_respected":True,"metadata_acceptance_seconds":100,
              "child_alarm_seconds":120,"owner_wait_seconds":125,"reap_seconds":5,
              "thread_environment":{k:env[k] for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS","BLIS_NUM_THREADS")},
              "source_packet":PACKET_PIN,"no_phase_dispatch_or_seed":True}))
        with (root/"child.stdout").open("xb") as out,(root/"child.stderr").open("xb") as err:
            owner["child_launch_attempts"]=1
            start=time.monotonic();child=subprocess.Popen(argv,cwd=work,env=env,stdin=subprocess.DEVNULL,
                  stdout=out,stderr=err,start_new_session=True)
            owner["child_started"]=True;owner["child_PID"]=child.pid
            put(root/"CHILD_STARTED.json",canon({"PID":child.pid,"elapsed_seconds":time.monotonic()-t0,
                "source_packet":PACKET_PIN,"wait_deadline_seconds":125}))
            try:rc=child.wait(timeout=125)
            except subprocess.TimeoutExpired:
                owner["timed_out"]=True
                try:os.killpg(child.pid,signal.SIGKILL);owner["kill_sent"]=True
                except ProcessLookupError:pass
                try:rc=child.wait(timeout=5)
                except subprocess.TimeoutExpired:rc=None
            observed=time.monotonic()-start
            owner["observed_child_seconds"]=observed
            owner["child_returncode"]=rc;owner["child_reaped"]=rc is not None
            if rc==0 and not owner["timed_out"] and observed<=125:
                complete=parse(read(work/"evidence/COMPLETE.json",1048576))
                need(complete["status"]=="COMPLETE_ISOLATED_NUMPY235_METADATA"
                     and 0<=complete["metadata_acceptance_elapsed_seconds"]<=100,"actual child completion status")
                owner["accepted_metadata_only"]=True
            out.flush();os.fsync(out.fileno());err.flush();os.fsync(err.fileno())
    except BaseException as e:
        error={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc(limit=12)}
        # If an engineering failure occurs after Popen, do not leave a new unobserved child.
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL);owner["kill_sent"]=True
            except ProcessLookupError:pass
            try:owner["child_returncode"]=child.wait(timeout=5);owner["child_reaped"]=True
            except subprocess.TimeoutExpired:owner["child_reaped"]=False
    owner["status"]="OBSERVED_PROFILE_REQUIRES_ROOT_REVIEW" if owner["accepted_metadata_only"] else "FAILED_OR_UNOBSERVED_NO_RETRY"
    owner["error"]=error;owner["owner_elapsed_seconds"]=time.monotonic()-t0
    put(root/"OWNER_RESULT.json",canon(owner))
    # Package only new source, receipts and metadata evidence. No wheels, site tree, model or old data.
    files={}
    for p in root.rglob("*"):
        if p.is_symlink():raise ValueError("unexpected output link")
        if not p.is_file():continue
        n=p.relative_to(root).as_posix()
        if "/downloads/" in n or "/isolated_site/" in n:continue
        if n in ("child.stdout","child.stderr"):
            raw=read(p,4*1024**2)
            if len(raw)>65536:
                files[n+".tail"]=raw[-65536:];files[n+".identity.json"]=canon({"whole":ident(raw),"tail_only":True})
            else:files[n]=raw
        else:files[n]=read(p,1048576)
    need(len(files)<=80 and sum(map(len,files.values()))<=6*1024**2,"bounded metadata archive")
    archive=cwd/ARTIFACT_ZIP;ledger={}
    with archive.open("xb") as f:
        with zipfile.ZipFile(f,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
            for n,b in sorted(files.items()):
                safe(n);info=zipfile.ZipInfo(n,date_time=(1980,1,1,0,0,0))
                info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=(stat.S_IFREG|0o600)<<16
                z.writestr(info,b);ledger[n]={**ident(b),"CRC32":zlib.crc32(b)&0xffffffff}
        f.flush();os.fsync(f.fileno())
    syncdir(cwd);archive_bytes=read(archive,8*1024**2)
    receipt={"schema":"fresh-numpy235-managed-profile-artifact-v1","status":owner["status"],
        "archive":{**ident(archive_bytes),"members":ledger},
        "owner":owner,"source_packet":PACKET_PIN,
        "future_FREEZE_ENTROPY_EVALUATE_authorized":False,"production_adoption":False,
        "retained_local_task_directory":str(root),"download_and_install_tree_excluded_from_archive":True,
        "local_installation_lifetime_depends_on_managed_runtime":True}
    put(cwd/ARTIFACT_RECEIPT,canon(receipt))
    print(json.dumps({"status":owner["status"],"archive":ident(archive_bytes),
                      "receipt":ident(canon(receipt))},sort_keys=True),flush=True)
    if not owner["accepted_metadata_only"]:raise RuntimeError("metadata probe failed; existing artifacts retained; no retry")
main()
