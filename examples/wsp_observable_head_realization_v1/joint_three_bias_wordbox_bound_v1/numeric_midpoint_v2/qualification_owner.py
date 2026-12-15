import contextlib,hashlib,io,json,os,resource,runpy,signal,stat,sys,time,traceback,zipfile,zlib
from pathlib import Path
ROOT=Path("/home/qian-qi/wsp_joint3_numeric_midpoint_qualification_20261215_5177_v2")
PYTHON="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PYTHON_PIN={"bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"}
CARRIER_PIN={"bytes":32191,"sha256":"49f2f9a1362f3ad64dbe6853ac76ab67a4313b1b2a883fd91953fc7311c5012d"}
begin=time.monotonic()
cpu_begin=time.process_time()
def need(x,m):
    if not x: raise ValueError(m)
def ident(b): return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def canonical(x): return (json.dumps(x,sort_keys=True,allow_nan=False,separators=(",",":"))+"\n").encode()
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
def no_links(p):
    p=Path(p)
    need(p.is_absolute(),"absolute")
    for x in [*reversed(p.parents),p]: need(not x.is_symlink(),"no component links")
    return p
def stable_read(path,cap,pin=None):
    p=no_links(path)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=cap,"bounded regular")
        stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        with os.fdopen(os.dup(fd),"rb") as f: b=f.read(cap+1)
        need(stamp(a)==stamp(os.fstat(fd))==stamp(p.lstat()) and len(b)==a.st_size,"stable complete bytes")
        if pin is not None: need(ident(b)==pin,"original whole identity")
        return b
    finally: os.close(fd)
def put(p,b):
    no_links(p)
    with p.open("xb") as f: f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(p.parent)
def parse(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON")
            d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
need(tuple(sys.version_info[:3])==(3,12,16) and Path(sys.executable).resolve()==Path(PYTHON).resolve(),"pinned interpreter")
stable_read(PYTHON,32*1024**2,PYTHON_PIN)
need(0 in os.sched_getaffinity(0),"CPU0 available")
os.sched_setaffinity(0,{0})
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CPU,(10,11))
fs=resource.getrlimit(resource.RLIMIT_FSIZE)
need(all(x==resource.RLIM_INFINITY or x>=1048576 for x in fs),"inherited FSIZE sufficient")
resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,fs[1]))
def alarm(*_): raise TimeoutError("pure qualification owner20s")
signal.signal(signal.SIGALRM,alarm);signal.alarm(20)
carrier_raw=stable_read(str(ROOT)+".CARRIER.json",131072,CARRIER_PIN)
carrier=parse(carrier_raw)
need(carrier["schema"]=="joint3-pure-midpoint-qualification-carrier-v2" and carrier["root"]==str(ROOT) and len(carrier["source_files"])==8,"exact carrier")
no_links(ROOT);ROOT.mkdir(mode=0o700,exist_ok=False);syncdir(ROOT.parent);syncdir(ROOT)
put(ROOT/"CARRIER.original.json",carrier_raw)
put(ROOT/"OWNER_SOURCE.original.py",sys.argv[1].encode())
put(ROOT/"OWNER_STARTED.json",canonical({"schema":"joint3-pure-qualification-owner-v1","started":True,"carrier":CARRIER_PIN,"python":PYTHON_PIN,"run_mode":"one in-process runpy call; no subprocess/model/provider","qualification_attempts":0,"retries":0,"limits":{"CPU":[10,11],"AS":268435456,"FSIZE":1048576,"alarm_seconds":20,"affinity":[0]}}))
state={"schema":"joint3-pure-qualification-owner-result-v1","status":"STARTED","qualification_attempts":0,"exit_code":None,"error":None,"carrier":CARRIER_PIN,"child_process_created":False,"retry":False}
try:
    source=ROOT/"source";source.mkdir(mode=0o700);syncdir(ROOT)
    pins={}
    for row in carrier["source_files"]:
        name=row["path"];need(type(name) is str and "/" not in name and "\\" not in name and name not in ("",".","..") and name not in pins,"flat source")
        raw=row["content"].encode();pin={"bytes":row["bytes"],"sha256":row["sha256"]}
        need(ident(raw)==pin,"each original source")
        put(source/name,raw);pins[name]=pin
    need(set(pins)=={"wordbox.py","bound_certificate.py","bounded_oracle.py","numeric_midpoint_branch.py","qualify_midpoint.py","THEOREM.zh-CN.md","V2_ORDER_CONTRACT.json","SOURCE_SEAL.json"},"eight source closure")
    seal=parse(stable_read(source/"SOURCE_SEAL.json",65536))
    for row in seal["files"]: need(pins[row["path"]]=={k:row[k] for k in ("bytes","sha256")},"qualification source seal")
    for name,pin in seal["base_unchanged_core"].items(): need(pins[name]==pin,"unmodified base module")
    put(ROOT/"SOURCE_PINS.json",canonical(pins))
    out=ROOT/"evidence"
    state["qualification_attempts"]=1
    put(ROOT/"DISPATCH_INTENT.json",canonical({"qualification_attempts":1,"source":pins["qualify_midpoint.py"],"synthetic_DP_cap":0,"real_model_DP_calls":0}))
    sys.dont_write_bytecode=True
    oldargv,oldpath=list(sys.argv),list(sys.path)
    sys.path.insert(0,str(source));sys.argv=[str(source/"qualify_midpoint.py")]
    with (ROOT/"qualification.stdout").open("x") as stdout,(ROOT/"qualification.stderr").open("x") as stderr:
        with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
            try:
                try: runpy.run_path(sys.argv[0],run_name="__main__");exit_code=0
                except SystemExit as exc: exit_code=exc.code if type(exc.code) is int else (0 if exc.code is None else 1)
            finally:
                stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
                sys.argv=oldargv;sys.path[:]=oldpath
    syncdir(ROOT);state["exit_code"]=exit_code
    need(exit_code==0,"pure qualification nonzero")
    stdout_raw=stable_read(ROOT/"qualification.stdout",1048576)
    stdout_lines=stdout_raw.splitlines()
    need(len(stdout_lines)==12,"eleven case lines plus final full result")
    result_raw=stdout_lines[-1]+b"\n";result=parse(result_raw)
    need(result["status"]=="PASS_12_NUMERIC_MIDPOINT_CASES" and len(result["cases"])==12 and all(c["status"]=="PASS" for c in result["cases"]),"all twelve midpoint cases")
    need(result["counts"]["cases"]==12 and result["counts"]["split_intents"]==12 and result["counts"]["split_returned"]==11 and result["counts"]["word_decode_entries"]<=4096 and result["counts"]["DP"]==0,"fixed midpoint counts")
    need(all(result[k]==0 for k in ("model","actual_data","DP","candidate")),"zero scientific calls")
    put(ROOT/"RESULT_FROM_STDOUT.json",result_raw)
    for name,pin in pins.items():stable_read(source/name,65536,pin)
    state.update(status="PASS_PURE_QUALIFICATION",stdout=ident(stdout_raw),result_extracted_from_stdout=ident(result_raw),source_unchanged=True)
except BaseException as exc:
    state.update(status="FAILED_OR_UNOBSERVED_NO_RETRY",error={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc(limit=16)})
state.update(wall_seconds=time.monotonic()-begin,CPU_seconds=time.process_time()-cpu_begin)
put(ROOT/"OWNER_RESULT.json",canonical(state))
members={};total=0
for p in sorted(ROOT.rglob("*")):
    need(not p.is_symlink(),"retained regular no link")
    if p.is_file():
        raw=stable_read(p,1048576);total+=len(raw);need(total<=1048576 and len(members)<64,"complete bounded original closure")
        members[p.relative_to(ROOT).as_posix()]={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"crc32":zlib.crc32(raw)&0xffffffff}
archive_path=Path(str(ROOT)+".ORIGINALS.zip")
with archive_path.open("xb") as stream:
    with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_STORED) as z:
        for name,pin in members.items():
            info=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_STORED;info.external_attr=(stat.S_IFREG|0o600)<<16
            z.writestr(info,stable_read(ROOT/name,1048576,{k:pin[k] for k in ("bytes","sha256")}))
    stream.flush();os.fsync(stream.fileno())
syncdir(ROOT.parent)
archive_raw=stable_read(archive_path,1048576)
receipt={"schema":"joint3-pure-qualification-archive-receipt-v1","status":state["status"],"archive":ident(archive_raw),"members":members,"logical_bytes":total,"all_created_task_files_preserved":True,"wall_seconds":time.monotonic()-begin,"no_retry":True}
put(Path(str(ROOT)+".ARCHIVE_RECEIPT.json"),canonical(receipt))
signal.alarm(0)
need(time.monotonic()-begin<=20,"owner acceptance20s")
print(json.dumps({"status":state["status"],"archive":receipt["archive"],"members":len(members),"wall_seconds":receipt["wall_seconds"]},sort_keys=True),flush=True)
raise SystemExit(0 if state["status"]=="PASS_PURE_QUALIFICATION" else 1)
