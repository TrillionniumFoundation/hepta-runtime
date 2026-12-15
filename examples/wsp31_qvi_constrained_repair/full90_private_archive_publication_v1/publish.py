import hashlib,json,os,pathlib,resource,signal,stat,subprocess,sys,time,shutil
CFG=json.loads(sys.stdin.read())
OUT=pathlib.Path("/home/qian-qi/wsp_full90_git_archive_publish_20261215_5177_v1")
os.umask(0o077);resource.setrlimit(resource.RLIMIT_AS,(2147483648,2147483648));resource.setrlimit(resource.RLIMIT_CPU,(90,90))
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
resource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864))
v=os.statvfs(OUT.parent)
if v.f_bavail*v.f_frsize<268435456:raise RuntimeError("publication requires 256MiB free before claim")
git=shutil.which("git")
if not git:raise RuntimeError("git executable unavailable; no installation attempted")
OUT.mkdir(mode=0o700,exist_ok=False)
env=dict(os.environ,GIT_TERMINAL_PROMPT="0",GCM_INTERACTIVE="Never",GIT_INDEX_FILE=str(OUT/"index"),GIT_NO_LAZY_FETCH="1")
repo=OUT/"objects.git";calls=[];started=time.monotonic()
def save(name,value):
    raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
    with (OUT/name).open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    fd=os.open(OUT,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
def run(args,data=None,timeout=40):
    elapsed=time.monotonic()-started
    if elapsed>=240:raise RuntimeError("fixed publication deadline exhausted")
    timeout=min(timeout,240-elapsed)
    v=os.statvfs(OUT)
    if v.f_bavail*v.f_frsize<268435456:raise RuntimeError("publication free-space floor")
    argv=[git,"-c","http.lowSpeedLimit=1","-c","http.lowSpeedTime=25","-c","pack.threads=1"]+args
    p=subprocess.Popen(argv,stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,start_new_session=True)
    try:out,err=p.communicate(data,timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid,signal.SIGTERM)
        try:out,err=p.communicate(timeout=2)
        except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);out,err=p.communicate()
        calls.append({"command":args[0:3],"returncode":p.returncode,"timed_out":True})
        raise RuntimeError("bounded Git operation timed out; publication outcome must be reconciled")
    calls.append({"command":args[0:3],"returncode":p.returncode,"stderr":err.decode(errors="replace")[-4000:]})
    if p.returncode:raise RuntimeError("Git operation failed: "+err.decode(errors="replace")[-4000:])
    footprint=sum(p.stat().st_size for p in OUT.rglob("*") if p.is_file() and not p.is_symlink())
    if footprint>100663296:raise RuntimeError("task-owned Git storage cap exceeded")
    return out.decode().strip()
def r(args,data=None,timeout=40):return run(["-C",str(repo)]+args,data,timeout)
intent=None;failure=None
try:
    save("REQUEST.json",CFG)
    run(["init","--bare",str(repo)])
    r(["fetch","--no-tags","--depth=1","--filter=blob:none",CFG["remote"],CFG["expected_head"]],timeout=60)
    parent=r(["rev-parse","FETCH_HEAD"])
    if parent!=CFG["expected_head"]:raise RuntimeError("fetched parent differs")
    r(["read-tree",parent])
    bound=[]
    for a in CFG["archives"]:
        fd=os.open(a["path"],os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,"rb") as f:
            before=os.fstat(f.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size!=a["bytes"]:raise RuntimeError("archive file identity")
            raw=f.read(33554433);after=os.fstat(f.fileno())
        if (before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):raise RuntimeError("archive changed")
        if len(raw)!=a["bytes"] or hashlib.sha256(raw).hexdigest()!=a["sha256"]:raise RuntimeError("archive SHA256 mismatch")
        sha=r(["hash-object","-w","--stdin"],raw)
        if sha!=a["git_blob_sha1"]:raise RuntimeError("Git archive SHA1 mismatch")
        name=pathlib.Path(a["path"]).name;dest=CFG["prefix"]+name
        r(["update-index","--add","--cacheinfo","100644,"+sha+","+dest])
        bound.append({"path":dest,"bytes":len(raw),"sha256":a["sha256"],"git_blob_sha1":sha})
    tree=r(["write-tree","--missing-ok"])
    commit=r(["-c","user.name=Hepta WSP Research Agent","-c","user.email=research-agent@localhost","commit-tree",tree,"-p",parent],b"research(wsp): retain complete private full90 certificate evidence\n")
    intent={"schema":"wsp-full90-private-archive-publication-intent-v1","parent":parent,"tree":tree,"commit":commit,"branch":CFG["branch"],"archives":bound,"force":False,"model_decodes":0,"model_forwards":0,"solvers":0}
    save("PUBLICATION_INTENT.json",intent);print(json.dumps({"event":"publication_intent","commit":commit,"tree":tree,"parent":parent},sort_keys=True),flush=True)
    before_push=r(["ls-remote","--exit-code","--refs",CFG["remote"],"refs/heads/"+CFG["branch"]])
    if before_push.split()[0]!=parent:raise RuntimeError("branch advanced; no push")
    r(["push","--no-force","--no-thin","--porcelain",CFG["remote"],commit+":refs/heads/"+CFG["branch"]],timeout=60)
    remote=r(["ls-remote","--exit-code","--refs",CFG["remote"],"refs/heads/"+CFG["branch"]])
    if remote.split()[0]!=commit:raise RuntimeError("remote ref differs after push")
    result={"status":"PUSHED_AND_REF_READBACK_MATCHED","intent":intent,"calls":calls,"wall_seconds":time.monotonic()-started}
except BaseException as error:
    failure={"type":type(error).__name__,"message":str(error)}
    result={"status":"PUBLISH_FAILED_OR_UNKNOWN_RECONCILE_REF","failure":failure,"intent":intent,"calls":calls,"wall_seconds":time.monotonic()-started,"automatic_retry":False}
save("RESULT.json",result)
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(0 if failure is None else 1)
