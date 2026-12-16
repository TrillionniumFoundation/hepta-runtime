"""Acquire one public pinned Runtime commit into a fresh bare Git object store.
No credentials, existing checkout/config changes, branch/tag writes, full clone,
Rust execution, dependency installation, model execution, or automatic retry.
"""
from pathlib import Path,PurePosixPath
import argparse,ctypes,hashlib,json,os,pwd,resource,shutil,signal,stat,subprocess,sys,time
COMMIT="6ca0a2a6dd7404901e49e725b57209ddfa1a4964"
TREE="8f71f75076a2a2919fe5764446522bbbf4444017"
URL="https://github.com/TrillionniumFoundation/hepta-runtime.git"
FILES=11014;REGULAR_BYTES=249982786;GIB=1024**3
AUTHORITY_SHA="74efebc463e27dd4e93cf01d5b295a84478235b511d2024371f2281cd7ac183d"
def need(x,msg):
    if not x:raise RuntimeError(msg)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def write(path,value):
    raw=canonical(value)+b"\n"
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    path.chmod(0o400)
    return {"path":str(path),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def file_identity(path,limit=64*1024**2):
    n=0;h=hashlib.sha256()
    with path.open("rb") as f:
        before=os.fstat(f.fileno());need(stat.S_ISREG(before.st_mode),"REGULAR_FILE")
        for b in iter(lambda:f.read(1024**2),b""):
            n+=len(b);need(n<=limit,"IDENTITY_READ_LIMIT");h.update(b)
        after=os.fstat(f.fileno())
    need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
      (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"CHANGED_INPUT")
    return {"path":str(path),"bytes":n,"sha256":h.hexdigest()}
def storage(root):
    total=0;count=0
    for p in root.rglob("*"):
        try:s=p.lstat()
        except FileNotFoundError:continue
        need(not stat.S_ISLNK(s.st_mode),"OUTPUT_SYMLINK")
        if stat.S_ISREG(s.st_mode):
            total+=s.st_size;count+=1
            need(count<=50000,"OUTPUT_FILE_LIMIT")
    return {"regular_bytes":total,"regular_files":count,"filesystem_free_bytes":shutil.disk_usage(root).free}
def cgroup_limits():
    entries=[s[3:] for s in Path("/proc/self/cgroup").read_text().splitlines() if s.startswith("0::")]
    need(len(entries)==1,"CGROUP_V2_REQUIRED")
    root=(Path("/sys/fs/cgroup")/entries[0].lstrip("/")).resolve()
    memory=(root/"memory.max").read_text().strip();cpu=(root/"cpu.max").read_text().split()
    need(memory!="max" and 0<int(memory)<=2*GIB,"ACQUIRE_HARD_MEMORY_CAP_REQUIRED")
    need(len(cpu)==2 and cpu[0]!="max" and 0<int(cpu[0])<=int(cpu[1]),"ACQUIRE_ONE_CPU_CAP_REQUIRED")
    return {"path":str(root),"memory_max":memory,"cpu_max":cpu}
def children():
    out=set()
    for p in Path("/proc/self/task").glob("*/children"):
        try:out.update(int(x) for x in p.read_text().split())
        except FileNotFoundError:pass
    return out
def reap():
    rows=[];deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        while True:
            try:pid,status=os.waitpid(-1,os.WNOHANG)
            except ChildProcessError:return rows,True
            if not pid:break
            rows.append({"pid":pid,"status":status})
        live=children()
        if not live:return rows,True
        for pid in live:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
        time.sleep(.05)
    return rows,not children()
def stop(child):
    if child.poll() is not None:return child.wait()
    for sig,seconds in ((signal.SIGTERM,2),(signal.SIGKILL,8)):
        try:os.killpg(child.pid,sig)
        except ProcessLookupError:pass
        try:return child.wait(timeout=seconds)
        except subprocess.TimeoutExpired:pass
    return None
def setup(parent,cpu):
    os.setsid();os.sched_setaffinity(0,{cpu});lib=ctypes.CDLL(None,use_errno=True)
    if lib.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(124)
    resource.setrlimit(resource.RLIMIT_CPU,(240,240))
    resource.setrlimit(resource.RLIMIT_AS,(2*GIB,2*GIB))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_FSIZE,(GIB,GIB))
    resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--out",required=True);ap.add_argument("--cpu",type=int,default=0)
    a=ap.parse_args();os.umask(0o077);out=Path(a.out)
    need(out.is_absolute() and out.parent.resolve()==out.parent and out.parent.is_dir() and not out.exists(),"CREATE_ONLY_OUTPUT")
    need(a.cpu in os.sched_getaffinity(0),"CPU_AFFINITY")
    authority=Path(__file__).resolve().parent/"SOURCE_AUTHORITY.json"
    need(file_identity(authority)["sha256"]==AUTHORITY_SHA,"SOURCE_AUTHORITY")
    git_found=shutil.which("git");need(git_found is not None,"EXISTING_GIT_REQUIRED")
    git=Path(git_found).resolve();git_pin=file_identity(git,64*1024**2)
    out.mkdir(mode=0o700);logs=out/"logs";logs.mkdir(mode=0o700);repo=out/"repository.git"
    started=time.monotonic();runs=[];active=None;adopted=[];all_reaped=True;failure=None;verified=None
    def interrupted(sig,frame):raise TimeoutError("ACQUIRE_OWNER_SIGNAL:"+str(sig))
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGALRM):signal.signal(sig,interrupted)
    signal.alarm(360)
    env={"PATH":str(git.parent)+":/usr/bin:/bin","LANG":"C","LC_ALL":"C",
      "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0",
      "GIT_ASKPASS":"/bin/false","SSH_ASKPASS":"/bin/false","GIT_ALLOW_PROTOCOL":"https",
      "GIT_NO_REPLACE_OBJECTS":"1","GIT_NO_LAZY_FETCH":"1"}
    base=[str(git),"--no-optional-locks","-c","core.hooksPath=/dev/null",
      "-c","credential.helper=","-c","http.extraHeader=","-c","http.proxy=",
      "-c","http.sslVerify=true","-c","http.followRedirects=false",
      "-c","fetch.fsckObjects=true","-c","transfer.fsckObjects=true",
      "-c","gc.auto=0","-c","maintenance.auto=false"]
    def run(label,args,seconds,maximum=8*1024**2):
        nonlocal active,all_reaped
        command=base+args;stdout=logs/(label+".stdout");stderr=logs/(label+".stderr")
        beginning=time.monotonic();error=None;rc=None;last_storage=None
        with stdout.open("xb") as so,stderr.open("xb") as se:
            try:
                parent=os.getpid()
                active=subprocess.Popen(command,cwd=out,env=env,stdin=subprocess.DEVNULL,stdout=so,stderr=se,
                    preexec_fn=lambda:setup(parent,a.cpu))
                while active.poll() is None:
                    need(time.monotonic()-beginning<=seconds,"PROCESS_WALL:"+label)
                    need(time.monotonic()-started<=330,"TOTAL_WALL")
                    need(stdout.stat().st_size<=maximum and stderr.stat().st_size<=1024**2,"LOG_STOP_THRESHOLD")
                    last_storage=storage(out)
                    need(last_storage["regular_bytes"]<=2*GIB,"STORAGE_STOP_THRESHOLD")
                    need(last_storage["filesystem_free_bytes"]>=2*GIB,"FREE_DISK_STOP_THRESHOLD")
                    time.sleep(.2)
                rc=active.wait()
            except BaseException as exc:error={"type":type(exc).__name__,"message":str(exc)}
            finally:
                if active is not None:rc=stop(active) if active.poll() is None else active.wait()
                so.flush();se.flush();os.fsync(so.fileno());os.fsync(se.fileno())
        more,clean=reap();adopted.extend(more);all_reaped=all_reaped and clean and rc is not None
        def log_pin(path):
            if path.stat().st_size<=64*1024**2:return {**file_identity(path),"complete":True}
            return {"path":str(path),"bytes":path.stat().st_size,"complete":False,"reason":"LOG_IDENTITY_LIMIT"}
        rec={"label":label,"argv":command,"returncode":rc,"error":error,"stdout":log_pin(stdout),
            "stderr":log_pin(stderr),"direct_child_reaped":rc is not None,"descendants_reaped":clean,
            "wall_seconds":time.monotonic()-beginning,"last_storage":last_storage}
        runs.append(rec);active=None;write(out/(label+".json"),rec)
        need(error is None and clean and rc==0,"GIT_PROCESS_FAILED:"+label)
        need(stdout.stat().st_size<=maximum and stderr.stat().st_size<=1024**2,"GIT_OUTPUT_BOUND")
        return stdout.read_bytes()
    try:
        lib=ctypes.CDLL(None,use_errno=True);need(lib.prctl(36,1,0,0,0)==0,"SUBREAPER")
        limits=cgroup_limits()
        # libcurl may consult .netrc independently of Git credential helpers.
        # Metadata only: refuse before any Git HTTP call if that file exists.
        netrc=Path(pwd.getpwuid(os.getuid()).pw_dir)/".netrc"
        need(not os.path.lexists(netrc),"NETRC_PRESENT_PUBLIC_FETCH_REFUSED_WITHOUT_READING")
        memory=next(int(s.split()[1])*1024 for s in Path("/proc/meminfo").read_text().splitlines() if s.startswith("MemAvailable:"))
        disk=shutil.disk_usage(out).free
        need(memory>=3*GIB and disk>=4*GIB,"ACQUIRE_RESOURCE_ADMISSION")
        write(out/"ADMISSION.json",{"git":git_pin,"cgroup":limits,"mem_available_bytes":memory,
            "disk_free_bytes":disk,"cpu":a.cpu,"source_commit":COMMIT,"source_tree":TREE,"public_url":URL,
            "source_authority_sha256":AUTHORITY_SHA,"netrc_metadata":{"path":str(netrc),"present":False,"contents_read":False},"storage_limit_kind":"SUPERVISOR_STOP_THRESHOLD_NOT_FILESYSTEM_QUOTA"})
        version=run("VERSION",["--version"],5,4096).decode().strip()
        run("INIT",["init","--bare","--object-format=sha1","--template=",str(repo)],10,65536)
        run("FETCH",["-C",str(repo),"fetch","--quiet","--depth=1","--no-tags",
            "--no-recurse-submodules","--no-write-fetch-head","--no-auto-maintenance",URL,COMMIT],240,65536)
        actual_commit=run("COMMIT",["-C",str(repo),"rev-parse",COMMIT+"^{commit}"],5,128).decode().strip()
        actual_tree=run("TREE",["-C",str(repo),"rev-parse",COMMIT+"^{tree}"],5,128).decode().strip()
        need(actual_commit==COMMIT and actual_tree==TREE,"EXACT_COMMIT_TREE")
        shallow=run("SHALLOW",["-C",str(repo),"rev-parse","--is-shallow-repository"],5,128).strip()
        count=run("HISTORY_COUNT",["-C",str(repo),"rev-list","--count",COMMIT],5,128).strip()
        refs=run("REFS",["-C",str(repo),"for-each-ref","--format=%(refname)"],5,65536)
        need(shallow==b"true" and count==b"1" and refs==b"","EXACT_ONE_COMMIT_NO_NAMED_REFS")
        raw=run("TREE_OBJECTS",["-C",str(repo),"ls-tree","-r","--long","-z",COMMIT],15,8*1024**2)
        records=[]
        for row in raw.split(b"\0"):
            if not row:continue
            meta,name=row.split(b"\t",1);mode,kind,oid,size=meta.decode().split()
            path=PurePosixPath(name.decode());n=int(size)
            need(kind=="blob" and mode in ("100644","100755") and not path.is_absolute() and ".." not in path.parts,"SAFE_REGULAR_TREE")
            need(0<=n<=64*1024**2,"BLOB_BOUND")
            records.append({"path":str(path),"mode":mode,"git_blob":oid,"bytes":n})
        need(len(records)==FILES and sum(r["bytes"] for r in records)==REGULAR_BYTES,"EXACT_WORKSPACE_COUNTS")
        run("FSCK",["-C",str(repo),"fsck","--strict","--full","--no-reflogs"],60,1024**2)
        inventory=write(out/"TREE_INVENTORY.json",{"commit":COMMIT,"tree":TREE,"files":records})
        verified={"repository":str(repo),"commit":actual_commit,"tree":actual_tree,"shallow_commits":1,
            "named_refs":0,"files":len(records),"regular_bytes":sum(r["bytes"] for r in records),
            "git_version":version,"tree_inventory":inventory,"storage":storage(out)}
    except BaseException as exc:failure={"type":type(exc).__name__,"message":str(exc)}
    finally:
        signal.alarm(0)
        if active is not None:
            rc=stop(active);all_reaped=all_reaped and rc is not None
        more,clean=reap();adopted.extend(more);all_reaped=all_reaped and clean
        result={"schema":"hepta.wsp-public-fixed-source-acquisition.v1",
            "status":"COMPLETE" if failure is None and verified is not None and all_reaped else "FAILED_OR_BLOCKED",
            "failure":failure,"verified":verified,"runs":runs,"all_descendants_reaped":all_reaped,
            "adopted_children":adopted,"wall_seconds":time.monotonic()-started,
            "source_authority_sha256":AUTHORITY_SHA,"full_history_clone":False,"credentials_used":False,
            "existing_repository_mutations":0,"remote_ref_changes":0,"named_ref_writes_requested":False,
            "checkout":0,"Rust_compile":0,"Rust_tests":0,"model_calls":0,"dependency_installs":0,
            "automatic_retry":False,"network_bytes_measured":False}
        pin=write(out/"RESULTS.json",result)
        fd=os.open(out,os.O_DIRECTORY|os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
        print(canonical({"result":pin,"status":result["status"],"all_reaped":all_reaped}).decode())
    return 0 if result["status"]=="COMPLETE" else 1
if __name__=="__main__":sys.exit(main())
