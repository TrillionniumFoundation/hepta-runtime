import hashlib,json,os,resource,signal,stat,sys,time,traceback
TASK_HOME="/home/qian-qi"
TASK=TASK_HOME+"/wsp_python312_full_archive_ssh_receive_20261215_5177_v1"
TARGET="wsp_python312_full_archive_transport_20261215_5177_v1.tar.gz"
KEY="wsp-python312-full-archive-mac-relay-20261215-5177-v1"
SIZE=31012386
SHA="cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56"
MIB=1<<20
P=R=F=None
state={"schema":"wsp.original_archive_ssh_receive.v1","key":KEY,"task_root":TASK,"target":TASK_HOME+"/"+TARGET,
       "status":"STARTING","received_bytes":0,"publication_attempted":False,"published":False,"scientific_calls":0}
def need(x,m):
    if not x:raise RuntimeError(m)
def deadline(sig,frame):raise TimeoutError("receiver160s")
def meta(s):return [str(s.st_dev),str(s.st_ino),s.st_size,str(s.st_mtime_ns),str(s.st_ctime_ns),s.st_mode]
def realdir(path):
    fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in filter(None,path.split("/")):
            n=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);os.close(fd);fd=n
        return fd
    except BaseException:os.close(fd);raise
def save(name,obj):
    raw=(json.dumps(obj,sort_keys=True,indent=2)+"\n").encode()
    need(len(raw)<=65536,"receipt cap")
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=R)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(fd)
    finally:os.close(fd)
    os.fsync(R)
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def absent():
    try:os.stat(TARGET,dir_fd=P,follow_symlinks=False)
    except FileNotFoundError:return True
    return False
def digest(fd):
    b=os.fstat(fd);os.lseek(fd,0,0);h=hashlib.sha256();n=0
    while True:
        block=os.read(fd,MIB)
        if not block:break
        n+=len(block);need(n<=SIZE,"hash overrun");h.update(block)
    need(meta(b)==meta(os.fstat(fd)) and n==SIZE and h.hexdigest()==SHA,"whole archive pin")
    return {"bytes":n,"sha256":h.hexdigest(),"metadata":meta(b)}
try:
    need(sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:3]==(3,14,4),"receiver control version")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_AS,(512*MIB,512*MIB))
    resource.setrlimit(resource.RLIMIT_CPU,(20,21))
    resource.setrlimit(resource.RLIMIT_FSIZE,(32*MIB,32*MIB))
    signal.signal(signal.SIGALRM,deadline);signal.alarm(160)
    P=realdir(TASK_HOME);parent_identity=meta(os.fstat(P))[:2]
    fs=os.fstatvfs(P);need(fs.f_bavail*fs.f_frsize>=640*MIB+SIZE+8*MIB,"receiver disk admission")
    need(absent(),"target already exists; never overwrite")
    os.mkdir(os.path.basename(TASK),0o700,dir_fd=P);os.fsync(P)
    R=os.open(os.path.basename(TASK),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=P)
    save("STARTED.json",state)
    F=os.open("ORIGINAL.partial.tar.gz",os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=R)
    print(json.dumps({"role":"PINNED_ARCHIVE_RECEIVER","status":"READY","key":KEY,"bytes":SIZE,"sha256":SHA}),flush=True)
    h=hashlib.sha256();n=0
    while True:
        block=sys.stdin.buffer.read(min(MIB,SIZE-n+1))
        if not block:break
        n+=len(block);need(n<=SIZE,"input overrun");h.update(block)
        view=memoryview(block)
        while view:
            k=os.write(F,view);need(k>0,"short write");view=view[k:]
        state["received_bytes"]=n
    os.fsync(F)
    need(n==SIZE and h.hexdigest()==SHA,"received bytes/SHA")
    state["staged_archive"]=digest(F)
    need(absent(),"target appeared")
    current=realdir(TASK_HOME)
    try:need(meta(os.fstat(current))[:2]==parent_identity,"parent replaced")
    finally:os.close(current)
    state["publication_attempted"]=True;save("PRE_PUBLICATION.json",state)
    os.link("ORIGINAL.partial.tar.gz",TARGET,src_dir_fd=R,dst_dir_fd=P,follow_symlinks=False)
    state["published"]=True;os.fsync(P)
    fd=os.open(TARGET,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=P)
    try:state["target_after"]=digest(fd)
    finally:os.close(fd)
    state["status"]="EXACT_ORIGINAL_ARCHIVE_PUBLISHED"
    result=save("RESULTS.json",state)
    complete={"status":state["status"],"result":result,"target":state["target"],"bytes":SIZE,"sha256":SHA,"scientific_calls":0}
    save("COMPLETE.json",complete);print(json.dumps(complete,sort_keys=True),flush=True);code=0
except BaseException as e:
    state["status"]="FAILED_OR_PARTIAL_TRANSFER";state["error_type"]=type(e).__name__
    try:
        if R is not None:save("FAILURE.json",state)
    except BaseException:pass
    print(json.dumps(state,sort_keys=True),flush=True);code=1
finally:
    signal.alarm(0)
    for fd in (F,R,P):
        if fd is not None:
            try:os.close(fd)
            except OSError:pass
sys.exit(code)
