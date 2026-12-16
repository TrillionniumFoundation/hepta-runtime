import hashlib,json,os,resource,signal,stat,sys,time,traceback
PATH="/home/qian-qi/wsp_python312_full_archive_acquire_20261215_5177_v1/cpython-3.12.16+20261211-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
SIZE=31012386
SHA="cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56"
IMAGE="/home/qian-qi/.local/share/uv/python/cpython-3.13.12-linux-x86_64-gnu/bin/python3.13"
IMAGE_SHA="2f0d1c19c42c46668594cf96d6daab014349ddf9bce5f8bbcb153041805f5bfb"
def need(x,m):
    if not x: raise RuntimeError(m)
def deadline(sig,frame): raise TimeoutError("sender160s")
def meta(s): return [str(s.st_dev),str(s.st_ino),s.st_size,str(s.st_mtime_ns),str(s.st_ctime_ns),s.st_mode]
def hashfd(fd):
    before=os.fstat(fd);os.lseek(fd,0,0);h=hashlib.sha256();n=0
    while True:
        b=os.read(fd,1<<20)
        if not b: break
        n+=len(b);need(n<=SIZE,"source overrun");h.update(b)
    need(meta(before)==meta(os.fstat(fd)),"source unstable")
    return n,h.hexdigest(),meta(before)
state={"role":"PINNED_ARCHIVE_SENDER","bytes_streamed":0,"scientific_calls":0}
fd=None
try:
    need(sys.flags.isolated and sys.dont_write_bytecode,"-I -B")
    need(sys.version_info[:3]==(3,13,12) and os.path.realpath(sys.executable)==IMAGE,"sender control image path")
    with open(IMAGE,"rb") as f:
        need(os.fstat(f.fileno()).st_size==29294624,"sender image size")
        h=hashlib.sha256()
        for b in iter(lambda:f.read(1<<20),b""):h.update(b)
        need(h.hexdigest()==IMAGE_SHA,"sender image SHA")
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    resource.setrlimit(resource.RLIMIT_CPU,(20,21))
    signal.signal(signal.SIGALRM,deadline);signal.alarm(160)
    fd=os.open(PATH,os.O_RDONLY|os.O_NOFOLLOW);need(stat.S_ISREG(os.fstat(fd).st_mode),"source regular")
    before=hashfd(fd);need(before[:2]==(SIZE,SHA),"source pin")
    state["before"]={"bytes":before[0],"sha256":before[1],"metadata":before[2]}
    os.lseek(fd,0,0);h=hashlib.sha256();n=0
    while True:
        b=os.read(fd,1<<20)
        if not b: break
        n+=len(b);need(n<=SIZE,"stream overrun");h.update(b)
        view=memoryview(b)
        while view:
            k=os.write(1,view);need(k>0,"stdout short write");view=view[k:]
        state["bytes_streamed"]=n
    need(n==SIZE and h.hexdigest()==SHA,"stream pin")
    after=hashfd(fd);need(after==before,"source changed")
    state["status"]="SOURCE_COMPLETE_UNCHANGED";state["after"]=state["before"]
    os.write(2,(json.dumps(state,sort_keys=True)+"\n").encode());code=0
except BaseException as e:
    state["status"]="SOURCE_READ_FAILED";state["error_type"]=type(e).__name__
    os.write(2,(json.dumps(state,sort_keys=True)+"\n").encode());code=1
finally:
    signal.alarm(0)
    if fd is not None:os.close(fd)
sys.exit(code)
