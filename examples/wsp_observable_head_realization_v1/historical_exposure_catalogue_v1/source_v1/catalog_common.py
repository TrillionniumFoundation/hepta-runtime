"""Bounded stdlib I/O for one existing-public-history catalogue."""
from pathlib import Path, PurePosixPath
import hashlib, json, math, os, resource, signal, stat, threading, time

LIMITS = dict(child_AS_bytes=512*1024**2, child_CPU_seconds=45,
              work_seconds=210, alarm_seconds=225,
              owner_wait_seconds=235, owner_reap_seconds=5,
              free_bytes=256*1024**2, output_bytes=128*1024**2,
              file_bytes=32*1024**2, JSON_bytes=8*1024**2,
              catalogue_bytes=16*1024**2, expanded_bytes=192*1024**2)
THREAD_KEYS = ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS",
               "NUMEXPR_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "BLIS_NUM_THREADS")

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")

def syncdir(path):
    fd=os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

def write_new(path, data):
    path=Path(path)
    need(len(data)<=LIMITS["file_bytes"], "output file byte cap")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    return identity(data)

def put(path, obj):
    return write_new(path, canonical(obj)+b"\n")

def _pairs(pairs):
    obj={}
    for k,v in pairs:
        need(k not in obj, "duplicate JSON key")
        obj[k]=v
    return obj

def parse(data, cap=None):
    need(len(data)<=(LIMITS["JSON_bytes"] if cap is None else cap), "JSON byte cap")
    def bad_constant(value):
        raise ValueError("nonfinite JSON token "+value)
    result=json.loads(data.decode("utf-8"), object_pairs_hook=_pairs,
                      parse_constant=bad_constant)
    return result

def checked_file(path, pin, cap=None):
    path=Path(path); info=path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular input file")
    size=pin["bytes"]
    need(type(size) is int and 0<=size<=(LIMITS["file_bytes"] if cap is None else cap),
         "input size contract")
    need(info.st_size==size, "input file size")
    with path.open("rb") as f: data=f.read(size+1)
    need(len(data)==size, "stable input byte count")
    if "sha256" in pin: need(identity(data)["sha256"]==pin["sha256"], "input SHA256")
    if "git_blob_sha" in pin:
        need(hashlib.sha1(b"blob "+str(size).encode()+b"\0"+data).hexdigest()
             ==pin["git_blob_sha"], "Git blob SHA1")
    after=path.lstat()
    need((info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns)==
         (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns), "input changed")
    return data

def file_identity(path):
    path=Path(path); h=hashlib.sha256(); n=0
    with path.open("rb") as f:
        while True:
            chunk=f.read(65536)
            if not chunk: break
            n+=len(chunk); h.update(chunk)
    return dict(bytes=n, sha256=h.hexdigest())

def safe_name(name):
    need(type(name) is str and 0<len(name)<=512 and "\\" not in name,
         "archive path syntax")
    p=PurePosixPath(name)
    need(not p.is_absolute() and ".." not in p.parts and str(p)==name
         and name!=".", "archive path traversal/canonical form")
    return name

def verify_source(source, pin):
    raw=checked_file(source/"SOURCE_SEAL.json", pin, 1024*1024)
    seal=parse(raw); rows=seal["files"]
    need(len(rows)==len({r["path"] for r in rows}), "source seal unique")
    for row in rows:
        safe_name(row["path"])
        checked_file(source/row["path"], row, 4*1024**2)
    return seal

def child_limits():
    resource.setrlimit(resource.RLIMIT_AS,
                       (LIMITS["child_AS_bytes"], LIMITS["child_AS_bytes"]))
    resource.setrlimit(resource.RLIMIT_CPU,
                       (LIMITS["child_CPU_seconds"], LIMITS["child_CPU_seconds"]))
    resource.setrlimit(resource.RLIMIT_FSIZE,
                       (LIMITS["file_bytes"], LIMITS["file_bytes"]))
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))

class Budget:
    def __init__(self, bounds):
        self.started=time.monotonic(); self.cpu=time.process_time()
        self.lock=threading.Lock(); self.counts={}
        self.bounds=bounds
    def check(self):
        need(time.monotonic()-self.started<=LIMITS["work_seconds"], "whole-work wall cap")
        need(time.process_time()-self.cpu<=LIMITS["child_CPU_seconds"], "whole-work CPU cap")
    def add(self, name, value=1, cap=None):
        with self.lock:
            n=self.counts.get(name,0)+value
            if cap is not None: need(n<=cap, name+" count cap")
            self.counts[name]=n
        self.check()
        return n
    def snapshot(self):
        with self.lock: out=dict(self.counts)
        out.update(wall_seconds=time.monotonic()-self.started,
                   CPU_seconds=time.process_time()-self.cpu)
        return out

def install_alarm():
    def timeout(signum, frame):
        raise TimeoutError("frozen child alarm")
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(LIMITS["alarm_seconds"])

def output_manifest(root):
    out={}; total=0
    for p in sorted(root.rglob("*")):
        if p.is_file():
            need(not p.is_symlink(), "no output symlinks")
            row=file_identity(p); total+=row["bytes"]
            need(row["bytes"]<=LIMITS["file_bytes"]
                 and total<=LIMITS["output_bytes"], "total output cap")
            out[str(p.relative_to(root))]=row
    return dict(files=out,total_bytes=total,file_count=len(out))
