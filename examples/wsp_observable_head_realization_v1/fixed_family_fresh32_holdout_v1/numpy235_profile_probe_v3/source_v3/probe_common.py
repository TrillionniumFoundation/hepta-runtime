"""Bounded metadata-only IO. No package import or filesystem effect at import."""
from pathlib import Path,PurePosixPath
import hashlib,json,os,stat,time
MAX_SOURCE=1024*1024
def need(ok,msg):
    if not ok:raise ValueError(msg)
def canonical(x):
    return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def parse(b):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON key");d[k]=v
        return d
    def bad(x):raise ValueError("nonfinite JSON")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def token(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def relname(n):
    p=PurePosixPath(n)
    need(isinstance(n,str) and n and "\\" not in n and "\x00" not in n and not p.is_absolute()
         and all(x not in ("",".","..") for x in p.parts) and str(p)==n,"safe relative name")
    return p
def read(path,pin=None,cap=MAX_SOURCE):
    p=Path(path);need(p.is_absolute(),"absolute read")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=cap,"bounded regular file")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        need(len(b)==a.st_size and token(a)==token(os.fstat(fd))==token(p.lstat()),"stable bytes")
        if pin is not None:need(ident(b)==pin,"exact input identity")
        return b
    finally:os.close(fd)
def file_identity(path,cap):
    p=Path(path);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=cap,"bounded binary")
        h=hashlib.sha256();total=0
        while True:
            b=os.read(fd,65536)
            if not b:break
            total+=len(b);need(total<=cap,"binary cap");h.update(b)
        need(total==a.st_size and token(a)==token(os.fstat(fd))==token(p.lstat()),"stable binary")
        return {"bytes":total,"sha256":h.hexdigest()}
    finally:os.close(fd)
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def put(p,b):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(p.parent);return ident(b)
class Evidence:
    def __init__(self,root):
        self.root=Path(root);self.root.mkdir(mode=0o700,exist_ok=False)
        syncdir(self.root.parent);self.files={};self.total=0
    def raw(self,n,b):
        relname(n);need(n not in self.files,"create-only evidence role")
        need(len(b)<=1024*1024 and self.total+len(b)<=4*1024*1024,"evidence caps")
        p=put(self.root/n,b);self.files[n]=p;self.total+=len(b);return p
    def save(self,n,x):return self.raw(n,canonical(x))
def verify_source(root,seal_pin):
    root=Path(root);seal=parse(read(root/"SOURCE_SEAL.json",seal_pin))
    actual={p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    need(actual==set(seal["files"])|{"SOURCE_SEAL.json"},"exact source file closure")
    need(all(not p.is_symlink() for p in root.rglob("*")),"no source links")
    for n,p in seal["files"].items():read(root/str(relname(n)),p)
    return seal
