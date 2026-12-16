"""Bounded original-byte admission and create-only diagnostic output."""
from pathlib import Path
from fractions import Fraction as F
import gzip,hashlib,io,json,os,stat
from limits import MAX_FILE_BYTES,MAX_INPUT_BYTES,MAX_GZIP_LOGICAL_BYTES,MAX_GZIP_LOGICAL_TOTAL
from limits import MAX_OUTPUT_FILE,MAX_OUTPUT_TOTAL,MAX_OUTPUT_FILES,MAX_FRACTION_CHARS
def need(ok,msg):
    if not ok:raise ValueError(msg)
def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def parse(b):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON key");d[k]=v
        return d
    def bad(_):raise ValueError("nonfinite JSON constant")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def rat(x):
    need(type(x) is str and 0<len(x)<=MAX_FRACTION_CHARS,"bounded rational")
    y=F(x);need(str(y)==x,"canonical exact Fraction");return y
def stable(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read(path,pin,cap=MAX_FILE_BYTES):
    p=Path(path);need(p.is_absolute(),"absolute original path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_size==pin["bytes"]<=cap,"regular bounded input")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        need(stable(a)==stable(os.fstat(fd))==stable(p.lstat()),"stable original file")
        need(identity(b)==pin,"complete original bytes/SHA")
        return b
    finally:os.close(fd)
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def safe_relative(name):
    p=Path(name)
    need(type(name) is str and name and not p.is_absolute() and
         all(x not in ("",".","..") for x in name.split("/")),"safe original member")
    return p
class Reader:
    def __init__(self,c,check):
        self.c=c;self.check=check;self.used=set();self.ledger=[]
    def take(self,path,pin,decode=True,gz=False):
        self.check();need(path not in self.used,"one full original read only")
        need(self.c["input_bytes_intended"]+pin["bytes"]<=MAX_INPUT_BYTES,"fixed total read bound")
        self.used.add(path);self.c["input_reads_started"]+=1
        self.c["input_bytes_intended"]+=pin["bytes"]
        b=read(path,pin);self.c["input_reads_completed"]+=1
        self.c["input_bytes_hashed"]+=len(b)
        self.ledger.append({"path":path,**pin})
        if gz:
            self.c["gzip_started"]+=1;self.check()
            with gzip.GzipFile(fileobj=io.BytesIO(b)) as f:logical=f.read(MAX_GZIP_LOGICAL_BYTES+1)
            need(len(logical)<=MAX_GZIP_LOGICAL_BYTES,"per-proof decompression cap")
            need(self.c["gzip_logical_bytes"]+len(logical)<=MAX_GZIP_LOGICAL_TOTAL,
                 "total logical gzip cap")
            self.c["gzip_logical_bytes"]+=len(logical);self.c["gzip_completed"]+=1;b=logical
        if decode:
            self.c["JSON_decodes_started"]+=1;o=parse(b);self.c["JSON_decodes_completed"]+=1
            self.check();return o
        return b
class Evidence:
    def __init__(self,path):
        self.root=Path(path);self.root.mkdir(mode=0o700,parents=False,exist_ok=False)
        syncdir(self.root.parent);syncdir(self.root);self.files={};self.total=0
    def save(self,name,obj):
        b=canonical(obj)+b"\n";p=safe_relative(name)
        need(name not in self.files and len(self.files)<MAX_OUTPUT_FILES,"new bounded output member")
        need(len(b)<=MAX_OUTPUT_FILE and self.total+len(b)<=MAX_OUTPUT_TOTAL,"output size limits")
        q=self.root/p;q.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with q.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
        syncdir(q.parent);self.files[name]=identity(b);self.total+=len(b);return self.files[name]
    def complete(self,obj):
        result=self.save("RESULTS.json",obj)
        manifest=self.save("MANIFEST.json",{"files":dict(self.files),"stored_bytes":self.total})
        return self.save("COMPLETE.json",{"status":obj["status"],"results":result,
                  "manifest":manifest,"counts":obj["counts"],
                  "original_experiment_unchanged":True,
                  "finalization_separate_from_analysis_acceptance":True})
def source_verify(here,pin):
    b=read(str(here/"SOURCE_SEAL.json"),pin);seal=parse(b)
    need(set(p.name for p in here.iterdir())==set(seal["files"])|{"SOURCE_SEAL.json"},
         "exact flat source member set")
    for name,p in seal["files"].items():
        need(Path(name).name==name,"flat source")
        read(str(here/name),p)
    return identity(b)
