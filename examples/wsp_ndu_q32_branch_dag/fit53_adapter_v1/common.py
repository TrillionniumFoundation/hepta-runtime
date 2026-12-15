"""Bounded retained bytes, exact rational scalars and create-only evidence; no DP."""
from fractions import Fraction as F
import gzip,hashlib,json,math,os,re,stat,time,zlib
from pathlib import Path
MAX_BITS=16384
MAX_JSON=8388608
S=1<<32
def need(ok,message):
    if not ok:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)
def digest(value):return sha(canonical(value).encode())
def _pairs(pairs):
    out={}
    for key,value in pairs:
        need(key not in out,"duplicate JSON key")
        out[key]=value
    return out
def parse(raw):
    need(isinstance(raw,bytes) and len(raw)<=MAX_JSON,"bounded JSON input")
    return json.loads(raw,object_pairs_hook=_pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON constant")))
def rational(value):
    need(type(value) in (str,int),"exact rational string/integer required")
    if type(value) is str:
        need(len(value)<=4096 and re.fullmatch(r"-?[0-9]+(?:/[1-9][0-9]*)?",value),"bounded rational syntax")
    out=F(value)
    need(out.numerator.bit_length()<=MAX_BITS and out.denominator.bit_length()<=MAX_BITS,"rational bit budget")
    return out
def word_fraction(value):
    need(type(value) is str and len(value)<=64,"bounded binary64 hex word")
    x=float.fromhex(value)
    need(math.isfinite(x),"finite binary64 word")
    return F(x)
def state_number(value):
    need(type(value) in (int,float) and not isinstance(value,bool),"state scalar domain")
    if type(value) is float:need(math.isfinite(value),"finite state scalar")
    return F(value)
def gzip_json(raw):
    need(type(raw) is bytes and len(raw)<=MAX_JSON,"gzip input bound")
    obj=zlib.decompressobj(16+zlib.MAX_WBITS)
    plain=obj.decompress(raw,MAX_JSON+1)
    need(len(plain)<=MAX_JSON and not obj.unconsumed_tail and obj.eof and not obj.unused_data,"single bounded complete gzip")
    return parse(plain)
def fsync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def bound_file(path,spec,maximum=16777216):
    path=Path(path);st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_nlink==1 and st.st_size<=maximum,"bounded nonlinked regular file")
    need(type(spec["bytes"]) is int and 0<=spec["bytes"]<=maximum and re.fullmatch("[0-9a-f]{64}",spec["sha256"]),"concrete pinned identity")
    need(st.st_size==spec["bytes"],"pinned file size")
    raw=path.read_bytes()
    again=path.stat()
    need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(again.st_dev,again.st_ino,again.st_size,again.st_mtime_ns,again.st_ctime_ns),"input changed while reading")
    need(len(raw)==spec["bytes"] and sha(raw)==spec["sha256"],"pinned whole file SHA")
    return raw
class Evidence:
    def __init__(self,path,limit=8388608):
        path=Path(path)
        need(path.is_absolute() and path.parent.resolve(strict=True)==path.parent,"fixed regular existing parent")
        path.mkdir(mode=0o700,exist_ok=False);fsync_dir(path);fsync_dir(path.parent)
        self.root=path;self.limit=limit;self.used=0;self.names=set()
        for name in ("public","private"):
            (path/name).mkdir(mode=0o700);fsync_dir(path/name);fsync_dir(path)
    def write(self,name,raw):
        p=Path(name);need(not p.is_absolute() and ".." not in p.parts and name not in self.names,"create-only relative evidence")
        need(p.parent in (Path("public"),Path("private")),"flat public/private evidence path")
        need(isinstance(raw,bytes) and self.used+len(raw)<=self.limit,"total evidence byte budget")
        self.used+=len(raw)
        with (self.root/p).open("xb") as f:
            need(f.write(raw)==len(raw),"evidence short write");f.flush();os.fsync(f.fileno())
        fsync_dir((self.root/p).parent);self.names.add(name)
        return {"bytes":len(raw),"sha256":sha(raw)}
    def json(self,name,value):
        return self.write(name,(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode())
    def compressed(self,name,value):
        return self.write(name,gzip.compress(canonical(value).encode(),mtime=0))
    def append(self,name,value):
        need(name in ("public/LEDGER.jsonl","public/PROGRESS.jsonl"),"fixed append ledger")
        raw=(canonical(value)+"\n").encode();need(self.used+len(raw)<=self.limit,"ledger byte budget")
        self.used+=len(raw);fresh=name not in self.names
        fd=os.open(self.root/name,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            with os.fdopen(fd,"ab",closefd=False) as f:
                need(f.write(raw)==len(raw),"ledger short write");f.flush();os.fsync(f.fileno())
        finally:os.close(fd)
        if fresh:fsync_dir((self.root/name).parent)
        self.names.add(name)
    def manifest(self):
        return {name:{"bytes":(self.root/name).stat().st_size,"sha256":sha((self.root/name).read_bytes())} for name in sorted(self.names)}
class Budget:
    def __init__(self,evidence,seconds=60):
        self.evidence=evidence;self.start=time.monotonic();self.seconds=seconds
        self.counts={"graph_decodes":0,"value_decodes":0,"metadata_decodes":0,"source_graphs":0,"encoded_packets":0,"native_call_intents":0,"native_wrapper_attempted":0,"native_calls_returned":0,"native_successful_DAG_passes":0,"decoded_outputs":0,"interval_reports":0,"cached_values_compared":0,"returned_state_values":0}
        self.caps={"graph_decodes":2,"value_decodes":4,"metadata_decodes":22,"source_graphs":4,"encoded_packets":20,"native_call_intents":20,"native_wrapper_attempted":20,"native_calls_returned":20,"native_successful_DAG_passes":20,"decoded_outputs":20,"interval_reports":20,"cached_values_compared":8032,"returned_state_values":10040}
    def check(self):
        need(time.monotonic()-self.start<=self.seconds,"fixed adapter acceptance deadline")
    def add(self,key,n=1):
        self.check();need(type(n) is int and n>=0 and self.counts[key]+n<=self.caps[key],"fixed count budget: "+key)
        self.counts[key]+=n
    def record(self,phase):
        self.evidence.append("public/PROGRESS.jsonl",{"phase":phase,"counts":dict(self.counts),"elapsed":time.monotonic()-self.start})
