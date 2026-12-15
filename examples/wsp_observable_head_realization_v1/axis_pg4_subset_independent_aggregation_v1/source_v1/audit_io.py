"""Bounded exact-output audit IO. No producer modules, NumPy or model imports."""
from pathlib import Path
import gzip,hashlib,io,json,os,stat
COUNTS={"checks":0,"new_model_calls":0,"new_DP_passes":0,"new_candidates":0,"new_solver_calls":0,
        "new_native_calls":0,"producer_imports":0,"new_worlds":0,"new_seeds":0,
        "primary_root_inputs":0,"risk_root_distributions":0,"risk_atoms":0,"risk_group_mixtures":0,
        "factorial_tables":0,"conditional_effects":0,"Mobius_terms":0}
def need(ok,name):
    COUNTS["checks"]+=1
    if not ok:raise ValueError(name)
def equal(a,b,name):need(a==b,name)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def parse(b):
    def pairs(xs):
        d={}
        for k,v in xs:need(k not in d,"duplicate JSON key");d[k]=v
        return d
    return json.loads(b,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
def read(path,pin,limit=2*1024**2):
    p=Path(path);need(p.is_absolute(),"absolute original path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        old=os.fstat(fd);need(stat.S_ISREG(old.st_mode) and old.st_size==pin["bytes"]<=limit,"bounded regular input")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(limit+1)
        new=os.fstat(fd);now=p.lstat()
        def sig(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        equal(sig(old),sig(new),"stable open input");equal(sig(old),sig(now),"same final path")
        equal(identity(raw),pin,"whole original identity");return raw
    finally:os.close(fd)
def decompress(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:decoded=f.read(4*1024**2+1)
    need(len(decoded)<=4*1024**2,"bounded original gzip JSON");return decoded
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def save(root,name,obj):
    p=Path(root)/name;need(not Path(name).is_absolute() and ".." not in Path(name).parts,"owned output")
    p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    b=canonical(obj)+b"\n";need(len(b)<=4*1024**2,"bounded evidence file")
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(p.parent);return identity(b)
