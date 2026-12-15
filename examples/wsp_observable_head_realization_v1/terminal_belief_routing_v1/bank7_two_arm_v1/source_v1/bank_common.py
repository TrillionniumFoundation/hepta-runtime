"""Frozen bank7 two-arm experiment helpers; exact IO and accounting."""
from pathlib import Path, PurePosixPath
from fractions import Fraction as F
import gzip, hashlib, io, json, math, os, stat, struct, time
WORLDS=tuple(f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
TERMINAL=(0,4,5)
PUBLIC_GLOBAL=("CANDIDATES_FROZEN.json","COMPLETE.json","FRESH_SCHEDULES.json",
               "NUMERIC_PROFILE.json","RESULTS.json","RUN_STARTED.json")
PRIVATE_SELECTED=("INPUTS.json","FORWARD.json","learned_VALUES.json","independent_VALUES.json")
ALL_PRIVATE=(*PRIVATE_SELECTED,"learned_RISK.json","independent_RISK.json")
ARMS=("BANK7_ALL","BANK7_T6")
TOTAL_STATES=15066
MAX_FILE=16*1024*1024
MAX_FRACTION_BITS=16384
CAPS={"data_file_reads_started":230,"data_file_reads_completed":230,
 "public_data_reads_started":38,"public_data_reads_completed":38,
 "private_member_reads_started":192,"private_member_reads_completed":192,
 "data_payload_bytes_completed":186961395,"JSON_decodes_started":262,"JSON_decodes_completed":262,
 "capture_worlds_started":32,"capture_worlds_completed":32,
 "actual_predict_started":15066,"actual_predict_completed":15066,
 "captured_state_rows":15066,"route_state_rows":30132,
 "candidate_value_passes_started":128,"candidate_value_passes_completed":128,
 "candidate_occupancy_passes_started":128,"candidate_occupancy_passes_completed":128,
 "candidate_risk_passes_started":128,"candidate_risk_passes_completed":128,
 "risk_distribution_passes":128,"risk_mixture_terms":16000000,
 "T6_root_substitution_checks":64,"cached_INPUTS_JSON_decodes":32,
 "candidate_weight_edits":0,"new_H_extractions":0,"extra_represent_calls":0,
 "new_graph_calls":0,"state_enumerations":0,"solver_calls":0,"training_updates":0,
 "new_seed_calls":0,"A_value_occupancy_risk_reruns":0}
def fresh_counts():
    return {k:0 for k in CAPS}
def need(ok,message):
    if not ok: raise ValueError(message)
def sha(data): return hashlib.sha256(data).hexdigest()
def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False)
def digest(obj): return sha(canonical(obj).encode())
def record(raw): return {"bytes":len(raw),"sha256":sha(raw)}
def parse(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON key")
            d[k]=v
        return d
    def bad(_): raise ValueError("nonfinite JSON constant")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)
def integer(x,lo,hi):
    need(type(x) is int and lo<=x<=hi,"bounded integer")
    return x
def boolean(x):
    need(type(x) is bool,"boolean required")
    return x
def number(x):
    need(type(x) in (int,float) and math.isfinite(float(x)),"finite numeric word")
    y=float(x)
    if type(x) is int: need(int(y)==x,"integer not exactly binary64")
    return y
def word(x): return struct.pack("<d",number(x))
def fword(x): return F.from_float(number(x))
def exact(x):
    need(type(x) is str and 0<len(x)<=8192,"bounded rational string")
    y=F(x)
    need(str(y)==x and y.numerator.bit_length()<=MAX_FRACTION_BITS
         and y.denominator.bit_length()<=MAX_FRACTION_BITS,"canonical bounded rational")
    return y
def bounded_fraction(y):
    need(type(y) is F and y.numerator.bit_length()<=MAX_FRACTION_BITS
         and y.denominator.bit_length()<=MAX_FRACTION_BITS,"derived rational bit cap")
    return y
def vector_report(v):
    need(len(v)>0,"nonempty value vector")
    return {"count":len(v),"minimum_exact":str(min(v)),"maximum_exact":str(max(v)),
            "root_exact":str(v[0]),"negative":sum(x<0 for x in v),
            "zero":sum(x==0 for x in v),"positive":sum(x>0 for x in v),
            "exact_vector_sha256":digest(list(map(str,v)))}
def first_legal(scores,mask):
    need(len(scores)==len(mask)==6 and any(mask),"six-action nonempty mask")
    best=None
    for a in range(6):
        if mask[a] and (best is None or scores[a]>scores[best]): best=a
    return best
def terminal_winner(scores,mask):
    legal=[a for a in TERMINAL if mask[a]]
    need(bool(legal),"at least one legal terminal")
    best=legal[0]
    for a in legal[1:]:
        if scores[a]>scores[best]: best=a
    return best
def bump(c,key,n=1):
    need(type(n) is int and n>=0,"counter increment")
    c[key]=c.get(key,0)+n
    if key in CAPS:need(c[key]<=CAPS[key],"counter cap: "+key)
def stable_id(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
def regular_bytes(path,expected,limit=MAX_FILE):
    path=Path(path);need(path.is_absolute(),"absolute input path")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_size==expected["bytes"]
             and a.st_size<=limit,"regular bounded input")
        with os.fdopen(os.dup(fd),"rb") as f: raw=f.read(limit+1)
        need(stable_id(a)==stable_id(os.fstat(fd)),"input changed during read")
        need(record(raw)==expected,"complete input bytes/SHA")
        return raw
    finally: os.close(fd)
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
def relative(s):
    p=PurePosixPath(s)
    need(type(s) is str and not p.is_absolute() and ".." not in p.parts
         and str(p)==s and s not in ("","."),"canonical relative path")
    return p
def durable_bytes(path,raw):
    path=Path(path);need(len(raw)<=MAX_FILE,"file output cap")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(os.dup(fd),"wb") as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
    finally: os.close(fd)
    syncdir(path.parent)
    return record(raw)
def encoded(obj): return (canonical(obj)+"\n").encode()
class Ledger:
    """Length-framed canonical records; no scientific values are printed."""
    def __init__(self,tag):
        self.h=hashlib.sha256();self.n=0;self.add({"tag":tag})
    def add(self,obj):
        b=canonical(obj).encode()
        self.h.update(struct.pack("<Q",len(b)));self.h.update(b);self.n+=1
    def report(self):
        return {"records_including_header":self.n,"sha256":self.h.hexdigest(),
                "framing":"u64le byte length followed by canonical UTF-8 JSON"}
class Output:
    def __init__(self,root,c):
        self.root=Path(root);need(self.root.is_absolute(),"absolute unique output")
        self.root.mkdir(exist_ok=False);syncdir(self.root.parent)
        for name in ("private","worlds","progress"):
            (self.root/name).mkdir(exist_ok=False)
        self.c=c;self.files={};self.logical=0;self.stored=0;self.public=0
    def save(self,name,obj):
        p=relative(name);private=p.parts[0]=="private"
        need(len(p.parts)<=2 and name not in self.files,"flat create-only output")
        if len(p.parts)==2:need(p.parts[0] in ("private","worlds","progress"),"output role")
        raw=encoded(obj)
        need(len(raw)<=MAX_FILE and self.logical+len(raw)<=256*1024*1024,"logical output cap")
        stored=raw
        if private:
            need(name.endswith(".json.gz"),"private gzip role")
            stored=gzip.compress(raw,compresslevel=6,mtime=0)
        else:
            need(self.public+len(raw)<=8*1024*1024,"public output cap")
        need(self.stored+len(stored)<=64*1024*1024,"total physical output cap")
        bump(self.c,"private_writes_started" if private else "public_writes_started")
        identity=durable_bytes(self.root/name,stored)
        rec=dict(identity,logical_bytes=len(raw),logical_sha256=sha(raw),gzip=private)
        self.files[name]=rec;self.logical+=len(raw);self.stored+=len(stored)
        if not private:self.public+=len(raw)
        bump(self.c,"private_writes_completed" if private else "public_writes_completed")
        return rec
