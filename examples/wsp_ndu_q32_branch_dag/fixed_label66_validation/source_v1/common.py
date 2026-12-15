"""Bounded fixed-label Q32 certificate helpers. No model or numeric libraries."""
from pathlib import Path, PurePosixPath
from fractions import Fraction as F
import gzip, hashlib, json, math, os, stat, struct, time

WORLDS=tuple(f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
TERMINAL=(0,4,5)
PUBLIC_GLOBAL=("CANDIDATES_FROZEN.json","COMPLETE.json","FRESH_SCHEDULES.json",
               "NUMERIC_PROFILE.json","RESULTS.json","RUN_STARTED.json")
PRIVATE_SELECTED=("INPUTS.json","FORWARD.json","learned_VALUES.json","independent_VALUES.json")
ALL_PRIVATE=(*PRIVATE_SELECTED,"learned_RISK.json","independent_RISK.json")
TOTAL_STATES=15066
MAX_FILE=16*1024*1024
MAX_FRACTION_BITS=16384
K=1<<32
VALUE_SCALE=16
MAX_OUTPUT_TOTAL=64*1024*1024
CAPS={"worlds_started":32,"worlds_completed":32,"states_loaded":15066,
 "data_file_reads_started":166,"data_file_reads_completed":166,
 "public_data_reads_started":38,"public_data_reads_completed":38,
 "private_member_reads_started":128,"private_member_reads_completed":128,
 "data_payload_bytes_completed":41092689,"first_tie_rows":15066,
 "legal_mask_rows":15066,"consumed_view_rows":15066,
 "law_state_rows_started":30132,"law_state_rows_completed":30132,
 "baseline_value_residual_rows":30132,"baseline_flow_residual_rows":30132,
 "raw_edge_visits":524288,"source_legal_actions":262144,
 "probability_floor_operations":524288,"reward_round_operations":262144,
 "retained_value_delta_rows":30132,"packet_encodes":128,
 "native_call_intents":66,"native_call_returns":66,
 "native_output_states":32180,"native_output_decodes":66,"A_calls":64,"changed_label_calls":2,
 "unchanged_label_aliases":62,"candidate_label_checks":15066,
 "all_state_A_containment_checks":30132,"changed_state_interval_rows":2048,
 "local_changed_integer_checks":2,"local_integer_products":128,
 "root_candidate_scalar_derivations":2,"all_state_integer_comparisons":2048}
ZERO_CALLS=("model_forward_calls","hidden_extraction_calls","checkpoint_decodes",
 "checkpoint_writes","solver_calls","gradient_updates","new_host_value_DP_calls",
 "new_host_occupancy_solver_calls","state_enumerations","new_schedule_calls",
 "model_candidates_created","compiler_calls","new_kernel_qualification_calls",
 "native_retry_calls","new_parameter_edits","new_native_policy_argmax_search")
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
def fresh_counts():
    d={k:0 for k in CAPS};d.update({k:0 for k in ZERO_CALLS})
    d.update(private_zip_hash_passes_started=0,private_zip_hash_passes_completed=0,
      private_zip_bytes_hashed=0,private_central_directory_entries=0,
      selected_private_CRC_completed=0,JSON_decodes_started=0,
      JSON_decodes_completed=0,source_reads=0,continuation_rows=0,
      selected_baseline_edge_flows=0,program_metadata_reads=0,
      program_metadata_bytes=0,kernel_authority_reads=0,
      image_hash_passes_started=0,image_hash_passes_completed=0,image_bytes_hashed=0,packet_bytes_encoded=0,
      retained_baseline_states=0,changed_label_states=0,
      public_writes_started=0,private_writes_started=0,
      public_writes_completed=0,private_writes_completed=0,
      evidence_bytes_completed=0,gzip_compressions=0,
      uncompressed_evidence_bytes=0)
    return d
def bump(c,key,n=1):
    need(type(n) is int and n>=0,"counter increment")
    c[key]+=n
    if key in CAPS: need(c[key]<=CAPS[key],"counter cap: "+key)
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
    """Create-only 64MiB payload cap, 1.5MiB public cap, 16MiB per file."""
    def __init__(self,root,c):
        self.root=Path(root);self.c=c;self.files={}
        self.bytes=0;self.public_bytes=0
        self.root.mkdir(exist_ok=False);syncdir(self.root.parent);syncdir(self.root)
        for name in ("private","worlds","progress"):
            (self.root/name).mkdir(exist_ok=False)
        syncdir(self.root)
    def raw(self,name,raw):
        p=relative(name);private=p.parts[0]=="private"
        need(len(p.parts)<=2 and (len(p.parts)==1 or
             p.parts[0] in ("private","worlds","progress")),"flat evidence role")
        need(name not in self.files and type(raw) is bytes,"create-only bytes")
        need(self.bytes+len(raw)<=MAX_OUTPUT_TOTAL,"payload total cap")
        if not private:need(self.public_bytes+len(raw)<=1536*1024,"public payload cap")
        prefix="private" if private else "public"
        bump(self.c,prefix+"_writes_started")
        rr=durable_bytes(self.root/name,raw);self.bytes+=len(raw)
        if not private:self.public_bytes+=len(raw)
        self.files[name]=rr
        bump(self.c,prefix+"_writes_completed")
        bump(self.c,"evidence_bytes_completed",len(raw))
        return rr
    def save(self,name,obj):
        raw=encoded(obj);bump(self.c,"uncompressed_evidence_bytes",len(raw))
        need(self.c["uncompressed_evidence_bytes"]<=128*1024*1024,
             "uncompressed evidence cap")
        if name.endswith(".gz"):
            need(name.startswith("private/"),"only private evidence compressed")
            bump(self.c,"gzip_compressions");raw=gzip.compress(raw,compresslevel=6,mtime=0)
        return self.raw(name,raw)
def rne(x):
    need(type(x) is F,"exact rational rounding")
    q,r=divmod(x.numerator,x.denominator)
    return q+int(2*r>x.denominator or (2*r==x.denominator and q%2==1))
def qmul(g,v):
    integer(g,0,K);integer(v,-(1<<41)+1,(1<<41)-1)
    return rne(F(g*v,K))
def action_word_sha(labels):
    return sha(b"".join(struct.pack("<q",integer(a,0,5)) for a in labels))
