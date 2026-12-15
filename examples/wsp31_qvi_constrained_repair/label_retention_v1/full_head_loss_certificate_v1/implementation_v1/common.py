"""Bounded file/evidence utilities; import performs no scientific work."""
from fractions import Fraction as F
from pathlib import Path
import gzip,hashlib,json,math,os,stat

MAX_BITS=131072
MAX_FILE_BYTES=134217728
OUTPUT_CAPS={"private":184549376,"public":16777216}
OUTPUT_CHARGED={"private":0,"public":0}
LIMITS={
 "retained_rows":6793,"new_parent_logit_rows":6777,"reused_parent_rows":16,
 "R_rows":6792,"R_comparisons":61128,"E_comparisons":9,
 "exp_calls":67760,"exp_completed":67760,"exp_zero":67760,
 "taylor_terms":4404400,"tail_bounds":67760,"range_halvings":1084160,
 "outward_squares":1084160,"outward_roundings":2303840,
 "CE_cuts":6792,"Brier_cuts":6792,"Brier_omitted":6792,
 "numeric_matrix_rows":74721,"numeric_coefficient_visits":2323035,
 "numeric_nonzero_coefficients_dropped":2323035,"numeric_coefficients_kept":2323035,
 "lp_dispatch_intents":1,"lp_run_calls":1,"exact_dual_reconstructions":2,
 "exact_dual_coefficient_visits":5000000,"private_row_records":6792}
class ContractError(Exception):pass
class NumericUnresolved(Exception):pass

def need(ok,message):
    if not ok:raise ContractError(message)

class Budget:
    def __init__(self):self.counts={key:0 for key in LIMITS}
    def add(self,key,n=1):
        need(key in LIMITS and type(n) is int and n>=0,"Invalid counter")
        self.counts[key]+=n
        need(self.counts[key]<=LIMITS[key],"Operation cap exceeded: "+key)

def checked(value):
    value=value if isinstance(value,F) else F(value)
    if value.numerator.bit_length()>MAX_BITS or value.denominator.bit_length()>MAX_BITS:
        raise NumericUnresolved("FIXED_RATIONAL_BIT_LIMIT")
    return value

def record(value):
    value=checked(value)
    return {"numerator":str(value.numerator),"denominator":str(value.denominator)}

def fraction(item):
    need(isinstance(item,dict) and "numerator" in item and "denominator" in item,"Rational record schema")
    n,d=int(item["numerator"]),int(item["denominator"])
    need(d>0,"Rational denominator must be positive")
    return checked(F(n,d))

def sha(raw):return hashlib.sha256(raw).hexdigest()

def reject_constant(value):raise ContractError("Nonfinite JSON constant")

def parse(raw):return json.loads(raw,parse_constant=reject_constant)

def regular(path,cap=MAX_FILE_BYTES):
    path=Path(path)
    need(path.is_absolute() and path.resolve(strict=True)==path,"Noncanonical or symlink path")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<=before.st_size<=cap,
             "Input regular-file/size contract")
        with os.fdopen(os.dup(fd),"rb") as stream:raw=stream.read(cap+1)
        after=os.fstat(fd)
        need(len(raw)==before.st_size and all(getattr(before,k)==getattr(after,k) for k in
             ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"Input changed during read")
        return raw
    finally:os.close(fd)

def bound(item,audit):
    need(type(item["bytes"]) is int and 0<=item["bytes"]<=MAX_FILE_BYTES,"Frozen byte bound")
    raw=regular(item["path"],item["bytes"])
    need(len(raw)==item["bytes"] and sha(raw)==item["sha256"],"Frozen identity mismatch")
    audit.append({"path":item["path"],"bytes":len(raw),"sha256":sha(raw)})
    return raw

def sync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def save_bytes(path,raw):
    need(isinstance(raw,bytes) and len(raw)<=MAX_FILE_BYTES,"Output byte cap")
    role="private" if Path(path).parent.name=="private" else "public"
    need(OUTPUT_CHARGED[role]+len(raw)<=OUTPUT_CAPS[role],"Fixed "+role+" output-byte cap")
    OUTPUT_CHARGED[role]+=len(raw)
    with Path(path).open("xb") as stream:
        need(stream.write(raw)==len(raw),"Output short write")
        stream.flush();os.fsync(stream.fileno())
    sync_directory(Path(path).parent)
    need(regular(Path(path),len(raw))==raw,"Output readback mismatch")
    return {"name":Path(path).name,"bytes":len(raw),"sha256":sha(raw)}

def json_bytes(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()

def save_json(path,value):
    return save_bytes(path,(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode())

def inventory(directory):
    result=[]
    for path in sorted(Path(directory).iterdir()):
        need(path.is_file() and not path.is_symlink(),"Unexpected output entry")
        raw=regular(path)
        result.append({"name":path.name,"bytes":len(raw),"sha256":sha(raw)})
    return result

class RowEvidence:
    """At most 128 fixed R records per compressed, create-only chunk."""
    def __init__(self,directory,budget):
        self.directory=Path(directory);self.budget=budget
        self.pending=[];self.files=[];self.total=0
    def append(self,value):
        self.budget.add("private_row_records")
        self.pending.append(json_bytes(value));self.total+=1
        if len(self.pending)==128:self.flush()
    def flush(self):
        if not self.pending:return
        raw=b"".join(self.pending)
        need(len(raw)<=8388608,"Evidence chunk expansion cap")
        compressed=gzip.compress(raw,compresslevel=6,mtime=0)
        name="R_ROWS_%03d.jsonl.gz"%len(self.files)
        item=save_bytes(self.directory/name,compressed)
        item.update(records=len(self.pending),uncompressed_bytes=len(raw),uncompressed_sha256=sha(raw))
        self.files.append(item);self.pending=[]
    def finish(self):
        self.flush();return self.files

def display_fraction(value):
    item=record(value)
    try:
        v=float(value);item["approximate"]=v if math.isfinite(v) else None
    except OverflowError:item["approximate"]=None
    return item
