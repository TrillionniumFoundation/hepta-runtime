"""Pinned saved-input readers and bounded evidence writer; standard library only."""
from pathlib import Path
from fractions import Fraction as F
import ast, fractions, gzip, hashlib, io, json, math, struct, sys, time, zipfile

def need(ok,message):
    if not ok: raise ValueError(message)

def sha(b): return hashlib.sha256(b).hexdigest()

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()+b"\n"

def pinned(pin):
    b=Path(pin["path"]).read_bytes()
    need(len(b)==pin["bytes"] and sha(b)==pin["sha256"],"pin mismatch "+pin["path"])
    return b

def verify_profile(pin):
    b=pinned(pin);profile=json.loads(b)
    need(sys.version==profile["python_version"],"running Python version")
    executable=Path(sys.executable).resolve(strict=True)
    need(str(executable)==profile["python_executable"]["path"],"running Python resolved path")
    fractions_path=Path(fractions.__file__)
    need(str(fractions_path)==profile["fractions_module"]["path"],"actual fractions module path")
    need(fractions_path.resolve(strict=True)==Path(profile["fractions_module"]["path"]).resolve(strict=True),"resolved fractions module identity")
    pinned(profile["python_executable"]);pinned(profile["fractions_module"])
    return {"profile_sha256":sha(b),"named_files_verified":2,
            "python_executable_sha256":profile["python_executable"]["sha256"],
            "fractions_module_sha256":profile["fractions_module"]["sha256"],
            "scope":"Exact named interpreter/version and fractions file; not a complete OS image."}

def decode_fraction(pair):
    need(type(pair) is list and len(pair)==2,"saved Fraction encoding")
    n,d=(int(v,16) for v in pair)
    need(d>0,"positive saved denominator")
    return F(n,d)

def encode(x):
    if isinstance(x,F):
        return {"numerator_hex":hex(x.numerator),"denominator_hex":hex(x.denominator),"display_float":float(x)}
    if isinstance(x,dict): return {k:encode(v) for k,v in x.items()}
    if isinstance(x,(list,tuple)): return [encode(v) for v in x]
    return x

def encode_coefficients(p):
    return [[hex(v.numerator),hex(v.denominator)] for v in p]

def _npy(b,descr,shape):
    need(b[:6]==b"\x93NUMPY","NPY magic")
    v=tuple(b[6:8]);need(v in ((1,0),(2,0)),"NPY version")
    offset=10 if v==(1,0) else 12
    hsize=int.from_bytes(b[8:offset],"little")
    header=ast.literal_eval(b[offset:offset+hsize].decode("latin1"))
    need(header=={"descr":descr,"fortran_order":False,"shape":shape},"saved NPY schema")
    fmt,width={"<i8":("<q",8),"|b1":("?",1)}[descr]
    payload=b[offset+hsize:];need(len(payload)==math.prod(shape)*width,"NPY extent")
    return tuple(v[0] for v in struct.iter_unpack(fmt,payload))

def saved_actions(b,n,masks):
    with zipfile.ZipFile(io.BytesIO(b)) as z:
        need(set(z.namelist())=={"q.npy","actions.npy","legal_masks.npy","belief.npy","logit.npy","mass.npy","bank.npy"},"complete saved original forward container")
        actions=_npy(z.read("actions.npy"),"<i8",(n,))
        stored_masks=_npy(z.read("legal_masks.npy"),"|b1",(n,6))
    for i,a in enumerate(actions):
        need(tuple(masks[i])==stored_masks[i*6:(i+1)*6],"saved mask binding")
        need(type(a) is int and 0<=a<6 and masks[i][a],"saved fixed legal action")
    return list(actions)

class Budget:
    def __init__(self,wall,cpu):
        self.start=time.monotonic();self.cpu_start=time.process_time();self.wall=wall;self.cpu=cpu
    def check(self):
        need(time.monotonic()-self.start<self.wall-2,"worker wall budget")
        need(time.process_time()-self.cpu_start<self.cpu-2,"worker CPU budget")

class Evidence:
    def __init__(self,root,limit):
        self.root=Path(root);need(not self.root.exists(),"one fresh output directory")
        self.root.mkdir(parents=True);self.limit=limit;self.total=0;self.files={}
    def raw(self,rel,b,final=False):
        cap=self.limit if final else self.limit-262144
        need(self.total+len(b)<=cap,"output byte cap")
        p=self.root/rel;p.parent.mkdir(parents=True,exist_ok=True)
        with p.open("xb") as f:f.write(b)
        rec={"bytes":len(b),"sha256":sha(b)};self.files[rel]=rec;self.total+=len(b);return rec
    def save(self,rel,x,final=False):return self.raw(rel,canonical(encode(x)),final)
    def compressed(self,rel,x):return self.raw(rel,gzip.compress(canonical(x),mtime=0))

