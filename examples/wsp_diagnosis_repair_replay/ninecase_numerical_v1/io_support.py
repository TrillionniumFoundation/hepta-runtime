"""Pinned public inputs and create-only evidence for the numerical WSP replay."""
import ast, hashlib, importlib.util, json, os, platform, struct, sys, time, types
from pathlib import Path
import gzip, io
import urllib.request

def sha(raw): return hashlib.sha256(raw).hexdigest()
def canon(value): return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def need(ok, msg):
    if not ok: raise ValueError(msg)
def syncdir(path):
    fd=os.open(path, os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
def save(path, raw):
    path=Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    syncdir(path.parent)
    return {"bytes":len(raw),"sha256":sha(raw)}
def document(path, value): return save(path, canon(value)+b"\n")
def fetch(url, cap, wanted=None):
    with urllib.request.urlopen(url, timeout=60) as response:
        body=response.read(cap+1)
    need(len(body)<=cap,"bounded public download")
    if wanted is not None: need(sha(body)==wanted,"public input SHA256")
    return body
def read_json(path): return json.loads(Path(path).read_bytes())

def prepare_public(protocol, root):
    repository, commit=protocol["repository"],protocol["commit"]
    code=root/"author"; records={}
    for name,spec in protocol["source_files"].items():
        raw=fetch("https://raw.githubusercontent.com/"+repository+"/"+commit+"/"+name,
                  spec["bytes"],spec["sha256"])
        need(len(raw)==spec["bytes"],"public source extent")
        blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        need(blob==spec["git_blob"],"public Git blob")
        records["author/"+name]=save(code/name,raw)
    for case in protocol["cases"]:
        name=case["source"]
        raw=fetch("https://raw.githubusercontent.com/"+repository+"/"+commit+"/"+name,
                  1048576,case["source_sha256"])
        records["author/"+name]=save(code/name,raw)
    filenames=("train-images-idx3-ubyte","train-labels-idx1-ubyte",
               "t10k-images-idx3-ubyte","t10k-labels-idx1-ubyte")
    for dataset,cfg in protocol["datasets"].items():
        manifest=read_json(code/cfg["manifest"])
        need(set(manifest["dataset_sha256"])==set(filenames),"fixed dataset file set")
        train,val,repair=(manifest[k] for k in ("train_indices","validation_indices","repair_indices"))
        need(len(train)+len(val)+len(repair)==60000 and
             len(set(train)|set(val)|set(repair))==60000 and
             (set(train)|set(val)|set(repair))==set(range(60000)),"disjoint original split")
        need(len(val)==cfg["expected_validation"] and len(repair)==200,"original split size")
        for name in filenames:
            packed=fetch(cfg["mirror"]+name+".gz",33554432)
            with gzip.GzipFile(fileobj=io.BytesIO(packed),mode="rb") as archive:
                raw=archive.read(48000017)
            need(len(raw)<=48000016 and sha(raw)==manifest["dataset_sha256"][name],"raw IDX identity")
            records["data/"+dataset+"/"+name+".gz"]={**save(root/"data"/dataset/(name+".gz"),packed),
                "raw_bytes":len(raw),"raw_sha256":sha(raw)}
    document(root/"INPUT_IDENTITIES.json",{"files":records,"images_exported_in_evidence":False})
    return records

def raw_idx(root,dataset,name):
    relative="data/"+dataset+"/"+name+".gz"
    packed=(root/relative).read_bytes()
    need(len(packed)<=33554432,"legacy profile compressed file budget")
    expected=read_json(root/"INPUT_IDENTITIES.json")["files"][relative]
    need(len(packed)==expected["bytes"] and sha(packed)==expected["sha256"],"compressed data unchanged")
    with gzip.GzipFile(fileobj=io.BytesIO(packed),mode="rb") as archive:
        raw=archive.read(48000017)
    need(len(raw)==expected["raw_bytes"] and len(raw)<=48000016
         and sha(raw)==expected["raw_sha256"],"raw IDX identity on actual use")
    return raw

def labels(root,dataset,split,np):
    prefix="train" if split=="train" else "t10k"
    raw=raw_idx(root,dataset,prefix+"-labels-idx1-ubyte")
    magic,n=struct.unpack(">II",raw[:8])
    need(magic==2049 and n==(60000 if split=="train" else 10000) and len(raw)==8+n,"IDX labels")
    y=np.frombuffer(raw,dtype=np.uint8,offset=8).copy()
    need(bool((y<10).all()),"label domain")
    return y

def images(root,dataset,split,indices,torch,np):
    prefix="train" if split=="train" else "t10k"
    raw=raw_idx(root,dataset,prefix+"-images-idx3-ubyte")
    magic,n,h,w=struct.unpack(">IIII",raw[:16])
    need(magic==2051 and n==(60000 if split=="train" else 10000) and h==w==28 and len(raw)==16+n*784,"IDX images")
    data=np.frombuffer(raw,dtype=np.uint8,offset=16).reshape(n,1,28,28)
    picked=data[np.asarray(indices,dtype=np.int64)].copy()
    return torch.from_numpy(picked).float().div_(255)

def load_author(root, torch):
    """Only MLP32's reviewed AST is imported from the training module."""
    src=root/"author"/"train_small_models.py"
    tree=ast.parse(src.read_bytes(),filename=str(src))
    selected=[node for node in tree.body if isinstance(node,ast.ClassDef) and node.name=="MLP32"]
    need(len(selected)==1,"one original MLP32 class")
    module=types.ModuleType("train_small_models"); module.__file__=str(src)
    module.__dict__["nn"]=torch.nn
    exec(compile(ast.Module(body=selected,type_ignores=[]),str(src),"exec"),module.__dict__)
    need("train_small_models" not in sys.modules and "confirmatory" not in sys.modules,
         "fresh author module namespace")
    sys.modules["train_small_models"]=module
    package=types.ModuleType("confirmatory"); package.__path__=[str(root/"author"/"confirmatory")]
    sys.modules["confirmatory"]=package
    path=root/"author"/"review_followup"/"methods.py"
    spec=importlib.util.spec_from_file_location("reviewed_original_methods",path)
    methods=importlib.util.module_from_spec(spec); sys.modules[spec.name]=methods
    spec.loader.exec_module(methods)
    return module.MLP32,methods

def checked_state(path,factory,torch):
    state=torch.load(path,weights_only=True,map_location="cpu")
    expected=factory().state_dict()
    need(isinstance(state,dict) and set(state)==set(expected),"checkpoint schema")
    for k,v in state.items():
        need(isinstance(v,torch.Tensor) and v.dtype==torch.float32 and
             v.shape==expected[k].shape and bool(v.isfinite().all()),"checkpoint tensor")
    return state

def equal_bytes(a,b): return a.contiguous().numpy().tobytes()==b.contiguous().numpy().tobytes()
def tensor_sha(t): return sha(t.contiguous().numpy().tobytes())

class Counters:
    """Transparent call counts, including author's internal duplicated checks."""
    def __init__(self,torch,methods):
        self.values={k:0 for k in ("encoder_linear_calls","encoder_rows","head_linear_calls","head_rows",
            "adam_attempted","adam_returned","ridge_attempted","ridge_returned","pinv_attempted",
            "pinv_returned","QP_attempted","QP_returned","test_model_artifacts","test_full_batches")}
        self.torch=torch; self.methods=methods; self.old=[]
    def replace(self,obj,name,wrapper):
        original=getattr(obj,name); self.old.append((obj,name,original)); setattr(obj,name,wrapper(original))
    def install(self):
        from torch.nn import functional as F
        def linear(original):
            def call(x,w,b=None):
                if tuple(w.shape)==(32,784):
                    self.values["encoder_linear_calls"]+=1; self.values["encoder_rows"]+=len(x)
                    need(self.values["encoder_rows"]<=1000000,"encoder row budget")
                elif tuple(w.shape)==(10,32):
                    self.values["head_linear_calls"]+=1; self.values["head_rows"]+=len(x)
                    need(self.values["head_rows"]<=8000000,"head row budget")
                return original(x,w,b)
            return call
        self.replace(F,"linear",linear)
        def counted(before,after,cap):
            def wrap(original):
                def call(*args,**kwargs):
                    self.values[before]+=1; need(self.values[before]<=cap,before+" budget")
                    out=original(*args,**kwargs); self.values[after]+=1; return out
                return call
            return wrap
        self.replace(self.torch.optim.Adam,"step",counted("adam_attempted","adam_returned",72000))
        self.replace(self.torch.linalg,"solve",counted("ridge_attempted","ridge_returned",18))
        self.replace(self.torch.linalg,"pinv",counted("pinv_attempted","pinv_returned",18))
        self.replace(self.methods,"minimize",counted("QP_attempted","QP_returned",9))
        return self
    def close(self):
        for obj,name,old in reversed(self.old): setattr(obj,name,old)
