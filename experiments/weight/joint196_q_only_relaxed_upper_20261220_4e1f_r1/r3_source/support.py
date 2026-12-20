from pathlib import Path
import fractions, gzip, hashlib, json, math, os, sys, time
from fractions import Fraction as F
from relaxation_core import require
ROOT=Path(__file__).resolve().parent

def canonical(x):
    return json.dumps(x,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(",",":")).encode()+b"\n"

def digest(b):
    return hashlib.sha256(b).hexdigest()

def pin(path):
    p=Path(path);b=p.read_bytes()
    return {"path":str(p.resolve()),"bytes":len(b),"sha256":digest(b)}

def verify_file(rec):
    p=Path(rec["path"]);b=p.read_bytes()
    require(len(b)==rec["bytes"] and digest(b)==rec["sha256"],"file binding: "+str(p))
    return b

def runtime_profile():
    import numpy as np
    from numpy._core import _multiarray_umath
    from numpy.lib import _npyio_impl
    return {"python_version":sys.version,"numpy_version":np.__version__,
            "files":{"python":pin(Path(sys.executable).resolve()),
                     "fractions":pin(Path(fractions.__file__).resolve()),
                     "numpy_array_core":pin(Path(_multiarray_umath.__file__).resolve()),
                     "numpy_npy_reader":pin(Path(_npyio_impl.__file__).resolve())},
            "scope":"Named interpreter, Fraction and NPZ reader identity. No full OS/BLAS proof; no BLAS inference used."}

def validate_bindings():
    fb=(ROOT/"FREEZE.json").read_bytes();freeze=json.loads(fb)
    rb=(ROOT/"ROOT_REVIEW.json").read_bytes();release=json.loads(rb)
    saved=json.loads((ROOT/"PREPARATION_SAVED.json").read_bytes())
    require(release["approved"] is True and release["freeze_sha256"]==digest(fb),"root frozen release")
    require(saved["saved"] is True and saved["freeze_sha256"]==digest(fb),"preparation saved before execution")
    require(release["protocol_sha256"]==digest((ROOT/"PROTOCOL.json").read_bytes()),"reviewed protocol")
    for rec in freeze["files"]:
        verify_file(rec)
    require(runtime_profile()==json.loads((ROOT/"RUNTIME_PROFILE.json").read_bytes()),"actual running runtime profile")
    p=json.loads((ROOT/"PROTOCOL.json").read_bytes())
    require(p["event_key"]=="wsp4e1f-q-only-relaxed-upper-ood-continuation-v1" and p["event_root"]==str(ROOT),"unique event")
    return p,{"freeze_sha256":digest(fb),"root_release_sha256":digest(rb),
              "saved_receipt_sha256":digest((ROOT/"PREPARATION_SAVED.json").read_bytes())}

def frac(pair):
    require(type(pair) is list and len(pair)==2 and all(type(x) is str for x in pair),"saved fraction pair")
    n,d=map(lambda x:int(x,16),pair)
    require(d>0,"positive denominator")
    return F(n,d)

def encode(x):
    if type(x) is F:
        return {"numerator_hex":hex(x.numerator),"denominator_hex":hex(x.denominator),"display_float":float(x)}
    if type(x) is dict:
        return {k:encode(v) for k,v in x.items()}
    if type(x) in (list,tuple):
        return [encode(v) for v in x]
    return x

def pair(x):
    return [hex(x.numerator),hex(x.denominator)]

def write_once(path, content):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    b=content if type(content) is bytes else canonical(encode(content))
    run=ROOT/"run"
    old=sum(f.stat().st_size for f in run.rglob("*") if f.is_file()) if run.exists() else 0
    require(old+len(b)<=64*1024*1024,"complete output cap")
    with p.open("xb") as f:
        f.write(b);f.flush();os.fsync(f.fileno())
    return {"bytes":len(b),"sha256":digest(b)}

def read_forward(path, masks, n, counter):
    import numpy as np
    with np.load(path,allow_pickle=False) as z:
        require(set(z.files)=={"q","actions","legal_masks","belief","logit","mass","bank"},"original forward schema")
        q=z["q"];actions=z["actions"];mask=z["legal_masks"];belief=z["belief"]
        require(q.dtype==np.dtype("<f8") and q.shape==(n,6),"q shape and dtype")
        require(actions.dtype==np.dtype("<i8") and actions.shape==(n,),"action shape and dtype")
        require(mask.dtype==np.dtype("|b1") and mask.shape==(n,6),"mask shape and dtype")
        require(belief.dtype==np.dtype("<f8") and belief.shape==(n,),"belief shape and dtype")
        require(np.isfinite(q).all() and np.isfinite(belief).all(),"finite scores")
        qs=q.tolist();acts=actions.tolist();ms=mask.tolist();bs=belief.tolist()
    from relaxation_core import allowed_actions
    allowed=[];terminals=[]
    for i in range(n):
        require(ms[i]==masks[i],"original mask matches state graph")
        require(0<=bs[i]<=1 and qs[i][0]==0.0 and
                qs[i][4]==1-2*bs[i] and qs[i][5]==2*bs[i]-1,"original terminal score semantics")
        t,choices,a=allowed_actions(qs[i],ms[i])
        require(a==acts[i],"lower-index argmax matches saved original action")
        counter["cached_action_mask_rows"]=counter.get("cached_action_mask_rows",0)+1
        terminals.append(t);allowed.append(choices)
    return acts,allowed,terminals

