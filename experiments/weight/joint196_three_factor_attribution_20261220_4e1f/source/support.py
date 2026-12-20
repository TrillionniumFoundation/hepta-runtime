"""Bounded immutable inputs and create-only output for one attribution event."""
from pathlib import Path
import gzip,hashlib,json,os,sys
from attribution_core import need,canonical,encode,unpair,ARMS,NEW_ARMS
ROOT=Path(__file__).resolve().parent
EVENT="wsp4e1f-three-factor-attribution-fixed16-v1"
THREAD_KEYS=("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS","BLIS_NUM_THREADS")
def sha(b):return hashlib.sha256(b).hexdigest()
def pin(path):
    p=Path(path);b=p.read_bytes();return {"path":str(p.resolve()),"bytes":len(b),"sha256":sha(b)}
def verify(rec):
    b=Path(rec["path"]).read_bytes();need(len(b)==rec["bytes"] and sha(b)==rec["sha256"],"frozen file "+rec["path"]);return b
def validate_bindings():
    fb=(ROOT/"FREEZE.json").read_bytes();f=json.loads(fb)
    rb=(ROOT/"ROOT_REVIEW.json").read_bytes();r=json.loads(rb)
    sb=(ROOT/"PREPARATION_SAVED.json").read_bytes();s=json.loads(sb)
    pb=(ROOT/"PROTOCOL.json").read_bytes();p=json.loads(pb)
    need(r["approved"]is True and r["freeze_sha256"]==sha(fb) and r["protocol_sha256"]==sha(pb),"exact root approval")
    need(s["saved"]is True and s["freeze_sha256"]==sha(fb),"saved preparation before execution")
    need(p["event_root"]==str(ROOT) and p["event_key"]==EVENT,"unique root/event")
    need(p["new_arms"]==list(NEW_ARMS) and p["all_arms"]==list(ARMS),"all fixed cells; no selection")
    for rec in f["files"]:verify(rec)
    return p,{"freeze_sha256":sha(fb),"protocol_sha256":sha(pb),"root_review_sha256":sha(rb),"saved_sha256":sha(sb)}
def write_once(path,value):
    p=Path(path);b=value if type(value)is bytes else canonical(encode(value))
    run=ROOT/"run";used=sum(x.stat().st_size for x in run.rglob("*") if x.is_file()) if run.exists() else 0
    need(len(b)<=134217728 and used+len(b)<=134217728,"128 MiB complete scientific output")
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    return {"bytes":len(b),"sha256":sha(b)}
def read_world(wi):
    need(type(wi)is int and 0<=wi<16,"fixed global world index")
    path=ROOT/"inputs"/("world_"+format(wi,"02d"))
    d=json.loads(gzip.decompress((path/"INPUTS.json.gz").read_bytes()))
    receipt=json.loads((path/"WORLD_COMPLETE.json").read_bytes())
    mapping=json.loads((ROOT/"WORLD_MAPPING.json").read_bytes())["worlds"][wi]
    local=wi if wi<8 else wi-8;split="iid" if wi<8 else "ood"
    n=len(d["states"]);need(receipt["states"]==n==mapping["states"] and receipt["root"]==d["root"]==mapping["root"],"exact saved extent")
    need(receipt["split"]==split==mapping["split"] and receipt["index"]==local==mapping["split_index"],"domain-local original index")
    need(0<=d["root"]<n and len(d["masks"])==n,"root and masks")
    keys=[canonical(s)[:-1].decode() for s in d["states"]]
    need(len(set(keys))==n and sha(canonical(keys)[:-1])==receipt["state_order_sha256"]==mapping["state_order_sha256"],"state ordering")
    need(sha(canonical(d["public"])[:-1])==receipt["public_sha256"]==mapping["public_sha256"],"same public world")
    return path,d,receipt
def baseline_cache(np,path,arm,masks,n,c):
    with np.load(path/(arm+"_ORIGINAL_FORWARD.npz"),allow_pickle=False) as z:
        need(set(z.files)=={"q","actions","legal_masks","belief","logit","mass","bank"},"original cache schema")
        q=z["q"];actions=z["actions"];mask=z["legal_masks"];belief=z["belief"]
        need(q.dtype==np.dtype("<f8") and q.shape==(n,6),"original q F64")
        need(actions.dtype==np.dtype("<i8") and actions.shape==(n,),"original action i64")
        need(mask.dtype==np.dtype("|b1") and mask.shape==(n,6),"original masks")
        need(belief.dtype==np.dtype("<f8") and belief.shape==(n,),"original belief")
        need(np.isfinite(q).all() and np.isfinite(belief).all(),"finite original baseline")
        need(mask.tolist()==masks,"baseline state mask alignment")
        need(np.array_equal(actions,np.argmax(np.where(mask,q,-np.inf),axis=1)),"original lower-index argmax")
        need(np.array_equal(q[:,0],np.zeros(n)) and np.array_equal(q[:,4],1-2*belief) and np.array_equal(q[:,5],2*belief-1),"original terminal semantics")
        c["cached_action_mask_rows"]+=n
        return actions.tolist()

