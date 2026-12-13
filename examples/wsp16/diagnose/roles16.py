"""Optional post-decision evidence. No future path label enters the planner."""
import argparse,hashlib,json
from pathlib import Path
import numpy as np

SAMPLE="d48d8d4ebb8eb3ef9a4af42a21b100d02a4b030c57580d836215d797ecea935a"
PANEL="4c7a16808ab17537bcae296efbd4594e958de9027b647f5ead454b82b024cef6"
def require(ok,why):
    if not ok:raise ValueError(why)
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def table(x,y):
    _,groups=np.unique(x,axis=0,return_inverse=True)
    groups=groups.reshape(-1)
    rows=np.zeros((int(groups.max())+1,int(y.max())+1),int)
    np.add.at(rows,(groups,y),1)
    return dict(groups=len(rows),ambiguous=int(np.sum(np.count_nonzero(rows,axis=1)>1)),
                min_errors=int(rows.sum()-rows.max(1).sum()))

def audit(sample,labels):
    require(sha(sample)==SAMPLE and sha(labels)==PANEL,"historical evidence binding")
    z=np.load(sample);s=np.load(labels)
    data=[]
    for key in "NSZ":
        t=s[key+"_t"][s[key+"_id"]]
        selected=(t//86400000>=20767)&(t//86400000<=20776)
        data.append([t[selected]]+[s[key+"_"+k][selected]for k in ("age","code","post","z","lab","path")])
    stamp,age,code,belief,logits,lab,event=[np.concatenate(q)for q in zip(*data)]
    idx=z["T_ix"]
    for x,y in ((stamp,z["T_t"][idx]),(age,z["T_age"]),(code%4,z["T_code"]),
                (belief,z["T_post"]),(logits,z["T_z"])):require(np.array_equal(x,y),"cross-panel alignment")
    valid=lab>=0
    first,ms,up,down,total,signed,reset=event[valid,:7].T
    require(np.all(event[~valid]==-1)and np.array_equal(reset,total>np.abs(signed)) and
            np.array_equal(first!=0,ms>0)and np.all((ms>=0)&(ms<=300000)) and
            np.array_equal(first!=0,(up|down)==1),"invalid path labels")
    code=code[valid]%4
    slot=idx[valid]%4
    b=belief[valid]
    require(np.all(b>=0)and np.max(abs(b.sum(1)-1))<1e-12,"invalid posterior")
    y=first+1
    coarse=dict(code=code,code_slot=np.c_[code,slot],code_slot_belief_argmax=np.c_[code,slot,b.argmax(1)])
    rows={k:dict(first=table(v,y),reset=table(v,reset))for k,v in coarse.items()}
    return dict(sample_sha256=SAMPLE,label_sha256=PANEL,observations=len(stamp),scored=int(valid.sum()),
            unavailable=int((~valid).sum()),future_first_counts=np.bincount(y,minlength=3).tolist(),
            future_reset_count=int(reset.sum()),post_argmax_counts=np.bincount(b.argmax(1),minlength=3).tolist(),
            below_one_minute=int(np.sum((ms>0)&(ms<60000))),coarse_state_aliasing=rows,
            first_bit_min_errors=table(code%2,y)["min_errors"],
            second_bit_min_errors=table(code//2,reset)["min_errors"])

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("sample","labels","out"):p.add_argument(k,type=Path)
    a=p.parse_args()
    obj=audit(a.sample,a.labels)
    a.out.write_text(json.dumps(obj,sort_keys=True,indent=2)+"\n")
    print(obj)
