"""Post-hoc PRICE-preserving ablation. No later outcome or label in optimization."""
import sys,json,math
from pathlib import Path
import numpy as np
from engine import I,H,L,C,choose,bind,simplex,digest,require
from replay16 import panel,load,SAMPLE
from support16 import Oracle,search
from retention16 import SCORE

class Restricted(Oracle):
    def __init__(self,call,base,num):
        super().__init__(call)
        eye=np.eye(8,dtype=I)
        # For every p, require the T baseline's dominant class to remain a maximizer.
        # Include the worst case where all raw mass shifts to a single competitor.
        stable=(eye[0]+eye[[1,2,3,5,6,7]]-eye[4])*H
        # theta >= (num/16) theta_base. H = 16*C exactly.
        floor=-eye*H+(num*base)[:,None]
        self.G=np.vstack([stable,floor])

    def solve(self,wait,active,interior=False):
        return super().solve(np.vstack([wait,self.G]),active,interior)

def main(root,source,labels,out):
    call=bind(root);z=load(source)
    base=simplex(np.r_[z["alpha"],z["beta"]],C)
    t=panel(call,z,"T")
    require(np.all((base[0]*t.prob+base[1:]).argmax(1)==3),"unexpected dominant class")
    t.line(np.stack([base,base]));t.eval(0)
    report={};frozen={}
    for n in (15,14,13,12,8,0):
        print("preserve",n,flush=True)
        restricted=Restricted(call,base,n)
        law,rec=search(t,restricted,base)
        rec.update(sixteenths=n,pointwise_nll_increment=-math.log(n/16)if n else None,
            integer_witnesses=restricted.proofs,retained_inconclusive=restricted.unverified,
            trace_sha256=restricted.hash.hexdigest())
        if law is not None:
            require(np.all(restricted.G@law[1]<0),"candidate lacks strict PRICE preservation")
            rec["digest"]=digest((law[1]*L).tobytes())
            frozen[n]=law
        report[n]=rec
    # Commit the largest feasible retention floor prior to label and later-panel diagnostics.
    selected=max(frozen)
    result=dict(sample_sha256=SAMPLE,selected=selected,grid=report)
    out.mkdir(exist_ok=True,parents=True)
    (out/"preserve_commitment.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    require(digest(labels.read_bytes())==SCORE,"score digest")
    labels=np.load(labels)
    ix=z["A_ix"]+32
    require(np.array_equal(labels["z"][32:],z["A_z"]) and
            np.array_equal(labels["ts"][ix],z["A_t"][ix-32]-z["A_age"]),"misaligned label rows")
    y=labels["y"][ix]
    valid=y>=0
    p=panel(call,z,"A")
    for n,law in frozen.items():
        q=(law[1,0]*p.prob[valid]+law[1,1:])/C
        v=y[valid]
        report[n]["retention"]=dict(hits=int((q.argmax(1)==v).sum()),
                nll=float(-np.log(q[np.arange(len(v)),v]).mean()),
                brier=float(np.mean(np.sum((q-np.eye(7)[v])**2,1))))
    audit={}
    for name in "NDWXYZ":
        p=panel(call,z,name)
        p.line(frozen[selected]);p.eval(0)
        row=p.eval(L)
        _,behavior,strict=choose(call,[row])
        audit[name]=dict(edited=row,behavior=bool(behavior[0]),strict=bool(strict[0]))
    result["audit"]=audit
    (out/"preserve.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    np.save(out/"preserve_private.npy",frozen[selected])
    print("selected",selected,report[selected]["retention"],"absolute",sum(v["edited"]["robust"]for v in audit.values()))

if __name__=="__main__":main(*map(Path,sys.argv[1:]))
