"""A necessary support condition for arbitrary slot-shared ordered continuations."""
import sys,json,hashlib
from pathlib import Path
import numpy as np
from engine import H,P,Q,I,MISS,require
from replay16 import panel,load,SAMPLE

def variable(p,prices,cost):
    idx=p.idx
    unknown=np.any(p.rewards[:,:,:,1]==MISS,axis=0).ravel()
    supported=~unknown&np.isin(np.arange(p.n),idx)
    c=np.rint(cost*H).astype(I)
    require(np.array_equal(prices,[-13,-6,-2,0,2,6,13])and np.min(cost)>=0 and np.max(cost)<100,
            "price or cost outside certificate range")
    prob=p.p[::2]
    require(np.max(np.abs(prob/P-p.prob))<=1/P,"probability rounding")
    # Any 7-term projection on [-4,4] loses <=28/P by probability rounding.
    # Two such projections and two cost roundings fit strictly within this budget.
    tolerance=64*H+4*P
    proofs=hashlib.sha256()
    segments=0
    def excludes(i,side,forced):
        nonlocal segments
        # These states exercise the same slot with two rights and must instead WAIT.
        witnesses=forced[(idx[forced]%4==idx[i]%4)&(c[forced]<c[i])]
        if not len(witnesses):return False
        m=(side*prices*H).astype(I)
        ix=np.r_[i,witnesses]
        d=m[None]-c[ix,None]
        knots=np.unique(np.r_[0,4*H,(-4*H-d).ravel(),(4*H-d).ravel()])
        knots=knots[(knots>=0)&(knots<=4*H)]
        vals=(np.clip(d[:,:,None]+knots[None,None,:],-4*H,4*H)*prob[ix,:,None]).sum(1)
        wins=vals[1:]>=vals[0]+tolerance
        both=wins[:,:-1]&wins[:,1:]
        if not both.any(0).all():return False
        # One dominator on both ends suffices on the affine interior.
        certificates=witnesses[both.argmax(0)]
        proofs.update(np.array([i,side,len(certificates)],I).tobytes())
        proofs.update(knots.tobytes());proofs.update(certificates.tobytes())
        segments+=len(certificates)
        return True

    active=np.repeat(supported[idx,None],2,axis=1)
    possible=supported.copy()
    trace=[]
    while True:
        prev=np.cumsum(possible.reshape(-1,4),axis=1).ravel()-possible
        forced=np.flatnonzero(unknown[idx]&(prev[idx]==0))
        old=possible.copy()
        for i,a in np.argwhere(active):
            if excludes(i,1-2*a,forced):active[i,a]=False
        possible[idx]=active.any(1)
        trace.append(dict(forced=len(forced),first=int(possible.sum()),sides=active.sum(0).tolist()))
        if np.array_equal(old,possible):break
    second=supported&(prev>0)
    return dict(trace=trace,initial=int(supported.sum()),second=int(second.sum()),
                either=int((possible|second).sum()),both=int((possible&second).sum()),
                intervals=segments,trace_sha256=proofs.hexdigest())

def main(path,out):
    z=load(path)
    p=panel(None,z,"T")
    report=variable(p,z["M"],z["T_cost"]+.1)
    report["sample_sha256"]=SAMPLE
    print(report)
    out.mkdir(parents=True,exist_ok=True)
    (out/"variable.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")

if __name__=="__main__":main(*map(Path,sys.argv[1:]))
