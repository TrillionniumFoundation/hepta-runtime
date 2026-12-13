"""Complete-support search over the entire fixed-V affine simplex on frozen T.
HiGHS proposes candidates and dual multipliers. Only integer-checked inequalities prune.
"""
import sys,json,hashlib
from pathlib import Path
import scipy
from scipy.optimize import linprog
import numpy as np
from engine import bind,simplex,require,digest,even,choose,I,C,H,L,Q,MISS
from replay16 import load,panel,SAMPLE

class Oracle:
    def __init__(self,call):
        self.call=call
        self.tests=self.proofs=self.max_terms=self.unverified=0
        self.hash=hashlib.sha256()

    def solve(self,wait,active,interior=False):
        """Test necessary original/simplex constraints using the minimum active margin."""
        self.tests+=1
        g=np.vstack([np.c_[wait/H,np.full(len(wait),int(interior))],
                     np.c_[-active/H,np.ones(len(active))]])
        res=linprog(-np.eye(9)[-1],A_ub=g,b_ub=np.zeros(len(g)),
            A_eq=np.r_[np.ones(8),0.][None],b_eq=[1.],bounds=[(0,None)]*8+[(None,None)],method="highs")
        require(res.success,"LP proposal not solved")
        if interior:return res.x
        if res.x[-1]>1.e-9:return False
        # A floating status never eliminates a row, only the exact signed certificate can.
        w=-res.ineqlin.marginals
        y=np.rint(w/w.max()*(2**30)).astype(I)
        x=np.c_[np.r_[np.zeros(len(wait),I),np.ones(len(active),I)],y,np.vstack([-wait,active])]
        x=x[y>0]
        # Saturated outer outcomes can force exact cancellation. Repair lattice
        # rounding on the small support, checking the full residual each time.
        if len(x)<=8 and np.any(x[:,1]@x[:,2:]>0):
            for r in (1,2,4,8,16):
                if (2*r+1)**len(x)>300000:break
                yy=x[:,1]+np.indices((2*r+1,)*len(x)).reshape(len(x),-1).T-r
                valid=np.flatnonzero((yy>0).all(1)&(yy@x[:,2:]<=0).all(1))
                if len(valid):
                    x[:,1]=yy[valid[0]]
                    break
        if len(x)>16 or not x[:,0].any() or np.any(x[:,1]@x[:,2:]>0):
            self.unverified+=1
            return False
        z=self.call("witness",x,np.empty(9,I))
        ref=[sum(int(t[1])*int(t[2+j])for t in x)for j in range(8)]
        require(ref==z[:8].tolist() and int(z[8])==int(x[:,0]@x[:,1]),"integer certificate mismatch")
        self.hash.update(x.tobytes())
        self.proofs+=1
        self.max_terms=max(self.max_terms,len(x))
        return True

def mask(prior):
    # At least one prior eligible action is necessary to enter a one-right state.
    prev=np.cumsum(prior.reshape(-1,4),axis=1).ravel()-prior
    return prev

def closure(p,oracle):
    idx=p.idx
    unknown=np.any(p.rewards[:,:,:,1]==MISS,axis=0).ravel()
    good=~unknown&np.isin(np.arange(p.n),idx)
    h=p.tape[idx]
    require(np.all(h.sum(2)<=0),"two positive exercise margins possible")
    active=np.broadcast_to(good[idx,None,None],h.shape[:-1]).copy()
    log=[]
    while True:
        old=good.copy()
        prev=mask(good)[idx]
        # If all earlier possible trades number <2, a missing slot retains a right.
        # The smallest coefficient across possible rights gives a necessary WAIT row.
        must=unknown[idx]&(prev<2)
        lower=np.where((prev>0)[:,None,None],np.minimum(h[:,0],h[:,1]),h[:,1])
        wait=lower[must].reshape(-1,8)
        active[prev==0,0]=False
        for i,r,s in np.argwhere(active):
            if oracle.solve(wait,h[i,r,s][None]):active[i,r,s]=False
        good[idx]=active.any((1,2))
        log.append(dict(before=int(old.sum()),must_wait=int(must.sum()),slots=int(good.sum()),
                        branches=int(active.sum()),calls=int(active[:,:,0].sum()),puts=int(active[:,:,1].sum())))
        print("closure",log[-1],flush=True)
        if np.array_equal(good,old):break
    return h,wait,np.argwhere(active),log

def search(p,oracle,base):
    h,A,rows,log=closure(p,oracle)
    slots=p.idx[rows[:,0]]
    ep=slots//4
    require(len(set(ep))==len(set(slots)) and np.all(rows[:,1]==1),
            "unique-episode reduction not applicable")
    sign=rows[:,2]
    raw=p.rewards.reshape(12,p.n,3)[:,slots,sign+1]
    require(np.all(raw!=MISS),"missing payoff in live rows")
    u=np.clip(raw,-4*Q,4*Q)
    for j in range(3):u=np.where(slots%4>j,even(15*u,16),u)
    dates=p.dates[np.argsort(p.order)[ep]]
    m=(np.unique(dates)[:,None]==dates).astype(I)
    a=h[tuple(rows.T)]
    order=np.argsort(-u[3],kind="stable")
    status=np.zeros(len(rows),I)
    counts=dict(visited=0,single_direction=0,objective=0,dual=0,leaf=0,unresolved=0)
    best=0
    winners=[]
    def visit(j):
        nonlocal best
        counts["visited"]+=1
        # Requiring at least one exercise on each side is a behavior goal.
        if len(set(sign[status>=0]))<2:
            counts["single_direction"]+=1
            return
        optimistic=np.where(status==1,u,np.where(status==0,np.maximum(u,0),0))
        daily=optimistic@m.T
        upper=int((daily.sum(1)-np.maximum(0,np.sort(daily,axis=1)[:,-2:]).sum(1)).min())
        if upper<=best:
            counts["objective"]+=1
            return
        live=a[status==1]
        wait=np.vstack([A,a[status==-1]])
        if len(live)and oracle.solve(wait,live):
            counts["dual"]+=1
            return
        if j<len(order):
            k=order[j]
            for t in (1,-1):
                status[k]=t
                visit(j+1)
            status[k]=0
            return
        counts["leaf"]+=1
        # Reconstruct exact remaining rights under this leaf before enforcing all WAITs.
        take=np.isin(np.arange(p.n),slots[status==1])
        if take.sum()!=(status==1).sum():return
        r=1-mask(take)[p.idx]
        x=h[np.arange(len(r)),r]
        positive=np.zeros(x.shape[:2],bool)
        for i,_,side in rows[status==1]:positive[i,side]=True
        if oracle.solve(x[~positive],x[positive]):return
        w=oracle.solve(x[~positive],x[positive],interior=True)
        law=np.stack([base,simplex(np.maximum(w[:-1],0)/np.maximum(w[:-1],0).sum(),C)])
        p.line(law)
        row=p.eval(L)
        intended=np.zeros(p.n,I)
        intended[slots[status==1]]=1-2*sign[status==1]
        if row["hash"]!=digest(intended.astype("i1").tobytes()):
            counts["unresolved"]+=1
            return
        require(row["r_ndu"]==upper and row["missing"]==0,"leaf decomposition")
        if row["robust"]<12:return
        if 10*row["reach"]<9*row["observed"]:
            counts["unresolved"]+=1
            return
        best=upper
        winners.append((row,law,float(w[-1])))
        print("witnessed objective",best,"activities",row["call"],row["put"],flush=True)
    visit(0)
    bound=np.maximum(u,0).sum(1)
    baseline=p.base[:,:,3].sum(1)
    require(np.all(bound<baseline),"paired-gain exclusion absent")
    if not winners:
        return None,dict(closure=log,tree=counts,positive_utility_upper_q32=bound.tolist(),
                baseline_upper_q32=baseline.tolist(),distinct_episodes=len(set(ep)),
                no_absolute_candidate=counts["unresolved"]==0,strictly_better_than_baseline=False)
    require(len(winners)>0,"no feasible witness")
    record,law,slack=winners[-1]
    return law,dict(closure=log,tree=counts,positive_utility_upper_q32=bound.tolist(),
            baseline_upper_q32=baseline.tolist(),distinct_episodes=len(set(ep)),
            optimal_for_absolute=counts["unresolved"]==0,interior_slack=slack,
            strictly_better_than_baseline=False,edited=record,improvements=len(winners))

def main(root,source,out):
    call=bind(root);z=load(source);oracle=Oracle(call)
    base=simplex(np.r_[z["alpha"],z["beta"]],C)
    p=panel(call,z,"T")
    p.line(np.stack([base,base]))
    original=p.eval(0)
    law,report=search(p,oracle,base)
    require(law is not None,"no unconstrained witness")
    report.update(sample_sha256=SAMPLE,scipy=scipy.__version__,baseline=original,
            law_digest=digest((law[1]*L).tobytes()),
            proofs=dict(lp_tests=oracle.tests,integer_witnesses=oracle.proofs,largest=oracle.max_terms,
            accepted_unproved=0,retained_inconclusive=oracle.unverified,trace_sha256=oracle.hash.hexdigest()))
    out.mkdir(exist_ok=True,parents=True)
    (out/"support_commitment.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    audit={}
    for name in ("N","D","W","X","Y","Z"):
        p=panel(call,z,name)
        p.line(law)
        v=p.eval(0);edit=p.eval(L)
        _,behavior,strict=choose(call,[edit])
        audit[name]=dict(base=v,edited=edit,behavior=bool(behavior[0]),strict=bool(strict[0]))
    report["audit"]=audit
    print("tree",report["tree"],report["proofs"],"later robust",sum(t["edited"]["robust"]for t in audit.values()))
    (out/"support.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    # Only digest and aggregated diagnostics belong in a public report.
    np.save(out/"support_private.npy",law)

if __name__=="__main__":main(*map(Path,sys.argv[1:]))
