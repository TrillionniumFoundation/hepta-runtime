"""Post-settlement diagnosis on frozen action times. No predictions or parameter search."""
import sys,argparse,json,itertools
from pathlib import Path
import numpy as np
import agent16 as a
from agent16 import C,I,L,Q,require,sha
from fresh16 import filehash,canonical,new,LABELS,CLOCKS,geometry,load_views

def policies(e,p,actions):
    # Fix the original support. An unobserved quote remains unsupported on either side.
    rewards=p.rewards[:,:,:,1:]
    c,b=rewards.transpose(3,0,1,2)
    valid=c!=e.MISS
    require(np.array_equal(valid,b!=e.MISS),"asymmetric quote failure")
    executed=np.broadcast_to(actions.reshape(1,-1,4),c.shape)
    filled=np.where(executed!=0,np.where(c>b,1,np.where(c<b,-1,executed)),0)
    signed=np.where(executed==1,c,b)
    return dict(sealed=executed,opposite=-executed,sign_upper=filled,
            drop_upper=np.where(valid&(signed>0),executed,0),
            same_slots_upper=np.where(valid&(np.maximum(c,b)>0),filled,0))

def native_values(e,p,directions):
    tape=p.rewards.copy()
    tape[:,:,:,0]=directions
    n=p.ep
    val=p.call("settle",tape,np.empty((12,n,4),I))
    by_episode=np.stack([val[:,:,0],val[:,:,2],val[:,:,2]-p.base[:,:,3]],axis=1)[:,:,p.order]
    risk=np.empty((12,3,n,2),I)
    risk[:,:,:,0]=p.dates
    risk[:,:,:,1]=by_episode
    assessed=p.call("risk",risk,np.empty((12,3,3),I))
    daily=np.add.reduceat(by_episode,p.dayidx,axis=2)
    robust=by_episode.sum(2)-np.maximum(np.sort(daily,axis=2)[:,:,-2:],0).sum(2)
    require(np.array_equal(robust,assessed[:,:,1]),"date mismatch")
    missing=val[:,:,1].sum(1)
    absolute=(missing==0)&np.all(robust[:,:2]>8*n,axis=1)
    positive_days=(daily[:,0]>0).sum(1)
    return dict(absolute=int(absolute.sum()),paired=int(np.sum(absolute&(robust[:,2]>8*n))),
        complete=int((missing==0).sum()),deficient_days=int((positive_days<3).sum()),
        max_positive_days=int(positive_days.max()),min_positive_days=int(positive_days.min()),
        worst_cash=int(robust[:,0].min()),worst_ndu=int(robust[:,1].min()),
        worst_paired=int(robust[:,2].min()))

def expenditure(e,p,trial):
    # Lower bound for a common schedule. Every activated slot must support every lag.
    # Even with all signs free, deletion of two dates requires three positive dates.
    rewards=p.rewards[3::4,:,:,1:].reshape(3,p.n,2)
    valid=np.all(rewards!=e.MISS,axis=(0,2))
    dates=np.repeat(p.dates[np.argsort(p.order)],4)
    eligible=valid&(trial!=0)
    n=[len(set(dates[eligible&(r.max(1)>0)]))for r in rewards]
    lower=max(0,3-min(n))
    # Construct a common three-date witness, one event per date, same sign across lags.
    v=np.clip(rewards,-4*Q,4*Q)
    for j in range(3):
        v=np.where((np.arange(p.n)%4>j)[None,:,None],e.even(15*v,16),v)
    choice=np.minimum(v,rewards).min(0)
    winners=[]
    for d in np.unique(dates):
        possible=np.flatnonzero(valid&(dates==d)&(choice.max(1)>8*p.ep))
        if not len(possible):continue
        slot=min(possible,key=lambda i:(trial[i]==0,-int(choice[i].max()),i))
        winners.append((int(trial[slot]==0),slot,1-2*int(choice[slot].argmax())))
    if len(winners)<3:
        return dict(lower=lower,upper=None,exact=False,robust_days=len(winners))
    witness=np.zeros(p.n,I)
    for _,slot,s in sorted(winners)[:3]:witness[slot]=s
    score=p.settle(witness)
    require(score["robust"]==12,"three-date constructive bound failed")
    upper=int(np.sum((witness!=0)&(trial==0)))
    require(lower<=upper,"contradiction in slot bound")
    return dict(lower=lower,upper=upper,exact=lower==upper,robust_days=len(winners),
            witness_robust=score["robust"],witness_sha256=score["hash"])

def audit(e,p,original,trial,expected):
    p.settle(original)
    output={k:native_values(e,p,s)for k,s in policies(e,p,trial).items()}
    y=output["sealed"]
    for k,f in (("absolute","robust"),("paired","gain"),("worst_ndu","r_ndu"),
                ("worst_cash","r_cash"),("worst_paired","r_gain")):
        require(y[k]==expected[f],"original receipt mismatch")
    best=output["same_slots_upper"]
    require(best["worst_cash"]>=0 and best["worst_ndu"]>=0,"nonnegative option value")
    require(all(d["absolute"]<=best["absolute"]for d in output.values()),"inconsistent support")
    return dict(results=output,minimum_new_slots=expenditure(e,p,trial),at_least_new_positive_days=max(0,3-best["min_positive_days"]),
                original_schedule_excluded=best["absolute"]<12,
                orientation_only_excluded=output["sign_upper"]["absolute"]<12)

def fresh(args):
    e,core=a.attach(args.wsp16,args.build)
    sealed=args.out/"seal.json"
    require(filehash(sealed)==args.seal_sha256,"seal changed")
    record=json.loads(sealed.read_text())
    k=args.clock
    receipt=json.loads((args.out/f"evaluation_{k}.json").read_text())
    require(receipt["seal"]==args.seal_sha256 and receipt["payment_digest"]==filehash(args.payments)
            and receipt["clock"]==k,"settlement mismatch")
    require(filehash(args.view)==record["input_sha256"],"clock mismatch")
    x=load_views(args.states,args.view)
    path=args.out/"sealed_paths.npz"
    require(filehash(path)==record["archive_sha256"],"archive changed")
    with np.load(path,allow_pickle=False)as z:
        orig,trial=[z[k+"_"+label].astype(I)for label in LABELS]
    for label,act in zip(LABELS,(orig,trial)):
        require(sha(act.astype("i1").tobytes())==receipt["scores"][label]["hash"],"action drift")
    with np.load(args.payments,allow_pickle=False)as z:pay=z[k+"_pay"]
    ts,idx,h,p=geometry(e,x,k)
    def read_only(name,*args):
        require(name in ("settle","risk"),"editing disabled")
        return core(name,*args)
    panel=e.Panel(read_only,idx,h,p,ts,pay)
    result=audit(e,panel,orig,trial,receipt["scores"]["preserve13"])
    result.update(seal=args.seal_sha256,clock=k)
    new(args.out/f"counterfactual_{k}.json",result)
    print(k,{key:x["absolute"]for key,x in result["results"].items()},"new dates",result["at_least_new_positive_days"])

def old(args):
    e,core=a.attach(args.wsp16,args.build)
    from replay16 import load,panel
    expected=json.loads((args.wsp16/"evidence"/"preserve.json").read_text())
    z=load(args.sample)
    base=e.simplex(np.r_[z["alpha"],z["beta"]],C)
    law,_=a.candidate(args.law,base)
    results={}
    for k in "TNDWXYZ":
        p=panel(core,z,k);p.line(law)
        # Reconstruct the previously sealed sequence for diagnostics. No write needed.
        orig,_=p.actions(law[0]*L,0);trial,_=p.actions(law[1]*L,L)
        prior=expected["grid"]["13"]["edited"]if k=="T"else expected["audit"][k]["edited"]
        require(prior["hash"]==sha(trial.astype("i1").tobytes()),"historical action hash")
        results[k]=audit(e,p,orig,trial,prior)
        print(k,{j:r["absolute"]for j,r in results[k]["results"].items()},"new dates",results[k]["at_least_new_positive_days"])
    new(args.output,results)

def selftest(args):
    e,core=a.attach(args.wsp16,args.build)
    rng=np.random.default_rng(16034);n=96
    act=np.zeros((n,4),I);pay=rng.normal(size=(n*4,3,2));pay[:,:,1]=abs(pay[:,:,1])/2
    for i in range(n):act[i,rng.choice(4,2,replace=False)]=rng.choice([-1,1],2)
    times=(np.arange(4*n)//4+1)*86400000+np.arange(4*n)%4
    p=e.Panel(core,np.arange(n*4),np.zeros((n*4,2,2,7)),np.full((n*4,7),1/7),times,pay)
    count=0
    for kind,s in policies(e,p,act.ravel()).items():
        if kind not in ("drop_upper","sign_upper","same_slots_upper"):continue
        for i in range(n):
            for j in range(12):
                options=[([0]if a==0 else [a,0]if kind=="drop_upper" else [-1,1]if kind=="sign_upper"else [-1,0,1])for a in act[i]]
                def score(selection):
                    cash=value=0
                    for t in reversed(range(4)):
                        a=selection[t]
                        r=0 if not a else int(p.rewards[j,i,t,1 if a==1 else 2])
                        cash+=r
                        value=max(-4*Q,min(4*Q,r+round(15*value/16)))
                    return cash,value
                answer=np.max([score(seq)for seq in itertools.product(*options)],axis=0)
                require(np.array_equal(score(s[j,i]),answer),"counterfactual not maximal")
                count+=1
    print("independent four-step optimum tests",count)
    # On three dates the adversary may isolate any date. Enumerate 33 legal
    # signed schedules per day to obtain the exact common-support minimum.
    dates=np.repeat(np.arange(1,4),4)*86400000+np.arange(12)%4
    feasible=[x for x in itertools.product([-1,0,1],repeat=4)if np.count_nonzero(x)<=2]
    trials=48
    for _ in range(trials):
        game=rng.normal(size=(12,3,2))
        game[:,:,0]+=rng.choice([-2.,2.],size=(12,1))
        game[:,:,1]=abs(game[:,:,1])/6
        prior=np.concatenate([feasible[rng.integers(33)]for _ in range(3)])
        t=e.Panel(core,np.arange(12),np.zeros((12,2,2,7)),np.full((12,7),1/7),dates,game)
        t.settle(prior)
        report=expenditure(e,t,prior)
        optimum=0
        for d in range(3):
            def passes(word):
                for j in range(12):
                    cash=value=0
                    for step in reversed(range(4)):
                        sign=word[step]
                        r=0 if sign==0 else int(t.rewards[j,d,step,1 if sign==1 else 2])
                        cash+=r
                        value=max(-4*Q,min(4*Q,r+round(15*value/16)))
                    if min(value,cash)<=24:return False
                return True
            costs=[sum(sign!=0 and prior[d*4+i]==0 for i,sign in enumerate(word))
                   for word in feasible if passes(word)]
            optimum+=min(costs,default=100)
        require(report["lower"]<=optimum and (report["upper"]is None or optimum<=report["upper"]),
                "invalid common-support bounds")
    print("independent common-support minima",trials)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--wsp16",type=Path,default=a.D.parent)
    p.add_argument("--build",type=Path,required=True)
    mode=p.add_subparsers(dest="mode",required=True)
    q=mode.add_parser("old")
    for k in ("sample","law","output"):q.add_argument("--"+k,type=Path,required=True)
    q=mode.add_parser("fresh")
    for k in ("states","view","out","payments"):q.add_argument("--"+k,type=Path,required=True)
    q.add_argument("--clock",choices=CLOCKS,required=True)
    q.add_argument("--seal-sha256",required=True)
    mode.add_parser("test")
    args=p.parse_args()
    {"old":old,"fresh":fresh,"test":selftest}[args.mode](args)
