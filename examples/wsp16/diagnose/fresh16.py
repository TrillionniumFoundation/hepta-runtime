"""Seal before settlement. The seal subcommand has no input for payout files."""
from pathlib import Path
import argparse,json,sys,hashlib
import numpy as np
import agent16 as a
from agent16 import D,I,C,L,H,Q,require,sha
STATE="dc0468bbe6d94e68b87ae55eb1ef15141ffc5750ab39041ccda8bc674efe0fc2"
BASE="30456a0cdfc5d7b52836d7564eac3e0acf605e06e7d2abf6ab1220edba0e0f85"
CLOCKS=("B","C","F")
LABELS=("base","preserve13")
def filehash(p):return sha(p.read_bytes())
def canonical(obj):return json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n"
def new(path,obj):
    with path.open("x")as f:f.write(canonical(obj))

def load_views(states,view):
    require(filehash(states)==STATE,"clock states changed")
    with np.load(states,allow_pickle=False)as old,np.load(view,allow_pickle=False)as data:
        extra={k+"_"+x for k in CLOCKS for x in ("z","act")}
        require(set(data.files)==set(old.files)|extra,"unexpected field in causal archive")
        require(all(np.array_equal(old[k],data[k])and old[k].dtype==data[k].dtype for k in old.files),
                "historical state mismatch")
        return {k:data[k]for k in data.files}

def geometry(e,x,k):
    times,idx,cost,logits,act=[x[k+"_"+v]for v in ("t","ix","cost","z","act")]
    require(logits.shape==(len(idx),7)and act.shape==(len(idx),2)and np.isfinite(logits).all()
            and np.isfinite(act).all() and np.min(cost)>=0,"malformed causal view")
    # Reconstruct H directly from the supplied price support and continuation table.
    v=x["V"]*15/16
    h=np.stack([np.clip(s*x["M"]-cost[:,None,None]-.1+v[idx%4,:2,None],-4,4)-
                v[idx%4,1:,None]for s in (1,-1)],2)
    p=np.exp(logits-logits.max(1,keepdims=True));p/=p.sum(1,keepdims=True)
    return times,idx,h,p

def fingerprint(path):
    return {"script":filehash(Path(__file__)),"router":filehash(D/"agent16.py"),
            "engine":filehash(path/"engine.py"),"build":filehash(path/"evidence"/"build.json"),
            "route_build":filehash(D/"evidence"/"build.json")}

def forecast(e,core,native,x,k,law):
    times,idx,h,prob=geometry(e,x,k)
    # A deliberately all-unknown placeholder. No settlement is called or read.
    def forward(name,*args,**kw):
        require(name in ("patch","action","cuts"),"forbidden payment-stage kernel")
        return core(name,*args,**kw)
    p=e.Panel(forward,idx,h,prob,times,np.full((len(times),3,2),np.nan))
    p.line(law)
    base,r0=p.actions(law[0]*L,0)
    v=np.rint(x["V"]*H).astype(I)
    auth=a.assess(native,law,v,len(idx),int((base==1).sum()),int((base==-1).sum()),
                  permit=1,bound=1,candidate=1,rho=13,tv=C//8)
    require(auth["code"]==13,"fixed shadow not authorized")
    with e.preview(forward,law,L)as image:
        candidate,r1=p.actions(image,L)
        require(sha(image.tobytes())==a.SEALED,"candidate changed")
    require(np.array_equal(image,law[0]*L),"shadow not restored")
    paths={}
    report={}
    preds=[]
    for label,w,action,reachable in zip(LABELS,law,(base,candidate),(r0,r1)):
        f64=p.float_actions(w/C)
        require(np.array_equal(f64,action),"integer and binary64 paths diverged")
        paths[label]=action.astype("i1")
        preds.append((w[0]*prob+w[1:]).argmax(1))
        report[label]=dict(path=sha(paths[label].tobytes()),call=int((action==1).sum()),
            put=int((action==-1).sum()),reach=reachable,branches=2*len(idx),float_mismatches=0)
    result=dict(slots=len(times),observed=len(idx),days=len(np.unique(times//86400000)),
                differences=int((candidate!=base).sum()),price_class_changes=int((preds[0]!=preds[1]).sum()),
                price_sha256=sha(x[k+"_z"].tobytes()),act_sha256=sha(x[k+"_act"].tobytes()),actions=report,
                route=auth["operation"],restored_q34=sha(image.tobytes()))
    return paths,result

def seal(args):
    e,core=a.attach(args.wsp16,args.build)
    native=a.bind(args.agent)
    x=load_views(args.states,args.view)
    base=e.simplex(np.r_[x["alpha"],x["beta"]],C)
    require(sha((base/C).astype("<f4").tobytes())==BASE,"base mismatch")
    law,ok=a.candidate(args.law,base)
    require(ok and args.allow_shadow,"preview authorization required")
    report=dict(version="wsp16.offline.bcf.1",states_sha256=STATE,input_sha256=filehash(args.view),
        kernel_sources=fingerprint(args.wsp16),candidate_sha256=a.SEALED,base_f32_sha256=BASE,
        purpose="historical diagnostic only",choice="preselected 13/16 floor against unedited Q20 v8",
        lags_ms=[1,250,1000],fees=[0,.1,.25,.5],date_deletions=2,reselection=False,
        pass_rule="each clock separately, two active sides and >=90% reachable, original and edited complete, robust cash, NDU and paired improvement >8 ticks per episode",
        clocks={})
    private={}
    for k in CLOCKS:
        paths,rec=forecast(e,core,native,x,k,law)
        report["clocks"][k]=rec
        for label in LABELS:private[k+"_"+label]=paths[label]
    require(sum(r["observed"]for r in report["clocks"].values())==935,"row coverage")
    args.out.mkdir(parents=True,exist_ok=True)
    target=args.out/"sealed_paths.npz"
    with target.open("xb")as f:np.savez_compressed(f,**private)
    report["archive_sha256"]=filehash(target)
    new(args.out/"seal.json",report)
    print("sealed",filehash(args.out/"seal.json"),report["archive_sha256"])
    for k,r in report["clocks"].items():
        print(k,[(label,r["actions"][label]["call"],r["actions"][label]["put"])for label in LABELS])

def score(args):
    e,core=a.attach(args.wsp16,args.build)
    sealfile=args.out/"seal.json"
    require(filehash(sealfile)==args.seal_sha256,"external commitment mismatch")
    seal=json.loads(sealfile.read_text())
    require(fingerprint(args.wsp16)==seal["kernel_sources"],"changed replay program")
    require(filehash(args.view)==seal["input_sha256"],"changed causal data")
    x=load_views(args.states,args.view)
    path=args.out/"sealed_paths.npz"
    require(filehash(path)==seal["archive_sha256"],"changed actions")
    k=args.clock
    item=seal["clocks"][k]
    with np.load(path,allow_pickle=False)as z:
        actions=[z[k+"_"+label].astype(I)for label in LABELS]
    for label,act in zip(LABELS,actions):
        require(sha(act.astype("i1").tobytes())==item["actions"][label]["path"],"invalid action tape")
    times,idx,h,p=geometry(e,x,k)
    with np.load(args.payments,allow_pickle=False)as paid:
        for key in ("t","ix","age"):
            if k+"_"+key in paid.files:require(np.array_equal(paid[k+"_"+key],x[k+"_"+key]),"alignment")
        pay=paid[k+"_pay"]
        require(pay.shape==(len(times),3,2) and
                np.array_equal(np.isfinite(pay[:,:,0]),np.isfinite(pay[:,:,1])),"invalid payment panel")
    def evaluation(name,*a,**kw):
        require(name in ("settle","risk","choose16"),"re-edit forbidden")
        return core(name,*a,**kw)
    panel=e.Panel(evaluation,idx,h,p,times,pay)
    score={}
    for label,act in zip(LABELS,actions):
        rec=item["actions"][label]
        score[label]=dict(ep=panel.ep,observed=rec["branches"],reach=rec["reach"],call=rec["call"],
                        put=rec["put"],**panel.settle(act))
        require(score[label]["hash"]==rec["path"],"settlement drift")
    _,behavior,strict=e.choose(evaluation,[score["preserve13"]])
    outcome=dict(seal=args.seal_sha256,clock=k,payment_digest=filehash(args.payments),scores=score,
                 behavior=bool(behavior[0]),strict=bool(strict[0])and score["base"]["missing"]==0)
    new(args.out/f"evaluation_{k}.json",outcome)
    print(k,[(name,row["robust"],row["worst"])for name,row in score.items()],outcome["strict"])

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--wsp16",type=Path,default=D.parent)
    for key in ("build","states","view","out"):p.add_argument("--"+key,required=True,type=Path)
    modes=p.add_subparsers(dest="mode",required=True)
    q=modes.add_parser("seal")
    q.add_argument("--agent",type=Path,required=True)
    q.add_argument("--law",type=Path,required=True)
    q.add_argument("--allow-shadow",action="store_true")
    q=modes.add_parser("score")
    q.add_argument("--seal-sha256",required=True)
    q.add_argument("--clock",choices=CLOCKS,required=True)
    q.add_argument("--payments",type=Path,required=True)
    args=p.parse_args()
    (seal if args.mode=="seal"else score)(args)
