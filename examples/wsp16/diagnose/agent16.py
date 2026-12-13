"""Bounded, offline role diagnosis, calibration authorization and observation audit."""
from pathlib import Path
from fractions import Fraction as F
from itertools import combinations
import argparse,ctypes as ct,hashlib,json,sys
import numpy as np

D=Path(__file__).resolve().parent
I=np.dtype("<i8")
C,H,Q,L=2**20,2**24,2**32,2**14
ROLES=("state","first_passage_reset","call_put","belief","continuation","ndu")
OPS=("invalid","paired_state_trace","ordered_barrier_trace","belief_update_trace",
     "exclude_continuation_only","audit_payment_support","missing_evidence","unresolved_origin",
     "incompatible_objectives","no_shadow_permission","retention_rejected","tv_budget_rejected",
     "no_two_sided_margin","authorized_shadow","contradictory_evidence","sealed_candidate_required",
     "ordered_continuation_unproved")
SEALED="6711894283a5adddeeecd1c95851f99b72c6757accdfaa7119e27e776cf6bc1f"
OBSERVATIONS={
    "state":("decision cost, age, slot, frozen PRICE logits","paired internal states and controlled interventions"),
    "first_passage_reset":("four-valued proxy code","ordered barriers, first crossing and pre/post-reset traces"),
    "call_put":("bound calibration, price support, decision fee and ordered V","two valid directions and a sealed endpoint"),
    "belief":("three-way posterior proxy","causal prior, transition law, likelihood and state-aligned update"),
    "continuation":("fixed rights table and clipped utility","valid residual target for a separate table intervention"),
    "ndu":("four-slot decisions, lagged quotes and fee stress","complete common payment support and a positive robust paired margin")}

def require(ok,label):
    if not ok:raise ValueError(label)
def sha(x):return hashlib.sha256(x).hexdigest()
def write(path,obj):path.write_text(json.dumps(obj,indent=2,sort_keys=True)+"\n")

def bind(build):
    manifest=json.loads((D/"evidence"/"build.json").read_text())
    funcs={}
    for name in ("route16","gap16","path16"):
        path=build/f"lib{name}.so"
        expect=manifest[name]
        require(sha(path.read_bytes())==expect["artifact_sha256"] and
                sha((D/"code"/(name+".hepta")).read_bytes())==expect["source_sha256"],"diagnostic binding")
        f=getattr(ct.CDLL(str(path.resolve())),name)
        f.argtypes=[ct.c_void_p,ct.c_uint64]*2
        f.restype=ct.c_uint64
        funcs[name]=f
    def call(name,x,expect=0):
        a=np.ascontiguousarray(x,I)
        y=np.zeros(8 if name=="route16"else 4 if name=="gap16"else 7*(a.size//25),I)
        v=funcs[name](a.ctypes.data,a.nbytes,y.ctypes.data,y.nbytes)
        require(v==expect,f"{name}: unexpected native status {v}")
        return y.tolist()
    return call

def attach(src,build):
    sys.path.insert(0,str(src.resolve()))
    import engine
    reference=json.loads((src/"evidence"/"build.json").read_text())
    require(json.loads((build/"build.json").read_text())==reference,"WSP16 build mismatch")
    return engine,engine.bind(build)

def assess(call,law,v,n,ca,pu,*,role=2,permit=0,bound=1,candidate=1,rho=13,tv=C//8):
    args=np.r_[16031,role,permit,bound,candidate,rho,tv,n,ca,pu,law.ravel(),v.ravel()]
    code,bc,bp,cc,cp,need,spent,ordered=call("route16",args)
    return dict(role=ROLES[role],operation=OPS[code],code=code,ordered=bool(ordered),
                base_max_numerators=[bc,bp],candidate_max_numerators=[cc,cp],
                margin_denominator=10*C,min_tv_ticks=need,spent_ticks=spent)

def withheld_reason(call,law,v,n,ca,pu):
    return {label:assess(call,law,v,n,ca,pu,**args)["operation"]for label,args in (
        ("permission_absent",{}),("missing_binding",dict(permit=1,bound=0)),
        ("no_seal",dict(permit=1,candidate=0)),("freeze_entire_calibrator",dict(permit=1,rho=16)),
        ("tv_too_small_for_any_edit",dict(permit=1,tv=C//256)),
        ("tv_too_small_for_selected",dict(permit=1,tv=C//16)),
        ("stronger_floor",dict(permit=1,rho=14)))}

def candidate(path,base):
    if path is None:return np.stack([base,base]),0
    law=np.load(path,allow_pickle=False)
    require(law.shape==(2,8)and law.dtype==I and (law>=0).all() and (law<=C).all() and
            np.all(law.sum(1)==C) and np.array_equal(law[0],base),"endpoint mismatch")
    require(sha((law[1]*L).tobytes())==SEALED,"unsealed candidate")
    return law,1

def transaction(e,p,law,authorization,native,v,params,*,inject=False):
    # Compare the receipt against the frozen direction response immediately before editing.
    require(np.array_equal(p.law,law)and sha((law[1]*L).tobytes())==SEALED,"stale or unsealed proposal")
    prior,_=p.actions(law[0]*L,0)
    current=assess(native,law,v,len(p.idx),int((prior==1).sum()),int((prior==-1).sum()),**params)
    require(current["code"]==13 and all(authorization.get(k)==v for k,v in current.items()),"no shadow authorization")
    source=sha((law[0]*L).tobytes())
    frozen=sha(p.prob.tobytes())
    with e.preview(p.call,law,L)as words:
        trial=sha(words.tobytes())
        act,reach=p.actions(words,L)
        require(np.array_equal(act,p.float_actions(words/(C*L))),"binary64 disagreement")
        record=dict(ep=p.ep,reach=reach,observed=len(p.h),call=int(np.sum(act==1)),put=int(np.sum(act==-1)),
                    **p.settle(act))
        if inject:raise ArithmeticError("injected measurement failure")
        decision,behavior,strict=e.choose(p.call,[record])
        complete_base=not p.base[:,:,1].any()
        accepted=bool(strict[0] and complete_base)
    restored=sha(words.tobytes())
    require(source==restored and frozen==sha(p.prob.tobytes()),"rollback or probability drift")
    reasons=[]
    if not behavior[0]:reasons.append("behavior")
    if record["robust"]!=12:reasons.append("absolute_cash_or_utility")
    if record["r_gain"]<=8*p.ep:reasons.append("paired_upper_margin")
    if not complete_base:reasons.append("incomplete_original")
    return dict(before=source,trial=trial,after=restored,approved=accepted,strict_native=decision[0]>=0,
                rejection=reasons,behavior=bool(behavior[0]),measurement=record)

def collect_gaps(native,p,optimistic):
    # For each scenario compare even the best supported payoff with the original upper.
    rows=[]
    for j in range(12):
        upper=int(p.base[j,:,3].sum())
        cap=int(optimistic[j].sum())
        widths=np.sort(p.base[j,:,3]-p.base[j,:,2])[::-1]
        gap,total,count,holes=native("gap16",np.r_[upper,cap,widths])
        want=upper-cap+8*p.ep
        steps=np.r_[0,np.cumsum(widths)]
        expected=next((k for k,v in enumerate(steps)if v>want),-1)
        require((gap,total,count,holes)==(want,int(widths.sum()),expected,int(np.sum(widths>0))),"gap mismatch")
        rows.append(dict(lag=[1,250,1000][j//4],fee=[0,.1,.25,.5][j%4],
           gap=gap,available_width=total,min_episodes_without_day_deletion=count,nonzero_widths=holes))
    return rows

def audit_missing(e,call,p,base_act,times,out):
    from support16 import Oracle,closure
    oracle=Oracle(p.call)
    _,_,live,log=closure(p,oracle)
    slot=p.idx[live[:,0]]
    require(np.all(live[:,1]==1)and len(set(slot//4))==len(set(slot)),"episode bound not applicable")
    paid=p.rewards.reshape(12,p.n,3)[:,slot,live[:,2]+1]
    require((paid!=e.MISS).all(),"unsupported live direction")
    contribution=np.clip(paid,-4*Q,4*Q)
    for j in range(3):contribution=np.where(slot%4>j,e.even(15*contribution,16),contribution)
    optimistic=np.zeros((12,p.ep),I)
    for k,ep in enumerate(slot//4):optimistic[:,ep]+=np.maximum(0,contribution[:,k])
    gaps=collect_gaps(call,p,optimistic)
    # Same eligibility set throughout the counterfactual. New support must trigger a fresh closure.
    days=times[::4]//86400000
    choices=[x for k in range(3)for x in combinations(np.unique(days),k)]
    mask=np.array([~np.isin(days,drop)for drop in choices],I)
    need=(p.base[:,:,3]-optimistic)@mask.T+8*p.ep
    widths=p.base[:,:,3]-p.base[:,:,2]
    per_lag=[];requests=[]
    for j,lag in enumerate((1,250,1000)):
        indices=np.flatnonzero((base_act!=0)&(p.rewards[4*j,:,:,1].ravel()==e.MISS))
        episodes=np.unique(indices//4)
        require(len(episodes)<=18,"enumeration limit")
        which=np.arange(1<<len(episodes),dtype=I)[:,None]
        subsets=(which>>np.arange(len(episodes)))&1
        ok=np.ones(len(subsets),bool)
        for s in range(4*j,4*j+4):
            gain=widths[s,episodes]*mask[:,episodes]
            ok&=(subsets@gain.T>need[s]).all(1)
        valid=np.flatnonzero(ok)
        first=[int(indices[indices//4==ep][0])for ep in episodes]
        if len(valid):
            best=valid[np.argmin(subsets[valid].sum(1))]
            selected=set(np.array(first)[subsets[best].astype(bool)])
            k=len(selected)
        else:k=-1;selected=set()
        for i in indices:
            requests.append(dict(decision_ms=int(times[i]),lag_ms=lag,direction=int(base_act[i]),
                     priority_in_one_optimistic_witness=int(i in selected)))
        per_lag.append(dict(lag_ms=lag,unobserved_executions=len(indices),affected_episodes=len(episodes),
                         subsets=len(subsets),date_masks=len(mask),optimistic_minimum=k))
    write(out/"private_quote_checks.json",requests)
    return dict(next_operation="verify_original_execution_paths_and_recompute_if_eligibility_changes",
        closure=log,integer_certificates=oracle.proofs,unproved_eliminations=0,
        optimistic_q32=optimistic.sum(1).tolist(),original_upper_q32=p.base[:,:,3].sum(1).tolist(),
        universal_improvement_excluded=bool(np.all(need[:,0]>0)),
        no_delete=gaps,delete_two=per_lag,requests=len(requests),
        decision_slots=len({r["decision_ms"]for r in requests}),
        request_sha256=sha((out/"private_quote_checks.json").read_bytes()))

def classify_archives(support):
    receipt=json.loads((D/"evidence"/"pocket_quote.json").read_text())
    require(sha(json.dumps(receipt,sort_keys=True).encode())==
            "2d79aa99065c6bf9ea278fa83df850b70ba34ad200e966d8ca4f1f59e522b305","quote receipt")
    require(support["request_sha256"]=="73c9a7d06f6196c4833fd9b76b02072a8deb778752c6088e9b484526e04196ba",
            "execution request binding")
    checks=receipt["checks"]
    require(not receipt["errors"]and receipt["read"]==receipt["hours"] and
            checks["focus"]==support["decision_slots"] and
            checks["known_match"]+support["requests"]==3*(checks["focus"]+checks["positive_control"]),
            "incomplete archive inspection")
    for row in support["delete_two"]:
        reasons=receipt["missing_by_delay"][str(row["lag_ms"])]
        require(set(reasons)<=set(("entry_wait","exit_wait","path_gap","timestamp_conflict","conflict_and_gap"))
                and sum(reasons.values())==row["unobserved_executions"],"unresolved execution gap")
    support.update(next_operation="seal_on_an_independent_clock_without_payments",
         archive_path_gaps_confirmed=True,imputation_allowed=False,
         anchor_time_counterfactual_recovered=checks["counterfactual_anchor_fill"])

def run(args):
    e,core=attach(args.wsp16,args.build)
    from replay16 import load,panel,SAMPLE
    native=bind(args.agent)
    z=load(args.sample)
    require(np.array_equal(z["M"],[-13,-6,-2,0,2,6,13]),"unsupported payoff grid")
    require(np.min(z["T_cost"])>=0 and np.all(z["V"][:,0]==0) and np.all(np.diff(z["V"],axis=1)>=0),
            "fee or continuation order")
    v=np.rint(z["V"]*H).astype(I)
    base=e.simplex(np.r_[z["alpha"],z["beta"]],C)
    law,seal=candidate(args.law,base)
    p=panel(core,z,"T")
    p.line(law)
    prior,_=p.actions(base*L,0)
    p.settle(prior)
    ca,pu=int(np.sum(prior==1)),int(np.sum(prior==-1))
    n=len(p.idx)
    params=dict(candidate=seal,permit=int(args.allow_shadow),rho=args.floor,tv=args.tv)
    roles=[assess(native,law,v,n,ca,pu,role=i,**params)for i in range(6)]
    for row in roles:
        signals,required=OBSERVATIONS[row["role"]]
        row.update(observables=signals,required=required)
    auth=roles[2]
    original=[F(float(x))for x in np.r_[z["alpha"],z["beta"]]]
    exact=sum(w*h for w,h in zip(original,[4]+[max(-4,min(4,F(int(m))-F(1,10)))for m in z["M"]]))
    result=dict(sample_sha256=SAMPLE,roles=roles,original_call_upper=str(exact),
        baseline=dict(call=ca,put=pu,rows=n),proxy_code_counts=np.bincount(z["T_code"]).tolist(),
        posterior_rows=len(z["T_post"]),candidate_sealed=bool(seal),allow_shadow=args.allow_shadow,
        floor_sixteenths=args.floor,tv_ticks=args.tv,active_weight_writes=0)
    args.out.mkdir(exist_ok=True,parents=True)
    if auth["code"]==13:
        result["transaction"]=transaction(e,p,law,auth,native,v,params)
        result["counterfactuals"]=withheld_reason(native,law,v,n,ca,pu)
    if "transaction"not in result or not result["transaction"]["approved"]:
        result["support"]=audit_missing(e,native,p,prior,z["T_t"],args.out)
        classify_archives(result["support"])
    write(args.out/"agent.json",result)
    print("role decisions",[r["operation"]for r in roles])
    if "support"in result:print("observation audit",result["support"]["delete_two"])

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("agent",type=Path)
    parser.add_argument("build",type=Path)
    parser.add_argument("sample",type=Path)
    parser.add_argument("out",type=Path)
    parser.add_argument("--wsp16",type=Path,default=D.parent)
    parser.add_argument("--law",type=Path)
    parser.add_argument("--allow-shadow",action="store_true")
    parser.add_argument("--floor",type=int,default=13)
    parser.add_argument("--tv",type=int,default=C//8)
    run(parser.parse_args())
