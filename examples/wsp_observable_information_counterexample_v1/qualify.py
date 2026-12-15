"""Exhaust twelve observable toy policies; not a retained Hepta checkpoint."""
import hashlib,itertools,json,os,resource,signal,sys,time
from pathlib import Path
from fractions import Fraction as F

STOP,PUT,CALL,WAIT=range(4)
FEE,RELIABILITY,ALPHA=F(1,10),F(3,4),F(1,20)
counts={"law_policy_distribution_evaluations":0,"toy_linear_score_evaluations":0}

def distribution(law,policy):
    counts["law_policy_distribution_evaluations"]+=1
    action,after=policy
    if action==STOP:return [(F(0),F(1))]
    if action in (PUT,CALL):return [(F(1 if action-PUT==law else -1),F(1))]
    out=[]
    for observation in (0,1):
        p=RELIABILITY if observation==law else 1-RELIABILITY
        a=after[observation]
        out.append((F(0 if a==STOP else (1 if a-PUT==law else -1))-FEE,p))
    return out

def guaranteed(policy):
    action,after=policy
    if action!=WAIT:return all(action!=STOP and action-PUT==law for law in (0,1))
    return all(after[o]!=STOP and after[o]-PUT==law for law in (0,1) for o in (0,1))

def label(policy):
    a,p=policy
    return "WAIT:"+",".join(map(str,p)) if a==WAIT else ("STOP","PUT","CALL")[a]

def readout(w):
    actions=[];traces=[]
    for i,phi in enumerate(((1,0,0),(0,-1,1),(0,1,1))):
        counts["toy_linear_score_evaluations"]+=1
        scores=[sum((a*b for a,b in zip(row,phi)),F(0)) for row in w]
        actions.append(max(range(4) if i==0 else range(3),key=lambda a:scores[a]))
        traces.append(list(map(str,scores)))
    return (actions[0],tuple(actions[1:]) if actions[0]==WAIT else ()),traces

def main():
    started=time.monotonic()
    resource.setrlimit(resource.RLIMIT_AS,(134217728,134217728))
    resource.setrlimit(resource.RLIMIT_CPU,(3,3))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});signal.alarm(10)
    root=Path(__file__).resolve().parent
    plan=json.loads((root/"GO.json").read_text())
    assert len(sys.argv)==2 and len(sys.argv[1])==40 and all(c in "0123456789abcdef" for c in sys.argv[1])
    for path,spec in plan["source_files"].items():
        raw=(root/path).read_bytes()
        assert len(raw)==spec["bytes"] and hashlib.sha256(raw).hexdigest()==spec["sha256"]
    sys.path.insert(0,str(root.parent/"wsp_cvar_hia_bridge_v1"))
    import tail_math as tail
    policies=[(a,()) for a in (STOP,PUT,CALL)]+[(WAIT,p) for p in itertools.product((STOP,PUT,CALL),repeat=2)]
    assert len(policies)==len(set(policies))==12
    rows=[]
    for policy in policies:
        ds=[distribution(l,policy) for l in (0,1)]
        means=[sum((v*p for v,p in d),F(0)) for d in ds]
        mix=tail.atoms([(v,p/2) for d in ds for v,p in d])
        risk=tail.lower_tail(mix,ALPHA);opt,eta=tail.finite_threshold_optimum(mix,ALPHA)
        assert opt==risk
        rows.append({"policy":label(policy),"definition":policy,"law_means":list(map(str,means)),
          "mean":str(sum(means,F(0))/2),"worst_fixed_law_mean":str(min(means)),"pooled_lower_CVaR":str(risk),
          "optimal_eta":str(eta),"mixture":[[str(v),str(p)] for v,p in mix],"guaranteed_strict_correct":guaranteed(policy)})
    assert max(F(r["mean"]) for r in rows)==max(F(r["worst_fixed_law_mean"]) for r in rows)==F(2,5)
    assert [r["policy"] for r in rows if F(r["mean"])==F(2,5)]==["WAIT:1,2"]
    assert not any(r["guaranteed_strict_correct"] for r in rows)
    blind=[r for r in rows if r["definition"][0]!=WAIT or len(set(r["definition"][1]))==1]
    assert len(blind)==6 and max(F(r["mean"]) for r in blind)==0
    w=[(F(0),F(0),F(0)),(F(0),F(-1,2),F(0)),(F(0),F(1,2),F(0)),(F(-1,10),F(0),F(0))]
    edited=list(w);edited[WAIT]=(w[WAIT][0]+F(1,2),F(0),F(0))
    before,btrace=readout(w);after,atrace=readout(edited)
    assert before==(STOP,()) and after==(WAIT,(PUT,CALL))
    assert sum(a!=b for old,new in zip(w,edited) for a,b in zip(old,new))==1
    restored=list(edited);restored[WAIT]=(edited[WAIT][0]-F(1,2),F(0),F(0))
    assert restored==w
    chosen=next(r for r in rows if r["policy"]=="WAIT:1,2")
    assert chosen["law_means"]==["2/5","2/5"] and chosen["pooled_lower_CVaR"]=="-11/10"
    objectives=[]
    for weight in (F(0),F(1,4),F(4,11),F(1,2)):
        vals=[F(r["mean"])+weight*F(r["pooled_lower_CVaR"]) for r in rows]
        best=max(vals)
        objectives.append({"tail_weight":str(weight),"optimum":str(best),"maximizers":[r["policy"] for r,v in zip(rows,vals) if v==best]})
    assert objectives[1]["optimum"]=="1/8" and objectives[1]["maximizers"]==["WAIT:1,2"]
    assert objectives[2]["maximizers"]==["STOP","WAIT:1,2"]
    assert objectives[3]["optimum"]=="0" and objectives[3]["maximizers"]==["STOP"]
    assert counts=={"law_policy_distribution_evaluations":24,"toy_linear_score_evaluations":6}
    result={"schema":"wsp-observable-information-counterexample-v1","status":"PASS_EXACT_TOY_ONLY",
      "GO_commit":sys.argv[1],"source_files":plan["source_files"],"law_prior":["1/2","1/2"],
      "signal_reliability":str(RELIABILITY),"wait_fee":str(FEE),"alpha":str(ALPHA),"policies":rows,
      "oracle_with_illegal_law_input_upper":"1","best_observable_mean":"2/5","best_observable_worst_law_mean":"2/5",
      "best_no_observation_mean":"0","mean_gap_to_law_oracle":"3/5","strict_pathwise_guarantee_feasible_policies":0,
      "one_coefficient_ideal_real_edit":{"shape":[4,3],"index":[3,0],"before":"-1/10","after":"2/5","delta":"1/2",
        "changed_coefficients":1,"inverse_rational_equality":True,"before_policy":label(before),"after_policy":label(after),
        "before_scores":btrace,"after_scores":atrace,"IEEE_checkpoint_or_HIA_transaction_claim":False},
      "mean_plus_weighted_tail":objectives,"actual_work":dict(counts,real_checkpoint_model_forwards=0,native=0,solver=0,training_steps=0,provider_jobs=0),
      "implication":"No common pathwise oracle guarantee need not mean zero value of noisy observations; tail-sensitive and mean-optimal policies can differ.",
      "hepta73_or_new32_evaluated":False,"production_or_global_Hepta_optimum_claim":False,"elapsed_seconds":time.monotonic()-started}
    out=root/"evidence_actual_v1";out.mkdir(exist_ok=False)
    raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode();(out/"RESULT.json").write_bytes(raw)
    print(json.dumps({"status":result["status"],"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"elapsed_seconds":result["elapsed_seconds"]}))

if __name__=="__main__":main()
