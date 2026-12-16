"""Exact finite-law checks for optional CVaR edit proposals, not model tests."""
from fractions import Fraction as F
from pathlib import Path
import argparse,hashlib,json,platform,time

def checked(law,alpha):
    assert F(0)<alpha<=F(1)
    assert all(p>=0 for p in law.values()) and sum(law.values(),F(0))==1

def lower_tail(law,alpha):
    """Independent partial-mass sorting, including atoms at the quantile."""
    checked(law,alpha);remaining=alpha;total=F(0)
    for value,p in sorted(law.items()):
        taken=min(p,remaining);total+=value*taken;remaining-=taken
        if remaining==0:break
    assert remaining==0
    return total/alpha

def witness(law,alpha,tau):
    checked(law,alpha)
    return tau-sum(p*max(tau-r,F(0)) for r,p in law.items())/alpha

def dual(law,alpha):
    return max(witness(law,alpha,tau) for tau,p in law.items() if p>0)

def mix(a,b,weight):
    return {r:weight*a.get(r,F(0))+(1-weight)*b.get(r,F(0)) for r in set(a)|set(b)}

def record_law(law):
    return [{"return":str(r),"probability":str(p)} for r,p in sorted(law.items()) if p]

def experiment():
    start=time.perf_counter()
    laws=[{F(-1):F(a,40),F(1):F(b,40),F(3):F(40-a-b,40)}
          for a in range(41) for b in range(41-a)]
    assert len(laws)==861
    A={F(-1):F(1,40),F(3):F(39,40)};B={F(1):F(1)}
    comparisons=0;screening=[]
    for alpha in (F(1,20),F(1,5)):
        for law in laws:
            assert lower_tail(law,alpha)==dual(law,alpha)
            comparisons+=1
        for label,baseline,tau in (("A",A,F(3)),("B",B,F(1))):
            cutoff=lower_tail(baseline,alpha)
            assert witness(baseline,alpha,tau)==cutoff
            counts={"true_accepts":0,"false_accepts":0,"true_rejects":0,"false_rejects":0}
            first_false_rejection=None
            for law in laws:
                actual=lower_tail(law,alpha)>=cutoff
                suggested=witness(law,alpha,tau)>=cutoff
                key=("true_accepts" if actual else "false_accepts") if suggested else (
                    "false_rejects" if actual else "true_rejects")
                counts[key]+=1
                if actual and not suggested and first_false_rejection is None:
                    first_false_rejection={"law":record_law(law),"actual":str(lower_tail(law,alpha)),
                                           "fixed_threshold":str(witness(law,alpha,tau))}
            assert counts["false_accepts"]==0 and sum(counts.values())==861
            screening.append({"alpha":str(alpha),"baseline":label,"tau":str(tau),
                              "cutoff":str(cutoff),**counts,"first_false_rejection":first_false_rejection})
    alpha=F(1,20);mixture=mix(A,B,F(1,2))
    assert lower_tail(A,alpha)==1 and lower_tail(B,alpha)==1
    assert lower_tail(mixture,alpha)==F(1,2)

    # Same observed state, different accumulated utility. Terminal h_tau requires z.
    aug_alpha=F(1,2);tau=F(0)
    initial={F(-2):F(1,2),F(2):F(1,2)}
    outcomes={"S":{F(0):F(1)},"R":{F(3):F(4,5),F(-3):F(1,5)}}
    def h(r):return tau-max(tau-r,F(0))/aug_alpha
    q={(z,a):sum(p*h(z+r) for r,p in outcome.items())
       for z in initial for a,outcome in outcomes.items()}
    baseline_law=dict(initial);baseline_witness=witness(baseline_law,aug_alpha,tau)
    assert baseline_witness==lower_tail(baseline_law,aug_alpha)==-2
    policy_rows=[]
    for low in ("S","R"):
        for high in ("S","R"):
            policy={F(-2):low,F(2):high};law={}
            for z,pz in initial.items():
                for r,pr in outcomes[policy[z]].items():law[z+r]=law.get(z+r,F(0))+pz*pr
            total_advantage=sum(pz*(q[z,policy[z]]-q[z,"S"]) for z,pz in initial.items())
            actual_difference=witness(law,aug_alpha,tau)-baseline_witness
            assert actual_difference==total_advantage
            if total_advantage>=0:assert lower_tail(law,aug_alpha)>=lower_tail(baseline_law,aug_alpha)
            policy_rows.append({"actions_at_z_minus2_plus2":[low,high],"law":record_law(law),
                                "witness":str(witness(law,aug_alpha,tau)),"cvar":str(lower_tail(law,aug_alpha)),
                                "expected_baseline_advantage":str(total_advantage),"telescoping_exact":True})
    alias_ceiling=max(sum(pz*q[z,a] for z,pz in initial.items()) for a in outcomes)
    augmented_ceiling=sum(pz*max(q[z,a] for a in outcomes) for z,pz in initial.items())
    assert alias_ceiling==F(-6,5) and augmented_ceiling==F(-1)
    source=Path(__file__).read_bytes()
    return {"schema":"hepta.cvar-fixed-threshold-exact-algebra.v1","status":"PASS",
            "source":{"bytes":len(source),"sha256":hashlib.sha256(source).hexdigest()},
            "python":platform.python_version(),"wall_seconds":time.perf_counter()-start,
            "laws":861,"tail_dual_equalities":comparisons,"screening_comparisons":3444,
            "screening":screening,
            "mixture_counterexample":{"alpha":"1/20","A":record_law(A),"B":record_law(B),
                "half_mixture":record_law(mixture),"cvar_A":"1","cvar_B":"1","cvar_mixture":"1/2"},
            "augmented_state":{"alpha":"1/2","tau":"0","baseline":"S,S",
                "q":[{"z":str(z),"action":a,"value":str(v)} for (z,a),v in q.items()],
                "policies":policy_rows,"aliased_witness_ceiling":str(alias_ceiling),
                "augmented_witness_ceiling":str(augmented_ceiling),"gap":str(augmented_ceiling-alias_ceiling)},
            "model_calls":0,"optimizer_steps":0,"new_seeds":0,"checkpoint_writes":0,
            "native_execution":False,"scope":"EXACT_FINITE_LAW_ALGEBRA_AND_SMALL_ANALYTIC_MDP_ONLY"}

def main():
    parser=argparse.ArgumentParser();parser.add_argument("--out",required=True);args=parser.parse_args()
    result=experiment();raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
    with Path(args.out).open("xb") as f:f.write(raw)
    print(json.dumps({"status":result["status"],"laws":result["laws"],"equalities":result["tail_dual_equalities"],
                      "screening":result["screening"],"out":args.out,"bytes":len(raw),
                      "sha256":hashlib.sha256(raw).hexdigest(),"wall_seconds":result["wall_seconds"]}))
if __name__=="__main__":main()
