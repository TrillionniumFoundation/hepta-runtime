"""Exact 2^3 stored-word intervention contrasts; no sampling or significance."""
from fractions import Fraction as F
from common import need
from finite_pool import ROOTS,GROUPS,aggregate_roots
METRICS=("primary","stored_fee","stored_terminal_reward","risk_mean","lower_CVaR_5_percent",
         "expected_shortfall_at_zero","negative_probability","variance")
def analyse_table(values):
    need(set(values)==set(range(8)) and all(type(v) is F for v in values.values()),
         "all eight completed exact intervention outcomes")
    effects={}
    for bit,name in ((1,"WAIT"),(2,"READ"),(4,"REPAIR")):
        effects[name]={str(s):str(values[s|bit]-values[s]) for s in range(8) if not s&bit}
    interactions={}
    for s in range(1,8):
        interactions[str(s)]=sum(((-1)**(s.bit_count()-t.bit_count())*values[t]
             for t in range(8) if t&s==t),F(0))
    need(values[7]-values[0]==sum(interactions.values(),F(0)),"complete Mobius expansion")
    return dict(values={str(k):str(v) for k,v in values.items()},conditional_effects=effects,
         interactions={k:str(v) for k,v in interactions.items()},
         full_minus_A_exact=str(values[7]-values[0]),contrast_identity=True)

def summarize(roots,fees,reward,pooled,per_root_risk):
    need(set(roots)==set(fees)==set(reward)==set(pooled)==set(per_root_risk)==set(range(8)),
         "no endpoint or subset omitted")
    group_means={m:aggregate_roots(roots[m]) for m in range(8)}
    out={"primary_equal64":analyse_table({m:F(group_means[m]["equal64_mean_exact"]) for m in range(8)}),
         "groups":{},"root_primary":{},"root_risk":{}}
    for key in ROOTS:
        need(all(F(roots[m][key])==F(reward[m][key])-F(fees[m][key]) for m in range(8)),
             "all512 intervention root reward-fee identities")
        out["root_primary"][key]=analyse_table({m:F(roots[m][key]) for m in range(8)})
        out["root_risk"][key]={metric:analyse_table({m:F(per_root_risk[m][key][metric]) for m in range(8)})
          for metric in ("mean","lower_CVaR_5_percent","expected_shortfall_at_zero")}
    for g in GROUPS:
        split,law=g.split("/")
        keys=[f"{split}_{i:02d}/{law}" for i in range(16)]
        entry={"primary":analyse_table({m:F(group_means[m]["group_means_exact"][g]) for m in range(8)}),
          "stored_fee":analyse_table({m:sum((F(fees[m][k]) for k in keys),F(0))/16 for m in range(8)}),
          "stored_terminal_reward":analyse_table({m:sum((F(reward[m][k]) for k in keys),F(0))/16 for m in range(8)})}
        for metric in ("mean","lower_CVaR_5_percent","expected_shortfall_at_zero",
                       "negative_probability","variance"):
            entry["mixture_"+metric]=analyse_table({m:F(pooled[m][g][metric]) for m in range(8)})
        out["groups"][g]=entry
    out["scope"]="Exact coordinate interventions on these fixed stored models and exposed32 worlds. CVaR is computed on the equal16-root mixture before contrasts, not averaged root CVaRs. No population/representation-circuit causality or fresh holdout claim."
    out["new_policy_selection"]=False
    return out
