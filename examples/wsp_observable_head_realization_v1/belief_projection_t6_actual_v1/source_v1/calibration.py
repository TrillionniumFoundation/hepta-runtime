"""Exact returned-probability calibration; evaluator-only, never a routing input."""
from fractions import Fraction as F
from terminal_substitution import stored,exact
from projection import need

def weighted(values,weights):
    need(len(values)==len(weights),"same finite calibration rows")
    mass=sum(weights,F(0))
    return {"weight_sum_exact":str(mass),
       "mean_exact":str(sum((v*w for v,w in zip(values,weights,strict=True)),F(0))/mass) if mass else None}
def calibration(original_belief,branch_belief,posteriors,occupancy,ticks):
    n=len(ticks)
    need(0<n<=1024 and all(len(v)==n for v in
         (original_belief,branch_belief,posteriors,occupancy)),"one fixed world extent")
    a=[stored(x) for x in original_belief];b=[stored(x) for x in branch_belief]
    q=[stored(x) for x in posteriors];d=[exact(x) for x in occupancy]
    need(all(0<=x<=1 for v in (a,b,q,d) for x in v)
         and all(type(t) is int and 0<=t<=6 for t in ticks),"fixed calibration domains")
    r=[pb if t==6 else pa for pa,pb,t in zip(a,b,ticks,strict=True)]
    scopes={"all_state_uniform":[F(1)]*n,"fixed_A_incoming_occupancy":d,
      "fixed_A_T6_incoming_occupancy":[p if t==6 else F(0) for p,t in zip(d,ticks,strict=True)]}
    result={}
    for label,prob in (("original_A",a),("raw_branch",b),("routed_T6",r)):
        soft=[(p-y)**2 for p,y in zip(prob,q,strict=True)]
        expected=[p*p+y*(1-2*p) for p,y in zip(prob,q,strict=True)]
        need(all(e==s+y*(1-y) for e,s,y in zip(expected,soft,q,strict=True)),
             "soft-target versus expected Bernoulli Brier")
        result[label]={name:{"soft_target_squared_error":weighted(soft,w),
                            "expected_Bernoulli_Brier":weighted(expected,w)}
                       for name,w in scopes.items()}
    return {"schema":"CB85-returned-probability-calibration-v1","rows":n,"scopes":result,
      "probability_source":"actual returned binary64 p, not score reconstruction",
      "single_positive_class_Brier":True,"two_class_sum_multiplier":2,
      "candidate_incoming_occupancy_equals_A_by_T6_prefix_proof":True,
      "zero_T6_mass_is_null_not_zero_loss":True,"new_predict_or_DP":0,
      "between_world_aggregation":"report each world then equal-weight world means, never treat states as independent trials"}
