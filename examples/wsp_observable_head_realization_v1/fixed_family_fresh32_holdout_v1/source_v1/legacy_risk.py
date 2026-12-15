"""Exact secondary terminal-charge risk on the original normalized DAG.

The fresh primary value recurrence is in separately sealed fixed_value_core.py.
Only the original outgoing accessor of legacy_finite.py is invoked; no occupancy DP.
This module adds one fixed finite-distribution pass per world/law/arm. It does
not construct environment graphs, features, policies, or new weights.
"""
from fractions import Fraction as F
import hashlib,json
from collections import defaultdict

TERMINAL=(0,4,5)

def need(ok,message):
    if not ok:raise ValueError(message)

def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)
def digest(value):return hashlib.sha256(canonical(value).encode()).hexdigest()
def exact(values):return list(map(str,values))

def distribution_metrics(items,shift=F(0)):
    items=sorted((value+shift,mass) for value,mass in items if mass)
    need(items and all(m>0 for _,m in items) and sum((m for _,m in items),F(0))==1,"complete normalized payoff distribution")
    mean=sum((v*m for v,m in items),F(0))
    second=sum((v*v*m for v,m in items),F(0))
    probability=sum((m for v,m in items if v<0),F(0))
    shortfall=sum((-v*m for v,m in items if v<0),F(0))
    alpha=F(1,20);remaining=alpha;tail=F(0)
    for value,mass in items:
        take=min(mass,remaining);tail+=take*value;remaining-=take
        if remaining==0:break
    need(remaining==0,"CVaR lower mass complete")
    return {"mean":mean,"variance":second-mean*mean,"negative_probability":probability,
            "expected_shortfall_at_zero":shortfall,"lower_CVaR_5_percent":tail/alpha,
            "minimum":items[0][0],"maximum":items[-1][0]}

def evaluate(world,law,actions,normalized_values,finite,cost):
    cost["risk_distribution_passes"]+=1
    need(cost["risk_distribution_passes"]<=704,"fixed risk pass budget")
    n=len(world["states"]);raw=world["raw"][law]
    distributions=[None]*n;fee=[F(0)]*n;eta=[F(0)]*n;charge=[F(0)]*n;reward_error=[F(0)]*n
    metrics=[];atoms_alive=0
    for i in reversed(range(n)):
        a=int(actions[i]);current=F(float(world["states"][i]["charges"]))
        table=defaultdict(F)
        if a in TERMINAL:
            if a==0:
                table[-current]=F(1);ideal_reward=F(0)
            else:
                posterior=F(float(raw["posterior"][i]))
                need(0<=posterior<=1,"stored posterior probability")
                correct=posterior if a==5 else 1-posterior
                if correct:table[1-current]+=correct
                if correct!=1:table[-1-current]+=1-correct
                ideal_reward=2*correct-1
            charge[i]=current
            reward_error[i]=ideal_reward-F(float(raw["terminal_rewards"][i,a]))
        else:
            for p,ch,stored_fee in finite.outgoing(world,law,i,a,"normalized"):
                need(i<ch<n and p>=0,"original normalized forward edge")
                fee[i]+=p*(stored_fee+fee[ch])
                eta[i]+=p*(stored_fee-(F(float(world["states"][ch]["charges"]))-current)+eta[ch])
                charge[i]+=p*charge[ch];reward_error[i]+=p*reward_error[ch]
                if p:
                    for payoff,mass in distributions[ch].items():
                        cost["risk_mixture_terms"]+=1
                        need(cost["risk_mixture_terms"]<=88000000,"fixed risk mixture arithmetic budget")
                        table[payoff]+=p*mass
        need(table and len(table)<=1458 and all(m>=0 for m in table.values())
             and sum(table.values(),F(0))==1,"exact complete state payoff law")
        atoms_alive+=len(table)
        need(atoms_alive<=250000,"fixed per-policy retained distribution memory cap")
        distributions[i]=dict(table)
        need(fee[i]==charge[i]-current+eta[i],"all-state fee/charge/eta identity")
        expectation=sum((x*m for x,m in table.items()),F(0))
        need(expectation==normalized_values[i]+eta[i]+reward_error[i]-current,
             "posterior risk mean vs original stored-reward/fee value")
    for i,table in enumerate(distributions):
        current=F(float(world["states"][i]["charges"]))
        absolute=distribution_metrics(table.items())
        future=distribution_metrics(table.items(),current)
        metrics.append({"absolute_terminal_charge":{k:str(v) for k,v in absolute.items()},
             "future_incremental_charge":{k:str(v) for k,v in future.items()},
             "expected_stored_fee_exact":str(fee[i]),"expected_terminal_charge_exact":str(charge[i]),
             "expected_fee_roundoff_eta_exact":str(eta[i]),
             "expected_terminal_reward_roundoff_correction_exact":str(reward_error[i]),
             "terminal_distribution_atoms":len(table),
             "absolute_terminal_distribution_sha256":digest([[str(x),str(m)] for x,m in sorted(table.items())])})
    root=metrics[0]
    return {"states":n,"root":root,"all_state_metrics_sha256":digest(metrics),
        "per_policy_distribution_atoms_retained":atoms_alive,
        "risk_scope":"original normalized finite law; terminal Bernoulli uses exact stored posterior",
        "absolute_charge_and_stored_fee_are_different_objects":True,
        "all_state_mean_correction_identity_pass":True,
        "CVaR_definition":"lower1/20 mass mean, split boundary atoms exactly; higher is better",
        "market_risk_or_unknown_law_claim":False},metrics,[[str(x),str(m)] for x,m in sorted(distributions[0].items())]

def paired(new,old):
    result={}
    for scope in ("absolute_terminal_charge","future_incremental_charge"):
        result[scope]={}
        for metric in ("mean","variance","negative_probability","expected_shortfall_at_zero","lower_CVaR_5_percent"):
            values=[F(n[scope][metric])-F(o[scope][metric]) for n,o in zip(new,old,strict=True)]
            result[scope][metric]={"root_exact":str(values[0]),"minimum_exact":str(min(values)),
                "maximum_exact":str(max(values)),"negative":sum(v<0 for v in values),"zero":sum(v==0 for v in values),
                "positive":sum(v>0 for v in values),"exact_vector_sha256":digest(exact(values))}
    for metric in ("expected_stored_fee_exact","expected_terminal_charge_exact"):
        values=[F(n[metric])-F(o[metric]) for n,o in zip(new,old,strict=True)]
        result[metric]={"root_exact":str(values[0]),"minimum_exact":str(min(values)),"maximum_exact":str(max(values)),
            "negative":sum(v<0 for v in values),"zero":sum(v==0 for v in values),"positive":sum(v>0 for v in values),
            "exact_vector_sha256":digest(exact(values))}
    return result
