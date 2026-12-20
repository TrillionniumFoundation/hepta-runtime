"""Exact necessary upper bound for the original Q-only policy family.
No network inference, gradients, parameter fitting, random numbers or sampling.
"""
from fractions import Fraction
import math

TERMINAL=(0,4,5)
CONTINUE=(1,2,3)

def require(ok, message):
    if not ok:
        raise ValueError(message)

def allowed_actions(q, mask):
    require(len(q)==len(mask)==6, "six original actions")
    require(all(type(x) is bool for x in mask), "boolean legal mask")
    require(all(type(x) in (int,float) and math.isfinite(x) for x in q),
            "finite original q scores")
    legal=[a for a in range(6) if mask[a]]
    terminal=[a for a in TERMINAL if mask[a]]
    require(legal and terminal, "at least one legal terminal")
    # max returns first occurrence, matching np.argmax's lower-index tie.
    selected=max(legal, key=lambda a:q[a])
    best_terminal=max(terminal, key=lambda a:q[a])
    relaxed=tuple(sorted([best_terminal]+[a for a in CONTINUE if mask[a]]))
    require(selected in relaxed, "original action belongs to relaxed family")
    return best_terminal, relaxed, selected

def solve(law, allowed, counter):
    n=law["n"]
    require(len(allowed)==n and n>0, "complete relaxed action sets")
    counter["optimal_dp_passes"]=counter.get("optimal_dp_passes",0)+1
    require(counter["optimal_dp_passes"]<=32, "32 law-specific passes")
    values=[Fraction(0)]*n
    actions=[None]*n
    for i in range(n-1,-1,-1):
        counter["optimal_state_updates"]=counter.get("optimal_state_updates",0)+1
        require(counter["optimal_state_updates"]<=12394, "12394 state updates")
        candidates=[]
        require(tuple(sorted(set(allowed[i])))==tuple(allowed[i]), "unique sorted actions")
        for a in allowed[i]:
            require(0<=a<6 and law["masks"][i][a], "legal relaxed action")
            if a in TERMINAL:
                v=law["rewards"][i][a]
            else:
                row=law["edges"][i][a]
                require(row is not None and len(row)>0, "complete continuation")
                v=sum((p*(values[ch]-fee) for p,ch,fee in row), Fraction(0))
            candidates.append((a,v))
        require(candidates, "nonempty action set")
        a,v=max(candidates,key=lambda av:av[1])
        values[i]=v
        actions[i]=a
    return values,actions

