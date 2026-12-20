"""Exact low-degree fixed-policy polynomials and bounded Bernstein certificates."""
from fractions import Fraction as F
from math import comb

TERMINAL=(0,4,5)

def need(ok,message):
    if not ok: raise ValueError(message)

def trim(p):
    p=tuple(p)
    need(p and all(type(v) is F for v in p),"Fraction coefficients required")
    n=len(p)
    while n>1 and p[n-1]==0: n-=1
    return p[:n]

def add(p,q):
    return trim(tuple((p[i] if i<len(p) else F(0))+(q[i] if i<len(q) else F(0)) for i in range(max(len(p),len(q)))))

def sub(p,q):
    return add(p,tuple(-x for x in q))

def affine_product(a,b,p):
    need(type(a) is F and type(b) is F,"exact affine coefficients")
    out=[F(0)]*(len(p)+1)
    for i,c in enumerate(p):
        out[i]+=a*c;out[i+1]+=b*c
    return trim(out)

def evaluate(p,x):
    need(type(x) is F,"exact evaluation point")
    y=F(0)
    for c in reversed(p): y=y*x+c
    return y

def validate_degree(p,tick=None):
    need(len(trim(p))-1<=7,"global degree exceeds seven")
    if tick is not None:
        need(type(tick) is int and 0<=tick<=6,"clock domain")
        need(len(trim(p))-1<=7-tick,"remaining-horizon degree bound")

def check_endpoints(p,left,right):
    actual_left=evaluate(p,F(0));actual_right=evaluate(p,F(1))
    need(actual_left==left and actual_right==right,"saved endpoint mismatch")

def bernstein(p):
    p=trim(p);validate_degree(p);d=len(p)-1
    return tuple(sum((p[i]*F(comb(k,i),comb(d,i)) for i in range(k+1)),F(0)) for k in range(d+1))

def split_bernstein(b):
    level=tuple(b);left=[level[0]];right=[level[-1]]
    while len(level)>1:
        level=tuple((a+c)/2 for a,c in zip(level,level[1:]))
        left.append(level[0]);right.append(level[-1])
    return tuple(left),tuple(reversed(right))

def diagnose_nonnegative(p,max_depth,counter,budget=lambda:None):
    p=trim(p);validate_degree(p)
    need(type(max_depth) is int and 0<=max_depth<=12,"fixed subdivision depth")
    counter["comparison_polynomials_checked"]=counter.get("comparison_polynomials_checked",0)+1
    if p==(F(0),):
        return {"status":"IDENTICALLY_ZERO","degree":0,"proof":"all coefficients exactly zero"}
    for point in (F(0),F(1)):
        val=evaluate(p,point)
        counter["dyadic_point_checks"]=counter.get("dyadic_point_checks",0)+1
        if val<0:
            return {"status":"NEGATIVE_WITNESS","degree":len(p)-1,"theta":point,"value":val,
                    "witness_scope":"exact evaluated point, not a global minimum"}
    stack=[(0,0,bernstein(p))];proven=[];unresolved=[]
    while stack:
        budget();index,depth,b=stack.pop()
        counter["bernstein_nodes_checked"]=counter.get("bernstein_nodes_checked",0)+1
        lower=min(b)
        record={"interval_index":index,"depth":depth,"bernstein_minimum":lower}
        if lower>=0:
            proven.append(record)
            continue
        if depth==max_depth:
            unresolved.append(record)
            continue
        left,right=split_bernstein(b)
        counter["bernstein_splits"]=counter.get("bernstein_splits",0)+1
        point=F(2*index+1,2**(depth+1));val=evaluate(p,point)
        counter["dyadic_point_checks"]=counter.get("dyadic_point_checks",0)+1
        need(val==left[-1]==right[0],"de Casteljau midpoint identity")
        if val<0:
            return {"status":"NEGATIVE_WITNESS","degree":len(p)-1,"theta":point,"value":val,
                    "witness_scope":"exact evaluated point, not a global minimum"}
        # Deterministic depth-first, left interval first.
        stack.append((2*index+1,depth+1,right))
        stack.append((2*index,depth+1,left))
    need(sum((F(1,2**v["depth"]) for v in proven+unresolved),F(0))==1,"complete interval partition")
    return {"status":"UNRESOLVED" if unresolved else "PROVEN_NONNEGATIVE","degree":len(p)-1,
            "proven_intervals":proven,"unresolved_intervals":unresolved,
            "lower_bound":min((v["bernstein_minimum"] for v in proven),default=None) if not unresolved else None,
            "meaning":"No proof and no sampled negative point is UNRESOLVED; never accepted as safe."}

def policy_polynomials(learned,independent,actions,states,counter,pass_cap,update_cap,budget=lambda:None):
    n=learned["n"]
    need(n==independent["n"]==len(actions)==len(states),"complete common DAG extent")
    need(learned["masks"]==independent["masks"],"common legal action masks")
    counter["polynomial_DP_passes_started"]=counter.get("polynomial_DP_passes_started",0)+1
    need(counter["polynomial_DP_passes_started"]<=pass_cap,"polynomial DP pass cap")
    values=[None]*n
    for i in range(n-1,-1,-1):
        budget()
        counter["polynomial_state_updates_started"]=counter.get("polynomial_state_updates_started",0)+1
        need(counter["polynomial_state_updates_started"]<=update_cap,"polynomial state update cap")
        a=actions[i]
        need(type(a) is int and 0<=a<6 and learned["masks"][i][a],"fixed legal action")
        if a in TERMINAL:
            l,r=learned["rewards"][i][a],independent["rewards"][i][a]
            p=trim((l,r-l))
        else:
            rows=(learned["edges"][i][a],independent["edges"][i][a])
            weights=[];fees=[]
            for row in rows:
                need(row is not None and len(row)>0,"complete continuation kernel")
                mass={};cost=F(0)
                for probability,child,fee in row:
                    need(i<child<n and states[child]["tick"]==states[i]["tick"]+1,"original acyclic tick step")
                    mass[child]=mass.get(child,F(0))+probability
                    cost+=probability*fee
                need(sum(mass.values(),F(0))==1,"each endpoint row normalized before mixing")
                weights.append(mass);fees.append(cost)
            # Expected fee is mixed once; do not multiply an interpolated fee by interpolated mass.
            p=trim((-fees[0],fees[0]-fees[1]))
            for child in sorted(set(weights[0])|set(weights[1])):
                l=weights[0].get(child,F(0));r=weights[1].get(child,F(0))
                need(values[child] is not None,"child already evaluated")
                p=add(p,affine_product(l,r-l,values[child]))
        validate_degree(p,states[i]["tick"]);values[i]=p
        counter["polynomial_state_updates_completed"]=counter.get("polynomial_state_updates_completed",0)+1
    counter["polynomial_DP_passes_completed"]=counter.get("polynomial_DP_passes_completed",0)+1
    return values

