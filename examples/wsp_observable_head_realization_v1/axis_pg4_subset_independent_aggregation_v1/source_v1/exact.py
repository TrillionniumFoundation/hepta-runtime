"""Independent root, tail and finite Boolean-lattice arithmetic."""
from fractions import Fraction as F
from audit_io import need,equal,COUNTS
WORLD=tuple(f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16))
LAW=("learned","independent")
GROUP=tuple(s+"/"+l for s in ("iid","ood") for l in LAW)
ROOT=tuple(w+"/"+l for w in WORLD for l in LAW)
ALPHA=F(1,20)
METRICS=("mean","variance","negative_probability","expected_shortfall_at_zero","lower_CVaR_5_percent")
def q(s):
    need(type(s) is str and 0<len(s)<=65536,"bounded rational string")
    x=F(s);equal(str(x),s,"canonical exact rational");return x
def root_order(group):
    split,law=group.split("/")
    return tuple(f"{split}_{i:02d}/{law}" for i in range(16))
def roots(raw):
    equal(set(raw),set(ROOT),"all64 root identities")
    v={k:q(raw[k]) for k in ROOT};COUNTS["primary_root_inputs"]+=64
    groups={g:sum((v[k] for k in root_order(g)),F(0))/16 for g in GROUP}
    mean=sum(v.values(),F(0))/64
    equal(mean,sum(groups.values(),F(0))/4,"64 root/four group identity")
    return v,groups,mean
def distribution(rows):
    need(type(rows) is list and 0<len(rows)<=1458,"bounded original root law")
    d={}
    for pair in rows:
        need(type(pair) is list and len(pair)==2,"payoff-mass record")
        x,p=map(q,pair);need(p>0 and x not in d,"positive unique root atoms");d[x]=p
        COUNTS["risk_atoms"]+=1;need(COUNTS["risk_atoms"]<=20000,"fixed root-atom audit cap")
    equal(sum(d.values(),F(0)),F(1),"complete normalized atom mass")
    COUNTS["risk_root_distributions"]+=1;need(COUNTS["risk_root_distributions"]<=768,"fixed retained-distribution cap")
    return d
def metrics(d):
    equal(sum(d.values(),F(0)),F(1),"normalized metric law")
    xs=sorted(d);mass=F(0);tau=None
    for x in xs:
        mass+=d[x]
        if mass>=ALPHA:tau=x;break
    need(tau is not None,"lower quantile exists")
    below=sum((p for x,p in d.items() if x<tau),F(0))
    need(below<ALPHA<=below+d[tau],"first crossing quantile")
    lower=tau-sum(((tau-x)*p for x,p in d.items() if x<tau),F(0))/ALPHA
    remaining=ALPHA;integral=F(0)
    for x in xs:
        take=min(d[x],remaining);integral+=x*take;remaining-=take
        if remaining==0:break
    equal(remaining,F(0),"complete lower tail");equal(lower,integral/ALPHA,"two CVaR formulas")
    mean=sum((x*p for x,p in d.items()),F(0))
    es0=sum((-x*p for x,p in d.items() if x<0),F(0))
    equal(es0,(sum((abs(x)*p for x,p in d.items()),F(0))-mean)/2,"two ES0 formulas")
    variance=sum((x*x*p for x,p in d.items()),F(0))-mean*mean
    equal(variance,sum(((x-mean)**2*p for x,p in d.items()),F(0)),"two variance formulas")
    return dict(mean=mean,variance=variance,negative_probability=sum((p for x,p in d.items() if x<0),F(0)),
         expected_shortfall_at_zero=es0,lower_CVaR_5_percent=lower)
def risk_policy(raw,reported,perworld=None):
    equal(set(raw),set(GROUP),"risk groups")
    equal(set(reported),set(GROUP),"all reported risk groups")
    if perworld is not None:equal(set(perworld),set(GROUP),"all per-root mean groups")
    mixtures={};individual={};laws={}
    for g in GROUP:
        rows=raw[g];equal(len(rows),16,"sixteen root distributions before mixture")
        combined={};terms=0;these=[]
        for key,row in zip(root_order(g),rows,strict=True):
            d=distribution(row);laws[key]=d;mm=metrics(d);individual[key]=mm;these.append(mm);terms+=len(d)
            for x,p in d.items():combined[x]=combined.get(x,F(0))+p/16
        mm=metrics(combined);mixtures[g]=mm;COUNTS["risk_group_mixtures"]+=1
        equal(terms,reported[g]["mixture_input_terms"],"reported original atom terms")
        equal(len(combined),reported[g]["mixture_atoms"],"reported pooled atom extent")
        for metric in METRICS:
            equal(mm[metric],q(reported[g][metric]),"independent mixed metric "+g+"/"+metric)
            if perworld is not None:
                equal(sum((v[metric] for v in these),F(0))/16,q(perworld[g][metric]),"descriptive per-root metric mean")
    return mixtures,individual,laws
def string_map(d):return {k:str(v) for k,v in d.items()}
def display_map(d):return {k:{"exact":str(v),"approximate":float(v)} for k,v in d.items()}

def gates(v,base,mixed,old,evidence_ok):
    _,vg,vm=v;_,bg,bm=base
    delta=vm-bm;group={g:vg[g]-bg[g] for g in GROUP}
    dc={g:mixed[g]["lower_CVaR_5_percent"]-old[g]["lower_CVaR_5_percent"] for g in GROUP}
    ds={g:mixed[g]["expected_shortfall_at_zero"]-old[g]["expected_shortfall_at_zero"] for g in GROUP}
    result=dict(evidence_complete=evidence_ok,strict_primary_mean_gain=delta>0,
          four_group_primary_mean_non_drop=all(x>=0 for x in group.values()),
          four_group_legacy_CVaR_non_drop=all(x>=0 for x in dc.values()),
          four_group_legacy_shortfall_non_increase=all(x<=0 for x in ds.values()))
    return result,delta,group,dc,ds
def verify_gate(reported,v,base,mixed,old,evidence_ok):
    g,delta,group,dc,ds=gates(v,base,mixed,old,evidence_ok)
    equal(reported["gates"],g,"complete five gates from independent arithmetic plus bound execution authority")
    equal(q(reported["delta_J_exact"]),delta,"reported overall primary gain")
    for field,actual in (("group_primary_delta_exact",group),("group_legacy_CVaR_delta_exact",dc),("group_legacy_shortfall_delta_exact",ds)):
        equal(set(reported[field]),set(GROUP),"complete reported group vector")
        for key,value in actual.items():equal(q(reported[field][key]),value,"reported exact change "+field+"/"+key)
    decision="LOCAL_RESEARCH_ACCEPT" if all(g.values()) else "REJECT_RETAIN_A"
    equal(reported["status"],decision,"independently derived acceptance status")
    need(reported["production_adoption"] is False and reported["all_state_non_drop_claim"] is False,"unchanged scope")
    losses={k:v[0][k]-base[0][k] for k in ROOT}
    return dict(status=decision,gates=g,primary=display_map({"A":base[2],"candidate":v[2],"delta":delta}),
        primary_group_changes=display_map(group),CVaR_group_changes=display_map(dc),ES0_group_changes=display_map(ds),
        individual_root_negative_count=sum(x<0 for x in losses.values()),individual_root_minimum_delta_exact=str(min(losses.values())))
def lattice(values,reported):
    equal(set(values),set(range(8)),"all eight finite intervention values")
    # Subset difference transform, not the producer's inclusion-exclusion loop.
    mu=[values[i] for i in range(8)]
    for bit in (1,2,4):
        for s in range(8):
            if s&bit:mu[s]-=mu[s^bit]
    for s in range(8):
        equal(sum((mu[t] for t in range(8) if t&~s==0),F(0)),values[s],"eight-corner inverse zeta identity")
    eq_values={str(k):str(v) for k,v in values.items()}
    equal(reported["values"],eq_values,"original eight table values")
    expected={}
    for bit,name in ((1,"WAIT"),(2,"READ"),(4,"REPAIR")):
        out={}
        for s in range(8):
            if s&bit:continue
            effect=values[s|bit]-values[s]
            equal(effect,sum((mu[t|bit] for t in range(8) if t&~s==0),F(0)),"conditional effect from Mobius coefficients")
            out[str(s)]=str(effect);COUNTS["conditional_effects"]+=1
        expected[name]=out
    equal(reported["conditional_effects"],expected,"all12 original conditional effects")
    equal(reported["interactions"],{str(s):str(mu[s]) for s in range(1,8)},"all7 original Mobius coefficients")
    equal(sum(mu[1:],F(0)),values[7]-values[0],"total intervention expansion")
    equal(q(reported["full_minus_A_exact"]),values[7]-values[0],"full endpoint difference")
    need(reported["contrast_identity"] is True,"recorded identity flag")
    COUNTS["factorial_tables"]+=1;COUNTS["Mobius_terms"]+=7
    need(COUNTS["factorial_tables"]<=289,"fixed original factorial table cap")
    return dict(values=eq_values,conditional_effects=expected,interactions={str(s):str(mu[s]) for s in range(1,8)},
                full_minus_A_exact=str(values[7]-values[0]))
