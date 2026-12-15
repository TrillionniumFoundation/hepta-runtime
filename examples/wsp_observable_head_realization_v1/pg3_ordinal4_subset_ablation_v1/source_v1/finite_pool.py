"""Proposed finite root-objective recipe, not an executed Hepta experiment.

Inputs are already verified fixed-H scores or exact retained evaluation records.
This module constructs no graph/checkpoint, invokes no model/solver/native code,
and never reads a law/posterior as a deployed policy input.
"""
from fractions import Fraction as F
from binary64_grid import value, floor_word, ceil_word, require

WORLDS=tuple(f"{split}_{i:02d}" for split in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
ROOTS=tuple(w+"/"+law for w in WORLDS for law in LAWS)
GROUPS=tuple(split+"/"+law for split in ("iid","ood") for law in LAWS)
RADIUS=F(1,16)
RADII=(F(1,64),RADIUS)

def rational(x):
    require(type(x) is str and len(x)<=65536,"bounded exact rational string")
    q=F(x); require(str(q)==x,"canonical exact rational")
    return q

def pool(parent_bias_words):
    """Twelve prospective parameter points; inward rounding, no checkpoint encoding."""
    require(type(parent_bias_words) in (tuple,list) and len(parent_bias_words)==3,
            "three original bias words")
    parent=tuple(parent_bias_words); base=tuple(map(value,parent))
    rows=[]; seen={}; ordinal=0
    for axis in (1,2,3):
        for radius in RADII:
            for sign in (-1,1):
                ideal=base[axis-1]+sign*radius
                bits=floor_word(ideal) if sign>0 else ceil_word(ideal)
                require(bits is not None,"finite inward grid point")
                delta=value(bits)-base[axis-1]
                require((0<=delta<=radius if sign>0 else -radius<=delta<=0),
                        "inward stored delta")
                if not delta: bits=parent[axis-1] # preserve original signed zero/word
                words=list(parent); words[axis-1]=bits; key=tuple(words)
                duplicate=seen.get(key)
                if duplicate is None:seen[key]=ordinal
                rows.append(dict(ordinal=ordinal,axis_action=axis,
                    requested_radius_exact=str(radius),sign=sign,
                    original_word_hex=f"{parent[axis-1]:016x}",
                    proposed_word_hex=f"{bits:016x}",actual_delta_exact=str(delta),
                    bias_word_tuple_hex=[f"{x:016x}" for x in words],
                    duplicate_of_ordinal=duplicate,
                    baseline_no_change=(key==parent)))
                ordinal+=1
    require(len(rows)==12,"fixed finite proposal count")
    return rows

def reference_actions(exact_score_rows,masks,point):
    """Exact H*theta intercept + exact stored bias delta; never qA_stored+t."""
    require(len(exact_score_rows)==len(masks),"reference row extent")
    axis=point["axis_action"]; require(axis in (1,2,3),"Q bias axis")
    delta=rational(point["actual_delta_exact"])
    require(abs(delta)<=RADIUS,"same closed parameter box")
    actions=[]
    for scores,mask in zip(exact_score_rows,masks,strict=True):
        require(len(scores)==len(mask)==6 and all(type(x) is F for x in scores)
                and all(type(x) is bool for x in mask) and any(mask),
                "six finite exact scores and legal actions")
        modified=list(scores);modified[axis]+=delta
        best=None
        for a in range(6):
            if mask[a] and (best is None or modified[a]>modified[best]):best=a
        actions.append(best)
    return actions

def aggregate_roots(root_exact):
    require(set(root_exact)==set(ROOTS),"same complete 64 finite roots")
    q={k:rational(v) for k,v in root_exact.items()}
    groups={}
    for split in ("iid","ood"):
        for law in LAWS:
            key=split+"/"+law
            groups[key]=sum((q[f"{split}_{i:02d}/{law}"] for i in range(16)),F(0))/16
    return dict(equal64_mean_exact=str(sum(q.values(),F(0))/64),
                group_means_exact={k:str(v) for k,v in groups.items()})

def select_reference(pool_rows,reports,baseline_roots):
    """At most two positive-J proposals; no local-safety or group-mean prefilter."""
    require(len(pool_rows)==12 and [x["ordinal"] for x in pool_rows]==list(range(12)),
            "complete predetermined pool order")
    old=rational(aggregate_roots(baseline_roots)["equal64_mean_exact"])
    expected={x["ordinal"] for x in pool_rows
              if x["duplicate_of_ordinal"] is None and not x["baseline_no_change"]}
    require(set(reports)==expected,"every unique nonbaseline point has complete report")
    eligible=[]
    for p in pool_rows:
        if p["ordinal"] not in expected:continue
        rep=reports[p["ordinal"]]
        require(rep["status"]=="REFERENCE_VALUES_COMPLETE","no incomplete reference selection")
        gain=rational(aggregate_roots(rep["root_values_exact"])["equal64_mean_exact"])-old
        if gain>0:
            eligible.append((gain,abs(rational(p["actual_delta_exact"])),p["ordinal"]))
    eligible.sort(key=lambda x:(-x[0],x[1],x[2]))
    return [x[2] for x in eligible[:2]]

def mixed_root_metrics(distributions):
    """Equal mixture FIRST, then lower 5% CVaR. No distribution DP here."""
    require(type(distributions) is list and len(distributions)==16,"sixteen roots per group")
    mixed={}; terms=0
    for dist in distributions:
        require(type(dist) is list and 0<len(dist)<=1458,"bounded full root distribution")
        one={}
        for item in dist:
            require(type(item) is list and len(item)==2,"payoff-mass pair")
            x,p=map(rational,item);require(p>0 and x not in one,"positive unique atoms")
            one[x]=p;terms+=1
            require(terms<=23328,"bounded mixture terms per group")
        require(sum(one.values(),F(0))==1,"each full normalized root distribution")
        for x,p in one.items():mixed[x]=mixed.get(x,F(0))+p/16
    mean=sum((x*p for x,p in mixed.items()),F(0))
    shortfall=sum((-x*p for x,p in mixed.items() if x<0),F(0))
    negprob=sum((p for x,p in mixed.items() if x<0),F(0))
    second=sum((x*x*p for x,p in mixed.items()),F(0))
    remaining=F(1,20);tail=F(0)
    for x,p in sorted(mixed.items()):
        take=min(p,remaining);tail+=x*take;remaining-=take
        if remaining==0:break
    require(remaining==0,"complete exact lower tail")
    return dict(mean=str(mean),lower_CVaR_5_percent=str(20*tail),
                expected_shortfall_at_zero=str(shortfall),
                negative_probability=str(negprob),variance=str(second-mean*mean),
                mixture_input_terms=terms,mixture_atoms=len(mixed))

def acceptance(actual_roots,baseline_roots,actual_risk,baseline_risk,evidence):
    """Additional declared acceptance guards; neither all-state nor per-root protection."""
    require(set(actual_risk)==set(baseline_risk)==set(GROUPS),"four original risk groups")
    required=("whole_source_and_profile_bound","parent_word_identity",
              "single_bias_word_only","complete_actual_forward",
              "baseline_full_score_word_gate","whole_graph_contract",
              "actual_value_and_legacy_risk_complete","risk_mean_correction_identity")
    require(set(evidence)==set(required) and all(type(v) is bool for v in evidence.values()),
            "complete typed execution evidence, no missing-as-PASS")
    aa=aggregate_roots(actual_roots);bb=aggregate_roots(baseline_roots)
    delta=rational(aa["equal64_mean_exact"])-rational(bb["equal64_mean_exact"])
    group_delta={g:rational(aa["group_means_exact"][g])-rational(bb["group_means_exact"][g])
                 for g in GROUPS}
    cvar={g:rational(actual_risk[g]["lower_CVaR_5_percent"])-
              rational(baseline_risk[g]["lower_CVaR_5_percent"]) for g in GROUPS}
    shortfall={g:rational(actual_risk[g]["expected_shortfall_at_zero"])-
                   rational(baseline_risk[g]["expected_shortfall_at_zero"]) for g in GROUPS}
    gates=dict(evidence_complete=all(evidence.values()),strict_primary_mean_gain=delta>0,
               four_group_primary_mean_non_drop=all(v>=0 for v in group_delta.values()),
               four_group_legacy_CVaR_non_drop=all(v>=0 for v in cvar.values()),
               four_group_legacy_shortfall_non_increase=all(v<=0 for v in shortfall.values()))
    return dict(status="LOCAL_RESEARCH_ACCEPT" if all(gates.values()) else "REJECT_RETAIN_A",
                gates=gates,delta_J_exact=str(delta),
                group_primary_delta_exact={k:str(v) for k,v in group_delta.items()},
                group_legacy_CVaR_delta_exact={k:str(v) for k,v in cvar.items()},
                group_legacy_shortfall_delta_exact={k:str(v) for k,v in shortfall.items()},
                production_adoption=False,all_state_non_drop_claim=False)

def select_actual(selected_ordinals,evaluations,pool_rows):
    """Both scheduled candidates must finish; never adaptively add a third point."""
    require(len(selected_ordinals)<=2 and len(set(selected_ordinals))==len(selected_ordinals),
            "fixed at-most-two scheduled points")
    require(set(evaluations)==set(selected_ordinals),"all scheduled actual reports retained")
    accepted=[]
    for i in selected_ordinals:
        require(type(i) is int and 0<=i<12,"original pool ordinal")
        e=evaluations[i]
        if e["status"]=="LOCAL_RESEARCH_ACCEPT":
            accepted.append((rational(e["delta_J_exact"]),
                             abs(rational(pool_rows[i]["actual_delta_exact"])),i))
    accepted.sort(key=lambda x:(-x[0],x[1],x[2]))
    return accepted[0][2] if accepted else None
