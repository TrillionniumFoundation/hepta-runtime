"""Exact one-state crossings; no values, graph recurrence or candidate encoding."""
from fractions import Fraction as F
from binary64_grid import value,require
from event_grid import domain,first_rank,word,rank

def rational(x):
    require(type(x) is str and 0<len(x)<=65536,"bounded rational text")
    q=F(x);require(str(q)==x,"canonical rational text");return q

def first(scores,mask,omit=None):
    best=None
    for a in range(6):
        if mask[a] and a!=omit and (best is None or scores[a]>scores[best]):best=a
    return best

def crossing(scores,mask,baseline,axis,parent,index):
    """An event occurs at the first *representable word*, not at an epsilon offset."""
    require(type(axis) is int and axis in (1,2,3),"continuation bias axis")
    require(len(scores)==len(mask)==6 and all(type(q) is F for q in scores)
        and all(type(m) is bool for m in mask) and any(mask),"complete reference row")
    require(type(baseline) is int and first(scores,mask)==baseline,"reference original first tie")
    if not mask[axis]:
        return {"state":index,"kind":"AXIS_ILLEGAL","constant_action":baseline}
    other=first(scores,mask,axis)
    if other is None:
        require(baseline==axis,"single legal action")
        return {"state":index,"kind":"AXIS_ONLY_LEGAL","constant_action":axis}
    threshold=scores[other]-scores[axis]+value(parent)
    strict=axis>other
    key=first_rank(threshold,strict)
    original_axis=(rank(parent)>=key)
    require((axis if original_axis else other)==baseline,"crossing reconstructs original label")
    return {"state":index,"kind":"THRESHOLD","axis_action":axis,"other_action":other,
        "threshold_exact":str(threshold),"axis_wins_at_equal_real_threshold":not strict,
        "first_winning_rank_global":key}

def world_axis(scores,masks,actions,axis,parent,counter,check):
    d=domain(parent);lo,hi=d["lower_rank"],d["upper_rank"]
    events={};kinds={};witness=[]
    for i,(row,mask,a) in enumerate(zip(scores,masks,actions,strict=True)):
        if i%16==0:check()
        counter["state_axis_crossings"]+=1
        require(counter["state_axis_crossings"]<=45198,"fixed 3 x 15066 row budget")
        r=crossing(row,mask,a,axis,parent,i)
        if r["kind"]=="THRESHOLD":
            k=r["first_winning_rank_global"]
            if k<=lo:r["kind"]="AXIS_WINS_WHOLE_BOX"
            elif k>hi:r["kind"]="OTHER_WINS_WHOLE_BOX"
            else:
                r["kind"]="INTERIOR_GRID_EVENT"
                r["before_word_hex"]=f"{word(k-1):016x}"
                r["at_word_hex"]=f"{word(k):016x}"
                t=rational(r["threshold_exact"])
                strict=not r["axis_wins_at_equal_real_threshold"]
                require(value(word(k))>t or not strict and value(word(k))==t,
                        "event right word actually wins")
                require(value(word(k-1))<t or strict and value(word(k-1))==t,
                        "event left word actually loses")
                events.setdefault(k,[]).append(i)
        kinds[r["kind"]]=kinds.get(r["kind"],0)+1
        witness.append(r)
    require(sum(kinds.values())==len(scores),"every axis row classified")
    ordered=[{"rank":k,"changed_states":v} for k,v in sorted(events.items())]
    base=d["parent_rank"]
    return {"axis_action":axis,"domain":d,"kinds":kinds,"rows":witness,
        "groups":ordered,"upward_groups":sum(k>base for k in events),
        "downward_groups":sum(k<=base for k in events),
        "local_policy_regions":len(events)+1}
