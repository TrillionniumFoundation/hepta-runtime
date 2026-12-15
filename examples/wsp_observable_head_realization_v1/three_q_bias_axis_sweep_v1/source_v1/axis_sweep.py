"""Exact finite three-bias reference sweeps; no model, solver, DP, or float operations."""
from dataclasses import dataclass
from fractions import Fraction as F
from collections import defaultdict, Counter
from binary64_grid import value, representative, inside, require

MAX_ROWS=15066
MAX_CLASSES=4529
MAX_DERIVED_BITS=1048576

def bounded(x):
    require(type(x) is F and max(x.numerator.bit_length(),x.denominator.bit_length())
            <=MAX_DERIVED_BITS, "bounded exact rational")
    return x

def exact_sum(xs):
    a=list(xs)
    while len(a)>1:
        a=[bounded(a[i]+a[i+1]) if i+1<len(a) else a[i]
           for i in range(0,len(a),2)]
    return a[0] if a else F(0)

def first(scores, mask):
    legal=[a for a in range(6) if mask[a]]
    require(len(scores)==len(mask)==6 and legal, "six scores and legal action")
    a=legal[0]
    for b in legal[1:]:
        if scores[b]>scores[a]:
            a=b
    return a

@dataclass(frozen=True)
class Row:
    uid: str
    tick: int
    mask: tuple
    baseline: int
    scores: tuple
    class_id: str|None

@dataclass(frozen=True)
class Class:
    key: str
    members: tuple
    baseline: int
    safe: tuple
    gains: tuple
    roots: tuple

@dataclass(frozen=True)
class Problem:
    rows: tuple
    classes: tuple
    bias_words: tuple
    radius: F
    provenance: dict

def validate(p):
    require(0<len(p.rows)<=MAX_ROWS and len(p.classes)<=MAX_CLASSES, "bounded finite problem")
    require(len(p.bias_words)==3 and type(p.radius) is F and p.radius>0, "three bias words and box")
    for b in p.bias_words:
        value(b)
    ids={r.uid:i for i,r in enumerate(p.rows)}
    require(len(ids)==len(p.rows), "unique state identifiers")
    cmap={}
    owners={}
    for c in p.classes:
        require(c.key not in cmap and c.members and len(c.safe)==len(c.gains)==len(c.roots)==6,
                "unique nonempty class and six action slots")
        require(all(type(x) is bool for x in c.safe), "boolean safe mask")
        require(type(c.baseline) is int and 0<=c.baseline<6 and c.safe[c.baseline],
                "A is safe")
        require(c.gains[c.baseline]==0, "baseline class gain zero")
        for a in range(6):
            if c.gains[a] is not None:
                bounded(c.gains[a])
                require(c.roots[a] is not None, "retained root contributions")
                require(len(dict(c.roots[a]))==len(c.roots[a]), "unique root contribution keys")
                vals=[bounded(v) for _,v in c.roots[a]]
                require(exact_sum(vals)/64==c.gains[a], "retained equal64 decomposition")
                if c.safe[a]:
                    require(all(v>=0 for v in vals) and c.gains[a]>=0,
                            "all-state safe retained contributions nonnegative")
            else:
                require(not c.safe[a] and c.roots[a] is None, "illegal action has no gain")
        for uid in c.members:
            require(uid in ids and uid not in owners, "unique complete class membership")
            owners[uid]=c.key
        cmap[c.key]=c
    for r in p.rows:
        require(type(r.tick) is int and 0<=r.tick<=6 and len(r.mask)==len(r.scores)==6,
                "state shape and tick")
        require(all(type(x) is bool for x in r.mask) and any(r.mask), "legal mask")
        require(type(r.baseline) is int and 0<=r.baseline<6 and r.mask[r.baseline], "legal A")
        for s in r.scores:
            bounded(s)
        require(first(r.scores,r.mask)==r.baseline, "REFERENCE_BASELINE_ACTION_MISMATCH")
        if r.tick==5:
            require(r.class_id in cmap and owners.get(r.uid)==r.class_id, "all T in certified C")
            c=cmap[r.class_id]
            require(c.baseline==r.baseline and all((c.gains[a] is not None)==r.mask[a] and
                    (not c.safe[a] or r.mask[a]) for a in range(6)),
                    "common baseline and common legality")
        else:
            require(r.class_id is None and r.uid not in owners, "C certificate only T")
    require(set(owners)=={r.uid for r in p.rows if r.tick==5}, "complete T partition")
    return ids,cmap

def policy_row(row, axis, b, b0):
    scores=list(row.scores)
    scores[axis]=bounded(scores[axis]+b-b0)
    return first(scores,row.mask)

def _event(row,axis,b0):
    if not row.mask[axis]:
        return None
    others=tuple(row.mask[a] and a!=axis for a in range(6))
    require(any(others), "one fixed competing legal action")
    k=first(row.scores,others)
    return bounded(b0+row.scores[k]-row.scores[axis]),k

def outside_domain(p,axis,b0):
    lo,hi=bounded(b0-p.radius),bounded(b0+p.radius)
    lc=hc=True
    low_owner=high_owner="box"
    tested=0
    for r in p.rows:
        if r.tick==5 or not r.mask[axis]:
            continue
        beta,k=_event(r,axis,b0)
        tested+=1
        if r.baseline==axis:
            closed=axis<k
            if beta>lo:
                lo,lc,low_owner=beta,closed,r.uid
            elif beta==lo and not closed:
                lc=False;low_owner=r.uid
        else:
            require(r.baseline==k, "off-T baseline is fixed competitor")
            closed=k<axis
            if beta<hi:
                hi,hc,high_owner=beta,closed,r.uid
            elif beta==hi and not closed:
                hc=False;high_owner=r.uid
    require(lo<=hi and inside(b0,lo,hi,lc,hc), "baseline in outside-A interval")
    return lo,hi,lc,hc,{"lower_exact":str(lo),"upper_exact":str(hi),
        "lower_closed":lc,"upper_closed":hc,"lower_witness":low_owner,
        "upper_witness":high_owner,"outside_variable_rows_checked":tested,
        "no_change_word_feasible":True}

def endpoint_certificate(p,axis,bits):
    b0=value(p.bias_words[axis-1]);b=value(bits)
    require(abs(b-b0)<=p.radius, "exact serialized-word box")
    labels=[];changed=0;cmap={c.key:c for c in p.classes};picked={}
    for r in p.rows:
        a=policy_row(r,axis,b,b0)
        if r.tick!=5:
            require(a==r.baseline, "endpoint outside T")
        else:
            require(cmap[r.class_id].safe[a], "endpoint common safety")
            require(r.class_id not in picked or picked[r.class_id]==a, "endpoint common C")
            picked[r.class_id]=a
        labels.append(a);changed+=int(a!=r.baseline)
    roots=defaultdict(lambda:F(0));gains=[]
    for c in p.classes:
        a=picked[c.key];gains.append(c.gains[a])
        for k,v in c.roots[a]:
            roots[k]=bounded(roots[k]+v)
    total=exact_sum(gains)
    require(total==exact_sum(roots.values())/64, "endpoint equal64 root decomposition")
    return {"bias_word_hex":f"{bits:016x}","bias_value_exact":str(b),
        "delta_bias_exact":str(b-b0),"equal64_gain_exact":str(total),
        "changed_states":changed,"all_rows_checked":len(p.rows),
        "policy_labels":labels,"class_actions":picked,
        "root_delta_exact":{k:str(v) for k,v in sorted(roots.items())},
        "actual_numpy_forward":False,"risk_acceptance":False}

def sweep_axis(p,axis,check=lambda:None,emit=None,already_validated=False,progress=None):
    require(axis in (1,2,3), "one of three Q bias axes")
    if not already_validated:
        validate(p)
    b0word=p.bias_words[axis-1];b0=value(b0word)
    lo,hi,lc,hc,domain=outside_domain(p,axis,b0)
    cmap={c.key:c for c in p.classes}
    counts={c.key:Counter() for c in p.classes}
    anchors={c.members[0]:c.key for c in p.classes}
    choices={};events=defaultdict(list);labels=[];bad=0;distinct_bad=0
    statistics={"input_rows":len(p.rows),"event_rows":0,"event_groups":0,
        "state_switches":0,"point_regions":0,"open_regions":0,"feasible_regions":0,
        "feasible_word_regions":0,"nonrepresentable_feasible_regions":0,
        "rows_checked_at_endpoint":0}
    if progress is not None:
        progress["active_axis"]=axis;progress["axis_counts"]=statistics
    def allowed(r,a):
        return a==r.baseline if r.tick!=5 else cmap[r.class_id].safe[a]
    for i,r in enumerate(p.rows):
        if i%128==0:check()
        e=_event(r,axis,b0)
        if e is not None and lo<=e[0]<=hi:
            events[e[0]].append((i,e[1]))
            statistics["event_rows"]+=1
        a=policy_row(r,axis,lo,b0)
        labels.append(a);bad+=int(not allowed(r,a))
        if r.class_id is not None:
            counts[r.class_id][a]+=1
        if r.uid in anchors:
            choices[anchors[r.uid]]=a
    for c in p.classes:
        distinct_bad+=int(len(counts[c.key])!=1)
    # At infeasible mixed/unsafe points the accumulator is only bookkeeping.
    # Class anchor actions are legal, but need not be safe until the gate passes.
    gain=exact_sum(cmap[k].gains[a] for k,a in choices.items())
    best_bits=b0word;best_gain=F(0);continuous=F(0);best_region=None
    boundaries=sorted({lo,hi,*events})
    statistics["event_groups"]=len(events)
    records=0
    def switch(i,a):
        nonlocal bad,distinct_bad,gain
        r=p.rows[i];old=labels[i]
        if old==a:return
        bad+=int(not allowed(r,a))-int(not allowed(r,old))
        if r.class_id is not None:
            key=r.class_id;v=counts[key]
            before=int(len(v)!=1)
            v[old]-=1
            if v[old]==0:del v[old]
            v[a]+=1
            distinct_bad+=int(len(v)!=1)-before
        if r.uid in anchors:
            k=anchors[r.uid]
            gain=bounded(gain+cmap[k].gains[a]-cmap[k].gains[old])
            choices[k]=a
        labels[i]=a;statistics["state_switches"]+=1
    def inspect(a,b,closed_a,closed_b,kind):
        nonlocal best_bits,best_gain,continuous,best_region,records
        check();statistics[kind+"_regions"]+=1;records+=1
        feasible=bad==0 and distinct_bad==0
        rec={"ordinal":records-1,"kind":kind,"lower_exact":str(a),"upper_exact":str(b),
             "lower_closed":closed_a,"upper_closed":closed_b,
             "row_violations":bad,"nonuniform_C_classes":distinct_bad,"feasible":feasible}
        if feasible:
            require(gain>=0, "safe feasible reference gain")
            statistics["feasible_regions"]+=1
            continuous=max(continuous,gain)
            word=representative(a,b,closed_a,closed_b,b0word)
            rec["equal64_gain_exact"]=str(gain)
            rec["representative_bias_word_hex"]=None if word is None else f"{word:016x}"
            if word is None:
                statistics["nonrepresentable_feasible_regions"]+=1
            else:
                statistics["feasible_word_regions"]+=1
                distance=abs(value(word)-b0)
                best_distance=abs(value(best_bits)-b0)
                if gain>best_gain or gain==best_gain and distance<best_distance:
                    best_bits,best_gain=word,gain
                    best_region={k:rec[k] for k in
                         ("ordinal","kind","lower_exact","upper_exact","lower_closed","upper_closed")}
        if emit is not None:
            emit(rec)
    # Lower-bound point policy was computed directly, including its first-index ties.
    if lc and (lo<hi or hc):
        inspect(lo,lo,True,True,"point")
    for left,right in zip(boundaries,boundaries[1:]):
        # Moving strictly right of a crossing always gives the moving action.
        for i,k in events.get(left,()):
            switch(i,axis)
        inspect(left,right,False,False,"open")
        # At right, only the earlier moving index wins its equality.
        for i,k in events.get(right,()):
            if axis<k:switch(i,axis)
        if right<hi or hc:
            inspect(right,right,True,True,"point")
    require(statistics["state_switches"]<=len(p.rows) and
            records<=2*len(p.rows)+3, "finite exact sweep bounds")
    end=endpoint_certificate(p,axis,best_bits)
    statistics["rows_checked_at_endpoint"]=len(p.rows)
    require(F(end["equal64_gain_exact"])==best_gain, "independent endpoint label check")
    return {"axis_action":axis,"network_bias_index":axis-1,
        "reference":"captured-H exact affine Q; original retained terminal words",
        "outside_A_interval":domain,"counts":statistics,
        "continuous_reference_axis_max_gain_exact":str(continuous),
        "stored_binary64_reference_axis_max_gain_exact":str(best_gain),
        "strict_positive":best_gain>0,"selected_region":best_region,
        "endpoint":end,"actual_f64_axis_optimum_proven":False}

def sweep_three(p,check=lambda:None,emit_factory=None,on_axis=None,progress=None):
    validate(p)
    results=[]
    for axis in (1,2,3):
        if progress is not None:progress["axes_started"]=axis
        r=sweep_axis(p,axis,check,None if emit_factory is None else emit_factory(axis),True,progress)
        results.append(r)
        if on_axis is not None:on_axis(r)
        if progress is not None:progress["axes_completed"]=axis
    chosen=min(results,key=lambda r:(-F(r["stored_binary64_reference_axis_max_gain_exact"]),
        abs(F(r["endpoint"]["delta_bias_exact"])),r["axis_action"]))
    gain=F(chosen["stored_binary64_reference_axis_max_gain_exact"])
    return {"schema":"fixed-H-three-bias-reference-sweep-v1",
        "status":"STRICT_REFERENCE_IMPROVEMENT_PROPOSAL" if gain>0 else "NO_STRICT_GAIN_IN_THREE_AXES",
        "axes":results,"selected_axis_action":chosen["axis_action"] if gain>0 else None,
        "selected_bias_word_hex":chosen["endpoint"]["bias_word_hex"] if gain>0 else None,
        "maximum_reference_gain_exact":str(gain),"no_change_feasible":True,
        "candidate_encoded":False,"new_solver_calls":0,"new_model_calls":0,"new_DP_calls":0,
        "source_provenance":p.provenance}
