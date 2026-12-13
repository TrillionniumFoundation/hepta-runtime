"""Read existing, hash-consistent quote archives only. No downloads or archive changes."""
from pathlib import Path
from collections import Counter
import sys,json,datetime as dt,bisect,hashlib,os
sys.dont_write_bytecode=True
root=Path.cwd();work=root.parent
sha=lambda b:hashlib.sha256(b).hexdigest()
assert __debug__ and sha((root/"public_tick_contract.py").read_bytes())=="55917dd1a1f158b9ef927d70b0c9f1f9d8d7065eddba0cf01f2307df7ad7a24d"
sys.path.insert(0,str(root))
import public_tick_contract as c
assert Path(c.__file__).resolve()==(root/"public_tick_contract.py").resolve()
data=json.load(sys.stdin)
hours=sorted({m//3600000 for q,_,_,_ in data for m in [q-900000,q,q+311000]})
archive={};seen={};problems=Counter()
for hour in hours:
    key=dt.datetime.fromtimestamp(hour*3600,dt.timezone.utc).strftime("%Y-%m-%d-%H.bi5")
    sources={sha(b):b for p in work.glob("wsp*/ticks/"+key)if p.is_file()and(b:=p.read_bytes())}
    if len(sources)!=1:problems["absent"if not sources else"archive_conflict"]+=1;continue
    h,b=next(iter(sources.items()))
    try:archive[hour]=list(c.group_timestamps(c.decode_hour(b,hour*3600000)[0]));seen[key]=h
    except c.ContractError:problems["decode_rejection"]+=1

def settle(g,t,q,lag):
    i=bisect.bisect_left(t,q+lag)
    if i==len(t) or t[i]>q+lag+5000:return "entry_wait",None,None
    j=bisect.bisect_left(t,t[i]+300000)
    if j==len(t)or t[j]>t[i]+305000:return "exit_wait",None,t[i]
    conflict=any(x.ambiguous for x in g[i:j+1])
    gap=any(b-a>30000 for a,b in zip(t[i:j],t[i+1:j+1]))
    if gap or conflict:return ("conflict_and_gap"if gap and conflict else"path_gap"if gap else"timestamp_conflict"),None,t[i]
    b,a=g[i].price_pairs[0];d,h=g[j].price_pairs[0]
    return "ok",[round(1e12*x/(a+b))for x in (d+h-a-b,a-b+h-d)],t[i]

checks=Counter();causes={v:Counter()for v in (1,250,1000)}
for q,anchor,focus,pay in data:
    r=range((q-900000)//3600000,(q+311000)//3600000+1)
    if not all(k in archive for k in r):checks["incomplete_archive"]+=1;continue
    g=[x for k in r for x in archive[k]if q-900000<=x.event_ms<=q+311000]
    t=[x.event_ms for x in g]
    try:hist=c.select_history(g,q)
    except c.ContractError:checks["history_rejected"]+=1;continue
    if hist[-1].event_ms!=anchor:checks["anchor_mismatch"]+=1;continue
    checks["focus"if focus else"positive_control"]+=1
    for lag,expected in zip((1,250,1000),pay):
        why,val,entry=settle(g,t,q,lag)
        if expected is None:
            causes[lag][why]+=1
            other,_,when=settle(g,t,anchor,lag)
            if other=="ok":checks["counterfactual_anchor_fill"]+=1
            if when is not None and when<q:checks["counterfactual_entry_before_intent"]+=1
        elif val is None or max(abs(a-b)for a,b in zip(val,expected))>1:checks["known_mismatch"]+=1
        else:checks["known_match"]+=1
report=dict(hours=len(hours),read=len(archive),errors=problems,checks=checks,missing_by_delay=causes,
            sha256=sha(json.dumps(seen,sort_keys=True).encode()))
print(json.dumps(report,sort_keys=True))
