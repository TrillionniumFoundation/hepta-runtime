"""Twelve fixed representative slots; parameter words, not label-witness realization."""
from fractions import Fraction as F
from common import need
from wordbox import word,hexword,value,key,from_key,round_word,validate_box,SIGN
RADIUS=F(1,16)
STEP=F(1,64)

def _entry(ordinal,words,parent,root_box,origin):
    need(len(words)==len(parent)==3,"exact three-word support")
    for j,w in enumerate(words):
        word(hexword(w))
        need(root_box[j][0]<=key(w)<=root_box[j][1] and
             abs(value(w)-value(parent[j]))<=RADIUS,"actual stored word in original R=1/16 box")
    return dict(ordinal=ordinal,bias_word_tuple_hex=[hexword(w) for w in words],
       original_bias_word_tuple_hex=[hexword(w) for w in parent],
       actual_deltas_exact=[str(value(w)-value(parent[j])) for j,w in enumerate(words)],
       actual_L1_delta_exact=str(sum((abs(value(w)-value(parent[j])) for j,w in enumerate(words)),F(0))),
       origin=origin)

def build_pool(parent_words,incumbent_words,root_box,frontier):
    """8 WAIT/REPAIR interactions around AXIS1; 2 top boxes x 2 representatives.
    No candidate outcome, new diagnostic, critical+memo result or fresh data is read.
    """
    parent=tuple(parent_words);inc=tuple(incumbent_words);root=validate_box(root_box)
    need(len(parent)==len(inc)==3 and inc[0]==parent[0] and inc[2]==parent[2]
         and inc[1]==word("bf8480383956717e"),"fixed actual AXIS1 READ incumbent")
    need(type(frontier) is list and len(frontier)==32,"original31 complete32-frontier source")
    ids=set()
    for row in frontier:
        need(set(row)=={"id","box","upper_exact"} and type(row["id"]) is str
             and row["id"].isdecimal() and str(int(row["id"]))==row["id"]
             and row["id"] not in ids,"unique canonical old node ID")
        ids.add(row["id"]);b=validate_box(row["box"])
        need(all(root[j][0]<=lo<=hi<=root[j][1] for j,(lo,hi) in enumerate(b)),
             "old frontier within same original word box")
        need(type(row["upper_exact"]) is str and str(F(row["upper_exact"]))==row["upper_exact"],
             "exact old upper used only for fixed proposal priority")
    ordered=sorted(frontier,key=lambda r:(-F(r["upper_exact"]),int(r["id"])))[:2]
    rows=[]
    for wait in (-1,0,1):
        for repair in (-1,0,1):
            if wait==repair==0:continue
            words=list(inc)
            for j,sign in ((0,wait),(2,repair)):
                words[j]=parent[j] if sign==0 else round_word(value(parent[j])+sign*STEP)
            rows.append(_entry(len(rows),words,parent,root,
                {"kind":"AXIS1_READ_fixed_WAIT_REPAIR_grid","WAIT_sign":wait,
                 "REPAIR_sign":repair,"requested_step_exact":"1/64"}))
    for r in ordered:
        b=validate_box(r["box"])
        clamped=tuple(from_key(min(hi,max(lo,key(inc[j])))) for j,(lo,hi) in enumerate(b))
        middle=[]
        for j,(lo,hi) in enumerate(b):
            mid=(value(from_key(lo))+value(from_key(hi)))/2
            w=round_word(mid,negative_exact_zero=(mid==0 and inc[j]==SIGN))
            middle.append(from_key(min(hi,max(lo,key(w)))))
        for kind,words in (("clamped_incumbent",clamped),("numeric_midpoint",tuple(middle))):
            rows.append(_entry(len(rows),words,parent,root,
                {"kind":kind,"old_frontier_node":r["id"],"old_upper_exact":r["upper_exact"],
                 "old_closed_box":[[str(lo),str(hi)] for lo,hi in b]}))
    need(len(rows)==12,"exactly twelve predetermined slots before aliases")
    return classify(rows,parent,inc),ordered

def classify(rows,parent,inc):
    """First occurrence wins. Aliases create no checkpoint and consume no candidate DP."""
    need(len(rows)==12 and [r["ordinal"] for r in rows]==list(range(12)),"complete fixed12 order")
    seen={};answer=[]
    for row in rows:
        w=tuple(word(x) for x in row["bias_word_tuple_hex"])
        r=dict(row);r["duplicate_of_ordinal"]=seen.get(w)
        r["baseline_A_alias"]=(w==tuple(parent))
        r["incumbent_AXIS1_alias"]=(w==tuple(inc))
        r["execute_new_candidate"]=not(r["baseline_A_alias"] or r["incumbent_AXIS1_alias"] or w in seen)
        if w not in seen:seen[w]=row["ordinal"]
        answer.append(r)
    return answer

def active(rows):
    return [r for r in rows if r["execute_new_candidate"]]

def compare_actions(reference,actual,masks):
    need(len(reference)==len(actual)==len(masks),"complete action comparison")
    changed=[]
    for i,(r,a,m) in enumerate(zip(reference,actual,masks,strict=True)):
        need(type(r) is int and type(a) is int and 0<=r<6 and 0<=a<6
             and len(m)==6 and m[r] and m[a],"both action vectors legal")
        if r!=a:changed.append(i)
    return {"disagreements":len(changed),"state_indices":changed,
            "reference_equality_is_acceptance_gate":False,"actual_actions_authoritative":True}
