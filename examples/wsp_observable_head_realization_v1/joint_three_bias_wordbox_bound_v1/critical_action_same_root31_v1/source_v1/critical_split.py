"""Deterministic exact action-threshold splitting; no value recurrence or IO.
Only qualified wordbox arithmetic is used. Scores and cuts are heuristic ordering,
never additional pruning authority. At most eight rows and sixteen candidate cuts.
"""
from fractions import Fraction as F
from wordbox import (need,validate_box,score_intervals,possible_actions,
                     word,value,from_key,add_word)
from numeric_midpoint_branch import split_numeric_midpoint
from limits import WORLD_ORDER,LAWS

STRATEGY_ID="critical-action-exact-RNE-threshold-local-mask-reduction-v1"
MAX_ROWS=8
MAX_THRESHOLDS=16
MAX_BINARY_STEPS=64
MAX_EXTRA_RNE_PER_BATCH=3072

def select_rows(worlds,allowed,oracles,lower_roots,box,charge,check):
    """One row per world, then best eight worlds; no occupancy or value DP."""
    box=validate_box(box);pool=[]
    for wi,w in enumerate(WORLD_ORDER):
        check();aa=allowed[w];r=oracles[w]
        roots={l:F(r[l]["root_exact"]) for l in LAWS}
        excess=max([F(0),*(roots[l]-F(lower_roots[w+"/"+l]) for l in LAWS)])
        witnesses={l:r[l]["relaxed_witness_actions"] for l in LAWS}
        need(len(aa)==len(worlds[w]["views"]) and
             all(len(witnesses[l])==len(aa) for l in LAWS),"complete current-batch rows")
        best=None
        for i,actions in enumerate(aa):
            if i%32==0:check()
            charge("critical_row_rank_scans")
            if len(actions)<2:continue
            pairs=[(a,b) for a in actions if a in (1,2,3) and box[a-1][0]<box[a-1][1]
                   for b in actions if b!=a]
            if not pairs:continue
            wa,wb=(witnesses[l][i] for l in LAWS)
            need(wa in actions and wb in actions,"complete relaxed witnesses are legal")
            disagree=wa!=wb
            a,b=min(pairs,key=lambda ab:(
                not(disagree and set(ab)=={wa,wb}),
                not(ab[0] in (wa,wb) or ab[1] in (wa,wb)),ab[0],ab[1]))
            rank=(-int(disagree),-len(actions),i)
            row={"world":w,"state":i,"view":worlds[w]["views"][i],
                 "allowed":tuple(actions),"axis":a-1,"action":a,"rival":b,
                 "witness_actions":{l:witnesses[l][i] for l in LAWS},
                 "heuristic_root_excess_exact":str(excess),
                 "roots_exact":{l:str(roots[l]) for l in LAWS},
                 "incumbent_roots_exact":{l:lower_roots[w+"/"+l] for l in LAWS},
                 "witness_disagreement":disagree}
            if best is None or rank<best[0]:best=(rank,row)
        if best is not None:
            rank,row=best
            pool.append(((-excess,*rank[:2],wi,rank[2]),row))
    out=[r for _,r in sorted(pool,key=lambda x:x[0])[:MAX_ROWS]]
    if out:charge("critical_selected_rows",len(out))
    return out

def _first_winning_key(t,lo,hi,rival,strict,charge,check):
    """Return the first winning key, only when it is an internal transition.
    Equality is determined by legal first-index ordering outside this helper.
    """
    need(type(t) is int and type(strict) is bool and lo<=hi,"bounded transition query")
    rival=F(rival);steps=0
    def at(k):
        check();charge("critical_RNE_intent_upper")
        score=value(add_word(t,from_key(k)))
        charge("critical_RNE_completed")
        return score,score>rival if strict else score>=rival
    low_score,low=at(lo);high_score,high=at(hi)
    record={"lo":str(lo),"hi":str(hi),"rival_exact":str(rival),"strict":strict,
            "low_score_exact":str(low_score),"high_score_exact":str(high_score),
            "low_wins":low,"high_wins":high}
    need(not low or high,"monotone rounded comparison")
    if low or not high:
        record.update(status="NO_INTERNAL_TRANSITION",binary_steps=0)
        return None,record
    left,right=lo,hi
    while left<right:
        need(steps<MAX_BINARY_STEPS,"finite-u64 binary search cap")
        mid=(left+right)//2;_,yes=at(mid);steps+=1
        charge("critical_binary_steps")
        if yes:right=mid
        else:left=mid+1
    k=left
    need(lo<k<=hi,"nonempty disjoint cut")
    before,before_wins=at(k-1);after,after_wins=at(k)
    need(not before_wins and after_wins,"adjacent-word first transition certificate")
    record.update(status="INTERNAL_TRANSITION",binary_steps=steps,
                  first_winning_key=str(k),cut=str(k-1),
                  predecessor_score_exact=str(before),first_score_exact=str(after))
    return k-1,record

def split_critical(box,observations,charge,check):
    """Two rival endpoints per selected row; score child masks on only those rows.
    Every candidate is an exhaustive integer partition. No candidate value DP.
    """
    box=validate_box(box);need(any(lo<hi for lo,hi in box),"singleton cannot split")
    need(len(observations)<=MAX_ROWS,"fixed selected-row cap")
    local_rne=0
    def account(name,n=1):
        nonlocal local_rne
        if name=="critical_RNE_intent_upper":
            need(local_rne+n<=MAX_EXTRA_RNE_PER_BATCH,"per-batch extra RNE cap")
            local_rne+=n
        charge(name,n)
    records=[];cuts={}
    for row in observations:
        check();s=row["view"];a,b=row["action"],row["rival"];j=row["axis"]
        need(j==a-1 and a in (1,2,3) and a!=b and
             a in row["allowed"] and b in row["allowed"] and
             box[j][0]<box[j][1],"selected editable pair")
        account("critical_RNE_intent_upper",6)
        lows,highs=score_intervals(s,box)
        account("critical_RNE_completed",6)
        t=word(s["t3"][j])
        for side,rival in (("lower",lows[b]),("upper",highs[b])):
            account("critical_threshold_queries")
            cut,record=_first_winning_key(t,*box[j],rival,b<a,account,check)
            record.update(world=row["world"],state=row["state"],axis=j,
                          action=a,rival=b,rival_endpoint=side)
            records.append(record)
            if cut is not None:cuts.setdefault((j,cut),[]).append(len(records)-1)
    need(len(records)<=MAX_THRESHOLDS and len(cuts)<=MAX_THRESHOLDS,"candidate bound")
    evaluations=[]
    for (j,cut),origins in sorted(cuts.items()):
        check();left,right=list(box),list(box)
        left[j]=(box[j][0],cut);right[j]=(cut+1,box[j][1])
        left,right=tuple(left),tuple(right);removed=0;row_checks=[]
        account("critical_candidates_scored")
        for row in observations:
            account("critical_RNE_intent_upper",6)
            aa=possible_actions(row["view"],left)
            account("critical_RNE_completed",6)
            account("critical_RNE_intent_upper",6)
            bb=possible_actions(row["view"],right)
            account("critical_RNE_completed",6)
            parent=set(row["allowed"])
            need(set(aa)<=parent and set(bb)<=parent,"child masks are restrictions")
            loss=2*len(parent)-len(aa)-len(bb);need(loss>=0,"mask reduction nonnegative")
            removed+=loss
            row_checks.append({"world":row["world"],"state":row["state"],
                               "left":aa,"right":bb,"eliminated_count":loss})
        evaluations.append({"axis":j,"cut":str(cut),"removed_count":removed,
                            "threshold_records":origins,"row_checks":row_checks})
    winner=None
    if evaluations:
        winner=min(evaluations,key=lambda x:(-x["removed_count"],x["axis"],int(x["cut"])))
    if winner is not None and winner["removed_count"]>0:
        axis,cut=winner["axis"],int(winner["cut"])
        left,right=list(box),list(box)
        left[axis]=(box[axis][0],cut);right[axis]=(cut+1,box[axis][1])
        answer={"axis":axis,"cut":cut,"left":tuple(left),"right":tuple(right)}
        reason="POSITIVE_SELECTED_ROW_MASK_REDUCTION"
    else:
        answer=split_numeric_midpoint(box)
        reason="NO_POSITIVE_LOCAL_SCORE_FALLBACK_TO_UNCHANGED_NUMERIC_MIDPOINT"
        account("critical_midpoint_fallbacks")
    report={"strategy":STRATEGY_ID,"selected_rows":observations,
            "threshold_records":records,"candidate_scores":evaluations,
            "chosen_axis":answer["axis"],"chosen_cut":str(answer["cut"]),
            "reason":reason,"additional_RNE_intent_upper":local_rne,
            "score_is_heuristic_not_root_gain_or_pruning_certificate":True,
            "all_cooptimal_alternatives_excluded":False}
    answer={k:answer[k] for k in ("axis","cut","left","right")}
    answer.update(strategy=STRATEGY_ID,diagnostic=report)
    return answer
