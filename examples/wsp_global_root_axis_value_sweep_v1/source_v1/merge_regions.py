"""Merge exact local root trajectories; no value-DP, risk distribution or model."""
from bisect import bisect_right
from fractions import Fraction as F
from common import need
from event_grid import representative, word, rank
from binary64_grid import value

WORLDS=tuple(f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
ROOTS=tuple(w+"/"+law for w in WORLDS for law in LAWS)
GROUPS=tuple(s+"/"+law for s in ("iid","ood") for law in LAWS)

def group_for(root):
    world,law=root.split("/")
    return world[:3]+"/"+law

def aggregate(roots):
    need(set(roots)==set(ROOTS),"complete64 roots")
    q={k:F(v) for k,v in roots.items()}
    sums={g:sum((v for k,v in q.items() if group_for(k)==g),F(0)) for g in GROUPS}
    return {"equal64_mean_exact":str(sum(q.values(),F(0))/64),
            "group_means_exact":{k:str(v/16) for k,v in sums.items()}}

def candidate_key(candidate):
    return (-F(candidate["equal64_mean_exact"]),abs(F(candidate["actual_delta_exact"])),
            candidate["axis_action"],candidate["representative_rank"])

def merge_axis(axis,domain,parent,trajectories,global_keys,baseline_roots,cost,check):
    need(axis in (1,2,3) and set(trajectories)==set(WORLDS),"complete world trajectories")
    need(global_keys==sorted(set(global_keys)) and
         all(type(k) is int and domain["lower_rank"]<k<=domain["upper_rank"] for k in global_keys),
         "complete strict interior global keys")
    events={};current={};original={}
    for w in WORLDS:
        t=trajectories[w][str(axis)]
        need(set(t)==set(LAWS),"two fixed laws")
        keys=t["learned"]["ranks"]
        need(keys==t["independent"]["ranks"] and keys==sorted(set(keys)),"law-independent policy events")
        for law in LAWS:
            row=t[law];vs=[F(v) for v in row["root_values_exact"]]
            need(len(vs)==len(keys)+1 and all(str(v)==s for v,s in zip(vs,row["root_values_exact"])),
                 "canonical full local values")
            j=bisect_right(keys,domain["parent_rank"])
            root=w+"/"+law
            need(j==row["parent_local_region"] and vs[j]==F(baseline_roots[root])
                 and str(vs[j])==row["original_root_exact"],"A region original root")
            current[root]=vs[0];original[root]=vs
        for j,k in enumerate(keys):
            events.setdefault(k,[]).append((w,j+1))
    need(sorted(events)==global_keys,"complete simultaneous global event union")
    sums={g:sum((v for key,v in current.items() if group_for(key)==g),F(0)) for g in GROUPS}
    base_mean=F(aggregate(baseline_roots)["equal64_mean_exact"])
    regions=[];best=None;positive=[];maximum=None;max_regions=0
    left=domain["lower_rank"];bounds=global_keys+[domain["upper_rank"]+1]
    for ordinal,right_open in enumerate(bounds):
        if ordinal%16==0:check()
        right=right_open-1
        need(left<=right,"nonempty representable-word region")
        mean=sum(sums.values(),F(0))/64
        bit=representative(left,right,parent);key=rank(bit);delta=value(bit)-value(parent)
        row={"axis_action":axis,"region_ordinal":ordinal,"lower_rank":left,"upper_rank":right,
             "finite_word_count":right-left+1,"representative_rank":key,
             "original_word_hex":f"{parent:016x}","proposed_word_hex":f"{bit:016x}",
             "actual_delta_exact":str(delta),"equal64_mean_exact":str(mean),
             "equal64_delta_from_A_exact":str(mean-base_mean),
             "group_means_exact":{g:str(sums[g]/16) for g in GROUPS}}
        cost["global_policy_regions"]+=1
        need(cost["global_policy_regions"]<=2938,"frozen global region cap")
        regions.append(row)
        if maximum is None or mean>maximum:
            maximum=mean;max_regions=1
        elif mean==maximum:max_regions+=1
        candidate={**row,"root_values_exact":{k:str(v) for k,v in current.items()}}
        if best is None or candidate_key(candidate)<candidate_key(best):best=candidate
        if mean>base_mean:
            positive.append(candidate)
            positive.sort(key=candidate_key);positive=positive[:2]
        if left<=domain["parent_rank"]<=right:
            need(current=={k:F(v) for k,v in baseline_roots.items()},"global A region equality")
            cost["global_parent_region_checks"]+=1
        if right_open<=domain["upper_rank"]:
            for w,next_index in events[right_open]:
                for law in LAWS:
                    key=w+"/"+law;new=original[key][next_index]
                    sums[group_for(key)]+=new-current[key];current[key]=new
                    cost["global_root_sum_replacements"]+=1
            left=right_open
    need(maximum>=base_mean,"unedited A necessarily feasible")
    return {"axis_action":axis,"domain":domain,"regions":regions,"best":best,
            "maximizing_region_count":max_regions,"top2_positive_regions":positive}

def select_axes(reports,parents):
    eligible=[]
    for axis in (1,2,3):
        eligible+=reports[str(axis)]["top2_positive_regions"]
    eligible.sort(key=candidate_key)
    selected=[];seen=set()
    for p in eligible:
        words=list(parents);words[p["axis_action"]-1]=int(p["proposed_word_hex"],16)
        full=tuple(words)
        if full in seen:continue
        seen.add(full)
        selected.append({**p,"proposal_ordinal":len(selected),
            "bias_word_tuple_hex":[f"{w:016x}" for w in words],
            "baseline_no_change":full==tuple(parents),
            "checkpoint_encoded":False,"actual_NumPy_verified":False,"risk_verified":False})
        if len(selected)==2:break
    need(all(not p["baseline_no_change"] for p in selected),"strict-positive proposals are nonbaseline")
    return selected
