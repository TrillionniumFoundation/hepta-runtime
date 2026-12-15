"""Exact policy-value updates only on all-action ancestors of a simultaneous event."""
from bisect import bisect_right
from fractions import Fraction as F
from common import need

TERMINAL = (0,4,5)
ROW_CAP = 35188
EDGE_CAP = 77848

def update(law, structural, actions, values, changes, bound, cost, check,
           row_cap=ROW_CAP, edge_cap=EDGE_CAP):
    """Apply all labels first, then each dirty state once in reverse topological order."""
    need(len(actions)==len(values)==law["n"]==structural["n"],"complete live vectors")
    dirty=0; seen=set()
    for state,old,new in changes:
        need(type(state) is int and 0<=state<law["n"] and state not in seen,
             "one actual state change per event")
        seen.add(state)
        need(type(old) is int and type(new) is int and 0<=old<6 and 0<=new<6
             and actions[state]==old and old!=new and law["masks"][state][new],
             "event previous label and legal new label")
        dirty|=structural["ancestors"][state]
    cost["ancestor_bit_membership_tests"]=cost.get("ancestor_bit_membership_tests",0)+law["n"]
    need(cost["ancestor_bit_membership_tests"]<=5870*918,"bounded integer ancestor scan")
    indices=[i for i in range(law["n"]-1,-1,-1) if dirty>>i&1]
    need(len(indices)==bound["possible_recomputed_rows"]
         and sum(structural["max_degree"][i] for i in indices)
              ==bound["possible_edge_product_terms"],"same retained per-group structural bound")
    need(cost["incremental_value_rows"]+len(indices)<=row_cap
         and cost["incremental_edge_products"]+bound["possible_edge_product_terms"]<=edge_cap,
         "whole event budget before mutation")
    for state,old,new in changes:
        actions[state]=new
    edges=0
    for j,i in enumerate(indices):
        if j%16==0:check()
        cost["incremental_value_rows"]+=1
        need(cost["incremental_value_rows"]<=row_cap,"incremental row cap")
        a=actions[i]
        need(type(a) is int and law["masks"][i][a],"legal selected action")
        if a in TERMINAL:
            values[i]=law["rewards"][i][a]
        else:
            row=law["edges"][i][a]
            need(row is not None,"selected continuation packet")
            total=F(0)
            for p,ch,fee in row:
                cost["incremental_edge_products"]+=1;edges+=1
                need(cost["incremental_edge_products"]<=edge_cap,"incremental edge term cap")
                total+=p*(values[ch]-fee)
            values[i]=total
    need(edges<=bound["possible_edge_product_terms"],"actual row degrees do not exceed bound")
    cost["incremental_event_law_groups"]+=1
    return {"recomputed_rows":len(indices),"edge_product_terms":edges,"root":values[0]}

def trajectory(law, structural, baseline_actions, baseline_values, geometry, bounds, cost, check):
    groups=geometry["groups"];keys=[g["rank"] for g in groups]
    need(keys==sorted(set(keys)),"strict local event order")
    parent=geometry["domain"]["parent_rank"];base=bisect_right(keys,parent)
    roots=[None]*(len(keys)+1);roots[base]=baseline_values[0]
    rows=geometry["rows"];axis=geometry["axis_action"]
    need(len(rows)==law["n"] and len(bounds["groups"])==len(groups),"same bound group extent")
    for direction,iterator in (("UP",range(base,len(groups))),("DOWN",range(base-1,-1,-1))):
        actions=list(baseline_actions);values=list(baseline_values)
        cost["baseline_vector_copies"]+=1
        cost["baseline_value_words_copied"]+=len(values)
        for j in iterator:
            check();g=groups[j];b=bounds["groups"][j]
            need(g["rank"]==b["rank"],"bound rank identity")
            changes=[]
            for i in g["changed_states"]:
                row=rows[i]
                need(row["kind"]=="INTERIOR_GRID_EVENT"
                     and row["first_winning_rank_global"]==g["rank"],"retained crossing row")
                other=row["other_action"]
                changes.append((i,other,axis) if direction=="UP" else (i,axis,other))
            result=update(law,structural,actions,values,changes,b,cost,check)
            roots[j+1 if direction=="UP" else j]=result["root"]
    need(all(type(v) is F for v in roots),"every local reference policy region evaluated")
    return {"ranks":keys,"root_values_exact":[str(v) for v in roots],
            "parent_local_region":base,"original_root_exact":str(baseline_values[0])}
