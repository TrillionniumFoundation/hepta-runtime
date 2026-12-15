"""Eleven new synthetic checks; no original data, no repeat of the old16 grid suite."""
from fractions import Fraction as F
from copy import deepcopy
from common import need
from cost_graph import prepare
from fixed_value_core import unpack_law,evaluate
from incremental_value import update,trajectory
from merge_regions import WORLDS,LAWS,merge_axis,select_axes
from event_grid import first_rank,domain
from binary64_grid import value,SIGN

def run(evidence):
    checks=[]
    def record(name,ok):
        need(ok,"qualification:"+name);checks.append({"name":name,"passed":True})
    structural={k:0 for k in ("structural_unique_child_propagations","retained_laws_validated",
      "all_action_edges_validated","structural_state_rows","byte_weight_table_entries")}
    masks=[[True,True,True,False,False,False],[True,False,False,False,True,False],
           [True,False,False,False,False,True],[True,False,False,False,True,False]]
    rewards=[["0"]*6 for _ in range(4)]
    rewards[1][4]="1";rewards[2][5]="-1/2";rewards[3][4]="3/4"
    edges=[[None]*6 for _ in range(4)]
    edges[0][1]=[["1/2",1,"1/8"],["1/2",2,"1/8"]]
    edges[0][2]=[["1",3,"1/4"]]
    packed={"n":4,"masks":masks,"continuation_rows":2,"rewards":rewards,"edges":edges}
    graph=prepare(packed,masks,structural,lambda:None);law=unpack_law(packed)
    old=[1,0,0,0];dp={}
    base=evaluate(law,old,dp,2,8)
    record("exact toy baseline with negative fee",base==[F(-1,8),F(0),F(0),F(0)])
    cost={"incremental_value_rows":0,"incremental_edge_products":0,"incremental_event_law_groups":0}
    def bound(states,g=graph):
        dirty=0
        for i in states:dirty|=g["ancestors"][i]
        ids=[i for i in range(g["n"]) if dirty>>i&1]
        return {"possible_recomputed_rows":len(ids),
                "possible_edge_product_terms":sum(g["max_degree"][i] for i in ids)}
    a=list(old);v=list(base)
    update(law,graph,a,v,[(1,0,4)],bound([1]),cost,lambda:None)
    record("changed terminal propagates to ancestor",v==[F(3,8),F(1),F(0),F(0)])
    update(law,graph,a,v,[(1,4,0)],bound([1]),cost,lambda:None)
    record("inverse label update restores baseline",a==old and v==base)
    a=list(old);v=list(base)
    update(law,graph,a,v,[(0,1,2),(3,0,4)],bound([0,3]),cost,lambda:None)
    exact=evaluate(law,a,dp,2,8)
    record("simultaneous ancestor and child match independent full toy DP",v==exact and v[0]==F(1,2))
    record("unaffected sibling values retained",v[1:3]==base[1:3])
    a=list(old);v=list(base);before=cost["incremental_value_rows"]
    update(law,graph,a,v,[(1,0,4),(2,0,5)],bound([1,2]),cost,lambda:None)
    record("shared ancestor recomputed once and signed reward retained",
           v[0]==F(1,8) and cost["incremental_value_rows"]-before==3)
    p2=deepcopy(packed);p2["edges"][0][1]=[["1/4",1,"1/8"],["3/4",2,"1/8"]]
    g2=prepare(p2,masks,structural,lambda:None);l2=unpack_law(p2)
    a=list(old);v=list(base)
    update(l2,g2,a,v,[(1,0,4),(2,0,5)],bound([1,2],g2),cost,lambda:None)
    record("second fixed law evaluated separately",v[0]==F(-1,4))
    a=list(old);v=list(base);saved=(list(a),list(v),dict(cost));rejected=False
    try:update(law,graph,a,v,[(1,0,4),(2,4,5)],bound([1,2]),cost,lambda:None)
    except ValueError:rejected=True
    record("late invalid old label refuses before mutation",
           rejected and a==saved[0] and v==saved[1] and cost==saved[2])
    k1=first_rank(F(1,64));k2=first_rank(F(1,32));all_t={};baseline={}
    for w in WORLDS:
        all_t[w]={}
        for ax in (1,2,3):
            changed=ax==1 and w in ("iid_00","iid_01")
            ks=[k1,k2] if changed else []
            vs=["0",("1" if w=="iid_00" else "2"),"0"] if changed else ["0"]
            all_t[w][str(ax)]={law:{"ranks":ks,"root_values_exact":vs,
                 "parent_local_region":0,"original_root_exact":"0"} for law in LAWS}
        for law in LAWS:baseline[w+"/"+law]="0"
    merge_cost={"global_policy_regions":0,"global_root_sum_replacements":0,"global_parent_region_checks":0}
    reports={}
    for ax in (1,2,3):
        reports[str(ax)]=merge_axis(ax,domain(0),0,all_t,[k1,k2] if ax==1 else [],
                                    baseline,merge_cost,lambda:None)
    best=reports["1"]["best"]
    record("simultaneous cross-world events use equal64 and four separate groups",
        F(best["equal64_mean_exact"])==F(3,32)
        and F(best["group_means_exact"]["iid/learned"])==F(3,16)
        and F(best["group_means_exact"]["ood/learned"])==0
        and merge_cost=={"global_policy_regions":5,"global_root_sum_replacements":8,
                         "global_parent_region_checks":3})
    selected=select_axes(reports,[0,0,0])
    record("positive region chooses nearest finite parent-relative word",
        len(selected)==1 and selected[0]["axis_action"]==1
        and value(int(selected[0]["proposed_word_hex"],16))==F(1,64)
        and selected[0]["actual_NumPy_verified"] is False and selected[0]["risk_verified"] is False)
    # The new two-direction indexer is tested at an event equal to the parent rank.
    tm=[[True,True,False,False,False,False],[True,True,False,False,False,False],
        [True,False,False,False,True,False]]
    tr=[["0"]*6 for _ in range(3)];tr[2][4]="1"
    te=[[None]*6 for _ in range(3)]
    te[0][1]=[["1",1,"1/8"]];te[1][1]=[["1",2,"1/8"]]
    tp={"n":3,"masks":tm,"continuation_rows":2,"rewards":tr,"edges":te}
    tg=prepare(tp,tm,structural,lambda:None);tl=unpack_law(tp)
    tk0=first_rank(F(0));tk1=first_rank(F(1,64),True)
    geo={"axis_action":1,"domain":domain(SIGN),
         "rows":[{"kind":"INTERIOR_GRID_EVENT","first_winning_rank_global":tk0,"other_action":0},
                 {"kind":"INTERIOR_GRID_EVENT","first_winning_rank_global":tk1,"other_action":0},
                 {"kind":"AXIS_ILLEGAL","constant_action":4}],
         "groups":[{"rank":tk0,"changed_states":[0]},{"rank":tk1,"changed_states":[1]}]}
    tb={"groups":[{"rank":tk0,**bound([0],tg)},{"rank":tk1,**bound([1],tg)}]}
    cost["baseline_vector_copies"]=0;cost["baseline_value_words_copied"]=0
    tt=trajectory(tl,tg,[1,0,4],[F(-1,8),F(0),F(1)],geo,tb,cost,lambda:None)
    record("parent-on-event first-index region and both traversal directions",
           tt["parent_local_region"]==1 and tt["root_values_exact"]==["0","-1/8","3/4"]
           and cost["baseline_vector_copies"]==2 and cost["baseline_value_words_copied"]==6)
    need(len(checks)==11 and dp["candidate_value_passes"]==2 and dp["candidate_value_updates"]==8
         and cost["incremental_value_rows"]==15 and cost["incremental_edge_products"]==11
         and cost["incremental_event_law_groups"]==7,"fixed new qualification count")
    evidence.save("CHECKS.json",checks)
    return {"status":"PASS_FIXED_INCREMENTAL_MATRIX","counts":{"checks":11,
        "tiny_synthetic_full_DP_passes":2,"tiny_synthetic_full_DP_rows":8,
        "tiny_synthetic_incremental_rows":cost["incremental_value_rows"],
        "tiny_synthetic_edge_products":cost["incremental_edge_products"],
        "tiny_synthetic_global_regions":5,"tiny_synthetic_structural_graphs":3,
        "tiny_synthetic_bidirectional_trajectory_laws":1,"original_Hepta_inputs":0,
        "original_grid16_repeated":0,"model":0,"solver":0,"native":0}}
