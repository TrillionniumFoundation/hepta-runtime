"""Planned one-time pure boundary matrix. No Hepta inputs, values or Bellman DP."""
from fractions import Fraction as F
from binary64_grid import SIGN,MAX,value
from event_grid import rank,word,SIZE,first_rank,domain,representative
from event_geometry import crossing
from cost_graph import prepare,group_bounds

def run(evidence):
    checks=[]
    def check(name,ok):
        if not ok:raise AssertionError(name)
        checks.append({"name":name,"passed":True})
    allwords=(SIGN|MAX,SIGN|1,SIGN,0,1,MAX)
    check("finite rank bijection extrema and zero",all(word(rank(x))==x for x in allwords))
    check("signed zero adjacency and exact equality",rank(SIGN)+1==rank(0) and value(SIGN)==value(0)==0)
    check("closed zero threshold includes both zeros",first_rank(F(0))==rank(SIGN))
    check("strict zero threshold excludes both zeros",first_rank(F(0),True)==rank(1))
    check("strict negative subnormal enters negative zero",first_rank(value(SIGN|1),True)==rank(SIGN))
    check("strict maximum gives empty suffix",first_rank(value(MAX),True)==SIZE)
    check("threshold below minimum includes minimum",first_rank(value(SIGN|MAX)-1)==0)
    d=domain(0)
    check("closed radius contains both exact endpoints and zeros",
          value(word(d["lower_rank"]))==-F(1,16) and value(word(d["upper_rank"]))==F(1,16)
          and d["includes_negative_zero"] and d["includes_positive_zero"])
    check("representative preserves original signed zero",
          representative(d["lower_rank"],d["upper_rank"],SIGN)==SIGN)
    rr=(F(-5),F(0),F(0),F(-5),F(-5),F(-5));mm=(False,True,True,False,False,False)
    a=crossing(rr,mm,1,1,0,0)
    check("earlier action wins exact tie",a["axis_wins_at_equal_real_threshold"] and a["first_winning_rank_global"]==rank(SIGN))
    a=crossing((F(0),F(-1),F(0),F(-1),F(-1),F(-1)),(True,False,True,False,False,False),0,2,0,0)
    check("later action loses exact tie",not a["axis_wins_at_equal_real_threshold"] and a["first_winning_rank_global"]==rank(1))
    t=F(1,3);k=first_rank(t)
    check("nonrepresentable threshold exact neighbors",value(word(k-1))<t<value(word(k)))
    parent=0x3ff0000000000000
    def samekey(off):
        r=crossing((F(-1),F(0),off,F(-1),F(-1),F(-1)),mm,2,1,parent,0)
        return r["first_winning_rank_global"]
    check("different thresholds sharing first representable word",
          samekey(F(1,1<<54))==samekey(F(1,1<<53)))
    a=crossing((F(0),F(9),F(-1),F(-1),F(-1),F(-1)),(True,False,False,False,False,False),0,1,0,0)
    check("illegal axis has no crossing",a["kind"]=="AXIS_ILLEGAL" and a["constant_action"]==0)
    a=crossing((F(0),)*6,(False,True,False,False,False,False),1,1,0,0)
    check("single legal axis is constant",a["kind"]=="AXIS_ONLY_LEGAL")
    masks=[[True,True,False,False,False,False] for _ in range(3)]+[[True,False,False,False,False,False]]
    edges=[[None,[["1/2",1,"0"],["1/2",2,"0"]],None,None,None,None],
           [None,[["1",3,"0"]],None,None,None,None],
           [None,[["1",3,"0"]],None,None,None,None],[None]*6]
    packed={"n":4,"masks":masks,"continuation_rows":3,"rewards":[["0"]*6 for _ in range(4)],"edges":edges}
    c={k:0 for k in ("structural_unique_child_propagations","retained_laws_validated",
        "all_action_edges_validated","structural_state_rows","byte_weight_table_entries",
        "cost_weight_table_lookups","future_incremental_row_upper",
        "future_incremental_edge_product_upper","world_law_event_groups")}
    g=prepare(packed,masks,c,lambda:None)
    b=group_bounds(g,[{"rank":1,"changed_states":[1,2]}],c,lambda:None)
    check("simultaneous diamond dirty union counted once",
          g["ancestors"][3]==15 and b["future_incremental_row_upper"]==3
          and b["future_incremental_edge_product_upper"]==4)
    if len(checks)!=16:raise AssertionError("fixed16 matrix")
    evidence.save("CHECKS.json",checks)
    return {"status":"PASS_FIXED_EVENT_BOUNDARY_MATRIX","checks":checks,
        "counts":{"checks":16,"actual_Hepta_spools":0,"model_forward":0,"solver":0,"native":0,
        "Bellman_value_DP":0,"risk_distribution_DP":0,"toy_structural_graphs":1},
        "qualification_scope":"New exact rank/crossing/structural-cost boundaries only; not a real axis search."}
