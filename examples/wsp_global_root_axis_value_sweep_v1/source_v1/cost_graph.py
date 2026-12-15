"""Validate retained packed laws and bound future incremental work structurally.

Reachability uses only indices/bitsets. No Bellman value is evaluated, substituted,
optimized or updated here. Probabilities/fees are checked, not multiplied by values.
"""
from fractions import Fraction as F
from event_geometry import rational
from common import need

TERMINAL=(0,4,5)
EXPECTED_KEYS={"n","masks","continuation_rows","rewards","edges"}

def prepare(d,masks,counter,check):
    need(type(d) is dict and set(d)==EXPECTED_KEYS,"original packed law schema")
    n=d["n"]
    need(type(n) is int and 0<n<=918 and len(masks)==n and d["masks"]==masks
        and len(d["rewards"])==len(d["edges"])==n,"complete packed law extent")
    anc=[1<<i for i in range(n)];depth=[0]*n;max_degree=[];edge_count=0;cont=0
    for i in range(n):
        if i%16==0:check()
        rr,ee=d["rewards"][i],d["edges"][i]
        need(type(rr) is list and type(ee) is list and len(rr)==len(ee)==6,"six packed actions")
        for r in rr:rational(r)
        children=set();degree=0
        for a,row in enumerate(ee):
            if a in TERMINAL or not masks[i][a]:
                need(row is None,"terminal/illegal actions have no continuation packet")
                continue
            need(type(row) is list and 0<len(row)<=64,"complete bounded continuation")
            cont+=1;degree=max(degree,len(row));total=F(0)
            for item in row:
                need(type(item) is list and len(item)==3,"normalized p,child,original fee")
                p,ch,fee=item;p=rational(p);fee=rational(fee)
                need(type(ch) is int and i<ch<n and p>=0 and fee>=0,"strict DAG and nonnegative p/fee")
                total+=p;children.add(ch);edge_count+=1
            need(total==1,"exactly normalized complete stored row")
        max_degree.append(degree)
        for ch in children:
            anc[ch]|=anc[i];depth[ch]=max(depth[ch],depth[i]+1)
            counter["structural_unique_child_propagations"]+=1
        need(depth[i]<=6,"verified all-action DAG height, not an assumed physical clock")
    need(cont==d["continuation_rows"] and max(depth)<=6,"complete row count/decreasing depth")
    counter["retained_laws_validated"]+=1
    counter["all_action_edges_validated"]+=edge_count
    counter["structural_state_rows"]+=n
    tables=[]
    for offset in range(0,n,8):
        one=[0]*256
        for x in range(1,256):
            bit=x&-x;j=bit.bit_length()-1
            one[x]=one[x^bit]+(max_degree[offset+j] if offset+j<n else 0)
        tables.append(one)
    counter["byte_weight_table_entries"]+=256*len(tables)
    need(counter["byte_weight_table_entries"]<=64*115*256,"bounded structural weight tables")
    return {"n":n,"ancestors":anc,"max_degree":max_degree,"weight_tables":tables,
        "all_action_edges":edge_count,"continuation_rows":cont,"height":max(depth)}

def group_bounds(graph,groups,counter,check):
    """Both scan directions together visit each interior group once."""
    per_group=[];rows=0;terms=0
    for j,g in enumerate(groups):
        if j%16==0:check()
        union=0
        for i in g["changed_states"]:
            need(type(i) is int and 0<=i<graph["n"],"changed state")
            union|=graph["ancestors"][i]
        nrows=union.bit_count();x=union;nterms=0
        for table in graph["weight_tables"]:
            nterms+=table[x&255];x>>=8
            counter["cost_weight_table_lookups"]+=1
        need(x==0,"ancestor bitset extent")
        rows+=nrows;terms+=nterms
        per_group.append({"rank":g["rank"],"changed_state_count":len(g["changed_states"]),
            "possible_recomputed_rows":nrows,"possible_edge_product_terms":nterms})
    counter["future_incremental_row_upper"]+=rows
    counter["future_incremental_edge_product_upper"]+=terms
    counter["world_law_event_groups"]+=len(groups)
    need(counter["cost_weight_table_lookups"]<=90396*115,"bounded cost lookup work")
    need(counter["future_incremental_row_upper"]<=82983528,"3 axes/2 laws/N15066/nmax918 coarse bound")
    need(counter["future_incremental_edge_product_upper"]<=64*82983528,"coarse future edge bound")
    return {"future_incremental_row_upper":rows,"future_incremental_edge_product_upper":terms,
        "groups":per_group}
