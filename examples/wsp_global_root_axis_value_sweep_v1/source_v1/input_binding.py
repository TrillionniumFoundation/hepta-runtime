"""Existing A/event receipts; no H or baseline recurrence is rebuilt."""
from common import need,canonical,identity,parse,gunzip
from event_geometry import rational,first,crossing
from event_grid import domain
from cost_graph import prepare
from fixed_value_core import unpack_law
WORLDS=tuple(f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
SPOOL_KEYS={"reference_scores","masks","baseline_actions","C_keys","laws","baseline_values"}

def authorities(reader,pins,request):
    ac=reader.get("stage_a_complete");am=reader.get("stage_a_manifest")
    ar=reader.get("stage_a_results");pool=reader.get("stage_a_pool");ao=reader.get("stage_a_owner")
    cc=reader.get("cost_complete");cm=reader.get("cost_manifest")
    cr=reader.get("cost_results");co=reader.get("cost_owner")
    need(ac["status"]==ar["status"]=="COMPLETE_FIXED_POOL_REFERENCE"
         and ac["manifest"]==pins["roles"]["stage_a_manifest"]
         and ac["results"]==pins["roles"]["stage_a_results"]
         and am["files"]["RESULTS.json"]==ac["results"]
         and am["files"]["private/POOL.json"]==pins["roles"]["stage_a_pool"],"A complete chain")
    need(ao["status"]=="CHILD_SUCCEEDED" and ao["stage"]=="A" and ao["exit_code"]==0
         and ao["reaped"] is True and ao["child_evidence_directory"]==request["stage_a_evidence_directory"],
         "A authoritative owner")
    need(ar["source_seal"]==pins["authority"]["stage_a_source_seal"]
         and ar["reference_baseline_action_disagreements"]==0
         and ac["counts"]["baseline_residual_rows"]==30132
         and ac["counts"]["new_baseline_value_DP"]==0,"A proof scope")
    need(cc["status"]==cr["status"]=="COMPLETE_EVENT_COST_ONLY_NO_VALUE_SWEEP"
         and cc["manifest"]==pins["roles"]["cost_manifest"]
         and cc["results"]==pins["roles"]["cost_results"]
         and cm["files"]["RESULTS.json"]==cc["results"],"cost complete chain")
    need(co["status"]=="CHILD_SUCCEEDED" and co["stage"]=="AUDIT" and co["exit_code"]==0
         and co["reaped"] is True and co["child_evidence_directory"]==request["cost_evidence_directory"]
         and co["request"]==pins["authority"]["cost_request"],"cost authoritative owner")
    need(cr["source_seal"]==pins["authority"]["cost_source_seal"]
         and cr["counts"]["future_incremental_row_upper"]==35188
         and cr["counts"]["future_incremental_edge_product_upper"]==77848
         and cr["counts"]["reference_state_rows"]==15066
         and cr["counts"]["state_axis_crossings"]==45198
         and cr["counts"]["all_action_edges_validated"]==32486
         and cr["counts"]["world_law_event_groups"]==5870,"fixed event budget")
    need(type(pool) is list and len(pool)==12 and [p["ordinal"] for p in pool]==list(range(12)),"original12 order")
    words={}
    for p in pool:
        a=p["axis_action"];w=p["original_word_hex"]
        need(a in (1,2,3) and len(w)==16 and f"{int(w,16):016x}"==w,"original bias")
        need(a not in words or words[a]==int(w,16),"common parent word")
        words[a]=int(w,16)
    need(set(words)=={1,2,3},"all3 axes")
    for a in words:need(cr["axis_reports"][str(a)]["domain"]==domain(words[a]),"same closed domain")
    return ar,am,pool,cr,cm,words

def verify_geometry(g,scores,masks,actions,axis,parent,cost,check):
    d=domain(parent)
    need(g["axis_action"]==axis and g["domain"]==d and len(g["rows"])==len(scores),"geometry extent")
    groups={}
    for i,(ss,mask,old,kept) in enumerate(zip(scores,masks,actions,g["rows"],strict=True)):
        if i%16==0:check()
        original=crossing(ss,mask,old,axis,parent,i);kind=original["kind"]
        if kind=="THRESHOLD":
            k=original["first_winning_rank_global"]
            kind=("AXIS_WINS_WHOLE_BOX" if k<=d["lower_rank"] else
                  "OTHER_WINS_WHOLE_BOX" if k>d["upper_rank"] else "INTERIOR_GRID_EVENT")
            if kind=="INTERIOR_GRID_EVENT":groups.setdefault(k,[]).append(i)
        for key,val in original.items():
            if key!="kind":need(kept.get(key)==val,"retained exact crossing field")
        need(kept["kind"]==kind,"retained crossing class")
        cost["event_row_certificate_substitutions"]+=1
        need(cost["event_row_certificate_substitutions"]<=45198,"crossing substitution cap")
    need(g["groups"]==[{"rank":k,"changed_states":v} for k,v in sorted(groups.items())],
         "complete simultaneous event members")
    return g

def world(reader,pins,w,am,ar,cm,words,cost,check):
    p=pins["roles"][w+"/prepared"]
    need(am["files"]["private/prepared/"+w+".json.gz"]==p,"prepared spool origin")
    logical=gunzip(reader.get(w+"/prepared",False),48*1024*1024)
    cost["logical_spool_bytes"]+=len(logical)
    need(cost["logical_spool_bytes"]<=64*1024*1024,"prepared total cap")
    d=parse(logical)
    need(type(d) is dict and set(d)==SPOOL_KEYS,"original spool schema")
    masks=d["masks"];acts=d["baseline_actions"];n=len(acts)
    need(0<n<=918 and len(masks)==len(d["reference_scores"])==len(d["C_keys"])==n,"complete world")
    scores=[]
    for i,(rr,mask,a) in enumerate(zip(d["reference_scores"],masks,acts,strict=True)):
        if i%16==0:check()
        need(len(rr)==len(mask)==6 and all(type(m) is bool for m in mask) and any(mask)
             and type(a) is int and 0<=a<6 and mask[a],"complete legal row")
        ss=tuple(map(rational,rr));need(first(ss,mask)==a,"original reference first tie")
        scores.append(ss)
        cost["reference_score_rationals"]+=6
        need(cost["reference_score_rationals"]<=90396,"complete reference-score decode cap")
    need(set(d["laws"])==set(d["baseline_values"])==set(LAWS),"both retained laws")
    need(cm["files"]["private/events/"+w+".json.gz"]==pins["roles"][w+"/events"],"event member origin")
    event_raw=gunzip(reader.get(w+"/events",False),4*1024*1024)
    cost["logical_event_bytes"]+=len(event_raw)
    need(cost["logical_event_bytes"]<=128*1024*1024,"total decoded event-byte cap")
    eg=parse(event_raw)
    need(eg["world"]==w and eg["source_spool"]==p and set(eg["axes"])=={"1","2","3"},"event owner")
    laws={};structural={};base={}
    for law in LAWS:
        vals=d["baseline_values"][law]
        need(len(vals)==n and identity(canonical(vals))["sha256"]==ar["baseline_value_vector_sha256"][w+"/"+law]
             and vals[0]==ar["baseline_roots_exact"][w+"/"+law],"retained exact A vector/root")
        base[law]=list(map(rational,vals))
        structural[law]=prepare(d["laws"][law],masks,cost,check)
        laws[law]=unpack_law(d["laws"][law])
        cost["cached_A_vector_hash_checks"]+=1
    for axis in (1,2,3):
        a=eg["axes"][str(axis)]
        verify_geometry(a["geometry"],scores,masks,acts,axis,words[axis],cost,check)
        need(set(a["cost_bounds"])==set(LAWS),"both event cost certificates")
    cost["worlds_read"]+=1;cost["reference_state_rows"]+=n
    return d,eg,laws,structural,base
