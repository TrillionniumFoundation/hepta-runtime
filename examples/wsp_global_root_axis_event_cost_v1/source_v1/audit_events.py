"""One future readonly event/cost audit; no candidate objective or value recurrence."""
from fractions import Fraction as F
from common import need,canonical,identity,parse,gunzip
from event_geometry import rational,first,world_axis
from event_grid import domain
from cost_graph import prepare,group_bounds

WORLDS=tuple(f"{split}_{i:02d}" for split in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
SPOOL_KEYS={"reference_scores","masks","baseline_actions","C_keys","laws","baseline_values"}

def run(reader,pins,request,evidence,cost,check):
    co=reader.get("stage_a_complete");man=reader.get("stage_a_manifest")
    old=reader.get("stage_a_results");pool=reader.get("stage_a_pool")
    own=reader.get("stage_a_owner")
    need(co["status"]==old["status"]=="COMPLETE_FIXED_POOL_REFERENCE"
        and co["manifest"]==pins["roles"]["stage_a_manifest"]
        and co["results"]==pins["roles"]["stage_a_results"]
        and man["files"]["RESULTS.json"]==co["results"]
        and man["files"]["private/POOL.json"]==pins["roles"]["stage_a_pool"],
        "fixed complete original Stage A artifact chain")
    need(own["status"]=="CHILD_SUCCEEDED" and own["stage"]=="A" and own["exit_code"]==0
        and own["reaped"] is True and own["child_evidence_directory"]==request["stage_a_evidence_directory"],
        "retained authoritative Stage A owner")
    need(old["source_seal"]==pins["authority"]["stage_a_source_seal"]
        and old["reference_baseline_action_disagreements"]==0
        and co["counts"]["state_rows_read"]==15066
        and co["counts"]["all_action_edges_validated"]==32486
        and co["counts"]["baseline_residual_rows"]==30132
        and co["counts"]["new_baseline_value_DP"]==0,
        "original exact reference and cached baseline proof scope")
    need(type(pool) is list and len(pool)==12 and
        [p["ordinal"] for p in pool]==list(range(12)),"original finite pool order")
    words={}
    for p in pool:
        a=p["axis_action"];h=p["original_word_hex"]
        need(type(a) is int and a in (1,2,3) and type(h) is str and len(h)==16
            and f"{int(h,16):016x}"==h,"original bias source words")
        need(a not in words or words[a]==int(h,16),"same original bias per axis")
        words[a]=int(h,16)
    need(set(words)=={1,2,3},"all three source axes")
    domains={a:domain(words[a]) for a in words};global_keys={a:set() for a in words}
    axis_counts={a:{"state_events":0,"world_local_groups":0,"world_law_row_upper":0,
        "world_law_edge_product_upper":0} for a in words}
    summaries={};sum_n2=0;logical_bytes=0
    for w in WORLDS:
        check();p=pins["roles"][w+"/prepared"]
        need(man["files"]["private/prepared/"+w+".json.gz"]==p,"original prepared spool pin")
        logical=gunzip(reader.get(w+"/prepared",False),48*1024*1024)
        logical_bytes+=len(logical)
        need(logical_bytes<=64*1024*1024,"total logical prepared-spool cap")
        d=parse(logical)
        need(type(d) is dict and set(d)==SPOOL_KEYS,"unchanged complete prepared schema")
        n=len(d["reference_scores"]);masks=d["masks"];actions=d["baseline_actions"]
        need(0<n<=918 and n==len(masks)==len(actions)==len(d["C_keys"]),"original full state extent")
        need(set(d["laws"])==set(d["baseline_values"])==set(LAWS),"complete two-law spool")
        scores=[]
        for i,(rr,mask,a) in enumerate(zip(d["reference_scores"],masks,actions,strict=True)):
            if i%16==0:check()
            need(type(rr) is list and len(rr)==6 and type(mask) is list and len(mask)==6
                and all(type(b) is bool for b in mask) and any(mask)
                and type(a) is int and 0<=a<6 and mask[a],"all six reference actions and legal first label")
            row=tuple(map(rational,rr));need(first(row,mask)==a,"source exact original first-tie action")
            need(type(d["C_keys"][i]) is str and len(d["C_keys"][i])<=65536,"retained consumed-view key")
            scores.append(row)
        cost["worlds_read"]+=1;cost["reference_state_rows"]+=n
        cost["reference_score_rationals"]+=6*n
        sum_n2+=n*n
        graphs={}
        for law in LAWS:
            vals=d["baseline_values"][law]
            need(type(vals) is list and len(vals)==n and all(type(v) is str for v in vals),
                "retained baseline exact vector texts")
            need(identity(canonical(vals))["sha256"]==old["baseline_value_vector_sha256"][w+"/"+law]
                and vals[0]==old["baseline_roots_exact"][w+"/"+law],"cached A vector/root identity")
            cost["cached_A_vector_hash_checks"]+=1
            graphs[law]=prepare(d["laws"][law],masks,cost,check)
        world_report={"states":n,"spool_pin":p,"logical_bytes":len(logical),"axes":{}}
        private={"world":w,"source_spool":p,"axes":{}}
        for axis in (1,2,3):
            geometry=world_axis(scores,masks,actions,axis,words[axis],cost,check)
            keys={g["rank"] for g in geometry["groups"]};global_keys[axis]|=keys
            cnt=axis_counts[axis];cnt["state_events"]+=sum(len(g["changed_states"]) for g in geometry["groups"])
            cnt["world_local_groups"]+=len(geometry["groups"])
            bounds={}
            for law in LAWS:
                b=group_bounds(graphs[law],geometry["groups"],cost,check);bounds[law]=b
                cnt["world_law_row_upper"]+=b["future_incremental_row_upper"]
                cnt["world_law_edge_product_upper"]+=b["future_incremental_edge_product_upper"]
            world_report["axes"][str(axis)]={"kinds":geometry["kinds"],
                "groups":len(geometry["groups"]),"upward_groups":geometry["upward_groups"],
                "downward_groups":geometry["downward_groups"],
                "local_policy_regions":geometry["local_policy_regions"],
                "by_law":{law:{k:b[k] for k in ("future_incremental_row_upper",
                    "future_incremental_edge_product_upper")} for law,b in bounds.items()}}
            private["axes"][str(axis)]={"geometry":geometry,"cost_bounds":bounds}
        summaries[w]=world_report
        evidence.zipped("private/events/"+w+".json.gz",private)
        evidence.save("progress/"+w+".json",{"world":w,"counts":dict(cost)})
    reader.finish(pins["summary"]);check()
    need(cost["worlds_read"]==32 and cost["reference_state_rows"]==15066
        and cost["state_axis_crossings"]==45198 and cost["retained_laws_validated"]==64
        and cost["structural_state_rows"]==30132 and cost["all_action_edges_validated"]==32486
        and cost["cached_A_vector_hash_checks"]==64,"complete single fixed audit")
    axis_reports={}
    for axis,c in axis_counts.items():
        ks=sorted(global_keys[axis]);base=domains[axis]["parent_rank"]
        need(len(ks)<=c["state_events"]<=15066,"at most one action change per state and axis")
        axis_reports[str(axis)]={**c,"domain":domains[axis],"global_group_count":len(ks),
            "reference_policy_regions":len(ks)+1,"upward_groups":sum(k>base for k in ks),
            "downward_groups":sum(k<=base for k in ks)}
        evidence.zipped(f"private/global_axis_{axis}_keys.json.gz",ks)
    return {"status":"COMPLETE_EVENT_COST_ONLY_NO_VALUE_SWEEP","counts":cost,
        "original_input_summary":pins["summary"],"logical_spool_bytes":logical_bytes,
        "axis_reports":axis_reports,"world_reports":summaries,
        "coarse_reference_row_bound_using_observed_n":6*sum_n2,
        "unconditional_fixed_size_row_bound":82983528,
        "candidate_objective_values_computed":0,"reference_optimum_established":False,
        "new_checkpoint_or_candidate_written":False,"actual_NumPy_equivalence_claim":False,
        "data_exposure":"Same previously exposed32 worlds; no fresh validation.",
        "future_only":"Cost bounds cover an exact reference incremental sweep from cached A in both directions. No such sweep ran here."}
