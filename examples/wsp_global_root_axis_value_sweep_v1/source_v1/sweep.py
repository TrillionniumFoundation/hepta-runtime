"""A first exact value sweep over all three closed reference bias axes."""
from bisect import bisect_right
from fractions import Fraction as F
from common import need,parse,gunzip,canonical,identity
from input_binding import authorities,world,WORLDS,LAWS
from incremental_value import trajectory
from event_grid import rank,domain
from merge_regions import merge_axis,select_axes,aggregate,candidate_key

def compact_rows(g):
    out=[]
    for r in g["rows"]:
        if r["kind"] in ("AXIS_ILLEGAL","AXIS_ONLY_LEGAL"):out.append([r["constant_action"]])
        else:out.append([r["other_action"],g["axis_action"],r["first_winning_rank_global"]])
    return out

def run(reader,pins,request,evidence,cost,check):
    ar,am,pool,cr,cm,words=authorities(reader,pins,request)
    keys={}
    for axis in (1,2,3):
        role="axis_"+str(axis)+"/keys";name="private/global_axis_"+str(axis)+"_keys.json.gz"
        need(cm["files"][name]==pins["roles"][role],"original global keys member")
        ks=parse(gunzip(reader.get(role,False),1024*1024))
        need(type(ks) is list and all(type(k) is int for k in ks) and ks==sorted(set(ks)),
             "exact Python-int keys, never JSON binary64 roundtrip")
        need(len(ks)==cr["axis_reports"][str(axis)]["global_group_count"],"original key count")
        keys[str(axis)]=ks
    trajectories={};compact={};masks={};local_group_count=0
    for w in WORLDS:
        check();d,events,laws,structural,base=world(reader,pins,w,am,ar,cm,words,cost,check)
        trajectories[w]={};compact[w]={};masks[w]=d["masks"]
        for axis in (1,2,3):
            a=str(axis);entry=events["axes"][a];g=entry["geometry"]
            trajectories[w][a]={};compact[w][a]=compact_rows(g)
            local_group_count+=len(g["groups"])
            for law in LAWS:
                trajectories[w][a][law]=trajectory(laws[law],structural[law],d["baseline_actions"],
                    base[law],g,entry["cost_bounds"][law],cost,check)
        evidence.zipped("private/local_roots/"+w+".json.gz",{
            "world":w,"original_prepared":pins["roles"][w+"/prepared"],
            "original_events":pins["roles"][w+"/events"],"trajectories":trajectories[w]})
        evidence.save("progress/"+w+".json",{"world":w,"counts":dict(cost)})
    reader.finish(pins["summary"])
    need(cost["worlds_read"]==32 and cost["reference_state_rows"]==15066
         and cost["reference_score_rationals"]==90396
         and cost["retained_laws_validated"]==64 and cost["all_action_edges_validated"]==32486
         and cost["structural_state_rows"]==30132 and cost["cached_A_vector_hash_checks"]==64
         and cost["event_row_certificate_substitutions"]==45198
         and cost["baseline_vector_copies"]==384 and cost["baseline_value_words_copied"]==180792
         and cost["incremental_value_rows"]==35188
         and cost["incremental_edge_products"]<=77848
         and cost["incremental_event_law_groups"]==2*local_group_count==5870,
         "complete bounded incremental coverage")
    # Original twelve points are independent retained endpoint checks; no new DP.
    for p in pool:
        a=str(p["axis_action"]);k=rank(int(p["proposed_word_hex"],16))
        expected=ar["pool_reports"][str(p["ordinal"])]["root_values_exact"]
        for w in WORLDS:
            for law in LAWS:
                t=trajectories[w][a][law];j=bisect_right(t["ranks"],k)
                need(t["root_values_exact"][j]==expected[w+"/"+law],"old12 exact endpoint root identity")
                cost["retained_endpoint_root_substitutions"]+=1
    need(cost["retained_endpoint_root_substitutions"]==768,"all12x64 retained checks")
    reports={}
    for axis in (1,2,3):
        check();a=str(axis)
        report=merge_axis(axis,domain(words[axis]),words[axis],trajectories,keys[a],
                          ar["baseline_roots_exact"],cost,check)
        need(len(report["regions"])==cr["axis_reports"][a]["reference_policy_regions"],
             "complete retained global region count")
        evidence.zipped("private/global_axis_"+a+"_regions.json.gz",report)
        reports[a]=report
    need(cost["global_policy_regions"]==2938 and cost["global_parent_region_checks"]==3
         and cost["global_root_sum_replacements"]==2*local_group_count,"all axis root merges")
    parent_words=[words[a] for a in (1,2,3)]
    selected=select_axes(reports,parent_words)
    labels={}
    for w in WORLDS:
        labels[w]={}
        for p in selected:
            a=str(p["axis_action"]);k=p["representative_rank"]
            policy=[r[0] if len(r)==1 else r[1] if k>=r[2] else r[0] for r in compact[w][a]]
            need(all(type(action) is int and 0<=action<6 and mask[action]
                     for action,mask in zip(policy,masks[w],strict=True)),"selected reference actions legal")
            labels[w][str(p["proposal_ordinal"])]=policy
            cost["selected_reference_action_rows"]+=len(policy)
    need(cost["selected_reference_action_rows"]==15066*len(selected)<=30132,
         "atmost2 proposals, reference labels only")
    evidence.save("private/SELECTED_POINTS.json",selected)
    evidence.zipped("private/SELECTED_REFERENCE_ACTIONS.json.gz",{
        "scope":"reference only; not original NumPy actual verification",
        "selected_count":len(selected),"by_world":labels})
    best=min((reports[str(a)]["best"] for a in (1,2,3)),key=candidate_key)
    public_axes={a:{k:v for k,v in r.items() if k!="regions"} for a,r in reports.items()}
    check()
    return {"status":"COMPLETE_REFERENCE_PRIMARY_AXIS_UNION_OPTIMUM",
        "input_summary":pins["summary"],"counts":cost,"baseline":aggregate(ar["baseline_roots_exact"]),
        "axis_reports":public_axes,"best_reference_point":best,"selected_proposals":selected,
        "no_positive_reference_point":not selected,
        "maximum_equal64_mean_exact":best["equal64_mean_exact"],
        "reference_optimum_established":True,
        "reference_domain":"union of three Q-bias axes; all finite binary64 words in exact R=1/16 box",
        "reference_basis":"original exact captured H times parent weights plus exact stored bias; original stored terminal reference",
        "objective":"equal64 root expectation of original normalized fixed laws, reward minus original fees",
        "selection":"one nearest-parent word per region; positive mean; descending mean,absdelta,axis,rank;atmost2",
        "guards_not_imposed":["allstate Safe","T-only edits","A outside T","per-root non-drop","group-mean non-drop"],
        "risk_distribution_evaluations":0,"actual_model_forwards":0,"checkpoint_encodings":0,
        "not_established":["risk-constrained full-axis optimum","joint three-bias optimum",
          "full NumPy arithmetic equivalence","fresh holdout gain","production adoption"],
        "future_endpoint_gate":"separately frozen actual Actor+primary/risk on atmost2 selected proposals; cannot certify risk optimum",
        "data_exposure":"same32 previously exposed worlds; no new graph/schedule/label/holdout"}
