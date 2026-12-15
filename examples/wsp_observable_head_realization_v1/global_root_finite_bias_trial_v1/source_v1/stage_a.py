"""Stage A:197 original reads, full baseline gate, then the fixed12 root-value trial."""
from fractions import Fraction as F
from common import need,canonical,identity,parse,read,gunzip
from data import parent,load_world,reference,baseline_values,delta_report
from finite_pool import WORLDS,LAWS,pool,reference_actions,aggregate_roots,select_reference
from fixed_value_core import prepare_law,verify_baseline,evaluate,pack_law,unpack_law

def run(reader,pins,cfg,evidence,cost,check):
    original=reader.get("original_manifest");hm=reader.get("capture_manifest")
    hr=reader.get("capture_result");ha=reader.get("capture_root_audit")
    need(original["original_result_sha256"]==cfg["original_result_sha256"] and
         hr["status"]=="BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE" and
         hm["files"]["RESULTS.json"]==pins["roles"]["capture_result"],"original/capture owner")
    model,bias,weights=parent(reader.get("parent_gzip",False),cfg["parent_canonical"])
    points=pool(bias);evidence.save("private/POOL.json",points)
    baseline_roots={};baseline_digests={};mismatches={};spools={}
    for w in WORLDS:
        check();x,old,summary,keys=load_world(reader,w,cost,check)
        need(hm["files"]["private/"+w+".H49.f64"]==pins["roles"][w+"/H49"],"local-H original capture member")
        scores,bad=reference(x,old,reader.get(w+"/H49",False),weights,bias,cost,check)
        mismatches[w]=bad;laws={};base={}
        for law in LAWS:
            vals=baseline_values(reader,w,law,old,summary)
            graph=prepare_law(x["raw"][law],x["states"],x["masks"],cost)
            verify_baseline(graph,old["actions"]["A"],vals,cost)
            laws[law]=pack_law(graph);base[law]=[str(v) for v in vals]
            baseline_roots[w+"/"+law]=str(vals[0])
            baseline_digests[w+"/"+law]=identity(canonical(base[law]))["sha256"]
        payload={"reference_scores":[[str(v) for v in r] for r in scores],"masks":x["masks"],
           "baseline_actions":old["actions"]["A"],"C_keys":[k.decode() for k in keys],
           "laws":laws,"baseline_values":base}
        name="private/prepared/"+w+".json.gz";spools[w]=evidence.zipped(name,payload)
        evidence.save("progress/"+w+"_prepared.json",{"world":w,"counts":dict(cost)})
    reader.finish(pins["summary"])
    need(cost["state_rows_read"]==15066 and cost["H49_words_decoded"]==738234 and
         cost["exact_head_products"]==2169504 and cost["baseline_residual_rows"]==30132,
         "complete fixed baseline/reference budget")
    if any(mismatches.values()):
        evidence.save("private/BASELINE_MISMATCHES.json",mismatches)
        return {"status":"REFERENCE_BASELINE_ACTION_MISMATCH","counts":cost,"selected_ordinals":[],
                "no_anchor_replacement":True,"no_candidate_DP":True}
    active=[p for p in points if p["duplicate_of_ordinal"] is None and not p["baseline_no_change"]]
    reports={p["ordinal"]:{"status":"REFERENCE_VALUES_COMPLETE","root_values_exact":{},
             "world_law_reports":{}} for p in active}
    class_actions={p["ordinal"]:{} for p in active};selected_policy_source={}
    for w in WORLDS:
        check();name="private/prepared/"+w+".json.gz"
        b=read(str(evidence.path/name),spools[w],48*1024*1024)
        cost["own_spool_reads"]=cost.get("own_spool_reads",0)+1
        d=parse(gunzip(b,48*1024*1024))
        score=[tuple(map(F,row)) for row in d["reference_scores"]]
        policies={p["ordinal"]:reference_actions(score,d["masks"],p) for p in active}
        selected_policy_source[w]=policies
        private={"actions":policies,"values":{law:{} for law in LAWS}}
        cost["reference_candidate_label_rows"]=cost.get("reference_candidate_label_rows",0)+len(score)*len(active)
        for i,acts in policies.items():
            for key,a in zip(d["C_keys"],acts,strict=True):class_actions[i].setdefault(key,set()).add(a)
        for law in LAWS:
            graph=unpack_law(d["laws"][law]);base=list(map(F,d["baseline_values"][law]))
            for p in active:
                check();i=p["ordinal"]
                vals=evaluate(graph,policies[i],cost,768,361584)
                reports[i]["root_values_exact"][w+"/"+law]=str(vals[0])
                reports[i]["world_law_reports"][w+"/"+law]=delta_report(vals,base)
                private["values"][law][str(i)]=[str(v) for v in vals]
        evidence.zipped("private/reference/"+w+".json.gz",private)
        evidence.save("progress/"+w+"_evaluated.json",{"world":w,"counts":dict(cost)})
    selected=select_reference(points,reports,baseline_roots)
    evidence.zipped("private/SELECTED_ACTIONS.json.gz",{"selected_ordinals":selected,
       "by_world":{w:{str(i):selected_policy_source[w][i] for i in selected} for w in WORLDS}})
    public={}
    for p in points:
        i=p["ordinal"];j=p["duplicate_of_ordinal"]
        if p["baseline_no_change"]:
            public[str(i)]={"baseline_no_change":True,"root_values_exact":baseline_roots,
                "aggregate":aggregate_roots(baseline_roots)}
        else:
            j=i if j is None else j
            public[str(i)]={**reports[j],"aggregate":aggregate_roots(reports[j]["root_values_exact"]),
                "duplicate_of_ordinal":p["duplicate_of_ordinal"],
                "nonuniform_consumed_C_classes":sum(len(v)>1 for v in class_actions[j].values())}
    need(cost.get("candidate_value_passes",0)==64*len(active) and
         cost.get("candidate_value_updates",0)==30132*len(active),"complete fixed trial DP counts")
    check()
    return {"status":"COMPLETE_FIXED_POOL_REFERENCE","counts":cost,"selected_ordinals":selected,
       "pool_reports":public,"baseline_roots_exact":baseline_roots,
       "baseline_value_vector_sha256":baseline_digests,
       "baseline_aggregate":aggregate_roots(baseline_roots),
       "reference_baseline_action_disagreements":0,
       "selection":"positive equal64 mean only, then abs word delta and ordinal; maximum2",
       "outside_T_or_allstate_Safe_filter":False,"new_candidate_checkpoints":0,
       "no_positive_reference_point":not selected,
       "input_pins_sha256":identity(canonical(pins))["sha256"]}
