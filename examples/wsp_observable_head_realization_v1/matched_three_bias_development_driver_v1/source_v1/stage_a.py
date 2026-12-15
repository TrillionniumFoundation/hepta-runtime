"""Stage A:197 fixed reads, original reference gate,64 PG3 steps and12 hard queries."""
from fractions import Fraction as F
from common import need,canonical,identity,parse,read,gunzip
from data import parent,load_world,reference,baseline_values,delta_report
from finite_pool import WORLDS,LAWS,aggregate_roots
from matched_bias_words import complete_pool,hard_actions,select_reference
from fixed_value_core import prepare_law,verify_baseline,evaluate,pack_law,unpack_law

def run(reader,pins,cfg,binding,evidence,cost,check):
    import numpy as np
    from actor import numeric_profile
    profile=numeric_profile(np,binding["numeric_profile"])
    evidence.save("NUMERIC_PROFILE_BEFORE.json",profile)
    original=reader.get("original_manifest");hm=reader.get("capture_manifest")
    hr=reader.get("capture_result");ha=reader.get("capture_root_audit")
    need(original["original_result_sha256"]==cfg["original_result_sha256"] and
         hr["status"]=="BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE" and
         hm["files"]["RESULTS.json"]==pins["roles"]["capture_result"],"original/capture owner")
    model,bias,weights=parent(reader.get("parent_gzip",False),cfg["parent_canonical"])
    points=None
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

    # Only after every original input and full reference A label gate.
    import math,hashlib
    from gradient_preparation import proposal_world
    from matched_bias_gradient import TEMPERATURES,soft_policy,value_and_bias_gradient,train_temperature
    prepared=[];maxima={}
    for w in WORLDS:
        check();name="private/prepared/"+w+".json.gz"
        raw=read(str(evidence.path/name),spools[w],48*1024*1024)
        cost["own_prepared_spool_reads"]=cost.get("own_prepared_spool_reads",0)+1
        d=parse(gunzip(raw,48*1024*1024))
        prepared.append(proposal_world(w,d,cost,maxima))
    need(cost["proposal_number_conversions_completed"]==336160 and
         sum(g["edge_count"] for w in prepared for g in w["laws"].values())==32486,
         "complete same original float-proposal constants")
    evidence.save("private/PROPOSAL_CONVERSION.json",{"max_absolute_error_exact":{k:str(v) for k,v in maxima.items()},
        "nonzero_underflows":cost.get("nonzero_proposal_underflows",0),"not_a_quality_gate":True})
    checkpoint_runs=[];all_traces=[]
    for ti,T in enumerate(TEMPERATURES):
        call_index=0
        def objective(delta,temperature):
            nonlocal call_index
            check();need(temperature==T,"fixed trajectory temperature")
            call_index+=1;need(call_index<=32,"no extra trajectory query")
            cost["soft_objective_calls_started"]=cost.get("soft_objective_calls_started",0)+1
            need(cost["soft_objective_calls_started"]<=64,"same64 gradient queries")
            vv=[];gg=[];rows=[];pi_hashes={}
            for world in prepared:
                check();n=len(world["masks"])
                cost["soft_policy_calls_started"]=cost.get("soft_policy_calls_started",0)+1
                cost["soft_policy_state_rows_upper_started"]=cost.get("soft_policy_state_rows_upper_started",0)+n
                cost["soft_exp_operands_upper_started"]=cost.get("soft_exp_operands_upper_started",0)+6*n
                need(cost["soft_policy_calls_started"]<=2048 and
                     cost["soft_policy_state_rows_upper_started"]<=964224 and
                     cost["soft_exp_operands_upper_started"]<=5785344,"fixed shared policy budget")
                pi=soft_policy(world["reference_scores_f64"],world["masks"],delta,temperature)
                cost["soft_policy_calls_completed"]=cost.get("soft_policy_calls_completed",0)+1
                cost["soft_policy_state_rows_completed"]=cost.get("soft_policy_state_rows_completed",0)+n
                pi_hashes[world["key"]]=hashlib.sha256(pi.astype("<f8",copy=False).tobytes()).hexdigest()
                for law in LAWS:
                    check();g=world["laws"][law]
                    cost["soft_value_gradient_passes_started"]=cost.get("soft_value_gradient_passes_started",0)+1
                    cost["soft_value_gradient_state_updates_upper_started"]=cost.get("soft_value_gradient_state_updates_upper_started",0)+n
                    cost["soft_edge_visits_upper_started"]=cost.get("soft_edge_visits_upper_started",0)+g["edge_count"]
                    need(cost["soft_value_gradient_passes_started"]<=4096 and
                         cost["soft_value_gradient_state_updates_upper_started"]<=1928448 and
                         cost["soft_edge_visits_upper_started"]<=2079104,"fixed analytic-gradient work")
                    v,dv=value_and_bias_gradient(g,pi,temperature)
                    cost["soft_value_gradient_passes_completed"]=cost.get("soft_value_gradient_passes_completed",0)+1
                    cost["soft_value_gradient_state_updates_completed"]=cost.get("soft_value_gradient_state_updates_completed",0)+n
                    cost["soft_edge_visits_completed"]=cost.get("soft_edge_visits_completed",0)+g["edge_count"]
                    vv.append(v);gg.append(dv)
                    rows.append({"world":world["key"],"law":law,"root_hex":float(v).hex(),
                                 "gradient_hex":[float(x).hex() for x in dv]})
            need(len(vv)==len(gg)==64,"complete same64 root query")
            mean=math.fsum(vv)/64.0
            grad=np.array([math.fsum(float(g[j]) for g in gg)/64.0 for j in range(3)],dtype=np.float64)
            cost["soft_objective_calls_completed"]=cost.get("soft_objective_calls_completed",0)+1
            evidence.save(f"private/training/T{ti}_query_{call_index:02d}.json",
                          {"temperature":T,"step":call_index,"delta_before_hex":[float(z).hex() for z in delta],
                           "root_records":rows,"shared_policy_word_sha256":pi_hashes,
                           "mean_hex":mean.hex(),"gradient_hex":[float(z).hex() for z in grad]})
            return mean,grad
        def before_update(step):
            check();need(step==call_index,"one update after the declared complete query")
            cost["gradient_updates_started"]=cost.get("gradient_updates_started",0)+1
            need(cost["gradient_updates_started"]<=64,"fixed update count")
        def on_update(record):
            cost["model_training_steps"]=cost.get("model_training_steps",0)+1
            need(cost["model_training_steps"]<=64,"actual completed Adam update budget")
            evidence.save(f"private/training/T{ti}_update_{record['step']:02d}.json",record)
        cps,trace=train_temperature(objective,T,before_update,on_update)
        need(call_index==32,"all fixed trajectory steps")
        checkpoint_runs.append(cps);all_traces.append(trace)
    need(cost["model_training_steps"]==cost["gradient_updates_started"]==64 and
         cost["soft_objective_calls_completed"]==64 and
         cost["soft_value_gradient_passes_completed"]==4096 and
         cost["soft_value_gradient_state_updates_completed"]==1928448 and
         cost["soft_edge_visits_completed"]==2079104,"complete frozen training work")
    evidence.save("private/TRAINING_CHECKPOINTS.json",checkpoint_runs)
    evidence.save("private/TRAINING_TRACE.json",all_traces)
    points=complete_pool(bias,checkpoint_runs)
    evidence.save("private/POOL.json",points)
    del prepared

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
        policies={p["ordinal"]:hard_actions(score,d["masks"],p) for p in active}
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
    post=numeric_profile(np,binding["numeric_profile"]);need(post==profile,"actual training profile before/after")
    evidence.save("NUMERIC_PROFILE_AFTER.json",post)
    check()
    return {"status":"COMPLETE_PG3_REFERENCE","counts":cost,"selected_ordinals":selected,
       "pool_reports":public,"baseline_roots_exact":baseline_roots,
       "baseline_value_vector_sha256":baseline_digests,
       "baseline_aggregate":aggregate_roots(baseline_roots),
       "reference_baseline_action_disagreements":0,
       "selection":"positive equal64 mean only, then actual Linf and ordinal; maximum2",
       "outside_T_or_allstate_Safe_filter":False,"new_candidate_checkpoints":0,
       "no_positive_reference_point":not selected,
       "input_pins_sha256":identity(canonical(pins))["sha256"],
       "training_complete":True,"holdout_or_seed_generated":False,
       "proposal_conversion_max_errors_exact":{k:str(v) for k,v in maxima.items()},
       "soft_objective_is_not_hard_policy_utility":True}
