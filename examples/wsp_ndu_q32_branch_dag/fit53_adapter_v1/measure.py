"""All-state interval accounting from one integer receipt; no value recurrence."""
from fractions import Fraction as F
from common import S,need,rational,state_number,digest
from retained import ARMS

ERROR=F(95,S)

def interval(value_raw):
    return F(4*value_raw-95,S),F(4*value_raw+95,S)

def classify(lower,upper,baseline):
    if lower>=baseline:return "CERTIFIED_NON_DROP"
    if upper<baseline:return "CERTIFIED_DROP"
    return "UNRESOLVED"

def widened(lower,upper,error,shift=F(0)):
    return {"lower_exact":str(lower-error+shift),"upper_exact":str(upper+error+shift)}

def extensions(group,mode,index,lower,upper):
    h=6-group["states"][index]["tick"]
    eta=group["stats"]["eta_max"];eps=group["stats"]["epsilon_max"]
    charge=state_number(group["states"][index]["charges"])
    raw_error=F(11,4)*((1+eps)**h-1)
    result={"normalized_future_stored_fee":widened(lower,upper,F(0)),
       "normalized_future_charge_difference":widened(lower,upper,h*eta),
       "normalized_absolute_terminal_charge":widened(lower,upper,h*eta,-charge),
       "literal_raw_word_future_stored_fee":widened(lower,upper,raw_error),
       "additional_errors":{"raw_mass_exact":str(raw_error),"normalized_fee_eta_exact":str(h*eta)},
       "remaining_transition_bound":h,"current_charge_exact":str(charge)}
    if mode in ARMS:
        rr=group["report"]["arms"][mode]
        cached_error=rational(rr["raw_word_vs_normalized_max_exact"])+rational(rr["original_binary64_vs_exact_raw_max_exact"])
        need(cached_error>=0,"retained F64 comparison bound")
        result["historical_binary64_fixed_policy_future_stored_fee"]=widened(lower,upper,cached_error)
        result["historical_F64_extension_exact"]=str(cached_error)
        result["F64_extension_is_same_stored_arm_graph_profile_only"]=True
    else:
        result["new_max_F64_equivalence_or_bound"]=False
    return result

def report(job,observed,cost):
    group=job["group"];mode=job["mode"];n=group["stats"]["states"]
    raw=observed["values_raw"];choices=observed["chosen_action_rows"]
    need(len(raw)==len(choices)==n,"native returned full original population")
    cost.add("returned_state_values",n)
    by_source={a:{"CERTIFIED_NON_DROP":0,"CERTIFIED_DROP":0,"UNRESOLVED":0} for a in ("Q26","A")}
    cached={"negative":0,"zero":0,"positive":0} if mode in ARMS else None
    states=[];contained=0;exact_errors=[];policy_actions=[]
    for i,(w,choice) in enumerate(zip(raw,choices,strict=True)):
        cost.check();lower,upper=interval(w)
        action=job["flat_action_ids"][choice]
        need(action in group["legal"][i] and job["row_first"][i]<=choice<job["row_first"][i]+len(group["legal"][i]),"source action row correspondence")
        if mode in ARMS:need(action==group["actions"][mode][i],"fixed original policy preserved")
        policy_actions.append(action)
        entry={"state_index":i,"tick":group["states"][i]["tick"],"integer_value_raw":w,
            "integer_chosen_flattened_row":choice,"original_action_id":action,
            "normalized_lower_exact":str(lower),"normalized_upper_exact":str(upper),"compared_with":{}}
        for source in ("Q26","A"):
            baseline=group["values"][source][i];status=classify(lower,upper,baseline)
            by_source[source][status]+=1
            entry["compared_with"][source]={"status":status,"baseline_exact":str(baseline),
                  "delta_lower_exact":str(lower-baseline),"delta_upper_exact":str(upper-baseline)}
        if mode in ARMS:
            value=group["values"][mode][i]
            cost.add("cached_values_compared")
            inside=lower<=value<=upper
            need(inside,"native interval failed retained exact value containment at original state "+str(i))
            contained+=1;err=abs(F(4*w,S)-value);exact_errors.append(err)
            delta=value-group["values"]["Q26"][i]
            cached["negative" if delta<0 else "positive" if delta>0 else "zero"]+=1
            entry["retained_exact_normalized_value"]=str(value)
            entry["retained_exact_delta_from_Q26"]=str(delta)
            entry["retained_exact_value_inside_native_interval"]=True
        if mode=="RELAXED_MAX":
            # Known shared fixed policy must fit below a valid relaxed optimum UB.
            need(upper>=group["values"]["Q26"][i],"relaxed upper contradicts retained feasible Q26")
        entry["extensions"]=extensions(group,mode,i,lower,upper)
        states.append(entry)
    root_lower,root_upper=interval(raw[0])
    result={"world_index":group["world_index"],"world_id":group["world_id"],"law":group["law"],"mode":mode,
        "states":n,"source_graph_sha256":group["graph_sha256"],
        "state_order_sha256":group["state_order_sha256"],
        "same_original_states_protected":n,"candidate_occupancy_used_as_protection":False,
        "uniform_normalized_original_unit_radius_exact":str(ERROR),
        "all_state_comparisons":by_source,"root_intervals":extensions(group,mode,0,root_lower,root_upper),
        "root_delta_from_Q26_interval":widened(root_lower-group["values"]["Q26"][0],root_upper-group["values"]["Q26"][0],F(0)),
        "root_delta_from_A_interval":widened(root_lower-group["values"]["A"][0],root_upper-group["values"]["A"][0],F(0)),
        "returned_value_raw_sha256":digest(raw),"returned_chosen_rows_sha256":digest(choices),
        "original_action_id_sha256":digest(policy_actions),
        "integer_first_row_tie":"kernel exact integer recurrence; no ideal-action identity claim",
        "cached_value_containment_count":contained,
        "maximum_cached_exact_original_unit_error":str(max(exact_errors,default=F(0))) if mode in ARMS else None,
        "retained_exact_delta_from_Q26_counts":cached,
        "retained_exact_counts_are_historical_not_native_zero_margin_certificates":mode in ARMS,
        "relaxed_max_shared_weight_realizability_claim":False,
        "unknown_law_joint_feasibility_claim":False,
        "same_stored_normalized_relaxed_integer_policy_regret_bound_exact":str(2*ERROR) if mode=="RELAXED_MAX" else None,
        "new_F64_or_true_environment_value_claim":False}
    cost.add("interval_reports")
    return result,{"schema":"wsp-fit53-q32-all-state-intervals-v1","world_id":group["world_id"],"law":group["law"],
                  "mode":mode,"full_source_population":n,"states":states}

def aggregate(reports):
    need(len(reports)==20,"all fixed native reports present")
    groups={}
    for rr in reports:
        key=(rr["world_index"],rr["law"])
        need(rr["mode"] not in groups.setdefault(key,{}),"duplicate native mode")
        groups[key][rr["mode"]]=rr
    need(set(groups)=={(0,"learned"),(0,"independent"),(1,"learned"),(1,"independent")},"all four fixed-law groups")
    normalized_lo=normalized_hi=charge_lo=charge_hi=F(0)
    per_group=[]
    for key in sorted(groups):
        g=groups[key];need(set(g)==set(ARMS)|{"RELAXED_MAX"},"complete five modes")
        l=rational(g["Q26"]["root_intervals"]["normalized_future_stored_fee"]["lower_exact"])
        u=rational(g["RELAXED_MAX"]["root_intervals"]["normalized_future_stored_fee"]["upper_exact"])
        cl=rational(g["Q26"]["root_intervals"]["normalized_absolute_terminal_charge"]["lower_exact"])
        cu=rational(g["RELAXED_MAX"]["root_intervals"]["normalized_absolute_terminal_charge"]["upper_exact"])
        need(u>=l and cu>=cl,"nonnegative certified relaxation gap")
        normalized_lo+=l/4;normalized_hi+=u/4;charge_lo+=cl/4;charge_hi+=cu/4
        per_group.append({"world_index":key[0],"law":key[1],"same_shared_Q26_lower_exact":str(l),
             "separate_relaxed_max_upper_exact":str(u),"certified_relaxation_gap_exact":str(u-l)})
    return {"root_weights":["1/4"]*4,"same_shared_Q26_feasible_lower_exact":str(normalized_lo),
       "per_law_relaxed_upper_exact":str(normalized_hi),"certified_relaxation_gap_exact":str(normalized_hi-normalized_lo),
       "normalized_absolute_charge_root_lower_exact":str(charge_lo),
       "normalized_absolute_charge_root_upper_exact":str(charge_hi),"groups":per_group,
       "scope":"retained finite normalized four-group objective; separate law maxima only form an upper bound",
       "primary_protection":"all source Q26 states, zero tolerance, overlaps UNRESOLVED",
       "jointly_realizable_optimizer_or_installed_parameters":False,
       "true_law_state_coverage_or_real_profit_certificate":False}
