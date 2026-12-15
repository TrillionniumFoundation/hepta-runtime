"""Fixed64 law evaluation, exact public roots and private oracle witnesses."""
from fractions import Fraction as F
from oracle_common import WORLDS,LAWS,need,bump,digest,action_word_sha
from oracle_world import globals_bound,load_world
from oracle_dp import bound_law,optimize,verify
def run(reader,program,selection,output,c,check):
    globals_data,schedules=globals_bound(reader,selection["pins"]);del globals_data
    roots=[]
    for wi,(name,schedule) in enumerate(zip(WORLDS,schedules,strict=True)):
        check();bump(c,"worlds_started")
        w=load_world(reader,name,schedule,c,check);program.world(w);law_reports={}
        for law in LAWS:
            check();p=bound_law(w,law,c,check)
            label_change=None
            if name=="iid_00":
                label_change=program.changed_proof(w,law,p["rows"],p["A_values"],p["A_occupancy"])
            ordinal=len(roots)
            output.save("progress/"+f"DP_{ordinal:02d}_INTENT.json",{
               "schema":"headfree-oracle-DP-intent-v1","index":ordinal,"world":name,"law":law,
               "states":p["states"],"legal_actions":p["legal_action_count"],
               "edges":p["source_edges"],"source_rows_ledger":p["source_rows_ledger"],
               "possible_DP_calls_after_this_intent":c["oracle_DP_call_intents"]+1,
               "automatic_retry":False})
            values,actions=optimize(p["rows"],c,check)
            proof=verify(p["rows"],values,actions,p["A_values"],c,check)
            proof.update({"world":name,"law":law,"source_rows_ledger":p["source_rows_ledger"],
                          "cached_A_residual_ledger":p["A_residual_ledger"]})
            proof_ref=output.save("private/"+f"{ordinal:02d}_ORACLE.json.gz",proof)
            baseline=p["A_values"][0];upper=values[0]
            label=baseline if label_change is None else F(label_change["candidate_root_exact"])
            need(upper>=baseline and upper>=label,"oracle upper on both fixed lower-reference policies")
            root={"world":name,"law":law,"states":p["states"],"A_root_exact":str(baseline),
                  "head_free_oracle_upper_root_exact":str(upper),
                  "oracle_minus_A_exact":str(upper-baseline),
                  "fixed_label_root_exact":str(label),"oracle_minus_fixed_label_exact":str(upper-label),
                  "actual_weight_lower_reference":"original A cached policy and actual original parent",
                  "fixed_label_is_Q147_lower":False,
                  "oracle_value_vector_sha256":digest(proof["oracle_values_exact"]),
                  "private_oracle_certificate":proof_ref}
            roots.append(root)
            law_reports[law]={**root,"source_legal_actions":p["legal_action_count"],
                "source_edges":p["source_edges"],"A_actions_word_sha256":action_word_sha(w["actions"]),
                "oracle_actions_word_sha256":action_word_sha(actions),
                "A_Bellman_and_flow_residuals_all_zero":True,
                "all_legal_Bellman_upper_inequalities_and_selected_equalities":True,
                "all_state_oracle_dominates_cached_A":True,
                "source_oracle_choice_is_deployable_or_weight_realized":False}
            output.save("progress/"+f"DP_{ordinal:02d}_COMPLETE.json",{
                "index":ordinal,"world":name,"law":law,
                "DP_calls_returned":c["oracle_DP_calls_returned"],
                "certificate":proof_ref,"counts":dict(c)})
            del p,values,actions,proof
        output.save("worlds/"+name+".json",{
            "schema":"headfree-oracle-world-result-v1","world":name,
            "original_public_world":reader.records["worlds/"+name+".json"],
            "laws":law_reports,"new_graph_or_model_execution":False})
        bump(c,"worlds_completed");del w
    label_proof=program.finish()
    label_ref=output.save("private/FIXED_LABEL_ROOT_REFERENCE.json",label_proof)
    need(len(roots)==64,"exact64 oracle roots")
    groups={}
    for split in ("iid","ood"):
        for law in LAWS:
            selected=[r for r in roots if r["world"].startswith(split+"_") and r["law"]==law]
            need(len(selected)==16,"fixed group size")
            groups[split+"/"+law]={key:str(sum((F(r[key]) for r in selected),F(0))/16)
               for key in ("A_root_exact","head_free_oracle_upper_root_exact","oracle_minus_A_exact",
                           "fixed_label_root_exact","oracle_minus_fixed_label_exact")}
    aggregate={key:str(sum((F(r[key]) for r in roots),F(0))/64)
        for key in ("A_root_exact","head_free_oracle_upper_root_exact","oracle_minus_A_exact",
                    "fixed_label_root_exact","oracle_minus_fixed_label_exact")}
    need(F(aggregate["fixed_label_root_exact"])-F(aggregate["A_root_exact"])==
         F(label_proof["equal_four_group_root_delta_exact"]),"same original label reference")
    return {"roots":roots,"group_means":groups,"equal64_root_average":aggregate,
       "fixed_label_reference":label_ref,
       "certified_Q_objective_interval_if_A_admissible":[aggregate["A_root_exact"],
                                                       aggregate["head_free_oracle_upper_root_exact"]],
       "interval_width_for_actual_weight_optimum":aggregate["oracle_minus_A_exact"],
       "label_to_oracle_gap_is_not_a_Q_optimality_gap":True}
