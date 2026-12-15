"""World-at-a-time input preparation, all before loading the original native image."""
from common import (WORLDS,LAWS,need,record,bump,action_word_sha)
from world import globals_bound,load_world
from encode import prepare_law
from certificates import prepare_A_bounds
def prepare(reader,program,selection,output,c,check):
    _globals,schedules=globals_bound(reader,selection["pins"])
    del _globals
    prepared=[]
    for wi,(name,schedule) in enumerate(zip(WORLDS,schedules,strict=True)):
        check();bump(c,"worlds_started")
        w=load_world(reader,name,schedule,c,check)
        target=program.world(w);summaries={}
        for law in LAWS:
            p=prepare_law(w,law,target,c,check)
            p["bounds"]=prepare_A_bounds(p,c,check)
            if p["changed"]:
                p["source_change"]=program.changed_proof(w,law,p["rows"],
                                                        p["values"],p["occupancy"])
                bump(c,"changed_label_states",len(p["values"]))
            else:
                del p["rows"]
            del p["occupancy"]
            index=len(prepared);prefix=f"{index:02d}"
            p["A_input_identity"]=output.raw("private/"+prefix+"_A_input.bin",p["A_packet"])
            if p["changed"]:
                p["label_input_identity"]=output.raw("private/"+prefix+"_LABEL_input.bin",
                                                      p["label_packet"])
            else:
                p["label_input_identity"]=p["A_input_identity"]
            prep={"schema":"q32-floor-fixed-policy-prepared-v1","world":name,"law":law,
                "states":len(p["values"]),"source_action_mapping":p["mapping"],
                "A_actions":list(p["A_actions"]),"label_actions":list(target),
                "A_packet":p["A_input_identity"],"label_packet":p["label_input_identity"],
                "source_rows_ledger":p["source_rows_ledger"],
                "retained_A_residual_ledger":p["residual_ledger"],
                "quantum":4294967296,"fixed_scale":16,
                "source_unchanged_alias":not p["changed"],
                "changed_mask_only_two_u64_fields":p["changed"],
                "baseline_bound_columns":["delta_scaled","lower_scaled","upper_scaled",
                                           "kernel_abs_bound_scaled"],
                "baseline_bounds":[list(map(str,z)) for z in p["bounds"]],
                "source_change":p.get("source_change"),
                "private_arrays_are_not_public_artifacts":True}
            prep_id=output.save("private/"+prefix+"_PREPARED.json.gz",prep)
            summaries[law]={"states":len(p["values"]),
               "source_legal_actions":p["source_legal_actions"],"source_edges":p["raw_edges"],
               "A_packet":p["A_input_identity"],"label_packet":p["label_input_identity"],
               "A_action_words":action_word_sha(p["A_actions"]),
               "target_action_words":action_word_sha(p["label_actions"]),
               "prepared_private_certificate":prep_id,
               "source_equal_alias":not p["changed"],
               "original_A_residuals_zero":True,"fixed_scale16_range_and_tick_gates":True}
            prepared.append(p)
        output.save("worlds/"+name+".json",{
            "schema":"q32-floor-world-preparation-v1","world":name,
            "original_world_report":reader.records["worlds/"+name+".json"],
            "laws":summaries,"new_model_forward_or_hidden_extraction":False,
            "current_preparation_native_calls":0})
        bump(c,"worlds_completed")
        output.save("progress/"+f"prepare_{wi:02d}"+".json",{
            "worlds_prepared":wi+1,"counts":dict(c),"native_image_loaded":False})
        del w
    need(len(prepared)==64 and sum(p["changed"] for p in prepared)==2,
         "fixed64 plus2 changed graph schedule")
    source_proof=program.finish()
    source_ref=output.save("private/SOURCE_ANTICHAIN_PROOF.json",source_proof)
    return prepared,source_proof,source_ref
