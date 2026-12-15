"""Only the66 registered raw calls; no native DP oracle and no repeat on errors."""
import api
from common import (K,VALUE_SCALE,need,record,sha,bump,F,encoded)
from certificates import baseline_certificate,changed_certificate,interval_class
class RecordingNative(api.NativeQ32DAG):
    """Capture full returned uint64 before the original raw() postcondition check."""
    def __init__(self,target,binding):
        super().__init__(target,binding);self.last=None
    def _call(self,source,size,output,output_size):
        self.last=None
        status=super()._call(source,size,output,output_size)
        self.last={"status":status,"input_after":bytes(source.raw[:size]),
                   "output":bytes(output.raw[:output_size])}
        return status

def invoke(native,p,arm,index,output,c,check):
    check()
    need(index==c["native_call_intents"],"fixed next call index")
    need(c["native_call_intents"]==native.attempted_calls==
         native.returned_calls==c["native_call_returns"],"no previous incomplete native call")
    graph=p["A_graph"] if arm=="A" else p["label_graph"]
    packet=p["A_packet"] if arm=="A" else p["label_packet"]
    extent=api.output_bytes(len(graph.states))
    bump(c,"native_call_intents")
    intent={"schema":"q32-fixed-policy-native-intent-v1","call":index,"world":p["world"],
            "law":p["law"],"arm":arm,"input":record(packet),"output_extent":extent,
            "native_intent_upper_bound":c["native_call_intents"],"automatic_retry":False}
    output.save("progress/"+f"call_{index:02d}_INTENT.json",intent)
    status=None;raw=None;operation_error=None
    try:
        status,raw,_sentinel=native.raw(packet,extent)
    except BaseException as exc:
        operation_error=exc
    # Counters remain exact when the original wrapper raises after FFI return.
    c["native_call_returns"]=native.returned_calls
    snapshot=native.last
    if snapshot is not None:
        full=snapshot["status"]
        need(type(full) is int and 0<=full<(1<<64),"full unsigned64 status")
        output_ref=output.raw("private/"+f"call_{index:02d}_output.bin",snapshot["output"])
        same=snapshot["input_after"]==packet
        changed_input=None
        if not same:
            changed_input=output.raw("private/"+f"call_{index:02d}_mutated_input.bin",
                                      snapshot["input_after"])
        receipt={"schema":"q32-fixed-policy-native-return-v1","call":index,
            "world":p["world"],"law":p["law"],"arm":arm,
            "full_uint64_status_decimal":str(full),"full_uint64_status_hex":hex(full),
            "input_before":record(packet),"input_after":record(snapshot["input_after"]),
            "input_unchanged":same,"mutated_input_artifact":changed_input,
            "output":output_ref,"expected_success_uint64":str(extent),
            "full_status_equal_to_extent":full==extent,
            "wrapper_attempted":native.attempted_calls,"wrapper_returned":native.returned_calls,
            "raw_operation_error":None if operation_error is None else type(operation_error).__name__}
        output.save("progress/"+f"call_{index:02d}_RETURN.json",receipt)
    if operation_error is not None:raise operation_error
    need(snapshot is not None and status==extent and
         snapshot["status"]==status and snapshot["output"]==raw and
         snapshot["input_after"]==packet,"full native success status and input preservation")
    need(native.attempted_calls==native.returned_calls==c["native_call_intents"],
         "wrapper/caller native counts")
    check();bump(c,"native_output_decodes")
    decoded=api.decode_output(raw,graph)
    labels=p["A_actions"] if arm=="A" else p["label_actions"]
    need(all(p["mapping"][row]==(i,labels[i]) for i,row in
             enumerate(decoded["chosen_action_rows"])),"native row maps to fixed source policy")
    bump(c,"native_output_states",len(decoded["values_raw"]))
    bump(c,"A_calls" if arm=="A" else "changed_label_calls")
    return decoded

def execute(prepared,native,output,c,check,source_proof):
    baselines={};proofs={};changes={};call_index=0
    for i,p in enumerate(prepared):
        decoded=invoke(native,p,"A",call_index,output,c,check);call_index+=1
        cert=baseline_certificate(p,decoded,c,check)
        ref=output.save("private/"+f"{i:02d}_A_CERTIFICATE.json.gz",cert["private"])
        baselines[i]=decoded;proofs[i]=cert
        output.save("progress/"+f"A_{i:02d}_CERTIFIED.json",{
          "world":p["world"],"law":p["law"],"states":len(p["values"]),
          "all_retained_values_contained":True,"certificate":ref})
    for i,p in enumerate(prepared):
        if not p["changed"]:continue
        decoded=invoke(native,p,"LABEL",call_index,output,c,check);call_index+=1
        result=changed_certificate(p,baselines[i],decoded,proofs[i],c,check)
        ref=output.save("private/"+f"{i:02d}_LABEL_CERTIFICATE.json.gz",result["private"])
        result["certificate"]=ref;changes[i]=result
    need(call_index==66 and len(changes)==2,"fixed66 calls completed")
    entries=[];group_intervals={};group_integer={}
    for split in ("iid","ood"):
        for law in ("learned","independent"):
            group_intervals[split+"/"+law]=[F(0),F(0)]
            group_integer[split+"/"+law]=F(0)
    all_changed_integer_non_drop=True
    for i,p in enumerate(prepared):
        group=p["world"].split("_")[0]+"/"+p["law"]
        if p["changed"]:
            result=changes[i];pair=result["paired_root_interval"]
            d_int=result["integer_root_difference"]
            all_changed_integer_non_drop &= result["private"]["all_state_integer_non_drop_observed"]
            candidate_exact=F(p["source_change"]["candidate_root_exact"])
            delta_exact=F(p["source_change"]["source_root_delta_exact"])
            private_certificate=result["certificate"]
        else:
            need(p["A_packet"]==p["label_packet"] and
                 p["A_actions"]==p["label_actions"] and
                 p["alias_is_original_policy_P_b_and_mapping_equality"],
                 "full original source and packet alias recheck")
            pair=(F(0),F(0));d_int=0;candidate_exact=p["values"][0];delta_exact=F(0)
            private_certificate=None
        group_intervals[group][0]+=pair[0]/16
        group_intervals[group][1]+=pair[1]/16
        group_integer[group]+=VALUE_SCALE*F(d_int,K)/16
        entries.append({"world":p["world"],"law":p["law"],"reused_identical_A":not p["changed"],
            "original_A_root_exact":str(p["values"][0]),
            "candidate_root_exact_from_alias_or_antichain":str(candidate_exact),
            "original_root_delta_exact":str(delta_exact),
            "native_integer_root_delta":d_int,"native_original_unit_root_delta":str(VALUE_SCALE*F(d_int,K)),
            "paired_original_root_interval":[str(x) for x in pair],
            "paired_original_root_class":interval_class(*pair),
            "changed_private_certificate":private_certificate})
    aggregate=(sum((z[0] for z in group_intervals.values()),F(0))/4,
               sum((z[1] for z in group_intervals.values()),F(0))/4)
    exact=sum((F(x["original_root_delta_exact"]) for x in entries),F(0))/64
    need(exact==F(source_proof["equal_four_group_root_delta_exact"]) and
         aggregate[0]<=exact<=aggregate[1],"original exact scalar within paired aggregate")
    private={"schema":"q32-66-fixed-label-root-comparison-v1","roots":entries,
       "group_paired_original_intervals":{g:list(map(str,z)) for g,z in group_intervals.items()},
       "group_native_original_unit_delta":{g:str(v) for g,v in group_integer.items()},
       "equal_four_group_exact_source_delta":str(exact),
       "equal_four_group_paired_interval":list(map(str,aggregate)),
       "equal_four_group_paired_class":interval_class(*aggregate),
       "equal_four_group_native_original_unit_delta":str(sum(group_integer.values(),F(0))/4),
       "aggregation":"same original64 roots, each1/64; no new policy selection",
       "candidate_full_V_DP_or_model_evaluation":False}
    summary={"A_graphs_executed":64,"changed_label_graphs_executed":2,"identical_source_aliases":62,
       "all_retained_A_values_contained":True,
       "both_changed_graphs_integer_all_state_non_drop":all_changed_integer_non_drop,
       "changed_root_integer_strictly_positive_count":sum(z["integer_root_difference"]>0
                                                       for z in changes.values()),
       "paired_aggregate_class":interval_class(*aggregate),
       "source_antichain_aggregate_strictly_positive":exact>0,
       "label_policy_is_weight_realized_or_risk_validated":False}
    return private,summary
