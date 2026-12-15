"""Read the original32 complete execution by its fixed232-member SHA manifest."""
from fractions import Fraction as F
from common import need,canonical,digest,sha
from io_contract import ARMS,LAWS,WORLDS,GLOBAL,PRIVATE
import finite_value as finite
def global_evidence(reader,protocol,pins):
    data={name:reader.read(name) for name in GLOBAL}
    complete=data["COMPLETE.json"];result=data["RESULTS.json"]
    need(complete["status"]==result["status"]=="COMPLETE_MEASUREMENT_NO_AUTOMATIC_ADOPTION",
         "original complete fixed32 measurement")
    need(complete["results"]==reader.files["RESULTS.json"],"complete result bytes")
    counts=result["actual_counts"]
    need(counts==complete["actual_counts"] and counts["worlds_completed"]==32
         and counts["states_enumerated"]==15066 and counts["actual_predict_calls"]==60264
         and counts["schedule_generator_calls"]==1 and counts["law_graph_calls"]==64,
         "original full32 actual counters")
    for key in ("LP_QP_calls","gradient_updates","native_calls","parameter_or_scale_search"):
        need(counts[key]==0,"old frozen evaluation had no optimizer")
    need(result["protocol_sha256"]==protocol["original_protocol_sha256"]
         ==data["RUN_STARTED.json"]["protocol_sha256"],"original protocol owner")
    need(data["RUN_STARTED.json"]["source_binding"]["seal_sha256"]==
         protocol["original_source_seal_sha256"],"original source seal owner")
    need(result["frozen_schedules"]==reader.files["FRESH_SCHEDULES.json"],"original schedule receipt")
    candidate=data["CANDIDATES_FROZEN.json"]["identities"]["identities"]["A"]
    need(candidate["canonical_sha256"]==pins["identities"]["A"]["canonical"]["sha256"],
         "same original A parent")
    schedules=data["FRESH_SCHEDULES.json"]
    need(len(schedules)==32 and [x["split"] for x in schedules]==["iid"]*16+["ood"]*16,
         "fixed schedule order")
    return data,schedules

def world(reader,name,schedule,ctx,c):
    import numpy as np
    need(name in WORLDS,"fixed world name")
    row=reader.read("worlds/"+name+".json")
    objects={fn:reader.read("private/"+name+"/"+fn) for fn in PRIVATE}
    x=objects["INPUTS.json"];f=objects["FORWARD.json"]
    need(x["schema"]=="additional-frozen-fit53-new-graph-v1","saved graph schema")
    need(canonical(x["public"])==canonical(schedule["public"]),"original public schedule")
    public=x["public"];states=x["states"];n=len(states)
    need(row["split"]==schedule["split"]==name.split("_")[0],"original world split")
    need(0<n<=25000 and row["states"]==n,"original complete state extent")
    c["states_loaded"]+=n;need(c["states_loaded"]<=15066,"fixed total state count")
    need(len(x["state_keys"])==n and len(set(x["state_keys"]))==n
         and all(key==canonical(s) for key,s in zip(x["state_keys"],states,strict=True)),
         "full-state canonical identity")
    need(digest(x["state_keys"])==row["state_order_sha256"]
         and digest(public)==row["public_sha256"] and public["id"]==row["world_id"],
         "complete world/public/order binding")
    need([s["tick"] for s in states]==sorted(s["tick"] for s in states)
         and canonical(states[0])==canonical(ctx.initial(public)),"original topological root")
    masks=np.asarray(x["masks"],dtype=bool)
    need(masks.shape==(n,6) and masks[:,(0,4,5)].all()
         and sha(masks.astype(np.uint8).tobytes())==row["mask_sha256"],"original masks")
    for i,s in enumerate(states):
        c["legal_mask_checks"]+=1
        need(np.array_equal(masks[i],np.asarray(ctx.legal(public,s),dtype=bool)),
             "original legal function same state")
    need(set(x["raw"])==set(LAWS),"fixed two point laws")
    raw={}
    for law in LAWS:
        original=x["raw"][law]
        need(set(original)=={"edges","terminal_rewards","posterior","probability_sum_error_max"},
             "raw graph exact original four fields")
        raw_error=original["probability_sum_error_max"]
        need(type(raw_error) in (int,float) and np.isfinite(raw_error) and raw_error>=0,
             "finite nonnegative original probability error metadata")
        terminal=np.asarray(original["terminal_rewards"],dtype=np.float64)
        posterior=np.asarray(original["posterior"],dtype=np.float64)
        need(terminal.shape==(n,6) and posterior.shape==(n,)
             and np.isfinite(terminal).all() and np.isfinite(posterior).all()
             and ((posterior>=0)&(posterior<=1)).all(),"finite stored graph words")
        raw[law]={"edges":original["edges"],"terminal_rewards":terminal,"posterior":posterior}
    w={"public":public,"states":states,"masks":masks,"raw":raw}
    for law in LAWS:
        need(finite.validate_graph(w,law)==row["laws"][law]["graph_validation"],
             "original graph validation receipt")
    need(f["complete_original_predict_calls"]==4*n
         and f["separate_hidden_audit_calls"]==0 and f["first_legal_index_tie"] is True,
         "original full Actor provenance")
    scores=np.asarray(f["scores"]["A"],dtype="<f8")
    old_actions=f["actions"]["A"]
    need(len(old_actions)==n and all(type(a) is int and 0<=a<6 for a in old_actions),
         "stored original A action type")
    actions=np.asarray(old_actions,dtype="<i8")
    beliefs=np.asarray(f["returned_belief"]["A"],dtype="<f8")
    logits=np.asarray(f["returned_logit"]["A"],dtype="<f8")
    need(scores.shape==(n,6) and beliefs.shape==(n,) and logits.shape==(n,)
         and np.isfinite(scores).all() and np.isfinite(beliefs).all() and np.isfinite(logits).all(),
         "retained A complete finite readout")
    need(sha(scores.tobytes())==row["full_forward"]["scores_sha256"]["A"]
         and sha(actions.tobytes())==row["full_forward"]["actions_sha256"]["A"],
         "retained A word identities")
    need(np.array_equal(actions,np.argmax(np.where(masks,scores,-np.inf),axis=1)),
         "retained A first-index argmax")
    baseline={"scores":scores,"actions":actions,"belief":beliefs,"logit":logits,
              "representation_sha256":f["returned_representation_sha256"]["A"],"laws":{}}
    for law in LAWS:
        vv=objects[law+"_VALUES.json"];rr=objects[law+"_RISK.json"]
        values=list(map(F,vv["values"]["normalized"]["A"]))
        occ=list(map(F,vv["occupancy"]["A"]))
        metrics=rr["all_state_metrics"]["A"];cdf=rr["root_distributions"]["A"]
        public_arm=row["laws"][law]["arms"]["A"]
        public_risk=row["laws"][law]["secondary_risk"]["arms"]["A"]
        need(len(values)==len(occ)==len(metrics)==n and vv["actions"]["A"]==old_actions,
             "retained A law arrays")
        need(finite.vector_report(values)==public_arm["normalized_value"],
             "retained A normalized value certificate")
        need(all(x>=0 for x in occ) and occ[0]==1
             and finite.digest(list(map(str,occ)))==public_arm["occupancy"]["candidate_occupancy_sha256"],
             "retained A occupancy identity")
        need(risk_digest(metrics)==public_risk["all_state_metrics_sha256"]
             and metrics[0]==public_risk["root"],"retained A risk identity")
        baseline["laws"][law]={"values":values,"occupancy":occ,"risk_metrics":metrics,
             "root_distribution":cdf,"public_arm":public_arm,"public_risk":public_risk}
    return w,baseline,row
def risk_digest(value):return digest(value)
