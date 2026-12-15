"""One new schedule: original full actor, original two laws and retained value code."""
from fractions import Fraction as F
from common import need,sha,digest,save
import hashlib,time
import risk
import finite_value as finite

def evaluate(ctx,Actor,models,public,split,audit,float_dp,progress,protocol,private,check_budget):
    import numpy as np
    started=time.perf_counter()
    check_budget()
    progress["world_enumerations"]+=1
    state_map=audit.p.enumerate_states(ctx,public,True,protocol["limits"]["states_per_world"])
    pairs=sorted(state_map.items(),key=lambda item:item[1]["tick"])
    keys,states=[x[0] for x in pairs],[x[1] for x in pairs]
    n=len(states);progress["states_enumerated"]+=n
    need(n>0 and progress["states_enumerated"]<=protocol["limits"]["total_states"],"complete state budget")
    indices={key:i for i,key in enumerate(keys)}
    need(indices[audit.canonical(ctx.initial(public))]==0,"topological initial state index")
    masks=np.asarray([ctx.legal(public,s) for s in states],dtype=bool)
    need(masks.shape==(n,6) and masks[:,(0,4,5)].all(),"original legal terminal set")
    actors={name:Actor(model) for name,model in models.items()}
    actions={a:[] for a in finite.ARMS};scores={a:[] for a in finite.ARMS}
    beliefs={a:[] for a in finite.ARMS};logits={a:[] for a in finite.ARMS}
    returned={a:hashlib.sha256() for a in finite.ARMS}
    for i,(state,mask) in enumerate(zip(states,masks,strict=True)):
        if i%32==0:check_budget()
        baseline_rep=None
        for arm in finite.ARMS:
            progress["actual_predict_calls"]+=1
            need(progress["actual_predict_calls"]<=4*protocol["limits"]["total_states"],"complete forward budget")
            result=actors[arm].predict(public,state)
            q=np.asarray(result["q"],dtype=np.float64)
            need(q.shape==(6,) and np.isfinite(q).all(),"complete actor six finite scores")
            p=float(result["belief"]);z=float(result["logit"])
            need(np.isfinite(p) and np.isfinite(z) and 0<=p<=1,"actual returned belief domain")
            mass=np.asarray(result["mass"],dtype="<f8");bank=np.asarray(result["bank"],dtype="<f8")
            need(mass.ndim==1 and bank.shape==(9,) and np.isfinite(mass).all()
                 and np.isfinite(bank).all(),"actual returned representation")
            rep=(mass.tobytes(),bank.tobytes())
            if baseline_rep is None:baseline_rep=rep
            need(rep==baseline_rep,"same full-forward returned mass and bank across four arms")
            returned[arm].update(rep[0]);returned[arm].update(rep[1])
            scores[arm].append(q);beliefs[arm].append(p);logits[arm].append(z)
            actions[arm].append(int(np.argmax(np.where(mask,q,-np.inf))))
    scores={a:np.asarray(v,dtype=np.float64) for a,v in scores.items()}
    actions={a:np.asarray(v,dtype=np.int64) for a,v in actions.items()}
    model=ctx.NumpyPolicy(models["A"])
    laws={"learned":audit.p.OwnTableLaw(model,ctx),"independent":ctx.law}
    raw={}
    for law_name,law in laws.items():
        check_budget();progress["law_graph_calls"]+=1
        need(progress["law_graph_calls"]<=64,"two fixed laws per new world")
        raw[law_name]=audit.law_graph(ctx,public,states,indices,ctx.Oracle(public,law,model.confusion))
    world={"public":public,"states":states,"masks":masks,"raw":raw}
    save(private/"INPUTS.json",{"schema":"additional-frozen-fit53-new-graph-v1","public":public,
        "states":states,"masks":masks,"raw":raw,"state_keys":keys})
    save(private/"FORWARD.json",{"actions":actions,"scores":scores,"returned_belief":beliefs,
        "returned_logit":logits,"returned_representation_sha256":{a:x.hexdigest() for a,x in returned.items()},
        "complete_original_predict_calls":4*n,"separate_hidden_audit_calls":0,
        "full_non_head_content_unchanged_verified_before_generation":True,
        "internal_hidden_activation_capture_claim":False,"first_legal_index_tie":True})
    law_reports={}
    for law in laws:
        check_budget()
        machine_values=[]
        def capture_original_float_dp(*args):
            answer=float_dp(*args);machine_values.append(answer.tolist());return answer
        report,values=finite.compare(world,law,actions,scores,capture_original_float_dp,progress)
        need(len(machine_values)==4,"one original floating DP per arm")
        values["original_binary64_values"]={a:v for a,v in zip(finite.ARMS,machine_values,strict=True)}
        for counter in ("exact_normalized_value_world_passes","exact_raw_words_value_world_passes",
                        "original_binary64_DP_world_passes","exact_normalized_root_occupancy_world_passes"):
            need(progress[counter]<=256,"fixed value/occupancy pass budget")
        save(private/(law+"_VALUES.json"),values)
        risk_reports={};metric_vectors={};root_cdfs={};direct_brier={}
        for arm in finite.ARMS:
            check_budget()
            normalized=list(map(F,values["values"]["normalized"][arm]))
            rr,mm,cc=risk.evaluate(world,law,actions[arm],normalized,finite,progress)
            risk_reports[arm]=rr;metric_vectors[arm]=mm;root_cdfs[arm]=cc
            truth=[F(float(x)) for x in raw[law]["posterior"]]
            soft,expected=finite.bernoulli_losses([F(x) for x in beliefs[arm]],truth)
            direct_brier[arm]={"all_state_soft_target_squared_error_exact":str(sum(soft,F(0))/n),
                "all_state_expected_bernoulli_brier_exact":str(sum(expected,F(0))/n),
                "root_expected_bernoulli_brier_exact":str(expected[0]),
                "actual_returned_belief":True,"single_class_brier":True}
        paired={new+"-"+old:risk.paired(metric_vectors[new],metric_vectors[old])
                for new,old in finite.CONTRASTS}
        save(private/(law+"_RISK.json"),{"all_state_metrics":metric_vectors,"root_distributions":root_cdfs,
            "payoff":"terminal Bernoulli +/-1, or STOP0, minus stored terminal charge",
            "normalization":"exact normalized original stored edges","paired":paired})
        report["secondary_risk"]={"arms":risk_reports,"contrasts":paired}
        report["actual_returned_belief_calibration"]=direct_brier
        law_reports[law]=report
    return {"world_id":public["id"],"split":split,"states":n,"public_sha256":digest(public),
        "state_order_sha256":digest(keys),"mask_sha256":sha(masks.astype(np.uint8).tobytes()),
        "full_forward":{"calls":4*n,"representation_words_identical_across_arms":True,
            "scores_sha256":{a:sha(scores[a].astype("<f8").tobytes()) for a in finite.ARMS},
            "actions_sha256":{a:sha(actions[a].astype("<i8").tobytes()) for a in finite.ARMS}},
        "laws":law_reports,"elapsed_seconds":time.perf_counter()-started}
