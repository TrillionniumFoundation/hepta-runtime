"""One genuinely future public world; all frozen models share both evaluator laws."""
from fractions import Fraction as F
import hashlib,struct,time
from common import need,canonical,identity
from limits import (ARM_ORDER,LAWS,MAX_STATES_PER_WORLD,MAX_TOTAL_STATES,
                    PREDICT_CAP,GRAPH_CAP,VALUE_PASS_CAP,VALUE_UPDATE_CAP)
import fixed_value_core as core
import legacy_finite as finite
import legacy_risk as risk

def plain(x):
    if isinstance(x,dict):return {str(k):plain(v) for k,v in x.items()}
    if isinstance(x,(list,tuple)):return [plain(v) for v in x]
    if hasattr(x,"tolist"):return plain(x.tolist())
    if hasattr(x,"item"):return plain(x.item())
    return x
def first(q,mask):
    need(len(q)==len(mask)==6 and all(type(v) is bool for v in mask) and any(mask),"six legal action bits")
    legal=[i for i,b in enumerate(mask) if b]
    best=legal[0]
    for i in legal[1:]:
        if q[i]>q[best]:best=i
    return best
def bits(x):return struct.pack("<d",float(x))
def evaluate(np,ctx,Actor,planning,law_graph,models,item,index,evidence,cost,check):
    check();started=time.monotonic();public=item["public"];split=item["split"]
    tag=split+"_"+f"{index%16:02d}"
    cost["world_enumerations_started"]=cost.get("world_enumerations_started",0)+1
    rows=planning["enumerate_states"](ctx,public,True,MAX_STATES_PER_WORLD)
    pairs=sorted(rows.items(),key=lambda p:p[1]["tick"])
    keys=[k for k,s in pairs];states=[s for k,s in pairs];n=len(states)
    need(0<n<=MAX_STATES_PER_WORLD,"full world state extent")
    cost["states_enumerated"]=cost.get("states_enumerated",0)+n
    need(cost["states_enumerated"]<=MAX_TOTAL_STATES,"complete cohort state cap, no replacement")
    indices={k:i for i,k in enumerate(keys)}
    need(indices[canonical(ctx.initial(public)).decode()]==0,"topological original initial state")
    masks=[[bool(b) for b in ctx.legal(public,s)] for s in states]
    need(all(len(m)==6 and all(m[a] for a in (0,4,5)) for m in masks),"original full terminal mask")
    model_names=[a for a in ARM_ORDER if a!="PG_ACCEPTED_A"]
    need(set(model_names)==set(models),"all eleven pre-entropy models, no outcome filtering")
    actors={a:Actor(models[a]) for a in model_names}
    scores={a:[] for a in model_names};actions={a:[] for a in model_names}
    belief={a:[] for a in model_names};logit={a:[] for a in model_names}
    rep_hash={a:hashlib.sha256() for a in model_names}
    for i,(state,mask) in enumerate(zip(states,masks,strict=True)):
        if i%16==0:check()
        base=None
        for arm in model_names:
            cost["actual_predict_started"]=cost.get("actual_predict_started",0)+1
            need(cost["actual_predict_started"]<=PREDICT_CAP,"fixed11-model fullforward cap")
            r=actors[arm].predict(public,state)
            cost["actual_predict_returned"]=cost.get("actual_predict_returned",0)+1
            q=np.asarray(r["q"],dtype="<f8");mass=np.asarray(r["mass"],dtype="<f8");bank=np.asarray(r["bank"],dtype="<f8")
            need(q.shape==(6,) and mass.shape==(actors[arm].n_grid+2,) and bank.shape==(9,)
                 and np.isfinite(q).all() and np.isfinite(mass).all() and np.isfinite(bank).all(),"original finite complete Actor")
            p=float(r["belief"]);z=float(r["logit"])
            need(np.isfinite(p) and np.isfinite(z) and 0<=p<=1,"finite original belief/logit")
            rep=mass.tobytes()+bank.tobytes()
            nonq=b"".join(q[a:a+1].tobytes() for a in (0,4,5))+bits(p)+bits(z)
            if arm=="A":base=(rep,nonq)
            else:need((rep,nonq)==base,"actual non-Q representation, belief and terminal words unchanged")
            rep_hash[arm].update(rep);values=q.tolist()
            actions[arm].append(first(values,mask));scores[arm].append(values)
            belief[arm].append(p);logit[arm].append(z)
    check()
    root_model=ctx.NumpyPolicy(models["A"])
    fixed_laws={"learned":planning["OwnTableLaw"](root_model,ctx),"independent":ctx.law}
    raw={}
    for law in LAWS:
        cost["law_graph_calls_started"]=cost.get("law_graph_calls_started",0)+1
        need(cost["law_graph_calls_started"]<=GRAPH_CAP,"exactly two fixed evaluator laws per world")
        raw[law]=law_graph(ctx,public,states,indices,ctx.Oracle(public,fixed_laws[law],root_model.confusion))
        cost["law_graph_calls_returned"]=cost.get("law_graph_calls_returned",0)+1
    world={"public":public,"states":states,"masks":masks,"raw":raw}
    evidence.zipped("private/"+tag+"/INPUTS.json.gz",plain(
        {"public":public,"states":states,"state_keys":keys,"masks":masks,"raw":raw}))
    fwd={"actions":actions,"scores":scores,"returned_belief":belief,"returned_logit":logit,
         "returned_representation_sha256":{a:h.hexdigest() for a,h in rep_hash.items()},
         "actual_predict_calls":11*n,"reference_action_or_score_gate":None,
         "baseline_previous_new_world_output_exists":False,"fresh_actual_only":True,
         "PG_ACCEPTED_A_alias":"A","hidden_activation_capture_calls":0}
    evidence.zipped("private/"+tag+"/ACTUAL_FORWARD.json.gz",fwd)
    roots={};root_risk={};reports={}
    for law in LAWS:
        check();normalized=core.prepare_law(plain(raw[law]),states,masks,cost)
        roots[law]={};root_risk[law]={};reports[law]={}
        for arm in model_names:
            check()
            cost["fresh_baseline_value_passes" if arm=="A" else "fresh_candidate_value_passes"]=cost.get("fresh_baseline_value_passes" if arm=="A" else "fresh_candidate_value_passes",0)+1
            vs=core.evaluate(normalized,actions[arm],cost,VALUE_PASS_CAP,VALUE_UPDATE_CAP)
            cost["fresh_baseline_risk_passes" if arm=="A" else "fresh_candidate_risk_passes"]=cost.get("fresh_baseline_risk_passes" if arm=="A" else "fresh_candidate_risk_passes",0)+1
            rr,metrics,dist=risk.evaluate(world,law,actions[arm],vs,finite,cost)
            roots[law][arm]=str(vs[0]);root_risk[law][arm]=dist
            need(F(rr["root"]["absolute_terminal_charge"]["mean"])==
                 vs[0]+F(metrics[0]["expected_fee_roundoff_eta_exact"])+
                 F(metrics[0]["expected_terminal_reward_roundoff_correction_exact"])-
                 F(float(states[0]["charges"])),"primary/risk exact bridge at root")
            evidence.zipped("private/"+tag+"/"+law+"/"+arm+"_VALUES_RISK.json.gz",
                {"actions":actions[arm],"normalized_values_exact":list(map(str,vs)),
                 "risk_all_state_metrics":metrics,"root_distribution":dist,"risk_report":rr})
            reports[law][arm]={"primary_root_exact":str(vs[0]),"risk_root":rr["root"],
                              "changed_actions_from_A":sum(a!=b for a,b in zip(actions[arm],actions["A"],strict=True)),
                              "mean_correction_identity_pass":rr["all_state_mean_correction_identity_pass"]}
        roots[law]["PG_ACCEPTED_A"]=roots[law]["A"]
        root_risk[law]["PG_ACCEPTED_A"]=root_risk[law]["A"]
        reports[law]["PG_ACCEPTED_A"]={"alias":"A","no_extra_DP_or_forward":True}
    cost["worlds_completed"]=cost.get("worlds_completed",0)+1
    public_report={"world":tag,"split":split,"id":public["id"],"states":n,
        "physical_signature_source":"original catalogue exclusion definition","public_sha256":identity(canonical(public))["sha256"],
        "state_order_sha256":identity(canonical(keys))["sha256"],"roots":roots,"laws":reports,
        "fullforward":{a:{"scores_sha256":identity(np.asarray(scores[a],dtype="<f8").tobytes())["sha256"],
                         "actions_sha256":identity(np.asarray(actions[a],dtype="<i8").tobytes())["sha256"],
                         "representation_sha256":rep_hash[a].hexdigest()} for a in model_names},
        "complete_original_Actor_calls":11*n,"hidden_audit_calls":0,"wall_seconds":time.monotonic()-started}
    evidence.save("worlds/"+tag+".json",public_report)
    evidence.save("progress/"+tag+".json",dict(cost))
    return public_report,root_risk
