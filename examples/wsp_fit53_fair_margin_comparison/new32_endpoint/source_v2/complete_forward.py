"""Two new complete original Actor.predict calls per fixed retained state."""
import hashlib,time
from common import need,sha
from io_contract import ARMS
def run(world,baseline,models,Actor,c,check):
    import numpy as np
    actors={a:Actor(models[a]) for a in ARMS};n=len(world["states"])
    scores={a:[] for a in ARMS};actions={a:[] for a in ARMS}
    beliefs={a:[] for a in ARMS};logits={a:[] for a in ARMS}
    hashes={a:hashlib.sha256() for a in ARMS}
    timing={a:{"predict_wall_seconds":0.0,"predict_CPU_seconds":0.0} for a in ARMS}
    for i,(state,mask) in enumerate(zip(world["states"],world["masks"],strict=True)):
        if i%32==0:check()
        prior=None
        for arm in ARMS:
            c["actual_predict_calls_started"]+=1
            need(c["actual_predict_calls_started"]<=30132,"two-arm full-forward budget")
            w0=time.perf_counter();t0=time.process_time()
            out=actors[arm].predict(world["public"],state)
            timing[arm]["predict_wall_seconds"]+=time.perf_counter()-w0
            timing[arm]["predict_CPU_seconds"]+=time.process_time()-t0
            c["actual_predict_calls_returned"]+=1
            q=np.asarray(out["q"],dtype="<f8")
            p=float(out["belief"]);z=float(out["logit"])
            mass=np.asarray(out["mass"],dtype="<f8");bank=np.asarray(out["bank"],dtype="<f8")
            need(q.shape==(6,) and np.isfinite(q).all()
                 and np.isfinite(p) and np.isfinite(z) and 0<=p<=1,
                 "actual complete finite readout")
            need(mass.shape==(int(models[arm]["n_grid"])+2,) and bank.shape==(9,)
                 and np.isfinite(mass).all() and np.isfinite(bank).all(),
                 "actual returned representation extent")
            pair=(mass.tobytes(),bank.tobytes())
            if prior is not None:need(pair==prior,"LP/PG same complete returned representation")
            prior=pair;hashes[arm].update(pair[0]);hashes[arm].update(pair[1])
            need(q[[0,4,5]].tobytes()==baseline["scores"][i,[0,4,5]].tobytes()
                 and np.asarray([p,z],dtype="<f8").tobytes()==
                     np.asarray([baseline["belief"][i],baseline["logit"][i]],dtype="<f8").tobytes(),
                 "retained A terminal scores/Belief/logit word identity")
            scores[arm].append(q);beliefs[arm].append(p);logits[arm].append(z)
            actions[arm].append(int(np.argmax(np.where(mask,q,-np.inf))))
    reports={}
    for arm in ARMS:
        need(hashes[arm].hexdigest()==baseline["representation_sha256"],
             "retained original A whole ordered representation SHA")
        scores[arm]=np.asarray(scores[arm],dtype="<f8")
        actions[arm]=np.asarray(actions[arm],dtype="<i8")
        reports[arm]={"actual_complete_predict_calls":n,**timing[arm],
             "scores_sha256":sha(scores[arm].tobytes()),"actions_sha256":sha(actions[arm].tobytes()),
             "returned_belief_sha256":sha(np.asarray(beliefs[arm],dtype="<f8").tobytes()),
             "returned_logit_sha256":sha(np.asarray(logits[arm],dtype="<f8").tobytes()),
             "returned_representation_sha256":hashes[arm].hexdigest(),
             "returned_representation_matches_retained_A":True,
             "terminal_scores_and_belief_words_match_retained_A":True,
             "internal_H_independently_captured":False}
    return scores,actions,{"arms":reports,"original_A_reused_complete_predict_calls":n,
        "new_original_A_predict_calls":0,"separate_hidden_audit_calls":0}, {
        "scores":scores,"actions":actions,"returned_belief":beliefs,"returned_logit":logits,
        "first_legal_index_tie":True,"complete_new_predict_calls":2*n}
