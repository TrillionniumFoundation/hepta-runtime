"""Two complete original forward arms with explicit independent H audits."""
from fractions import Fraction as F
import struct
import numpy as np
from common import sha
from finite_value import digest, exact_vector

ARMS=("B35","Q26_B35")

def run(models,worlds,Policy,public_features,protocol,progress,partial):
    output={arm:[] for arm in ARMS};reports=[]
    policies={}
    for arm in ARMS:
        progress["policy_constructor_attempts"]+=1
        policies[arm]=Policy(models[arm])
        progress["policy_constructors_completed"]+=1
    for wi,world in enumerate(worlds):
        state_reports={};saved={}
        for arm,parent in (("B35","A"),("Q26_B35","Q26")):
            scores=[];belief=[];logit=[];hidden=[]
            max_logit_error=F(0);max_belief_recovery_error=F(0)
            for si,(state,mask) in enumerate(zip(world["states"],world["masks"],strict=True)):
                progress.update(stage="new_complete_forward",arm=arm,world_index=wi,state_index=si)
                progress["candidate_predict_calls_started"]+=1
                returned=policies[arm].predict(world["public"],state)
                progress["candidate_predict_calls_completed"]+=1
                q=np.asarray(returned["q"],dtype="<f8")
                b=float(returned["belief"]);z=float(returned["logit"])
                if q.shape!=(6,) or not np.isfinite(q).all() or not np.isfinite([b,z]).all() or not 0<=b<=1:
                    raise ValueError("complete prediction domain")
                partial_row=dict(arm=arm,world=wi,state=si,scores=q.tolist(),belief=b,logit=z,hidden_audit=None)
                partial.append(partial_row)
                if not np.array_equal(q[:4].view(np.uint64),world["scores"][parent][si,:4].view(np.uint64)):
                    raise ValueError("STOP or continuation words changed outside B")
                mass,bank=np.asarray(returned["mass"]),np.asarray(returned["bank"])
                pub=np.asarray(public_features(world["public"],state))
                if mass.shape!=(33,) or bank.shape!=(9,) or pub.shape!=(43,) or not np.isfinite(np.r_[pub,mass,bank]).all():
                    raise ValueError("original representation schema")
                progress["hidden_audit_calls_started"]+=1
                n=policies[arm].network
                audit=np.r_[np.tanh(n["w1"]@np.r_[pub,mass,bank]+n["b1"]),1.]
                progress["hidden_audit_calls_completed"]+=1
                partial_row["hidden_audit"]=audit.tolist()
                if audit.shape!=(49,) or not np.array_equal(audit.view(np.uint64),world["H"][si].view(np.uint64)):
                    raise ValueError("fixed hidden words changed")
                label=world["independent_labels"][si]
                terminal_gap=F(float(q[5]))-F(float(q[4]))
                if label*terminal_gap<=0:
                    raise ValueError("actual terminal direction contradicts prescribed B certificate")
                reference=world["B35_exact_logit"][si]
                max_logit_error=max(max_logit_error,abs(F(z)-reference))
                max_belief_recovery_error=max(max_belief_recovery_error,abs(F(b)-(F(float(q[5]))+1)/2))
                scores.append(q);belief.append(b);logit.append(z);hidden.append(audit)
            scores=np.asarray(scores,dtype="<f8")
            beliefs=np.asarray(belief,dtype="<f8");logits=np.asarray(logit,dtype="<f8")
            h=np.asarray(hidden,dtype="<f8")
            actions=np.argmax(np.where(world["masks"],scores,-np.inf),axis=1).astype("<i8")
            saved[arm]=dict(scores=scores,belief=beliefs,logit=logits,hidden_audit=h,actions=actions)
            output[arm].append(saved[arm])
            state_reports[arm]=dict(states=len(scores),actual_score_sha256=sha(scores.tobytes()),
                actual_action_sha256=sha(actions.tobytes()),returned_belief_sha256=sha(beliefs.tobytes()),
                returned_logit_sha256=sha(logits.tobytes()),hidden_audit_sha256=sha(h.tobytes()),
                outside_B_continuation_and_STOP_words_unchanged=True,
                fixed_H_words_unchanged=True,independent_terminal_direction_matches=len(scores),
                maximum_machine_logit_vs_retained_affine_reference_exact=str(max_logit_error),
                maximum_returned_belief_vs_score_implied_exact=str(max_belief_recovery_error),
                reference_is_WSP35_retained_certificate_not_new_matmul=True,
                original_masked_argmax_first_index_ties=True,
                internal_hidden_temporary_captured=False)
        for name in ("belief","logit"):
            if not np.array_equal(saved["B35"][name].view(np.uint64),saved["Q26_B35"][name].view(np.uint64)):
                raise ValueError("same B row changed returned "+name+" across Q arms")
        if not np.array_equal(saved["B35"]["scores"][:,4:].view(np.uint64),saved["Q26_B35"]["scores"][:,4:].view(np.uint64)):
            raise ValueError("same B row changed terminal scores across Q arms")
        reports.append(dict(world_id=world["public"]["id"],arms=state_reports,
                            B_and_QB_belief_logit_terminal_words_identical=True))
    return output,dict(worlds=reports,full_original_predict=True,
        new_full_predict_calls=progress["candidate_predict_calls_completed"],
        independent_hidden_audits=progress["hidden_audit_calls_completed"],
        extra_represent_calls=0,no_affine_surrogate_used_as_complete_predict=True,
        machine_error_observation_is_not_cross_platform_bound=True)
