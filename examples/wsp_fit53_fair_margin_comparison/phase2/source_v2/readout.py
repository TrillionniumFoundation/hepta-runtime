"""Retained-H Q readout; not the original 85-input full forward."""
from fractions import Fraction as F
import struct
from common import Refusal, canonical, sha
from exact import first_tie_pass

ARMS = ("A", "direct_lp", "projected_supergradient")

def first_action(scores, mask):
    ids = [a for a, legal in enumerate(mask) if legal]
    if not ids: raise Refusal("empty mask")
    return max(ids, key=lambda a: scores[a])

def policy_sha(actions):
    return sha(struct.pack("<" + "q"*len(actions), *actions))

def replay(world, heads, counters):
    import numpy as np
    H, masks = world["H"], world["masks"]
    n = len(H)
    hidden = np.ascontiguousarray(H[:, :48], dtype=np.float64)
    exact_H = [[F(float(x)) for x in row] for row in H]
    if tuple(heads) != ARMS or hidden.shape != (n,48):
        raise Refusal("readout order/shape")
    policies, public, private = {}, {}, {}
    for arm in ARMS:
        head = heads[arm]
        W = np.asarray([row[:48] for row in head[:3]],dtype=np.float64,order="C")
        bias = np.asarray([row[48] for row in head[:3]],dtype=np.float64)
        if W.shape!=(3,48) or bias.shape!=(3,) or not np.isfinite(W).all() or not np.isfinite(bias).all():
            raise Refusal("Q head domain")
        counters["readout_matmul_started"] += 1
        with np.errstate(over="raise",invalid="raise",under="ignore"):
            q = hidden @ W.T
        counters["readout_matmul_completed"] += 1
        counters["readout_bias_add_started"] += 1
        with np.errstate(over="raise",invalid="raise",under="ignore"):
            q = q + bias
        counters["readout_bias_add_completed"] += 1
        if q.shape!=(n,3) or q.dtype!=np.float64 or not np.isfinite(q).all():
            raise Refusal("readout result")
        scores = np.array(world["base_scores"],dtype=np.float64,copy=True,order="C")
        scores[:,1:4] = q
        machine = np.argmax(np.where(masks,scores,-np.inf),axis=1).tolist()
        counters["binary64_first_tie_state_checks"] += n
        exact_head = [[F(float(x)) for x in row] for row in head[:3]]
        ideal, exact_q, errors = [], [], []
        stable = machine_ties = ideal_ties = 0
        for i,(hf,row,mask) in enumerate(zip(exact_H,scores,masks,strict=True)):
            counters["exact_readout_states_started"] += 1
            exact = [sum((x*w for x,w in zip(hf,theta,strict=True)),F(0)) for theta in exact_head]
            counters["exact_Q_dot_products_completed"] += 3
            real = [F(float(x)) for x in row]
            for a in (1,2,3): real[a] = exact[a-1]
            observed = [F(float(x)) for x in row]
            error = [abs(x-y) for x,y in zip(observed,real,strict=True)]
            ids = [a for a,legal in enumerate(mask) if legal]
            chosen, actual = first_action(real,mask),first_action(observed,mask)
            if actual!=machine[i]: raise AssertionError("binary64 first-tie")
            ideal.append(chosen);exact_q.append(list(map(str,exact)))
            errors.append([str(error[a]) for a in (1,2,3)])
            proved = all(first_tie_pass(chosen,rival,real[chosen]-real[rival]-error[chosen]-error[rival])
                         for rival in ids if rival!=chosen)
            stable += int(proved)
            if proved and actual!=chosen: raise AssertionError("posterior exact-error order certificate")
            machine_ties += int(sum(observed[a]==observed[actual] for a in ids)>1)
            ideal_ties += int(sum(real[a]==real[chosen] for a in ids)>1)
            counters["exact_readout_states_completed"] += 1
        mismatch = sum(a!=b for a,b in zip(machine,ideal,strict=True))
        public[arm] = {
            "states":n,"binary64_policy_sha256":policy_sha(machine),"exact_real_policy_sha256":policy_sha(ideal),
            "binary64_score_sha256":sha(scores.astype("<f8",copy=False).tobytes()),
            "exact_real_Q_sha256":sha(canonical(exact_q)),"posterior_error_sha256":sha(canonical(errors)),
            "maximum_observed_Q_error_exact":str(max(F(e) for row in errors for e in row)),
            "exact_real_vs_binary64_action_disagreements":mismatch,
            "posterior_error_certified_equal_policy_states":stable,
            "binary64_top_tie_states":machine_ties,"exact_real_top_tie_states":ideal_ties,
            "changes_from_retained_A":sum(a!=int(b) for a,b in zip(machine,world["baseline_actions"],strict=True)),
            "changes_from_fixed_target":sum(a!=int(b) for a,b in zip(machine,world["target"],strict=True)),
            "terminal_0_4_5_words_retained":True,"Belief_head_recomputed":False,
            "exact_real_policy_value_status":"IDENTICAL_BY_ACTION_IDENTITY" if mismatch==0 else "NOT_EVALUATED",
            "error_scope":"Exact posterior discrepancy on observed outputs; not an assumed IEEE/GEMV a priori bound.",
            "full_85_input_forward":"NOT_RUN","independent_H_audit":"NOT_RUN"}
        policies[arm] = machine
        private[arm] = {"machine_actions":machine,"exact_real_actions":ideal,"exact_real_Q":exact_q,
                        "observed_Q_error_exact":errors,"score_bytes":scores.astype("<f8",copy=False).tobytes()}
    return policies,public,private
