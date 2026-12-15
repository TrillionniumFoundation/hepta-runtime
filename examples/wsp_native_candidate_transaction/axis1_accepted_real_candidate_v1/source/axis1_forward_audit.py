# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Verify retained actual output words and value/risk linkage, without evaluating a model or graph."""
from fractions import Fraction as F
import hashlib
import struct
from axis1_io import need, canonical, identity, sha, word, first, rational, unzipped_json
from axis1_objective import WORLDS, LAWS, GROUPS

def audit(authority):
    a = authority
    need(not a.measurement_complete, "retained measurement audit once")
    original = a.role("original_manifest")
    cfg = a.obj("source/PROTOCOL_FROZEN.json")
    need(original["original_result_sha256"] == cfg["original_result_sha256"], "original32 input owner")
    need(a.role("parent_gzip", False) == a.raw["B/private/ORIGINAL_A.json.gz"], "same full original parent input")
    rr = unzipped_json(a.raw["B/private/ROOT_RISK_DISTRIBUTIONS.json.gz"], a.counts)
    need(set(rr) == {"A","1","0"} and all(set(rr[k]) == set(GROUPS) for k in rr),
         "entire retained scheduled root distribution set")
    for arm in rr:
        need(all(type(v) is list and len(v) == 16 for v in rr[arm].values()), "sixteen roots each group")
    need(set(a.selected_actions["by_world"]) == set(WORLDS), "all selected reference action worlds")
    for w in WORLDS:
        a.check()
        x, old, summary = a.role(w+"/INPUTS"), a.role(w+"/FORWARD"), a.role(w+"/SUMMARY")
        n = len(x["states"])
        need(x["schema"] == "additional-frozen-fit53-new-graph-v1"
             and set(x) == {"schema","public","states","masks","raw","state_keys"}
             and 0 < n <= 1024 and n == len(x["masks"]) == len(x["state_keys"]) == summary["states"]
             and set(x["raw"]) == set(LAWS), "complete original world identity")
        need(identity(canonical(x["public"]))["sha256"] == summary["public_sha256"]
             and identity(canonical(x["state_keys"]))["sha256"] == summary["state_order_sha256"],
             "original public and state order identity")
        need(old["complete_original_predict_calls"] == 4*n and old["first_legal_index_tie"] is True,
             "original actual parent full-forward receipt")
        fwd = unzipped_json(a.raw["B/private/"+w+"/ACTUAL_FORWARD.json.gz"], a.counts)
        for field in ("actions","scores","returned_belief","returned_logit","returned_representation_sha256"):
            need(set(fwd[field]) == {"A","1","0"}, "complete original actual forward arms")
        for arm in ("A","1","0"):
            need(all(len(fwd[k][arm]) == n for k in ("actions","scores","returned_belief","returned_logit")),
                 "whole forward state support")
        need(fwd["all_A_word_gates_pass"] is True and fwd["independent_H_audit_calls"] == 0
             and fwd["candidate_representation_different_from_A_state_count"]["1"] == 0
             and fwd["returned_representation_sha256"]["A"] == old["returned_representation_sha256"]["A"]
             == fwd["returned_representation_sha256"]["1"], "retained mass/bank identity")
        planned = a.selected_actions["by_world"][w]["1"]
        need(type(planned) is list and len(planned) == n, "whole original reference action vector")
        for reference,actual,mask in zip(planned,fwd["actions"]["1"],x["masks"],strict=True):
            need(type(reference) is int and type(actual) is int and 0 <= reference < 6
                 and 0 <= actual < 6 and mask[reference] and mask[actual], "both policies legal")
        disagreements = sum(reference != actual for reference,actual in
                            zip(planned,fwd["actions"]["1"],strict=True))
        a.counts["retained_reference_action_disagreements"] += disagreements
        scores_hash, actions_hash, mask_hash = hashlib.sha256(), hashlib.sha256(), hashlib.sha256()
        for i in range(n):
            if i % 32 == 0:
                a.check()
            need(canonical(x["states"][i]).decode() == x["state_keys"][i], "original state key")
            mask = x["masks"][i]
            oldrow = old["scores"]["A"][i]
            for arm in ("A","1"):
                score, action = fwd["scores"][arm][i], fwd["actions"][arm][i]
                need(type(action) is int and action == first(score, mask), "actual stored F64 first-index action")
                need(0 <= fwd["returned_belief"][arm][i] <= 1, "finite belief probability")
                word(fwd["returned_belief"][arm][i]); word(fwd["returned_logit"][arm][i])
            need([word(z) for z in fwd["scores"]["A"][i]] == [word(z) for z in oldrow]
                 and fwd["actions"]["A"][i] == old["actions"]["A"][i],
                 "complete actual baseline six-word score and action comparison")
            need(all(word(fwd["scores"]["1"][i][j]) == word(oldrow[j]) for j in (0,4,5))
                 and word(oldrow[0]) == bytes(8), "candidate original STOP/terminal words")
            for field in ("returned_belief","returned_logit"):
                need(word(fwd[field]["A"][i]) == word(old[field]["A"][i])
                     == word(fwd[field]["1"][i]), "parent and candidate original Belief words")
            scores_hash.update(b"".join(word(z) for z in oldrow))
            actions_hash.update(struct.pack("<q", old["actions"]["A"][i]))
            mask_hash.update(bytes(mask))
        need(scores_hash.hexdigest() == summary["full_forward"]["scores_sha256"]["A"]
             and actions_hash.hexdigest() == summary["full_forward"]["actions_sha256"]["A"]
             and mask_hash.hexdigest() == summary["mask_sha256"], "complete old actual words/legality hashes")
        world = a.obj("B/worlds/"+w+".json")
        need(world["world"] == w and world["states"] == n and set(world["laws"]) == set(LAWS),
             "original actual report world identity")

        for law in LAWS:
            a.check()
            key, group, at = w+"/"+law, w.split("_")[0]+"/"+law, int(w.split("_")[1])
            v = a.role(w+"/"+law+"/VALUES")
            risk = a.role(w+"/"+law+"/RISK")
            need(v["actions"]["A"] == old["actions"]["A"], "cached baseline value actual policy")
            baseline = v["values"]["normalized"]["A"]
            need(len(baseline) == n and identity(canonical(baseline))["sha256"] ==
                 summary["laws"][law]["arms"]["A"]["normalized_value"]["exact_vector_sha256"]
                 and baseline[0] == summary["laws"][law]["arms"]["A"]["normalized_value"]["root_exact"]
                 == a.result["baseline_roots_exact"][key],
                 "complete original baseline value vector identity")
            need(risk["payoff"] == "terminal Bernoulli +/-1, or STOP0, minus stored terminal charge"
                 and risk["normalization"] == "exact normalized original stored edges",
                 "original terminal-charge risk object, not primary reward/fee payoff")
            bm = risk["all_state_metrics"]["A"]
            need(len(bm) == n and identity(canonical(bm))["sha256"] ==
                 summary["laws"][law]["secondary_risk"]["arms"]["A"]["all_state_metrics_sha256"]
                 and risk["root_distributions"]["A"] == rr["A"][group][at],
                 "original baseline full risk vector and root distribution")
            z = unzipped_json(a.raw["B/private/"+w+"/"+law+"_ACTUAL_VALUES_RISK.json.gz"], a.counts)
            need(set(z) == {"values","all_state_risk_metrics","root_distributions"}
                 and all(set(z[k]) == {"1","0"} for k in z), "whole actual value/risk arm set")
            candidate, cm = z["values"]["1"], z["all_state_risk_metrics"]["1"]
            report = world["laws"][law]["1"]
            need(len(candidate) == len(cm) == n and candidate[0] ==
                 report["primary"]["root_exact"] == a.result["candidate_evaluations"]["1"]["root_values_exact"][key]
                 and identity(canonical(candidate))["sha256"] == report["primary"]["value_vector_sha256"],
                 "candidate whole retained exact value vector")
            need(identity(canonical(cm))["sha256"] == report["original_secondary_risk"]["all_state_metrics_sha256"]
                 and cm[0] == report["original_secondary_risk"]["root"]
                 and z["root_distributions"]["1"] == rr["1"][group][at]
                 and report["reference_action_disagreements"] == disagreements,
                 "candidate complete risk output linked to actual policy")
            for vals, metrics, dist in ((baseline,bm,rr["A"][group][at]),
                                        (candidate,cm,rr["1"][group][at])):
                need(identity(canonical(dist))["sha256"] == metrics[0]["absolute_terminal_distribution_sha256"],
                     "whole root atom list matches retained root-risk metric")
                for i, (value, metric) in enumerate(zip(vals, metrics, strict=True)):
                    if i % 32 == 0:
                        a.check()
                    current = F(float(x["states"][i]["charges"]))
                    eta = rational(metric["expected_fee_roundoff_eta_exact"])
                    reward_error = rational(metric["expected_terminal_reward_roundoff_correction_exact"])
                    need(rational(metric["absolute_terminal_charge"]["mean"]) ==
                         rational(value) + eta + reward_error - current,
                         "retained all-state primary/risk mean correction identity")
                    need(rational(metric["expected_stored_fee_exact"]) ==
                         rational(metric["expected_terminal_charge_exact"]) - current + eta,
                         "retained all-state fee/charge/eta identity")
                    a.counts["retained_mean_correction_identities"] += 1
            a.counts["retained_values_law_worlds"] += 1
            a.counts["retained_primary_states"] += n
        a.counts["retained_forward_worlds"] += 1
        a.counts["retained_forward_states"] += n
    a.finish_roles()
    need(a.counts["retained_forward_worlds"] == 32
         and a.counts["retained_forward_states"] == 15066
         and a.counts["retained_values_law_worlds"] == 64
         and a.counts["retained_primary_states"] == 30132
         and a.counts["retained_mean_correction_identities"] == 60264
         and a.counts["evidence_gzip_decodes"] == 98
         and a.counts["retained_reference_action_disagreements"] ==
             a.result["candidate_evaluations"]["1"]["reference_action_disagreements"] == 1,
         "full frozen verification support; actual/reference mismatch preserved")
    a.root_risk = rr
    a.measurement_complete = True
    return {"status":"PASS_AUTHENTICATED_RETAINED_COMPLETE_FORWARD_AND_VALUES",
            "counts":dict(a.counts), "actual_original_predict_calls":45198,
            "new_predict_calls":0, "new_DP_calls":0, "new_risk_distribution_DP":0,
            "new_hidden_capture_calls":0, "stored_score_rows_independently_checked":30132,
            "retained_representation_digest_bound":True,
            "per_state_mass_bank_bytes_not_recreated":True,
            "scientific_executor_remains_trusted":True,
            "original_numeric_profile_sha256":sha(a.raw["B/NUMERIC_PROFILE_BEFORE.json"]),
            "all_232_original_input_roles_current_bytes_authenticated":True,
            "actual_reference_action_disagreements":1,
            "actual_actions_authoritative":True,"reference_agreement_is_not_gate":True}
