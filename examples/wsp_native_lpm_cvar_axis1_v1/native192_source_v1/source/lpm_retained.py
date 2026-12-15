# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bind completed actual axis proposal1; never substitute exact-H reference actions."""
from fractions import Fraction as F
from common import need,word,number,digest,first_legal
from lpm_support import GROUPS,ALPHA,exact,bound,bump

B_SOURCE={"bytes":4317,"sha256":"981c84ba42f5dc1f8dd73ddbc823e067ccc1cc1ace578dff947bf3acdc4fe4b0"}
B_PROTOCOL={"bytes":8772,"sha256":"bec862ef95da6621fd61c026d2d45a0b0505f4095a177aa151775d31b1a62775"}
def globals_bound(reader):
    manifest=reader.read("MANIFEST.json")
    complete=reader.read("COMPLETE.json");result=reader.read("RESULTS.json")
    pins=reader.selection["files"]
    need(complete["manifest"]==pins["MANIFEST.json"] and
         complete["results"]==pins["RESULTS.json"] and
         all(manifest["files"][k]==p for k,p in pins.items()
             if k not in ("MANIFEST.json","COMPLETE.json")),"exact original actual manifest links")
    need(complete["status"]==result["status"]=="COMPLETE_ACTUAL_AXIS_PROPOSALS"
         and complete["counts"]==result["counts"],"prior complete actual axis validation")
    need(result["source_seal"]==B_SOURCE and result["protocol"]==B_PROTOCOL
         and result["fixed_reference_proposal_indices"]==[0,1]
         and result["accepted_reference_proposal_index"]==1
         and result["production_adoption"] is False and result["training_steps"]==0,
         "fixed already selected actual proposal1")
    cc=result["counts"]
    expected={"actual_predict_started":45198,"actual_predict_returned":45198,
      "candidate_value_passes":128,"candidate_value_updates":60264,
      "risk_distribution_passes":128,"worlds_read":32,"state_rows_read":15066,
      "all_action_edges_validated":32486,"new_baseline_value_DP":0,
      "new_baseline_risk_DP":0,"model_training_steps":0,"solver_calls":0,
      "native_calls":0,"original_role_reads_completed":232,
      "original_role_reads_started":232,"original_role_bytes":186582561}
    for k,v in expected.items():
        need(type(cc[k]) is int and cc[k]==v,"actual axis counter "+k)
    e=result["candidate_evaluations"]["1"]
    need(e["status"]=="LOCAL_RESEARCH_ACCEPT"
         and e["reference_action_disagreements"]==1
         and e["reference_label_agreement_is_gate"] is False
         and result["all_state_or_individual_root_non_drop_gate"] is False,
         "original scope and real/reference disagreement preserved")
    checkpoint=reader.read("CHECKPOINT_IDENTITIES.json")
    need(checkpoint==result["checkpoint_identities"],"serialized candidate identity")
    p=checkpoint["1"]
    need(p["axis_action"]==2 and p["all_other_content_unchanged"] is True
         and p["actual_delta_exact"]=="-96541551871737311/9223372036854775808"
         and p["gzip"]=={"bytes":162368,"sha256":"cce00df90ac3363ba777d1c0cea4491c91a9d64ce0d64ae6bdf580f95e8e17c0"}
         and p["canonical"]=={"bytes":384439,"sha256":"84686df0b9716ab436078484f54b2e5da7c273e9201e66574e1cf962f9763ee3"},
         "fixed actual READ word bf8480383956717e; no checkpoint decode")
    before=reader.read("NUMERIC_PROFILE_BEFORE.json")
    after=reader.read("NUMERIC_PROFILE_AFTER.json")
    need(before==after,"original complete-forward profile unchanged")
    rr=reader.read("private/ROOT_RISK_DISTRIBUTIONS.json.gz")
    need(set(rr)=={"A","0","1"} and all(set(rr[k])==set(GROUPS) for k in rr),
         "entire original actual root-mixture axes")
    return result,rr,{"checkpoint":p,"actual_source":B_SOURCE,"actual_protocol":B_PROTOCOL,
        "prior_profile_equal":True,"numeric_profile":before,"current_integer_run_is_not_a_model_replay":True,
        "actual_policy_is_authoritative":True,"reference_action_disagreements_preserved":1,
        "original_B4_certificates_reused":False}

def distribution(items,c,key):
    need(type(items) is list and 0<len(items)<=1458,"bounded original root atoms")
    out=[];last=None
    for pair in items:
        need(type(pair) is list and len(pair)==2,"atom pair")
        x,p=map(exact,pair)
        need(p>0 and (last is None or last<x),"sorted unique positive atoms")
        out.append((x,p));last=x;bump(c,key)
    need(sum((p for _,p in out),F(0))==1,"complete exact root mass")
    return tuple(out)

def root_atoms(rr,result,c):
    roots={"A":{},"1":{}};groups={}
    for group in GROUPS:
        tables={}
        for arm in ("A","1"):
            rows=rr[arm][group]
            need(type(rows) is list and len(rows)==16,"sixteen roots before mixing")
            mixture={}
            for i,raw in enumerate(rows):
                world=group.split("/")[0]+"_"+str(i).zfill(2)
                law=group.split("/")[1]
                atoms=distribution(raw,c,"root_atom_terms_"+("A" if arm=="A" else "AXIS1"))
                roots[arm][world+"/"+law]=atoms
                for x,p in atoms:mixture[x]=bound(mixture.get(x,F(0))+p/16)
            need(sum(mixture.values(),F(0))==1,"normalized equal-root mixture")
            mass=F(0);tau=None;remaining=ALPHA;tail=F(0)
            for x,p in sorted(mixture.items()):
                mass+=p
                if arm=="A" and tau is None and mass>=ALPHA:tau=x
                take=min(p,remaining);tail+=x*take;remaining-=take
            need(remaining==0 and (arm!="A" or tau is not None),"complete fixed lower5percent")
            mean=bound(sum((x*p for x,p in mixture.items()),F(0)))
            es=bound(sum((-x*p for x,p in mixture.items() if x<0),F(0)))
            cvar=bound(tail/ALPHA)
            prior=result["root_mixture_risk_metrics"][arm][group]
            need(mean==exact(prior["mean"]) and es==exact(prior["expected_shortfall_at_zero"])
                 and cvar==exact(prior["lower_CVaR_5_percent"]),"retained exact mixture metrics")
            if arm=="A":
                at_tau=bound(sum((max(F(0),tau-x)*p for x,p in mixture.items()),F(0)))
                need(tau-at_tau/ALPHA==cvar,"baseline quantile identity")
            tables[arm]={"tau":tau,"mean":mean,"es0":es,"cvar":cvar}
        groups[group]={"tau_A":tables["A"]["tau"],"A":tables["A"],"AXIS1_exact":tables["1"]}
    return roots,groups

def forward(reader,w,c,check):
    raw=reader.read("private/"+w["name"]+"/ACTUAL_FORWARD.json.gz")
    need(set(raw["actions"])==set(raw["scores"])=={"A","0","1"}
         and raw["all_A_word_gates_pass"] is True
         and raw["independent_H_audit_calls"]==0,"original complete actual forward record")
    n=len(w["states"])
    need(len(raw["actions"]["1"])==len(raw["scores"]["1"])==n
         and raw["actions"]["A"]==w["actions"],"same original complete A and candidate extent")
    for i in range(n):
        if i%32==0:check()
        need(b"".join(word(v) for v in raw["scores"]["A"][i])==w["score_words"][i],
             "actual A score words match retained original")
        scores=raw["scores"]["1"][i]
        need(type(scores) is list and len(scores)==6 and
             type(raw["actions"]["1"][i]) is int,"actual six scores/action")
        numbers=tuple(number(v) for v in scores)
        need(first_legal(numbers,w["masks"][i])==raw["actions"]["1"][i],
             "actual AXIS1 first legal, first-index ties")
        bump(c,"AXIS1_first_tie_rows")
    need(raw["candidate_representation_different_from_A_state_count"]["1"]==0 and
         raw["returned_representation_sha256"]["1"]==
         raw["returned_representation_sha256"]["A"],"retained actual representation identity")
    return raw

def values(reader,w,law,roots,result):
    raw=reader.read("private/"+w["name"]+"/"+law+"_ACTUAL_VALUES_RISK.json.gz")
    need(set(raw)=={"values","all_state_risk_metrics","root_distributions"} and
         all(set(raw[k])=={"0","1"} for k in raw),"original B value/risk axes")
    key=w["name"]+"/"+law
    vals=raw["values"]["1"];metrics=raw["all_state_risk_metrics"]["1"]
    need(len(vals)==len(metrics)==len(w["states"]) and
         vals[0]==result["candidate_evaluations"]["1"]["root_values_exact"][key],
         "retained original primary root")
    need([[str(x),str(p)] for x,p in roots["1"][key]]==raw["root_distributions"]["1"]
         and digest(raw["root_distributions"]["1"])==
         metrics[0]["absolute_terminal_distribution_sha256"],
         "same prior complete candidate root atom law")
    return raw
