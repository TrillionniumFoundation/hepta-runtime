"""Exact target-free tick5 common-C action envelopes; no model, graph builder or DP."""
from fractions import Fraction as F
from pathlib import Path
from collections import Counter
import gzip,io,hashlib,struct,math,json
from audit_common import (WORLDS,LAWS,TERMINAL,need,parse,regular_bytes,record,sha,
 canonical,digest,word,number,exact,integer,first_legal,terminal_winner,Ledger)
from audit_view import public_view,state_view,initial_state
GROUPS=("iid/learned","iid/independent","ood/learned","ood/independent")
DERIVED_BITS=1048576
def bound(v):
    need(type(v) is F and max(v.numerator.bit_length(),v.denominator.bit_length())<=DERIVED_BITS,
         "finite derived rational bit budget")
    return v
def rsum(xs):
    # Balanced addition avoids repeatedly combining a huge global denominator.
    a=list(xs)
    if not a:return F(0)
    while len(a)>1:
        a=[bound(a[i]+a[i+1]) if i+1<len(a) else a[i] for i in range(0,len(a),2)]
    return a[0]
def choose(gains,allowed,A):
    need(allowed and A in allowed,"baseline belongs to allowed action set")
    best=max(gains[a] for a in allowed);ties=[a for a in allowed if gains[a]==best]
    chosen=A if A in ties else min(ties)
    return best,ties,chosen
def qualification():
    # Shared action must maximize the sum, not sum law-specific maxima.
    gains={0:F(0),1:(F(1)+F(0))/64,2:(F(0)+F(1))/64}
    need(choose(gains,[0,1,2],0)==(F(1,64),[1,2],1),"toy shared-law maximum")
    # An unreachable negative-advantage member must still remove an action.
    safe=[True,True]
    for adv,d in ((F(1),F(1)),(F(-1),F(0))):
        safe[1]=safe[1] and adv>=0
    need(safe==[True,False] and choose({0:F(0),1:F(1)},[0],0)==(F(0),[0],0),
         "toy all-state protection includes zero-occupancy member")
    # Fixed-score first-index tie excludes the later fixed actuator.
    tw=terminal_winner([0.,-1.,-1.,-1.,0.,-1.],[True]*6)
    need(tw==0 and 4 not in [a for a in range(6) if a in (1,2,3) or a==tw],
         "toy exact terminal first-index")
    need(choose({0:F(0),1:F(0)},[0,1],1)==(F(0),[0,1],1),
         "toy planner ties retain A, not model first-index")
    return 4

def load_producer(binding,pins,c,check):
    pp=pins["producer"]
    def get(role,field):
        c["cached_producer_reads"]+=1
        return parse(regular_bytes(binding[field],pp["files"][role]))
    result=get("RESULTS.json","producer_results")
    manifest=get("OUTPUT_MANIFEST.json","producer_output_manifest")
    safety=get("SAFETY_INPUT_AUDIT.json","producer_safety_audit")
    for n,key in (("RESULTS.json","RESULTS.json"),("SAFETY_INPUT_AUDIT.json","SAFETY_INPUT_AUDIT.json"),
                  ("private/SAFE_ACTIONS.json.gz","SAFE_ACTIONS.json.gz")):
        need(manifest["files"][n]==pp["files"][key],"producer output identity")
    need(result["request_id"]==pp["request_id"] and
         result["source_seal"]["sha256"]==pp["source_seal_sha256"] and
         result["status"]=="CHOSEN_SAFE_WITNESS_CLOSED_COMPARISON_BOX_EXCLUDED",
         "complete original safety owner, old negative result preserved")
    cc=result["counts"]
    for k,v in {"input_binding_complete":1,"safe_T_state_rows":4529,
         "safe_advantage_action_rows":39906,"safe_A_zero_advantage_checks":9058,
         "law_state_rows_completed":30132,"baseline_flow_residual_rows":30132,
         "baseline_value_residual_rows":30132,"source_edges":32486}.items():
        need(cc[k]==v,"original safety count "+k)
    need(safety["all_A_Bellman_and_flow_residuals_zero"] is True and
         safety["safe_class_is_two_normalized_fixed_law_advantage_intersection"] is True and
         safety["new_DP"] is False and
         [x["world"] for x in safety["worlds"]]==list(WORLDS),"retained safety audit chain")
    packed=regular_bytes(binding["safe_actions"],pp["files"]["SAFE_ACTIONS.json.gz"])
    with gzip.GzipFile(fileobj=io.BytesIO(packed)) as f:raw=f.read(8*1024*1024+1)
    need(len(raw)<=8*1024*1024,"bounded saved safe-table gzip")
    c["safe_table_gzip_decodes"]=1;c["safe_table_uncompressed_bytes"]=len(raw)
    saved=parse(raw)
    witness=parse(regular_bytes(binding["witness"],pins["witness"]))
    need(saved["schema"]=="fixed-tick5-common-safe-actions-v1" and
         saved["all_outside_T_actions_fixed_to_A"] is True and
         saved["safety_not_deployment_input"] is True and
         saved["original_objective_owner"]==witness["owner"],"same original finite objective")
    owner=witness["owner"]
    need(owner["original_manifest"]==pins["original_manifest"] and
         owner["original_A_canonical_sha256"]==pins["original_model_canonical"]["sha256"] and
         owner["original_result"]["sha256"]==pins["original_source_owner"]["original_result_sha256"]
         and owner["weights"]=="each of64 world-law roots1/64",
         "A, source occupancy and equal64 objective provenance")
    need(witness["fixed_tick"]==5 and witness["action"]==1 and len(witness["members"])==1 and
         witness["members"][0]["world"]=="iid_00" and witness["members"][0]["state_index"]==245,
         "fixed prior witness is a control, not a new target")
    need([w["world"] for w in saved["worlds"]]==list(WORLDS),"saved32 world order")
    tables={};total=0
    for w in saved["worlds"]:
        rows={}
        for row in w["rows"]:
            i=row["state"];need(type(i) is int and i not in rows and row["tick"]==5,
                                "unique saved tick5 row")
            rows[i]=row;total+=1
        tables[w["world"]]=rows
    need(total==4529,"complete saved4529 coverage")
    return tables,witness,{x["world"]:x for x in safety["worlds"]}

class Registry:
    def __init__(self,c):
        self.c=c;self.entries={};self.order=[]
        self.ledger=Ledger("targetfree-T5-C-membership-v1")
    def add(self,key,world,index,state_hash,mask,scores,A,tstar,row,check):
        if key not in self.entries:
            e={"ordinal":len(self.entries),"key_sha256":sha(key),"key":key,
               "A":A,"mask":tuple(mask),"score_words":b"".join(word(x) for x in scores),
               "safe":list(mask),"actuator":list(mask),"tstar":tstar,"members":[],
               "root_gains":[{} for _ in range(6)]}
            self.entries[key]=e;self.order.append(key)
        e=self.entries[key]
        need(e["mask"]==tuple(mask) and e["score_words"]==b"".join(word(x) for x in scores)
             and e["A"]==A and e["tstar"]==tstar,
             "same C must keep full A words, action, legal mask and terminal winner")
        need(len(self.entries)<=4529,"bounded tick5 classes")
        need(row["A_action"]==A and len(row["safe"])==6 and
             all(type(v) is bool for v in row["safe"]) and
             set(row["advantages_exact"])==set(row["A_root_occupancy_exact"])==set(LAWS),
             "two-law saved row schema")
        adv={};occ={}
        for law in LAWS:
            arr=row["advantages_exact"][law]
            need(type(arr) is list and len(arr)==6,"six exact advantage slots")
            adv[law]=[None if x is None else exact(x) for x in arr]
            occ[law]=exact(row["A_root_occupancy_exact"][law])
            need(0<=occ[law]<=1 and adv[law][A]==0,"retained occupancy domain and A zero advantage")
            self.c["saved_A_zero_advantages_checked"]+=1
        for a in range(6):
            need(all((adv[l][a] is not None)==mask[a] for l in LAWS),"complete legal advantage slots")
            safe=bool(mask[a] and all(adv[l][a]>=0 for l in LAWS))
            need(row["safe"][a] is safe,"saved safe set exactly two-law intersection")
            e["safe"][a]=bool(e["safe"][a] and safe)
            eligible=bool(mask[a] and (a in (1,2,3) or a==tstar))
            e["actuator"][a]=bool(e["actuator"][a] and eligible)
            if mask[a]:
                for law in LAWS:
                    root=world+"/"+law;term=bound(occ[law]*adv[law][a])
                    e["root_gains"][a][root]=bound(e["root_gains"][a].get(root,F(0))+term)
                    self.c["retained_occupancy_advantage_products"]+=1
        need(e["safe"][A] and e["actuator"][A],"A in every common safe/actuator set")
        e["members"].append({"world":world,"state_index":index,"state_key_sha256":state_hash})
        self.ledger.add([world,index,state_hash,e["ordinal"],e["key_sha256"],A])
        self.c["registered_T_rows"]+=1
        return adv,occ
def audit_world(name,inp,old,summary,saved,safety,registry,c,check):
    n=len(inp["states"])
    need(set(inp)=={"schema","public","states","masks","raw","state_keys"} and 0<n<=1024 and
         inp["schema"]=="additional-frozen-fit53-new-graph-v1" and
         n==len(inp["masks"])==len(inp["state_keys"])==summary["states"]==safety["states"],
         "complete original world extent")
    need(summary["split"]==name.split("_")[0] and digest(inp["public"])==summary["public_sha256"],
         "original public world identity")
    keys=inp["state_keys"];need(len(set(keys))==n and digest(keys)==summary["state_order_sha256"],
                              "complete original state order")
    need(canonical(inp["states"][0])==canonical(initial_state()) and
         inp["public"]["id"]==summary["world_id"],"original root and world identity")
    need(old["complete_original_predict_calls"]==4*n and
         old["separate_hidden_audit_calls"]==0 and old["first_legal_index_tie"] is True,
         "original forward owner, not new model calls")
    scores=old["scores"]["A"];actions=old["actions"]["A"]
    need(len(scores)==len(actions)==n,"full original A record")
    pkey=public_view(inp["public"]);ticks=[];mask_bytes=bytearray()
    score_bytes=bytearray();action_bytes=bytearray();matched=set()
    for i,state in enumerate(inp["states"]):
        if i%32==0:check()
        need(canonical(state)==keys[i],"state canonical identity")
        key,legal,tick=state_view(inp["public"],state,pkey)
        need(type(inp["masks"][i]) is list and
             all(type(x) is bool for x in inp["masks"][i]) and
             list(legal)==inp["masks"][i],"source-derived full legal mask")
        need(len(scores[i])==6,"original six-score shape")
        for value in scores[i]:score_bytes.extend(word(value))
        A=integer(actions[i],0,5)
        need(word(scores[i][0])==bytes(8) and first_legal(scores[i],legal)==A,
             "retained STOP word and exact original first-index")
        action_bytes.extend(struct.pack("<q",A));mask_bytes.extend(map(int,legal))
        ticks.append(tick);c["states_loaded"]+=1;c["first_tie_rows"]+=1
        c["legal_mask_rows"]+=1;c["consumed_view_rows"]+=1
        if tick==5:
            need(i in saved,"every original tick5 state has one saved safety row")
            row=saved[i];matched.add(i);tstar=terminal_winner(scores[i],legal)
            registry.add(key,name,i,sha(keys[i].encode()),legal,scores[i],A,tstar,row,check)
            c["terminal_actuator_rows"]+=1
    need(matched==set(saved) and len(matched)==safety["tick5_states"],"exact per-world T coverage")
    need(sha(score_bytes)==summary["full_forward"]["scores_sha256"]["A"] and
         sha(action_bytes)==summary["full_forward"]["actions_sha256"]["A"] and
         sha(mask_bytes)==summary["mask_sha256"],"full original A word and mask hashes")
    need(ticks==sorted(ticks) and set(inp["raw"])==set(LAWS),"fixed ordered two-law states")
    # Topology only: do not normalize probabilities, build a graph, or calculate V/d.
    for law in LAWS:
        raw=inp["raw"][law]
        need(set(raw)=={"edges","terminal_rewards","posterior","probability_sum_error_max"} and
             len(raw["edges"])==len(raw["terminal_rewards"])==len(raw["posterior"])==n,
             "original four-key retained raw-law extent")
        c["retained_raw_graph_JSON_objects"]+=1
        for i,rows in enumerate(raw["edges"]):
            if i%64==0:check()
            need(len(rows)==3,"three stored continuation slots")
            for ai,edges in enumerate(rows):
                need(type(edges) is list and len(edges)<=64,"bounded stored edges")
                need(bool(edges)==bool(inp["masks"][i][ai+1]),"original edge/legal coverage")
                for edge in edges:
                    need(type(edge) in (list,tuple) and len(edge)==3,"stored edge triple")
                    j=integer(edge[1],i+1,n-1)
                    need(ticks[j]==ticks[i]+1,"strict one-tick original DAG")
                    c["topology_edge_checks"]+=1
    roots={}
    for law in LAWS:
        v=summary["laws"][law]["arms"]["A"]["normalized_value"]
        need(v["count"]==n,"A root source belongs to this complete world")
        roots[name+"/"+law]=exact(v["root_exact"])
    c["worlds_completed"]+=1
    return roots,{"world":name,"states":n,"tick5_rows":len(matched),
                  "all_A_words_and_masks_match":True,"all_source_edges_increase_tick_one":True}

def finish(registry,baseline,witness,c,check):
    need(c["worlds_completed"]==32 and c["states_loaded"]==15066 and
         c["registered_T_rows"]==4529 and c["saved_A_zero_advantages_checked"]==9058 and
         c["retained_occupancy_advantage_products"]==39906 and
         c["topology_edge_checks"]==32486 and len(baseline)==64,
         "complete frozen cohort and arithmetic coverage")
    baseline_mean=bound(rsum(baseline.values())/64)
    need(math.isfinite(float(baseline_mean)) and
         word(float(baseline_mean))==word(float("0.15084984416714725")),
         "recover prior reported A mean binary64 display; exact source mean retained")
    witness_key=witness["consumed_view_canonical_json"].encode()
    need(sha(witness_key)==witness["consumed_view_sha256"] and
         witness_key in registry.entries,"original witness same C")
    e0=registry.entries[witness_key];wa=witness["action"]
    expected={(m["world"],m["state_index"],m["state_key_sha256"]) for m in witness["members"]}
    need({(m["world"],m["state_index"],m["state_key_sha256"]) for m in e0["members"]}==expected,
         "same complete prior witness member set")
    for m in witness["members"]:
        for law in LAWS:
            z=m["laws"][law]
            contribution=bound(exact(z["baseline_root_occupancy_exact"])*exact(z["advantage_exact"]))
            need(contribution==exact(z["unweighted_root_delta_contribution_exact"]) and
                 contribution==e0["root_gains"][wa][m["world"]+"/"+law],
                 "existing witness substitution, not new policy evaluation")
            c["existing_witness_product_checks"]+=1
    witness_groups={}
    for group in GROUPS:
        split,law=group.split("/")
        witness_groups[group]=bound(rsum(v for root,v in e0["root_gains"][wa].items()
             if root.startswith(split+"_") and root.endswith("/"+law))/16)
    need({g:str(v) for g,v in witness_groups.items()}==witness["group_mean_root_delta_exact"],
         "existing witness four-group identity")
    witness_delta=bound(rsum(e0["root_gains"][wa].values())/64)
    need(witness_delta==exact(witness["equal_four_group_root_delta_exact"])>0 and
         e0["safe"][wa] and e0["actuator"][wa],"existing positive label-only witness retained")
    names=("common_safe","safe_fixed_terminal_necessary")
    totals={name:{root:F(0) for root in baseline} for name in names}
    families={name:{"changed_classes":0,"utility_tied_classes":0,"positive_class_maxima":0}
              for name in names}
    logical_hash=hashlib.sha256();logical_bytes=0;stream=io.BytesIO()
    membership_count=0
    with gzip.GzipFile(fileobj=stream,mode="wb",mtime=0) as gz:
        for ordinal,key in enumerate(registry.order):
            if ordinal%16==0:check()
            e=registry.entries[key];need(e["ordinal"]==ordinal,"fixed class ordering")
            A=e["A"];membership_count+=len(e["members"])
            gains=[bound(rsum(e["root_gains"][a].values())/64) if e["mask"][a] else None
                   for a in range(6)]
            need(gains[A]==0 and e["safe"][A] and e["actuator"][A],"A zero-gain feasible")
            choices={};allowed={}
            allowed["common_safe"]=[a for a in range(6) if e["mask"][a] and e["safe"][a]]
            allowed["safe_fixed_terminal_necessary"]=[a for a in allowed["common_safe"]
                                                     if e["actuator"][a]]
            for name in names:
                best,ties,a=choose(gains,allowed[name],A)
                need(best>=0 and all(v>=0 for v in e["root_gains"][a].values()),
                     "common-safe choices preserve every state-law")
                need(bound(rsum(e["root_gains"][a].values())/64)==best,
                     "per-class max decomposes into exact root contributions")
                for root,value in e["root_gains"][a].items():
                    totals[name][root]=bound(totals[name][root]+value)
                choices[name]={"allowed_actions":allowed[name],"maximum_equal64_delta_exact":str(best),
                     "all_utility_maximizers":ties,"canonical_action":a,
                     "planner_tie_rule":"retain A if it maximizes; otherwise smallest action index"}
                families[name]["changed_classes"]+=int(a!=A)
                families[name]["utility_tied_classes"]+=int(len(ties)>1)
                families[name]["positive_class_maxima"]+=int(best>0)
                c["class_max_decomposition_checks"]+=1
            need(choices["common_safe"]["maximum_equal64_delta_exact"]==str(
                 max(gains[a] for a in allowed["common_safe"])),"complete maximum")
            item={"class_ordinal":ordinal,"C_sha256":e["key_sha256"],
                  "C_canonical_json":key.decode(),"tick":5,"members":e["members"],
                  "A_action":A,"legal_mask":list(e["mask"]),"common_safe_mask":e["safe"],
                  "fixed_terminal_necessary_mask":e["actuator"],
                  "original_fixed_terminal_first_index_winner":e["tstar"],
                  "action_gains":[None if gains[a] is None else {
                      "action":a,"equal64_delta_exact":str(gains[a]),
                      "unweighted_root_delta_exact":{r:str(v) for r,v in sorted(e["root_gains"][a].items())}}
                      for a in range(6)],
                  "maxima":choices,"absent_root_contribution_means_exact_zero":True}
            raw=(canonical(item)+"\n").encode();logical_bytes+=len(raw)
            need(logical_bytes<=64*1024*1024,"class certificate logical cap")
            logical_hash.update(raw);gz.write(raw);c["class_action_rows"]+=6
    packed=stream.getvalue();need(len(packed)<=12*1024*1024,"class certificate compressed cap")
    need(membership_count==4529 and c["class_action_rows"]==6*len(registry.entries),
         "complete class/member/action coverage")
    public={};private_roots={}
    for name in names:
        delta=bound(rsum(totals[name].values())/64);upper=bound(baseline_mean+delta)
        need(delta>=witness_delta,"target-free envelope includes the fixed positive witness")
        groups={}
        for group in GROUPS:
            split,law=group.split("/")
            roots=[w+"/"+law for w in WORLDS if w.startswith(split+"_")]
            b=bound(rsum(baseline[r] for r in roots)/16)
            d=bound(rsum(totals[name][r] for r in roots)/16)
            groups[group]={"A_mean_exact":str(b),"optimal_delta_exact":str(d),
                           "action_envelope_mean_exact":str(bound(b+d)),
                           "delta_float_display":float(d)}
        need(bound(rsum(bound(F(groups[g]["optimal_delta_exact"])) for g in GROUPS)/4)==delta,
             "four-group and equal64 objective identical")
        public[name]={**families[name],"optimal_delta_exact":str(delta),"delta_float_display":float(delta),
             "action_envelope_mean_exact":str(upper),"mean_float_display":float(upper),
             "four_groups":groups,"all_retained_state_law_non_drop_by_antichain_theorem":True,
             "Q147_parameter_feasibility_proven":False,"actual_F64_candidate_evaluated":False}
        private_roots[name]={r:{"A_root_exact":str(baseline[r]),"delta_exact":str(totals[name][r]),
            "action_envelope_root_exact":str(bound(baseline[r]+totals[name][r]))} for r in sorted(baseline)}
    need(bound(F(public["common_safe"]["optimal_delta_exact"]))>=
         bound(F(public["safe_fixed_terminal_necessary"]["optimal_delta_exact"])),
         "necessary actuator filtering cannot increase optimum")
    certificate={"baseline64_roots_exact":{r:str(v) for r,v in sorted(baseline.items())},
       "A_equal64_mean_exact":str(baseline_mean),"families":private_roots,
       "C_max_decomposition_checks":c["class_max_decomposition_checks"],
       "membership_ledger":registry.ledger.report(),
       "class_records":{"rows":len(registry.entries),"logical_bytes":logical_bytes,
                        "logical_sha256":logical_hash.hexdigest(),"compressed":record(packed)},
       "existing_witness_delta_exact":str(witness_delta),
       "existing_witness_source_substitutions_only":True,"new_DP":False}
    summary={"A_equal64_mean_exact":str(baseline_mean),"A_mean_float_display":float(baseline_mean),
       "T_states":4529,"classes":len(registry.entries),"families":public,
       "prior_label_witness_delta_exact":str(witness_delta),
       "prior_label_witness_delta_float_display":float(witness_delta),
       "target_free":True,"T_outside_policy":"original A","risk_protection_proven":False,
       "new_holdout":False,"all_data_development_exposed":True,
       "common_safe_is_exact_abstract_T_policy_optimum":True,
       "fixed_terminal_filter_is_only_necessary_for_Q147":True,
       "fixed_terminal_filter_requires_nonQ_and_terminal_score_invariance":True,
       "Q147_or_box_reachability_proven":False,
       "H_or_BLAS_error_envelope_proven":False,"original_contract_modified":False,
       "whole_NDU_or_all_tick_policy_optimum":False}
    return packed,certificate,summary
