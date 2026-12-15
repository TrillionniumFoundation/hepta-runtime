"""Only the already selected single-C label program; never select an alternative."""
import hashlib, struct
from fractions import Fraction as F
from oracle_common import (WORLDS,LAWS,need,exact,canonical,sha,action_word_sha,
 regular_bytes,parse,record,bump)
GROUPS=("iid/learned","iid/independent","ood/learned","ood/independent")
class Program:
    def __init__(self,binding,manifest,c):
        self.c=c;self.manifest=manifest;self.seen=[];self.changed=0
        self.global_words=hashlib.sha256();self.deltas={}
        refs=binding["label_program"]
        need(set(refs)=={"witness","plan"},"two fixed private program files")
        obj={}
        for name in ("witness","plan"):
            spec=refs[name];need(set(spec)=={"path","identity"},"program binding fields")
            bump(c,"program_metadata_reads")
            raw=regular_bytes(spec["path"],spec["identity"])
            bump(c,"program_metadata_bytes",len(raw));obj[name]=parse(raw)
        self.cert=obj["witness"];self.plan=obj["plan"]
        a,p=self.cert,self.plan
        need(a["schema"]=="single-antichain-value-witness-v1" and
             p["schema"]=="single-antichain-action-label-plan-v1","program schema")
        need(a["owner"]==p["owner"],"same complete program owner")
        owner=a["owner"]
        need(owner["original_result"]==manifest["files"]["RESULTS.json"]
             and owner["original_manifest"]==binding["original_manifest"]
             and owner["original_A_canonical_sha256"]==
             "a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2",
             "fixed original A/manifest/result owner")
        need(owner["goal"]=="all retained state-law non-drop AND equal-four-group normalized root delta>0"
             and owner["weights"]=="each of64 world-law roots1/64"
             and owner["law"]=="each normalized original point law fixed for whole trajectory",
             "original exact objective inherited")
        need(a["class_ordinal"]==p["class_ordinal"]==245 and
             a["action"]==p["selected_action"]==1 and a["fixed_tick"]==5,
             "fixed previously selected class/action/tick")
        need(a["consumed_view_sha256"]==p["consumed_view_sha256"]
             ==sha(a["consumed_view_canonical_json"].encode()),"fixed consumed-view identity")
        self.key=a["consumed_view_canonical_json"].encode()
        need(len(a["members"])==1,"exact one original witness member")
        m=a["members"][0]
        need(m["world"]=="iid_00" and m["state_index"]==245 and
             m["baseline_action"]==3 and m["selected_action"]==1 and
             set(m["laws"])==set(LAWS),"fixed original witness labels")
        need(a["all_fixed_state_law_values_non_drop_by_theorem"] is True and
             a["new_value_DP_executed"] is False and
             a["head_or_machine_realization_proven"] is False and
             a["risk_evaluated"] is False and a["production"] is False,
             "original witness scope retained")
        need(p["changed_states"]==1 and p["all_states"]==15066 and
             p["weight_candidate_created"] is False and p["production"] is False and
             p["first_index_machine_argmax_of_target_not_evaluated"] is True,
             "fixed label program, not weights")
        need(len(p["worlds"])==32 and [z["world"] for z in p["worlds"]]==list(WORLDS),
             "complete fixed world label order")
        self.rows=dict(zip(WORLDS,p["worlds"],strict=True))
        self.identity={k:refs[k]["identity"] for k in refs}
    def world(self,w):
        name=w["name"];need(name==WORLDS[len(self.seen)],"program world order")
        row=self.rows[name];n=len(w["states"]);target=row["target_actions"]
        need(row["states"]==n and row["original_world_report"]==
             self.manifest["files"]["worlds/"+name+".json"],"original world program link")
        need(row["baseline_actions_word_sha256"]==action_word_sha(w["actions"])==
             w["row"]["full_forward"]["actions_sha256"]["A"],"original A labels")
        need(type(target) is list and len(target)==n and
             row["target_actions_word_sha256"]==action_word_sha(target),"target label words")
        for i,a in enumerate(target):
            bump(self.c,"candidate_label_checks")
            expected=(name=="iid_00" and i==245)
            need((w["views"][i]==self.key)==expected,"whole-cohort fixed C membership")
            need(a==(1 if expected else w["actions"][i]) and w["masks"][i][a],
                 "only fixed legal REPAIR-to-WAIT label change")
            if expected:
                need(w["actions"][i]==3 and w["ticks"][i]==5 and
                     sha(w["state_keys"][i].encode())==
                     self.cert["members"][0]["state_key_sha256"],"fixed source state")
                self.changed+=1
            self.global_words.update(struct.pack("<q",a))
        self.seen.append(name)
        return tuple(target)
    def changed_proof(self,w,law,rows,v,d):
        need(w["name"]=="iid_00" and law not in self.deltas,"one proof per changed law")
        b,edges=rows[245][1]
        bump(self.c,"fixed_label_advantage_checks")
        bump(self.c,"fixed_label_advantage_edge_products",len(edges))
        adv=b+sum((p*v[j] for p,j,_fee in edges),F(0))-v[245]
        m=self.cert["members"][0]["laws"][law]
        need(exact(m["baseline_value_exact"])==v[245] and
             exact(m["baseline_root_occupancy_exact"])==d[245] and
             exact(m["advantage_exact"])==adv and adv>0 and d[245]>0,
             "retained exact positive source advantage")
        delta=d[245]*adv
        need(exact(m["unweighted_root_delta_contribution_exact"])==delta,
             "exact previously witnessed root delta")
        self.deltas[law]=delta
        return {"source_advantage_exact":str(adv),
                "source_A_occupancy_exact":str(d[245]),
                "source_root_delta_exact":str(delta),
                "candidate_root_exact":str(v[0]+delta),
                "source_state":245,"source_old_action":3,"source_new_action":1,
                "same_tick_antichain":True,"new_value_DP":False}
    def finish(self):
        need(self.seen==list(WORLDS) and self.changed==1 and
             self.global_words.hexdigest()==self.plan["all_target_action_words_sha256"],
             "all15066 target words and fixed single change")
        need(set(self.deltas)==set(LAWS),"both fixed-law source witnesses")
        groups={"iid/"+l:self.deltas[l]/16 for l in LAWS}
        groups.update({"ood/"+l:F(0) for l in LAWS})
        need(set(self.cert["group_mean_root_delta_exact"])==set(GROUPS) and
             all(exact(self.cert["group_mean_root_delta_exact"][g])==groups[g] for g in GROUPS),
             "original four group means")
        total=sum(groups.values(),F(0))/4
        need(total==exact(self.cert["equal_four_group_root_delta_exact"]) and total>0,
             "original fixed aggregate strict source gain")
        return {"program":self.identity,"changed_source_states":1,
                "group_mean_root_delta_exact":{g:str(groups[g]) for g in GROUPS},
                "equal_four_group_root_delta_exact":str(total),
                "source_all_state_non_drop":"single changed DAG state, exact advantages nonnegative",
                "weight_or_F64_head_realization":False,"risk_or_generalization_proof":False}
