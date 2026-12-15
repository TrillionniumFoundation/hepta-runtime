"""Shared consumed-view safety intersections and one deterministic label witness."""
from fractions import Fraction as F
import hashlib, struct
from audit_common import (WORLDS,LAWS,need,sha,canonical,bounded_fraction,bump,Ledger)

GROUPS=("iid/learned","iid/independent","ood/learned","ood/independent")

class Registry:
    def __init__(self,c):
        self.c=c;self.classes={};self.order=[];self.worlds=[]
        self.membership_ledger=Ledger("consumed-view-membership-v1")
        self.alternative_ledger=Ledger("all-class-action-alternatives-v1")
        self.selected=None;self.finished=False
    def add_world(self,name,records,public_report,check):
        need(not self.finished and name==WORLDS[len(self.worlds)],"fixed world ingestion order")
        offset=len(self.order)
        ah=hashlib.sha256()
        for index,r in enumerate(records):
            if index%64==0:check()
            need(r["world"]==name and r["index"]==index,"fixed state ingestion order")
            key=r["key"]
            if key not in self.classes:
                ordinal=len(self.classes)
                self.classes[key]={"ordinal":ordinal,"key":key,"key_sha256":sha(key),
                    "tick":r["tick"],"mask":tuple(r["mask"]),"score_words":r["score_words"],
                    "baseline":r["baseline"],"terminal_winner":r["terminal_winner"],
                    "safe":list(r["mask"]),"gains":[[F(0)]*4 for _ in range(6)],
                    "members":[]}
                self.c["observable_classes"]=len(self.classes)
                need(self.c["observable_classes"]<=15066,"class cap")
            e=self.classes[key]
            need(e["tick"]==r["tick"] and e["mask"]==tuple(r["mask"])
                 and e["score_words"]==r["score_words"]
                 and e["baseline"]==r["baseline"]
                 and e["terminal_winner"]==r["terminal_winner"],
                 "equal source-consumed view has inconsistent retained output")
            member={k:r[k] for k in ("world","split","index","state_key_sha256",
                                     "baseline","advantages","occupancy","values")}
            e["members"].append(member);self.order.append((e["ordinal"],member))
            bump(self.c,"class_member_records")
            ah.update(struct.pack("<q",r["baseline"]))
            base_group=0 if r["split"]=="iid" else 2
            for li in range(2):
                for a in range(6):
                    v=r["advantages"][li][a]
                    need((v is not None)==e["mask"][a],"legal advantage coverage")
                    if v is not None:
                        if v<0:e["safe"][a]=False
                        e["gains"][a][base_group+li]=bounded_fraction(
                            e["gains"][a][base_group+li]+r["occupancy"][li]*v/16)
            self.membership_ledger.add([name,index,r["state_key_sha256"],
                e["ordinal"],e["key_sha256"],r["baseline"]])
        self.worlds.append({"world":name,"offset":offset,"states":len(records),
            "baseline_actions_word_sha256":ah.hexdigest(),
            "original_state_report":public_report["input_roles"]["worlds/"+name+".json"]})
    def finish(self,check):
        need(not self.finished and len(self.order)==15066
             and [w["world"] for w in self.worlds]==list(WORLDS),"complete32 registry")
        counts={"illegal":0,"baseline_zero":0,"unsafe_nonbaseline":0,
            "safe_but_terminal_rank_excluded":0,"eligible_nonbaseline_zero":0,
            "eligible_nonbaseline_positive":0,
            "positive_aggregate_but_state_unsafe":0,
            "safe_positive_but_terminal_rank_excluded":0}
        signs={"negative":0,"zero":0,"positive":0}
        for e in self.classes.values():
            if e["ordinal"]%32==0:check()
            base=e["baseline"]
            need(e["safe"][base] and all(x==0 for x in e["gains"][base]),
                 "weak baseline must remain zero-gain safe")
            for a in range(6):
                legal=e["mask"][a]
                actuator=bool(legal and (a in (1,2,3) or a==e["terminal_winner"]))
                safe=e["safe"][a]
                gain=sum(e["gains"][a],F(0))/4 if legal else None
                if legal and safe:
                    need(gain>=0 and all(x>=0 for x in e["gains"][a]),
                         "safe exact gains are nonnegative")
                if not legal:reason="illegal"
                elif a==base:
                    need(actuator and gain==0,"baseline machine actuator and zero gain")
                    reason="baseline_zero"
                elif not safe:
                    reason="unsafe_nonbaseline"
                    if gain>0:counts["positive_aggregate_but_state_unsafe"]+=1
                elif not actuator:
                    reason="safe_but_terminal_rank_excluded"
                    if gain>0:counts["safe_positive_but_terminal_rank_excluded"]+=1
                elif gain==0:reason="eligible_nonbaseline_zero"
                else:
                    need(gain>0,"safe normalized gains cannot be negative")
                    reason="eligible_nonbaseline_positive"
                    if self.selected is None:self.selected=(e,a)
                counts[reason]+=1
                if legal:signs["negative" if gain<0 else "positive" if gain>0 else "zero"]+=1
                self.alternative_ledger.add([e["ordinal"],e["key_sha256"],a,legal,safe,
                    actuator,reason,None if gain is None else str(gain),
                    None if not legal else list(map(str,e["gains"][a]))])
                bump(self.c,"class_action_rows")
        partition=("illegal","baseline_zero","unsafe_nonbaseline",
            "safe_but_terminal_rank_excluded","eligible_nonbaseline_zero",
            "eligible_nonbaseline_positive")
        need(sum(counts[k] for k in partition)==6*len(self.classes)
             and counts["baseline_zero"]==len(self.classes),"complete alternative partition")
        self.finished=True
        return {"schema":"consumed-observable-alternative-summary-v1",
            "classes":len(self.classes),"class_action_rows":self.c["class_action_rows"],
            "partition_counts":{k:counts[k] for k in partition},
            "overlapping_diagnostic_counts":{k:counts[k] for k in counts if k not in partition},
            "all_legal_aggregate_gain_signs":signs,
            "weak_baseline_feasible_for_every_class":True,
            "weak_baseline_strict_improvement":False,
            "deterministic_strict_witness_exists":self.selected is not None,
            "selection_rule":"first class occurrence in fixed world/state order, then action0..5",
            "membership_ledger":self.membership_ledger.report(),
            "all_alternatives_ledger":self.alternative_ledger.report(),
            "outcome":"VALUE_LABEL_PLAN_ONLY_HEAD_AND_F64_UNPROVEN"
                if self.selected is not None else "NO_SINGLE_CONSUMED_CLASS_STRICT_WITNESS",
            "no_witness_does_not_prove_global_policy_or_Q147_infeasibility":True,
            "randomized_policy_search":False}
    def selected_artifacts(self,owner,check):
        need(self.finished,"finish all alternatives before selection materialization")
        if self.selected is None:return None
        e,a=self.selected
        selected_members=[]
        for k,m in enumerate(e["members"]):
            if k%64==0:check()
            bump(self.c,"witness_member_rows_materialized")
            rows={}
            for li,law in enumerate(LAWS):
                v=m["advantages"][li][a]
                need(v is not None and v>=0,"selected class universally weak safe")
                rows[law]={"baseline_value_exact":str(m["values"][li]),
                    "baseline_root_occupancy_exact":str(m["occupancy"][li]),
                    "advantage_exact":str(v),
                    "unweighted_root_delta_contribution_exact":str(m["occupancy"][li]*v)}
            selected_members.append({"world":m["world"],"state_index":m["index"],
                "state_key_sha256":m["state_key_sha256"],"baseline_action":m["baseline"],
                "selected_action":a,"laws":rows})
        group_delta={g:str(e["gains"][a][i]) for i,g in enumerate(GROUPS)}
        total=sum(e["gains"][a],F(0))/4
        need(total>0,"strict original aggregate witness")
        cert={"schema":"single-antichain-value-witness-v1","owner":owner,
            "class_ordinal":e["ordinal"],"consumed_view_sha256":e["key_sha256"],
            "consumed_view_canonical_json":e["key"].decode(),
            "fixed_tick":e["tick"],"action":a,"members":selected_members,
            "group_mean_root_delta_exact":group_delta,
            "equal_four_group_root_delta_exact":str(total),
            "antichain_certificate":"equal tick; every checked continuation edge increases tick by1",
            "proof":"outside this class original A; on class every law advantage>=0;"
                    "root delta is retained A occupancy times class advantage",
            "all_fixed_state_law_values_non_drop_by_theorem":True,
            "new_value_DP_executed":False,"head_or_machine_realization_proven":False,
            "risk_evaluated":False,"production":False}
        target_worlds=[];changed=0;global_h=hashlib.sha256()
        for w in self.worlds:
            check();labels=[];hh=hashlib.sha256()
            block=self.order[w["offset"]:w["offset"]+w["states"]]
            for j,(ci,m) in enumerate(block):
                if j%64==0:check()
                bump(self.c,"label_plan_rows_materialized")
                need(m["world"]==w["world"] and m["index"]==j,"target plan state order")
                aa=a if ci==e["ordinal"] else m["baseline"]
                labels.append(aa);changed+=int(aa!=m["baseline"])
                bb=struct.pack("<q",aa);hh.update(bb);global_h.update(bb)
            target_worlds.append({"world":w["world"],"states":w["states"],
                "original_world_report":w["original_state_report"],
                "baseline_actions_word_sha256":w["baseline_actions_word_sha256"],
                "target_actions":labels,"target_actions_word_sha256":hh.hexdigest()})
        need(changed==len(e["members"]) and changed>0,"exact nonbaseline class-only changes")
        plan={"schema":"single-antichain-action-label-plan-v1","owner":owner,
            "class_ordinal":e["ordinal"],"consumed_view_sha256":e["key_sha256"],
            "selected_action":a,"changed_states":changed,"all_states":15066,
            "worlds":target_worlds,"all_target_action_words_sha256":global_h.hexdigest(),
            "first_index_machine_argmax_of_target_not_evaluated":True,
            "weight_candidate_created":False,"production":False}
        return cert,plan
