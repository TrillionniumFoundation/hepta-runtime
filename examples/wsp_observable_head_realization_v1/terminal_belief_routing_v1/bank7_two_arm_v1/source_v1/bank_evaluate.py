"""Two fixed routed policies on retained graphs; no graph generation or Actor calls."""
from bank_common import *
from actor_capture import belief_key
from route_bank7 import route_original_return
import finite_value as finite
import risk

class RewardRows:
    """Tuple indexing over the original JSON F64 values, without recomputation."""
    def __init__(self,rows):
        self.rows=rows
    def __len__(self):
        return len(self.rows)
    def __getitem__(self,key):
        return self.rows[key[0]][key[1]] if isinstance(key,tuple) else self.rows[key]

def admit_routes(captures,output):
    valid={a:True for a in ARMS};invalid={a:{"count":0,"first":None} for a in ARMS}
    for world in WORLDS:
        data=captures[world]
        for i,(tick,bank) in enumerate(zip(data["ticks"],data["bank9"],strict=True)):
            p=bank[7]
            for arm in ARMS:
                if (arm=="BANK7_ALL" or tick==6) and not 0<=p<=1:
                    valid[arm]=False;invalid[arm]["count"]+=1
                    if invalid[arm]["first"] is None:
                        invalid[arm]["first"]={"world":world,"row":i,"bank7_word":word(p).hex()}
    output.save("private/ROUTE_DOMAIN.json.gz",invalid)
    return valid,{a:{"admitted":valid[a],"invalid_active_states":invalid[a]["count"]} for a in ARMS}

def routed_world(world,data,valid,c):
    result={}
    for arm in ARMS:
        if not valid[arm]:
            continue
        rr={"scores":[],"actions":[],"belief":[]}
        for i,(state,mask) in enumerate(zip(world["states"],world["masks"],strict=True)):
            original={"q":data["scores"][i],"bank":data["bank9"][i],
                      "belief":data["belief"][i],"logit":data["neural_logit"][i]}
            r=route_original_return(original,state["tick"],mask,arm)
            if arm=="BANK7_T6" and state["tick"]!=6:
                need(r["action"]==data["actions"][i],"T6 arm unchanged prefix actions")
            rr["scores"].append(r["scores"]);rr["actions"].append(r["action"])
            rr["belief"].append(r["routed_belief"]);bump(c,"route_state_rows")
        result[arm]=rr
    return result

def prepare_world(x):
    need(set(x["raw"])==set(LAWS),"two original fixed laws")
    for law in LAWS:
        raw=x["raw"][law]
        need(set(raw)=={"edges","terminal_rewards","posterior","probability_sum_error_max"},
             "all four original raw graph fields retained")
        need(number(raw["probability_sum_error_max"])>=0,"finite original mass-error metadata")
        n=len(x["states"])
        need(len(raw["posterior"])==n and len(raw["terminal_rewards"])==n,
             "posterior/reward extent")
        need(all(0<=number(p)<=1 for p in raw["posterior"]),"original posterior domain")
        need(all(type(row) is list and len(row)==6 for row in raw["terminal_rewards"]),
             "original reward rows")
        raw["terminal_rewards"]=RewardRows(raw["terminal_rewards"])
    return {"public":x["public"],"states":x["states"],"masks":x["masks"],"raw":x["raw"]}

def checked_baseline(private_values,private_risk,public_report,actions,n):
    base=list(map(exact,private_values["values"]["normalized"]["A"]))
    d=list(map(exact,private_values["occupancy"]["A"]))
    metrics=private_risk["all_state_metrics"]["A"]
    need(len(base)==len(d)==len(metrics)==n and private_values["actions"]["A"]==actions,
         "retained A policy/value/risk extent")
    need(all(0<=v<=1 for v in d) and d[0]==1,"retained A DAG occupancy domain")
    old=public_report["arms"]["A"]
    need(str(base[0])==old["normalized_value"]["root_exact"] and
         digest(list(map(str,base)))==old["normalized_value"]["exact_vector_sha256"] and
         digest(list(map(str,d)))==old["occupancy"]["candidate_occupancy_sha256"],
         "public/private A values and occupancy identity")
    risk_report=public_report["secondary_risk"]["arms"]["A"]
    need(digest(metrics)==risk_report["all_state_metrics_sha256"] and
         metrics[0]==risk_report["root"],"public/private A risk identity")
    return base,d,metrics,old

def calibration(prob,truth,d,new_d):
    soft,expected=finite.bernoulli_losses([fword(p) for p in prob],[fword(p) for p in truth])
    return {"actual_routed_probability_not_score_reconstruction":True,
        "all_state_soft_squared_error_exact":str(sum(soft,F(0))/len(soft)),
        "all_state_expected_bernoulli_brier_exact":str(sum(expected,F(0))/len(expected)),
        "baseline_occupancy_expected_bernoulli_brier_exact":str(finite.weighted_mean(expected,d)),
        "candidate_occupancy_expected_bernoulli_brier_exact":str(finite.weighted_mean(expected,new_d)),
        "root_expected_bernoulli_brier_exact":str(expected[0]),
        "expected_brier_vector_sha256":digest(list(map(str,expected)))}

class BankClasses:
    def __init__(self,parent_sha):
        self.parent_sha=parent_sha;self.rows={};self.ledger=Ledger("belief-information-membership-v1")
    def add_world(self,name,world,data):
        for i,state in enumerate(world["states"]):
            key=belief_key(world["public"],state,self.parent_sha);p=data["bank9"][i][7]
            row=self.rows.setdefault(key,{"members":[],"words":set(),"low":p,"high":p})
            row["members"].append([name,i]);row["words"].add(word(p).hex())
            row["low"]=min(row["low"],p);row["high"]=max(row["high"],p)
            self.ledger.add([sha(key),[name,i]])
    def finish(self,output):
        ledger=self.ledger.report()
        need(len(self.rows)==4986 and ledger["records_including_header"]==15067 and
             ledger["sha256"]=="d46ec1a9acf5eb62ebde174df21bb7ed50abf0364bbe2159fc3607a630a5621c",
             "same completed Belief information membership")
        entries=[];word_varying=value_varying=0
        for ordinal,(key,row) in enumerate(self.rows.items()):
            delta=fword(row["high"])-fword(row["low"])
            word_varying+=len(row["words"])>1;value_varying+=delta!=0
            entries.append({"ordinal":ordinal,"CB_sha256":sha(key),"members":row["members"],
                "distinct_bank7_words":len(row["words"]),"minimum_bank7_word":word(row["low"]).hex(),
                "maximum_bank7_word":word(row["high"]).hex(),"bank7_range_exact":str(delta)})
        rec=output.save("private/BANK_CLASSES.json.gz",{"schema":"original-bank7-CB-diagnostic-v1",
                                                       "membership_ledger":ledger,"classes":entries})
        return {"classes":4986,"members":15066,"word_varying_classes":word_varying,
                "exact_value_varying_classes":value_varying,"membership_ledger":ledger,
                "private_certificate":rec,"unknown_true_posterior_identity_claim":False}

def terminal_flip_theorem(world,law,new_actions,old_actions):
    counts={"unchanged":0,"pure_direction_flips":0,"STOP_changes":0,
            "flip_condition_pass":0,"flip_condition_fail":0}
    for i,state in enumerate(world["states"]):
        if state["tick"]!=6:
            need(new_actions[i]==old_actions[i],"T6 action prefix theorem")
            continue
        old,new=old_actions[i],new_actions[i]
        if old==new:counts["unchanged"]+=1;continue
        if old in (4,5) and new in (4,5):
            counts["pure_direction_flips"]+=1
            posterior=fword(world["raw"][law]["posterior"][i])
            correct=posterior if old==5 else 1-posterior
            counts["flip_condition_pass" if correct<=F(1,2) else "flip_condition_fail"]+=1
        else:counts["STOP_changes"]+=1
    counts["sufficient_all_changed_terminal_FSD_condition"]=(counts["STOP_changes"]==0 and
                                                            counts["flip_condition_fail"]==0)
    counts["scope"]="same stored posterior Bernoulli, same terminal charge; not unknown actual market law"
    return counts

def evaluate_world(name,world,baseline_data,routes,old_public,reader,c,output,check):
    n=len(world["states"]);reports={};public_roots=[]
    for law in LAWS:
        check()
        old_values=reader.read("private/"+name+"/"+law+"_VALUES.json")
        old_risk=reader.read("private/"+name+"/"+law+"_RISK.json")
        baseline,dA,metricA,base_report=checked_baseline(old_values,old_risk,
            old_public["laws"][law],baseline_data["actions"],n)
        graph_audit=finite.validate_graph(world,law)
        arm_reports={}
        for arm in ARMS:
            if arm not in routes:continue
            rr=routes[arm];actions=rr["actions"];check()
            bump(c,"candidate_value_passes_started")
            values=finite.values(world,law,actions,"normalized")
            bump(c,"candidate_value_passes_completed");check()
            bump(c,"candidate_occupancy_passes_started")
            occ,d,adv=finite.occupancy(world,law,actions,baseline,values)
            bump(c,"candidate_occupancy_passes_completed");check()
            t6=None
            if arm=="BANK7_T6":
                term=world["raw"][law]["terminal_rewards"]
                substituted=sum((dA[i]*(fword(term[i,actions[i]])-
                    fword(term[i,baseline_data["actions"][i]]))
                    for i,s in enumerate(world["states"]) if s["tick"]==6),F(0))
                need(substituted==values[0]-baseline[0] and d==dA,
                     "T6 original incoming occupancy and stored reward substitution")
                need(occ["expected_stored_fee_exact"]==base_report["occupancy"]["expected_stored_fee_exact"],
                     "T6 prefix stored fees unchanged")
                bump(c,"T6_root_substitution_checks")
                t6={"root_delta_exact":str(substituted),"all_original_occupancy_entries_equal":True,
                    "FSD_sufficient_condition":terminal_flip_theorem(world,law,actions,baseline_data["actions"])}
            bump(c,"candidate_risk_passes_started")
            risk_report,metrics,root_cdf=risk.evaluate(world,law,actions,values,finite,c)
            bump(c,"candidate_risk_passes_completed");check()
            cal=calibration(rr["belief"],world["raw"][law]["posterior"],dA,d)
            paired_risk=risk.paired(metrics,metricA)
            delta=[x-y for x,y in zip(values,baseline,strict=True)]
            r= {"normalized_value":finite.vector_report(values),
                "normalized_delta_from_A":finite.vector_report(delta),
                "action_changes":finite.transitions(baseline_data["actions"],actions),
                "occupancy":occ,"risk":risk_report,"risk_delta":paired_risk,
                "actual_routed_belief_calibration":cal,"T6_certificate":t6}
            primary_delta=values[0]-baseline[0]
            root_new=metrics[0]["absolute_terminal_charge"]
            root_old=metricA[0]["absolute_terminal_charge"]
            root_record={"world":name,"split":name.split("_")[0],"law":law,"arm":arm,
                "A_primary_exact":str(baseline[0]),"candidate_primary_exact":str(values[0]),
                "delta_primary_exact":str(primary_delta),
                "delta_reward_exact":str(F(occ["expected_terminal_reward_exact"])-
                                         F(base_report["occupancy"]["expected_terminal_reward_exact"])),
                "delta_fee_exact":str(F(occ["expected_stored_fee_exact"])-
                                      F(base_report["occupancy"]["expected_stored_fee_exact"])),
                "delta_CVaR5_exact":str(F(root_new["lower_CVaR_5_percent"])-F(root_old["lower_CVaR_5_percent"])),
                "delta_negative_probability_exact":str(F(root_new["negative_probability"])-
                                                       F(root_old["negative_probability"]))}
            need(F(root_record["delta_primary_exact"])==F(root_record["delta_reward_exact"])-
                 F(root_record["delta_fee_exact"]),"root exact reward-fee decomposition")
            private={"schema":"two-arm-bank7-policy-evaluation-v1","world":name,"law":law,"arm":arm,
                "values":list(map(str,values)),"occupancy":list(map(str,d)),
                "baseline_relative_advantage":list(map(str,adv)),
                "all_state_risk_metrics":metrics,"root_distribution":root_cdf,"report":r}
            r["private_certificate"]=output.save("private/"+name+"_"+law+"_"+arm+".json.gz",private)
            arm_reports[arm]=r;public_roots.append(root_record)
        reports[law]={"graph_validation":graph_audit,"arms":arm_reports}
    return reports,public_roots

def summarize_roots(records,valid):
    summary={};baseline={}
    for r in records:
        key=(r["world"],r["law"])
        value=F(r["A_primary_exact"])
        need(key not in baseline or baseline[key]==value,"same A across routing arms")
        baseline[key]=value
    for arm in ARMS:
        if not valid[arm]:
            summary[arm]={"admitted":False,"development_gate":False};continue
        rows=[r for r in records if r["arm"]==arm]
        need(len(rows)==64 and len({(r["world"],r["law"]) for r in rows})==64,"all64 roots")
        groups={}
        for split in ("iid","ood"):
            for law in LAWS:
                one=[r for r in rows if r["split"]==split and r["law"]==law]
                need(len(one)==16,"fixed16 worlds/group")
                means={k:str(sum((F(r[k]) for r in one),F(0))/16) for k in
                    ("A_primary_exact","candidate_primary_exact","delta_primary_exact",
                     "delta_reward_exact","delta_fee_exact")}
                need(F(means["delta_primary_exact"])==F(means["delta_reward_exact"])-
                     F(means["delta_fee_exact"]),"group reward-fee identity")
                groups[split+"/"+law]=means
        means=[F(g["delta_primary_exact"]) for g in groups.values()]
        mean_gate=all(v>=0 for v in means) and any(v>0 for v in means)
        cvar_gate=all(F(r["delta_CVaR5_exact"])>=0 for r in rows)
        negative_gate=all(F(r["delta_negative_probability_exact"])<=0 for r in rows)
        summary[arm]={"admitted":True,"groups":groups,
            "root_delta_signs":{k:sum((F(r["delta_primary_exact"])>0 if k=="positive" else
                F(r["delta_primary_exact"])<0 if k=="negative" else
                F(r["delta_primary_exact"])==0) for r in rows) for k in ("negative","zero","positive")},
            "root_CVaR_decreases":sum(F(r["delta_CVaR5_exact"])<0 for r in rows),
            "root_negative_probability_increases":sum(F(r["delta_negative_probability_exact"])>0 for r in rows),
            "four_group_primary_gate":mean_gate,"all64_root_CVaR_gate":cvar_gate,
            "all64_root_negative_probability_gate":negative_gate,
            "development_gate":mean_gate and cvar_gate and negative_gate,
            "candidate_equal_weight_64_root_mean_exact":str(sum(
                (F(r["candidate_primary_exact"]) for r in rows),F(0))/64)}
    return {"arms":summary,"A_equal_weight_64_root_mean_exact":
            str(sum(baseline.values(),F(0))/64) if len(baseline)==64 else None,
            "baseline_roots":len(baseline),"both_arms_reported_without_selection":True,
            "all_state_protection_is_not_this_new_primary_contract":True,
            "new_holdout_or_real_market_risk_claim":False}
