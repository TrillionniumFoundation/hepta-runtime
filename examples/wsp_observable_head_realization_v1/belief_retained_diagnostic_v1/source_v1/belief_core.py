"""Retained A Belief invariance and last-step edge accounting; no model or DP."""
from fractions import Fraction as F
from collections import Counter
import gzip,io,hashlib,struct
from audit_common import (WORLDS,LAWS,TERMINAL,PUBLIC_GLOBAL,need,canonical,digest,
    sha,word,number,fword,integer,boolean,first_legal,Ledger)
from audit_view import public_view,state_view,initial_state

METRICS=("returned_belief","returned_logit","teacher_learned","teacher_independent")
FORWARD_FIELDS={"actions","scores","returned_belief","returned_logit",
 "returned_representation_sha256","complete_original_predict_calls",
 "separate_hidden_audit_calls","full_non_head_content_unchanged_verified_before_generation",
 "internal_hidden_activation_capture_claim","first_legal_index_tie"}
ARMS={"A","Q26","B35","Q26_B35"}
RAW_FIELDS={"edges","terminal_rewards","posterior","probability_sum_error_max"}
LOGICAL_CAP=64*1024*1024
RATIONAL_BITS=32768

def bounded(x):
    need(type(x) is F and max(x.numerator.bit_length(),x.denominator.bit_length())<=RATIONAL_BITS,
         "bounded exact diagnostic arithmetic")
    return x

def belief_key(public,state,parent_sha):
    # No fees, scheduler availability, latent law, posterior, reward or labels.
    # All six reliabilities are retained conservatively, even if unused so far.
    info=[state["tick"],
      [[k,[word(v).hex() for v in public[k]]] for k in ("duration","drive","reliability")],
      word(public["prior_distance"]).hex(),
      [[h["observation_tick"],h["observation"],word(h["reliability"]).hex()]
       for h in state["history"]]]
    return canonical(["fit53-nongru-belief-information-v1",parent_sha,6,info]).encode()

def nuisance_words(public,state):
    fields={k:state[k] for k in ("budget","broken","pending")}
    fields.update({k:word(state[k]).hex() for k in ("charges","elapsed")})
    fields.update({k:word(public[k]).hex() for k in
                   ("latency_price","repair_price","failure_probability")})
    fields["read_price"]=[word(x).hex() for x in public["read_price"]]
    fields["read_delay"]=public["read_delay"]
    fields["history_source_ticks"]=[x["source_tick"] for x in state["history"]]
    return {k:digest(v) for k,v in fields.items()}

def globals_bound(reader,pins,c):
    data={n:reader.read(n) for n in PUBLIC_GLOBAL}
    rr=data["RESULTS.json"];cc=data["COMPLETE.json"];sp=pins["source_owner_pins"]
    need(rr["status"]==cc["status"]=="COMPLETE_MEASUREMENT_NO_AUTOMATIC_ADOPTION",
         "complete original measurement")
    need(cc["results"]==reader.records["RESULTS.json"] and
         rr["actual_counts"]==cc["actual_counts"],"original result/count linkage")
    for k,v in {"worlds_completed":32,"states_enumerated":15066,
                "actual_predict_calls":60264,"schedule_generator_calls":1,"law_graph_calls":64}.items():
        need(rr["actual_counts"][k]==v,"original owner count "+k)
    need(rr["protocol_sha256"]==data["RUN_STARTED.json"]["protocol_sha256"]==
         sp["original_protocol_sha256"],"original protocol")
    need(data["RUN_STARTED.json"]["source_binding"]["seal_sha256"]==
         sp["original_source_seal_sha256"],"original source seal")
    need(rr["frozen_schedules"]==reader.records["FRESH_SCHEDULES.json"] and
         reader.records["NUMERIC_PROFILE.json"]["sha256"]==
         sp["original_numeric_profile_sha256"],"schedule and original profile")
    aa=data["CANDIDATES_FROZEN.json"]["identities"]["identities"]["A"]
    need(aa["canonical_sha256"]==sp["A_canonical_sha256"],"original A identity")
    schedules=data["FRESH_SCHEDULES.json"]
    need(type(schedules) is list and len(schedules)==32 and
         [s["split"] for s in schedules]==["iid"]*16+["ood"]*16,"complete fixed schedules")
    c["original_global_owner_checks"]=1
    return schedules

class Registry:
    def __init__(self,c):
        self.c=c;self.rows={};self.order=[]
        self.ledger=Ledger("belief-information-membership-v1")
    def add(self,key,loc,public,state,values):
        if key not in self.rows:
            self.order.append(key)
            self.rows[key]={"members":[],"metrics":{},"nuisance":{}}
        row=self.rows[key];row["members"].append(loc)
        for metric,value in zip(METRICS,values,strict=True):
            q=fword(value);ww=word(value).hex()
            if metric not in row["metrics"]:
                row["metrics"][metric]={"low":q,"high":q,"low_at":loc,
                                       "high_at":loc,"words":set()}
            m=row["metrics"][metric];m["words"].add(ww)
            if q<m["low"]:m["low"],m["low_at"]=q,loc
            if q>m["high"]:m["high"],m["high_at"]=q,loc
        for name,ww in nuisance_words(public,state).items():
            row["nuisance"].setdefault(name,set()).add(ww)
        self.ledger.add([sha(key),loc])
        self.c["CB_member_rows"]+=1
        need(self.c["CB_member_rows"]<=15066 and len(self.rows)<=15066,"finite CB coverage")

class PackedLedger:
    def __init__(self,tag):
        self.buffer=io.BytesIO()
        self.stream=gzip.GzipFile(filename="",fileobj=self.buffer,mode="wb",compresslevel=6,mtime=0)
        self.records=0;self.logical=0;self.hh=hashlib.sha256()
        self.add({"schema":tag})
    def add(self,obj):
        raw=(canonical(obj)+"\n").encode()
        need(self.logical+len(raw)<=LOGICAL_CAP,"private JSONL logical cap")
        self.stream.write(raw);self.logical+=len(raw);self.hh.update(raw);self.records+=1
        need(self.buffer.tell()<=8*1024*1024,"private gzip compressed cap")
    def close(self):
        self.stream.close();raw=self.buffer.getvalue()
        need(len(raw)<=8*1024*1024,"closed private gzip cap")
        return raw,{"logical_bytes":self.logical,"logical_sha256":self.hh.hexdigest(),
                    "records_including_header":self.records,"gzip_mtime":0}

def finish_classes(registry,check,c):
    out=PackedLedger("retained-belief-class-diagnostics-v1")
    summary={"classes":len(registry.rows),"members":c["CB_member_rows"],"singleton_classes":0,
      "multiple_member_classes":0,"maximum_class_size":0,"classes_with_nuisance_variation":0,
      "metrics":{k:{"word_invariant_classes":0,"exact_value_invariant_classes":0,
                    "varying_classes":0,"maximum_range_exact":"0"} for k in METRICS},
      "teacher_exact_constant_but_neural_probability_varies":{law:0 for law in LAWS},
      "teacher_exact_constant_but_neural_logit_varies":{law:0 for law in LAWS},
      "BANK_ROWS_NOT_RETAINED":True,"bank_row_comparisons":0,"hidden_rank_computations":0}
    for ordinal,key in enumerate(registry.order):
        if ordinal%64==0:check()
        row=registry.rows[key];n=len(row["members"]);mm={}
        summary["singleton_classes"]+=int(n==1)
        summary["multiple_member_classes"]+=int(n>1)
        summary["maximum_class_size"]=max(summary["maximum_class_size"],n)
        nd={k:len(v) for k,v in row["nuisance"].items()}
        summary["classes_with_nuisance_variation"]+=int(any(v>1 for v in nd.values()))
        for k,m in row["metrics"].items():
            delta=bounded(m["high"]-m["low"]);ss=summary["metrics"][k]
            ss["word_invariant_classes"]+=int(len(m["words"])==1)
            ss["exact_value_invariant_classes"]+=int(delta==0)
            ss["varying_classes"]+=int(delta>0)
            ss["maximum_range_exact"]=str(max(F(ss["maximum_range_exact"]),delta))
            mm[k]={"distinct_F64_words":len(m["words"]),"minimum_exact":str(m["low"]),
              "maximum_exact":str(m["high"]),"range_exact":str(delta),
              "first_minimum_member":m["low_at"],"first_maximum_member":m["high_at"]}
        for law in LAWS:
            constant=mm["teacher_"+law]["range_exact"]=="0"
            summary["teacher_exact_constant_but_neural_probability_varies"][law]+=int(
                constant and mm["returned_belief"]["range_exact"]!="0")
            summary["teacher_exact_constant_but_neural_logit_varies"][law]+=int(
                constant and mm["returned_logit"]["range_exact"]!="0")
        out.add({"ordinal":ordinal,"CB_sha256":sha(key),"CB":key.decode(),
                 "members":row["members"],"metrics":mm,"nuisance_distinct_value_counts":nd})
        c["CB_class_records"]+=1
    packed,rr=out.close();summary["membership_ledger"]=registry.ledger.report()
    return packed,rr,summary

def load_world(reader,name,schedule,registry,parent_sha,c,check):
    row=reader.read("worlds/"+name+".json")
    x=reader.read("private/"+name+"/INPUTS.json")
    fw=reader.read("private/"+name+"/FORWARD.json")
    need(x["schema"]=="additional-frozen-fit53-new-graph-v1","original INPUTS schema")
    p=x["public"];states=x["states"];keys=x["state_keys"];n=len(states)
    need(type(states) is list and 0<n<=15066 and row["states"]==n,"world state extent")
    need(canonical(p)==canonical(schedule["public"]) and row["split"]==schedule["split"]==
         name.split("_")[0],"bound schedule and split")
    need(len(keys)==n and len(set(keys))==n and
         all(k==canonical(s) for k,s in zip(keys,states,strict=True)),
         "complete canonical original state keys")
    need(digest(keys)==row["state_order_sha256"] and digest(p)==row["public_sha256"] and
         p["id"]==row["world_id"] and canonical(states[0])==canonical(initial_state()),
         "public/state/root identity")
    need(set(fw)==FORWARD_FIELDS and all(set(fw[k])==ARMS for k in
         ("actions","scores","returned_belief","returned_logit","returned_representation_sha256")),
         "frozen FORWARD layout: no per-row mass or bank")
    need(fw["complete_original_predict_calls"]==4*n and
         fw["separate_hidden_audit_calls"]==0 and fw["first_legal_index_tie"] is True and
         fw["full_non_head_content_unchanged_verified_before_generation"] is True and
         fw["internal_hidden_activation_capture_claim"] is False,"original actor ownership")
    reps=fw["returned_representation_sha256"]
    need(all(type(v) is str and len(v)==64 and set(v)<=set("0123456789abcdef")
             for v in reps.values()) and len(set(reps.values()))==1,
         "original aggregate representation commitments across arms")
    raw=x["raw"];need(type(raw) is dict and set(raw)==set(LAWS),"two original fixed laws")
    for law in LAWS:
        rr=raw[law]
        need(type(rr) is dict and set(rr)==RAW_FIELDS and
             len(rr["edges"])==len(rr["terminal_rewards"])==len(rr["posterior"])==n,
             "raw point-law layout")
        need(0<=number(rr["probability_sum_error_max"])<2e-11,
             "original floating mass diagnostic; not exact normalization")
    masks=x["masks"];scores=fw["scores"]["A"];actions=fw["actions"]["A"]
    pp=fw["returned_belief"]["A"];zz=fw["returned_logit"]["A"]
    need(all(type(v) is list and len(v)==n for v in (masks,scores,actions,pp,zz)),
         "retained A extents")
    pkey=public_view(p);cb=[];ticks=[];sh=hashlib.sha256();ah=hashlib.sha256()
    mh=hashlib.sha256();ph=hashlib.sha256();zh=hashlib.sha256()
    for i,s in enumerate(states):
        if i%64==0:check()
        _full_view,legal,t=state_view(p,s,pkey)
        need(type(masks[i]) is list and len(masks[i])==6 and
             tuple(boolean(v) for v in masks[i])==legal,"full legal mask")
        need(type(scores[i]) is list and len(scores[i])==6,"six stored A scores")
        sc=tuple(number(v) for v in scores[i]);a=integer(actions[i],0,5)
        need(a==first_legal(sc,legal) and word(sc[0])==word(0.),"original first-index action")
        prob=number(pp[i]);logit=number(zz[i]);need(0<=prob<=1,"returned probability")
        need(word(sc[4])==word(1-2*prob) and word(sc[5])==word(2*prob-1),
             "terminal scores from original returned probability")
        teachers=[number(raw[law]["posterior"][i]) for law in LAWS]
        need(all(0<=v<=1 for v in teachers),"stored point-law posterior domain")
        key=belief_key(p,s,parent_sha);cb.append(key);ticks.append(t)
        registry.add(key,[name,i],p,s,[prob,logit,*teachers])
        sh.update(b"".join(word(v) for v in sc));ah.update(struct.pack("<q",a))
        mh.update(bytes(legal));ph.update(word(prob));zh.update(word(logit))
        c["states_loaded"]+=1;c["first_tie_rows"]+=1;c["legal_mask_rows"]+=1
        c["returned_probability_rows"]+=1;c["returned_logit_rows"]+=1
        c["teacher_posterior_rows"]+=2;c["terminal_probability_word_checks"]+=2
        c["tick5_states"]+=int(t==5)
    need(ticks==sorted(ticks),"retained topological tick order")
    need(sh.hexdigest()==row["full_forward"]["scores_sha256"]["A"] and
         ah.hexdigest()==row["full_forward"]["actions_sha256"]["A"] and
         mh.hexdigest()==row["mask_sha256"],"complete original A score/action/mask words")
    c["worlds_loaded"]+=1;c["retained_raw_graph_JSON_objects"]+=2
    report={"world":name,"states":n,"A_scores_sha256":sh.hexdigest(),
      "A_actions_sha256":ah.hexdigest(),"mask_sha256":mh.hexdigest(),
      "returned_belief_words_sha256":ph.hexdigest(),"returned_logit_words_sha256":zh.hexdigest(),
      "original_aggregate_mass_bank_commitment":reps["A"],
      "per_row_bank_or_mass_available":False,
      "bank_not_reconstructed_from_teacher_posterior":True,
      "original_forward_calls_here":0,"original_profile_reexecution_claim":False}
    return {"name":name,"split":row["split"],"public":p,"states":states,"ticks":ticks,
       "CB":cb,"actions":actions,"scores":scores,"belief":pp,"logit":zz,
       "masks":masks,"raw":raw},report

def completion_kind(public,parent,child,action):
    # Check an already stored child; never invoke successor or enumerate states.
    need(parent["tick"]==5 and child["tick"]==6 and action in (1,3),"last-step child")
    need(child["budget"]==parent["budget"] and child["terminal"] is False and
         child["submitted"] is None,"non-read active successor fields")
    need(word(child["elapsed"])==word(number(parent["elapsed"])+number(public["duration"][5])),
         "retained one-step elapsed word")
    cost=number(parent["charges"])
    if action==3:cost+=number(public["repair_price"])
    cost+=number(public["latency_price"])*number(public["duration"][5])
    need(word(child["charges"])==word(cost),"retained charge word rule, not exact telescoping")
    pending=parent["pending"];due=None if pending is None else pending["due_tick"]
    need(due is None or due==6,"at most deadline completion")
    ph=parent["history"];ch=child["history"]
    if due is None:
        need(canonical(ch)==canonical(ph) and canonical(child["pending"])==canonical(pending),
             "no unsolicited completion")
        kind="none"
    else:
        need(child["pending"] is None,"completed pending cleared")
        if len(ch)==len(ph):
            need(canonical(ch)==canonical(ph),"failure preserves successful history")
            kind="failure"
        else:
            need(len(ch)==len(ph)+1 and canonical(ch[:-1])==canonical(ph),"one appended observation")
            last=ch[-1]
            need(last["source_tick"]==pending["source_tick"] and last["observation_tick"]==6 and
                 word(last["reliability"])==word(public["reliability"][5]),"due-time completion")
            y=integer(last["observation"],0,1);kind="symbol:"+str(y)
    expected_broken=True if kind=="failure" else (False if action==3 else parent["broken"])
    need(child["broken"] is expected_broken,"sensor repair/failure semantics")
    # The general source-derived state validator has already checked last_*.
    return kind

def retained_outcomes(w,law,index,action,c,check):
    raw=w["raw"][law];edges=raw["edges"][index][action-1];n=len(w["states"])
    need(type(edges) is list and 1<=len(edges)<=3,"source at most three completion outcomes")
    parent=w["states"][index];rows={};mass=F(0)
    for entry in edges:
        check();need(type(entry) is list and len(entry)==3,"raw edge triple")
        prob=fword(entry[0]);child=integer(entry[1],index+1,n-1);fee=fword(entry[2])
        need(prob>=0 and fee>=0 and w["ticks"][child]==6,"point-law last-step edge")
        s=w["states"][child];kind=completion_kind(w["public"],parent,s,action)
        need(kind not in rows,"one retained child per completion kind")
        need(word(entry[2])==word(number(s["charges"])-number(parent["charges"])),
             "stored fee equals original rounded subtraction")
        a=integer(w["actions"][child],0,5)
        need(a in TERMINAL and w["masks"][child]==[True,False,False,False,True,True],
             "deadline A action is terminal")
        tr=raw["terminal_rewards"][child]
        need(type(tr) is list and len(tr)==6 and word(tr[0])==word(0.),
             "stored terminal reward extent")
        post=number(raw["posterior"][child])
        need(word(tr[4])==word(1-2*post) and word(tr[5])==word(2*post-1),
             "stored terminal reward source operation")
        rows[kind]={"child":child,"action":a,"raw_probability":prob,"fee":fee,
          "reward":fword(tr[a]),"posterior":fword(post),"posterior_word":word(post).hex(),
          "charge_eta":bounded(fee-(fword(s["charges"])-fword(parent["charges"])))}
        mass+=prob;c["last_step_edge_checks"]+=1
        need(c["last_step_edge_checks"]<=54348,"finite last-step edge budget")
    need(mass>0,"positive original row mass")
    for e in rows.values():e["p"]=bounded(e["raw_probability"]/mass)
    return rows,mass

def exact_sign(x):return "positive" if x>0 else ("negative" if x<0 else "zero")
def pair_summary():
    return {"parents":0,"paired_common_measure":0,"unresolved_common_measure":0,
      "positive_branch_pairs":0,"different_terminal_actions":0,
      "different_submit_directions":0,"posterior_value_mismatch_branch_pairs":0,
      "equal_reward_and_nonnegative_extra_fee":0,
      "delta_reward_signs":dict(negative=0,zero=0,positive=0),
      "delta_fee_signs":dict(negative=0,zero=0,positive=0),
      "delta_primary_signs":dict(negative=0,zero=0,positive=0),
      "maximum_absolute_delta_reward_exact":"0",
      "maximum_absolute_delta_fee_exact":"0",
      "maximum_absolute_delta_primary_exact":"0",
      "terminal_branch_transition_counts":[[0]*6 for _ in range(6)],
      "aggregation":"unweighted retained-parent and positive-branch counts; not root occupancy"}

def diagnose_pairs(w,packed,aggregate,c,check):
    bylaw={law:pair_summary() for law in LAWS}
    for i,s in enumerate(w["states"]):
        if s["tick"]!=5 or not (w["masks"][i][1] and w["masks"][i][3]):continue
        c["eligible_WAIT_REPAIR_parents"]+=1
        for law in LAWS:
            check();wait,mw=retained_outcomes(w,law,i,1,c,check)
            repair,mr=retained_outcomes(w,law,i,3,c,check)
            def expectation(rows,k):return bounded(sum((e["p"]*e[k] for e in rows.values()),F(0)))
            dr=bounded(expectation(repair,"reward")-expectation(wait,"reward"))
            df=bounded(expectation(repair,"fee")-expectation(wait,"fee"))
            dv=bounded(dr-df)
            positive={k for k in set(wait)|set(repair)
                      if wait.get(k,{}).get("p",F(0))>0 or repair.get(k,{}).get("p",F(0))>0}
            common=True;why=[];branches=[]
            for k in sorted(positive):
                a=wait.get(k);b=repair.get(k)
                if a is None or b is None or a["p"]!=b["p"]:
                    common=False;why.append("different_normalized_completion_measure:"+k);continue
                x,y=a["child"],b["child"]
                fields=[q for q in w["states"][x]
                        if canonical(w["states"][x][q])!=canonical(w["states"][y][q])]
                info=w["CB"][x]==w["CB"][y]
                if not info or not set(fields)<={"charges","broken"}:
                    common=False;why.append("different_observed_child_semantics:"+k)
                branches.append({"completion":k,"p_exact":str(a["p"]),
                  "WAIT_child":x,"REPAIR_child":y,"same_CB":info,"different_state_fields":fields,
                  "WAIT_A_action":a["action"],"REPAIR_A_action":b["action"],
                  "same_teacher_value":a["posterior"]==b["posterior"],
                  "same_teacher_word":a["posterior_word"]==b["posterior_word"],
                  "delta_reward_exact":str(bounded(b["reward"]-a["reward"])),
                  "delta_stored_fee_exact":str(bounded(b["fee"]-a["fee"]))})
            if common:
                need(bounded(sum((F(b["p_exact"])*F(b["delta_reward_exact"]) for b in branches),F(0)))==dr and
                     bounded(sum((F(b["p_exact"])*F(b["delta_stored_fee_exact"]) for b in branches),F(0)))==df,
                     "paired reward/fee decomposition exact")
                c["paired_decomposition_identities"]+=2
            targets=(bylaw[law],aggregate[w["split"]+"/"+law])
            for ss in targets:
                ss["parents"]+=1;ss["paired_common_measure"]+=int(common)
                ss["unresolved_common_measure"]+=int(not common)
                for name,value in (("reward",dr),("fee",df),("primary",dv)):
                    ss["delta_"+name+"_signs"][exact_sign(value)]+=1
                    key="maximum_absolute_delta_"+name+"_exact"
                    ss[key]=str(max(F(ss[key]),abs(value)))
                ss["equal_reward_and_nonnegative_extra_fee"]+=int(common and dr==0 and df>=0)
                if common:
                    for b in branches:
                        a,z=b["WAIT_A_action"],b["REPAIR_A_action"]
                        ss["positive_branch_pairs"]+=1
                        ss["different_terminal_actions"]+=int(a!=z)
                        ss["different_submit_directions"]+=int({a,z}=={4,5})
                        ss["posterior_value_mismatch_branch_pairs"]+=int(not b["same_teacher_value"])
                        ss["terminal_branch_transition_counts"][a][z]+=1
            def serialize(rows):
                return {k:{q:(str(v) if isinstance(v,F) else v) for q,v in e.items()}
                        for k,e in rows.items()}
            packed.add({"world":w["name"],"state":i,"law_evaluator_only":law,
              "pair_status":"PAIRED_COMMON_COMPLETION" if common else "UNRESOLVED_COMMON_COMPLETION",
              "reasons":why,"normalization":"each original raw row normalized exactly once",
              "raw_WAIT_mass_exact":str(mw),"raw_REPAIR_mass_exact":str(mr),
              "WAIT":serialize(wait),"REPAIR":serialize(repair),"positive_branch_pairs":branches,
              "REPAIR_minus_WAIT_reward_exact":str(dr),
              "REPAIR_minus_WAIT_stored_fee_exact":str(df),
              "REPAIR_minus_WAIT_primary_exact":str(dv),
              "bank_values_unavailable":True,"new_policy_or_root_gain_claim":False})
            c["WAIT_REPAIR_law_cases"]+=1
            need(c["WAIT_REPAIR_law_cases"]<=9058,"finite pair-case budget")
    return bylaw

def qualification():
    # New, finite semantic edge fixtures; no retained cohort or model input.
    import copy
    p={"duration":[1.]*6,"drive":[0]*6,"reliability":[.75]*6,"prior_distance":.375,
       "latency_price":.125,"repair_price":.25}
    s={"tick":5,"history":[{"source_tick":0,"observation_tick":2,
            "observation":1,"reliability":.75}],"budget":2,"charges":.5,
       "broken":True,"pending":None,"elapsed":5.,"terminal":False,"submitted":None}
    base=belief_key(p,s,"parent")
    t=copy.deepcopy(s);t.update(budget=0,charges=99.,broken=False,pending={"source_tick":4,"due_tick":6})
    q=copy.deepcopy(p);q.update(latency_price=9.,repair_price=8.)
    need(belief_key(q,t,"parent")==base,"qualification nuisance exclusion")
    variants=[]
    for field,value in (("duration",1.5),("drive",1),("reliability",.875)):
        q=copy.deepcopy(p);q[field][0]=value;variants.append(belief_key(q,s,"parent"))
    q=copy.deepcopy(p);q["prior_distance"]=.125;variants.append(belief_key(q,s,"parent"))
    t=copy.deepcopy(s);t["history"][0]["observation"]=0;variants.append(belief_key(p,t,"parent"))
    t=copy.deepcopy(s);t["tick"]=6;variants.append(belief_key(p,t,"parent"))
    need(all(x!=base for x in variants),"qualification physical/completed-information separation")
    t=copy.deepcopy(s);t["history"][0]["source_tick"]=1
    need(belief_key(p,t,"parent")==base,"qualification completed source_tick is not consumed")
    q=copy.deepcopy(p);q["drive"][0]=-0.0
    need(belief_key(q,s,"parent")!=base,"qualification conservative F64 signed-zero key")
    need(first_legal([0.,1.,2.,3.,0.,0.],[True,False,False,False,True,True])==0,
         "qualification deadline source tie chooses STOP")
    w=copy.deepcopy(s);w.update(tick=6,elapsed=6.,charges=.625)
    r=copy.deepcopy(s);r.update(tick=6,elapsed=6.,charges=.875,broken=False)
    need(completion_kind(p,s,w,1)==completion_kind(p,s,r,3)=="none" and
         belief_key(p,w,"parent")==belief_key(p,r,"parent") and
         fword(r["charges"])-fword(w["charges"])==F(1,4),
         "qualification paired same information does not mean same cost")
    return {"cases_passed":6,"explicit_assert_calls":6,"physical_information_inequality_comparisons":6,"real_input_rows":0,
            "model_DP_solver_exp_calls":0}

def expected_counts(c):
    required={"worlds_started":32,"worlds_completed":32,"worlds_loaded":32,
      "states_loaded":15066,"first_tie_rows":15066,"legal_mask_rows":15066,
      "returned_probability_rows":15066,"returned_logit_rows":15066,
      "teacher_posterior_rows":30132,"terminal_probability_word_checks":30132,
      "CB_member_rows":15066,"tick5_states":4529,"retained_raw_graph_JSON_objects":64,
      "data_file_reads_started":102,"data_file_reads_completed":102,
      "private_member_reads_started":64,"private_member_reads_completed":64,
      "public_data_reads_started":38,"public_data_reads_completed":38,
      "data_payload_bytes_completed":28019993,"private_zip_hash_passes_started":1,
      "private_zip_hash_passes_completed":1,"private_zip_bytes_hashed":26181794,
      "private_central_directory_entries":192,"selected_private_CRC_completed":64,
      "JSON_decodes_started":102,"JSON_decodes_completed":102,"original_global_owner_checks":1,
      "tiny_qualifications_started":1,"tiny_qualifications_completed":1,"tiny_cases_passed":6}
    for k,v in required.items():need(c[k]==v,"complete diagnostic count "+k)
    need(1<=c["CB_class_records"]<=15066 and
         c["WAIT_REPAIR_law_cases"]==2*c["eligible_WAIT_REPAIR_parents"]<=9058 and
         c["last_step_edge_checks"]<=54348,"complete bounded variable counts")
    return required
