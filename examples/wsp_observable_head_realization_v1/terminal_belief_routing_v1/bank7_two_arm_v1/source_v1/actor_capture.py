"""Original ActualPolicy construction and one full baseline capture."""
from pathlib import Path
import ast, hashlib, struct
from bank_common import *
FORWARD_FIELDS={"actions","scores","returned_belief","returned_logit",
 "returned_representation_sha256","complete_original_predict_calls",
 "separate_hidden_audit_calls","full_non_head_content_unchanged_verified_before_generation",
 "internal_hidden_activation_capture_claim","first_legal_index_tie"}

class BaselineMismatch(ValueError):
    def __init__(self,record):
        super().__init__("BASELINE_WORD_OR_AGGREGATE_MISMATCH")
        self.record=record

def exact_match(got,expected,world,row,field):
    if got!=expected:
        raise BaselineMismatch({"world":world,"row":row,"field":field,
                                "observed":got,"expected":expected})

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

def load_actor(vendor_root,pins):
    import numpy as np
    need(np.__version__=="2.3.5","predeclared NumPy version")
    source={}
    for name,rec in pins["vendor_sources"].items():
        source[name]=regular_bytes(Path(vendor_root)/name,rec).decode()
    def selected(text,names,namespace,label,assign=False):
        tree=ast.parse(text,filename=label)
        body=[n for n in tree.body if getattr(n,"name",None) in names or
              (assign and isinstance(n,ast.Assign))]
        need({n.name for n in body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}==set(names),
             "exact original AST definition names")
        exec(compile(ast.Module(body=body,type_ignores=[]),label,"exec"),namespace)
        return namespace
    legacy=selected(source["legacy_task.py"],{"public_features"},{"np":np},"legacy_task.py")
    task=selected(source["joint_task.py"],{"public_features","legal"},
        {"np":np,"legacy_public_features":legacy["public_features"]},"joint_task.py")
    deploy=selected(source["joint_deploy.py"],{"prior_mass","NumpyPolicy"},
        {"np":np,"public_features":task["public_features"]},"joint_deploy.py",True)
    return deploy["NumpyPolicy"],task["legal"],np

def load_world_header(reader,name,schedule):
    report=reader.read("worlds/"+name+".json")
    x=reader.read("private/"+name+"/INPUTS.json")
    fw=reader.read("private/"+name+"/FORWARD.json")
    need(x["schema"]=="additional-frozen-fit53-new-graph-v1","original INPUTS schema")
    states=x["states"];keys=x["state_keys"];public=x["public"];n=len(states)
    need(0<n<=15066 and report["states"]==n and len(keys)==n and len(set(keys))==n,
         "complete retained state extent")
    need(all(k==canonical(s) for k,s in zip(keys,states,strict=True)) and
         digest(keys)==report["state_order_sha256"],"original state order")
    need(canonical(public)==canonical(schedule["public"]) and
         digest(public)==report["public_sha256"] and public["id"]==report["world_id"],
         "fixed physical public schedule")
    need(report["split"]==schedule["split"]==name.split("_")[0],"fixed split")
    need(set(fw)==FORWARD_FIELDS and fw["complete_original_predict_calls"]==4*n and
         fw["separate_hidden_audit_calls"]==0 and fw["first_legal_index_tie"] is True and
         fw["internal_hidden_activation_capture_claim"] is False and
         fw["full_non_head_content_unchanged_verified_before_generation"] is True,
         "original full-actor observation schema")
    for key in ("actions","scores","returned_belief","returned_logit"):
        need(set(fw[key])=={"A","Q26","B35","Q26_B35"} and len(fw[key]["A"])==n,
             "complete original four-arm recording")
    need(len(x["masks"])==n,"mask extent")
    return report,x,fw

def capture_world(actor,legal,parent,reader,name,schedule,c,output,check):
    bump(c,"capture_worlds_started")
    report,x,fw=load_world_header(reader,name,schedule)
    states=x["states"];masks=x["masks"];public=x["public"];n=len(states)
    data={"schema":"complete-original-A-bank-capture-v1","world":name,"complete":False,
          "scores":[],"belief":[],"neural_logit":[],"bank9":[],"actions":[],"ticks":[]}
    rep=hashlib.sha256();scores_h=hashlib.sha256();actions_h=hashlib.sha256()
    masks_h=hashlib.sha256();prob_h=hashlib.sha256();logit_h=hashlib.sha256()
    try:
        for i,(state,mask) in enumerate(zip(states,masks,strict=True)):
            if i%16==0:check()
            need(type(state["tick"]) is int and 0<=state["tick"]<=6 and
                 state["terminal"] is False,"retained nonterminal state")
            need(type(mask) is list and len(mask)==6 and all(type(v) is bool for v in mask),
                 "original six Boolean mask")
            exact_match(legal(public,state),mask,name,i,"legal_mask")
            need(mask[0] and mask[4] and mask[5],"original terminal legality")
            bump(c,"actual_predict_started")
            result=actor.predict(public,state)
            bump(c,"actual_predict_completed")
            q=result["q"];p=result["belief"];z=result["logit"]
            mass=result["mass"];bank=result["bank"]
            need(type(q) is list and len(q)==6 and type(bank) is list and len(bank)==9 and
                 type(mass) is list and len(mass)==int(parent["n_grid"])+2,
                 "original returned extents")
            qb=b"".join(word(v) for v in q);pb=word(p);zb=word(z)
            mb=b"".join(word(v) for v in mass);bb=b"".join(word(v) for v in bank)
            need(0<=p<=1,"original neural probability domain")
            a=first_legal(q,mask)
            data["scores"].append(q);data["belief"].append(p)
            data["neural_logit"].append(z);data["bank9"].append(bank);data["actions"].append(a);data["ticks"].append(state["tick"])
            expected_q=b"".join(word(v) for v in fw["scores"]["A"][i])
            exact_match(qb.hex(),expected_q.hex(),name,i,"six_scores_F64_words")
            exact_match(pb.hex(),word(fw["returned_belief"]["A"][i]).hex(),name,i,"belief_F64_word")
            exact_match(zb.hex(),word(fw["returned_logit"]["A"][i]).hex(),name,i,"logit_F64_word")
            exact_match(a,fw["actions"]["A"][i],name,i,"first_legal_index_action")
            rep.update(mb);rep.update(bb)
            scores_h.update(qb);actions_h.update(struct.pack("<q",a))
            masks_h.update(bytes(mask));prob_h.update(pb);logit_h.update(zb)
            bump(c,"captured_state_rows")
        exact_match(rep.hexdigest(),fw["returned_representation_sha256"]["A"],
                    name,None,"mass_then_bank_original_concatenated_words_SHA256")
        exact_match(scores_h.hexdigest(),report["full_forward"]["scores_sha256"]["A"],
                    name,None,"world_scores_SHA256")
        exact_match(actions_h.hexdigest(),report["full_forward"]["actions_sha256"]["A"],
                    name,None,"world_actions_SHA256")
        exact_match(masks_h.hexdigest(),report["mask_sha256"],name,None,"world_mask_SHA256")
        data["complete"]=True
        data["observed_hashes"]={"mass_then_bank":rep.hexdigest(),"scores":scores_h.hexdigest(),
            "actions":actions_h.hexdigest(),"mask":masks_h.hexdigest(),
            "belief":prob_h.hexdigest(),"logit":logit_h.hexdigest()}
        data["representation_gate_scope"]="combined per-world original mass+bank digest, no historical per-row bank words"
        output.save("private/CAPTURE_"+name+".json.gz",data)
        bump(c,"capture_worlds_completed");check()
        return data,report
    except BaseException:
        data["complete"]=False
        output.save("private/CAPTURE_PARTIAL_"+name+".json.gz",data)
        raise

def belief_key(public,state,parent_sha):
    info=[state["tick"],
      [[k,[word(v).hex() for v in public[k]]] for k in ("duration","drive","reliability")],
      word(public["prior_distance"]).hex(),
      [[h["observation_tick"],h["observation"],word(h["reliability"]).hex()]
       for h in state["history"]]]
    return canonical(["fit53-nongru-belief-information-v1",parent_sha,6,info]).encode()
