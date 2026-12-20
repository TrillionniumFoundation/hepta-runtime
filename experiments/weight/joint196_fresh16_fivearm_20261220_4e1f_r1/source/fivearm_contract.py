"""Fixed five-arm identities, domain metadata and declared exact summaries."""
from fractions import Fraction as F
import math,struct
from fresh16_support import need,canonical,parse,read_pin,exact

ARMS=("parent","reference","r3","accepted_lp","f32_q147")
MAIN_CONTRASTS=(("f32_q147","accepted_lp"),("f32_q147","parent"),("f32_q147","r3"))
CONTRASTS=tuple((a,b) for a in ARMS for b in ("parent","reference"))+(
    ("f32_q147","r3"),("f32_q147","accepted_lp"))

def baselines(arm):
    need(arm in ARMS,"fixed arm")
    return tuple(b for a,b in CONTRASTS if a==arm)

def word(x):
    need(type(x) in (int,float) and math.isfinite(x),"finite stored binary64 number")
    return struct.pack(">d",float(x))

def coordinates(model):
    net=model["network"]
    need(set(net)=={"w1","b1","w2","b2"},"complete four tensor head")
    shape={"w1":(48,85),"b1":(48,),"w2":(4,48),"b2":(4,)}
    for name,dims in shape.items():
        a=net[name];need(type(a)is list and len(a)==dims[0],"head axis")
        if len(dims)==2:
            for i,row in enumerate(a):
                need(type(row)is list and len(row)==dims[1],"head second axis")
                for j,x in enumerate(row):yield (name,i,j),x
        else:
            for i,x in enumerate(a):yield (name,i),x

def is_q(c):
    return c[0] in ("w2","b2") and c[1]<3

def verify_model_family(models):
    need(tuple(models)==ARMS,"five ordered fixed complete models")
    body=lambda m:canonical({k:v for k,v in m.items() if k!="network"})
    need(all(body(m)==body(models["parent"]) for m in models.values()),"identical physical core/tables/confusion/body")
    words={a:{c:word(x) for c,x in coordinates(m)} for a,m in models.items()}
    r=words["r3"];result={}
    for arm in ("accepted_lp","f32_q147"):
        w=words[arm];need(w.keys()==r.keys(),"same complete network coordinates")
        changed=[c for c in r if r[c]!=w[c]]
        need(all(is_q(c) for c in changed) and len(changed)==147,"exactly147 Q differences from R3")
        need(all(r[c]==w[c] for c in r if not is_q(c)),"Belief49 and every non-Q word fixed R3")
        result[arm]={"Q_words_changed_from_R3":len(changed),"non_Q_words_identical_R3":True}
    q=[float(x) for c,x in coordinates(models["f32_q147"]) if is_q(c)]
    need(len(q)==147,"Q147 extent")
    need(all(word(struct.unpack(">f",struct.pack(">f",x))[0])==word(x) for x in q),"each Q is exactly representable F32 lifted to F64")
    result["f32_q147"]["exact_F32_representable_Q_words"]=147
    result["new_vs_old_Q_words_different"]=sum(words["f32_q147"][c]!=words["accepted_lp"][c] for c in r if is_q(c))
    need(result["new_vs_old_Q_words_different"]>0,"new distinct robust candidate, not old point")
    result["Actor_arithmetic"]="original F64 NumPy Actor; no full-model F32 execution claim"
    return result

def verify_admission(decision,models):
    need(decision["status"]=="FIXED_FIVE_ARM_ROSTER_PREPARED_FOR_ROOT_REVIEW" and
         decision["arms"]==list(ARMS),"fixed pre-entropy roster")
    need(decision["model_sha256"]=={a:models[a]["sha256"] for a in ARMS},"roster binds every full artifact")
    old=parse(read_pin(decision["old_LP_original_terminal_pin"]))
    val=parse(read_pin(decision["old_LP_independent_validation_pin"]))
    new=parse(read_pin(decision["new_F32_Q147_terminal_pin"]))
    need(old["accepted"] is False and val["accepted"] is True,"original LP failure and separate successful validation preserved")
    need(old["candidate_freeze"]["model"]["sha256"]==val["candidate_input_identity"]["sha256"]==models["accepted_lp"]["sha256"],"same old fixed candidate")
    need(val["prior_LP_accepted_remains_false"] is True and
         val["prior_LP_result_sha256"]==decision["old_LP_original_terminal_pin"]["sha256"],"separate validation does not rewrite original failure")
    need(new["accepted"] is True and new["candidate_freeze"]["model"]["sha256"]==models["f32_q147"]["sha256"],"new strict qualification binds actual new point")
    need(new["fresh_results_read"] is False and new["fresh_OOS_tested"] is False,"new point frozen without Fresh16 outcome")
    need(new["native_F32_forward_claimed"] is False and new["candidate_freeze"]["all_non_Q_literal_fields_identical_R3"] is True,
         "Q representability scope only")
    return {"old_LP_original_accepted":False,"old_fixed_point_validation_accepted":True,
            "new_Q147_qualification_accepted":True,"new_parameter_candidates_created":0}

def verify_world_metadata(rows,namespace):
    need(len(rows)==16,"all sixteen worlds before forward")
    for global_index,row in enumerate(rows):
        domain=global_index//8;local=global_index%8;split=("iid","ood")[domain]
        need(row["split"]==split and row["index"]==local and row["global_index"]==global_index,"global and domain-local identities")
        need(type(row["slot"])is int and 0<=row["slot"]<4096,"bounded proposal slot")
        need(row["public"]["id"]==namespace+"/"+split+"/"+str(row["slot"]),"original proposal id uses slot, not accepted index")
    return {"worlds":16,"domain_local_indices_per_split":list(range(8)),"global_indices":list(range(16))}

def delta_summary(values,baseline):
    need(len(values)==len(baseline)>0 and all(type(v)is F for v in values+baseline),"complete exact state arrays")
    ds=[x-y for x,y in zip(values,baseline)]
    return {"states":len(ds),"negative":sum(x<0 for x in ds),"equal":sum(x==0 for x in ds),"positive":sum(x>0 for x in ds),
            "minimum":min(ds),"maximum":max(ds),"sum":sum(ds,F(0)),"mean":sum(ds,F(0))/len(ds)}

def encode(x):
    if type(x)is F:return exact(x)
    if isinstance(x,dict):return {k:encode(v) for k,v in x.items()}
    if isinstance(x,(list,tuple)):return [encode(v) for v in x]
    return x

def aggregate(worlds,arms):
    need(tuple(arms)==ARMS and len(worlds)==16,"fixed complete results")
    out={}
    for split in ("iid","ood"):
        group=[w for w in worlds if w["split"]==split]
        need(len(group)==8 and [w["index"] for w in group]==list(range(8)),"complete ordered domain-local indices")
        out[split]={}
        for law in ("learned","independent"):
            out[split][law]={}
            for arm in arms:
                roots=[w["laws"][law][arm]["root"] for w in group]
                r={"n_worlds":8,"mean_root_utility":sum(roots,F(0))/8,"minimum_root_utility":min(roots),"maximum_root_utility":max(roots),"versus":{}}
                for baseline in baselines(arm):
                    ds=[w["laws"][law][arm]["root"]-w["laws"][law][baseline]["root"] for w in group]
                    states=[w["laws"][law][arm]["versus"][baseline] for w in group]
                    total=sum(d["states"] for d in states)
                    r["versus"][baseline]={"mean_root_delta":sum(ds,F(0))/8,
                        "positive_worlds":sum(x>0 for x in ds),"negative_worlds":sum(x<0 for x in ds),"equal_worlds":sum(x==0 for x in ds),
                        "worst_root_delta":min(ds),"best_root_delta":max(ds),
                        "all_state_count":total,"all_state_negative_count":sum(d["negative"] for d in states),
                        "all_state_equal_count":sum(d["equal"] for d in states),"all_state_positive_count":sum(d["positive"] for d in states),
                        "all_state_minimum_delta":min(d["minimum"] for d in states),"all_state_maximum_delta":max(d["maximum"] for d in states),
                        "state_weighted_descriptive_mean_delta":sum((d["sum"] for d in states),F(0))/total,
                        "equal_world_weighted_mean_of_state_mean_delta":sum((d["mean"] for d in states),F(0))/8,
                        "worst_world_state_mean_delta":min(d["mean"] for d in states),
                        "changed_actions":sum(w["action_changes"][arm][baseline] for w in group)}
                out[split][law][arm]=r
    return encode(out)


def verify_reviewed_metadata(final,draft):
    permitted={"status","root_review_pin","execution_environment_selected_by_root","reviewed_draft_pin"}
    need({k:v for k,v in final.items() if k not in permitted}==
         {k:v for k,v in draft.items() if k not in permitted},"only four approval fields may change after reviewed draft")
    return True
