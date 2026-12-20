"""Fixed five-arm identities, domain metadata and declared exact summaries."""
from fractions import Fraction as F
import math,struct
from fresh16_support import need,canonical,parse,read_pin,exact

ARMS=("parent","reference","r3","f32_576","candidate_939b")
MAIN_CONTRASTS=(("candidate_939b","f32_576"),("candidate_939b","parent"),("candidate_939b","r3"))
CONTRASTS=tuple((a,b) for a in ARMS for b in ("parent","reference"))+(
    ("candidate_939b","r3"),("candidate_939b","f32_576"))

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
    for arm in ("f32_576","candidate_939b"):
        w=words[arm];need(w.keys()==r.keys(),"same complete network coordinates")
        changed=[c for c in r if r[c]!=w[c]]
        need(all(is_q(c) for c in changed) and len(changed)==147,"exactly147 Q differences from R3")
        need(all(r[c]==w[c] for c in r if not is_q(c)),"Belief49 and every non-Q word fixed R3")
        result[arm]={"Q_words_changed_from_R3":len(changed),"non_Q_words_identical_R3":True}
    q=[float(x) for c,x in coordinates(models["candidate_939b"]) if is_q(c)]
    need(len(q)==147,"Q147 extent")
    need(all(word(struct.unpack(">f",struct.pack(">f",x))[0])==word(x) for x in q),"each Q is exactly representable F32 lifted to F64")
    result["candidate_939b"]["exact_F32_representable_Q_words"]=147
    result["new_vs_old_Q_words_different"]=sum(words["candidate_939b"][c]!=words["f32_576"][c] for c in r if is_q(c))
    need(result["new_vs_old_Q_words_different"]>0,"new distinct robust candidate, not old point")
    result["Actor_arithmetic"]="original F64 NumPy Actor; no full-model F32 execution claim"
    return result

def verify_admission(decision,models):
    need(decision["status"]=="FIXED_FRESH6_FIVE_ARM_ROSTER" and decision["arms"]==list(ARMS),"fixed pre-entropy roster")
    need(decision["model_sha256"]=={a:models[a]["sha256"] for a in ARMS},"roster binds all full artifacts")
    old=parse(read_pin(decision["candidate_original_failure_pin"]))
    val=parse(read_pin(decision["candidate_same_point_validation_pin"]))
    prior=parse(read_pin(decision["prior_576_qualification_pin"]))
    need(old["accepted"] is False and val["accepted"] is True,"retain original failure and independent validation")
    need(old["candidate_freeze"]["model"]["sha256"]==models["candidate_939b"]["sha256"],"original failed event candidate identity")
    need(val["reused_proof_pins"]["candidate"]["sha256"]==models["candidate_939b"]["sha256"],"same 939b bytes independently qualified")
    need(val["prior_attempt_accepted_false_remains_unchanged"] is True and val["reused_proof_pins"]["failed_attempt_result"]["sha256"]==decision["candidate_original_failure_pin"]["sha256"],"failure history binding")
    need(val["validation"]["all_gates_pass"] is True,"all independently evaluated same-point gates passed")
    need(prior["accepted"] is True and prior["candidate_freeze"]["model"]["sha256"]==models["f32_576"]["sha256"],"same previous576 baseline")
    need(decision["existing_exposed_worlds_used_for_939b"]==49 and decision["new_worlds_generated_before_freeze"]==0,"exposure statement")
    return {"original_939b_construct_accepted":False,"same_939b_validation_accepted":True,"prior_576_accepted":True,"new_parameter_candidates_created":0}

def verify_world_metadata(rows,namespace):
    need(len(rows)==128,"all128 worlds before forward")
    for global_index,row in enumerate(rows):
        domain=global_index//64;local=global_index%64;split=("iid","ood")[domain]
        need(row["split"]==split and row["index"]==local and row["global_index"]==global_index,"global and domain-local identities")
        need(type(row["slot"])is int and 0<=row["slot"]<4096,"bounded proposal slot")
        need(row["public"]["id"]==namespace+"/"+split+"/"+str(row["slot"]),"original proposal id uses slot, not accepted index")
    return {"worlds":128,"domain_local_indices_per_split":list(range(64)),"global_indices":list(range(128))}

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
    need(tuple(arms)==ARMS and len(worlds)==128,"fixed complete results")
    out={}
    for split in ("iid","ood"):
        group=[w for w in worlds if w["split"]==split]
        need(len(group)==64 and [w["index"] for w in group]==list(range(64)),"complete ordered domain-local indices")
        out[split]={}
        for law in ("learned","independent"):
            out[split][law]={}
            for arm in arms:
                roots=[w["laws"][law][arm]["root"] for w in group]
                r={"n_worlds":64,"mean_root_utility":sum(roots,F(0))/64,"minimum_root_utility":min(roots),"maximum_root_utility":max(roots),"versus":{}}
                for baseline in baselines(arm):
                    ds=[w["laws"][law][arm]["root"]-w["laws"][law][baseline]["root"] for w in group]
                    states=[w["laws"][law][arm]["versus"][baseline] for w in group]
                    total=sum(d["states"] for d in states)
                    r["versus"][baseline]={"mean_root_delta":sum(ds,F(0))/64,
                        "positive_worlds":sum(x>0 for x in ds),"negative_worlds":sum(x<0 for x in ds),"equal_worlds":sum(x==0 for x in ds),
                        "worst_root_delta":min(ds),"best_root_delta":max(ds),
                        "all_state_count":total,"all_state_negative_count":sum(d["negative"] for d in states),
                        "all_state_equal_count":sum(d["equal"] for d in states),"all_state_positive_count":sum(d["positive"] for d in states),
                        "all_state_minimum_delta":min(d["minimum"] for d in states),"all_state_maximum_delta":max(d["maximum"] for d in states),
                        "state_weighted_descriptive_mean_delta":sum((d["sum"] for d in states),F(0))/total,
                        "equal_world_weighted_mean_of_state_mean_delta":sum((d["mean"] for d in states),F(0))/64,
                        "worst_world_state_mean_delta":min(d["mean"] for d in states),
                        "changed_actions":sum(w["action_changes"][arm][baseline] for w in group)}
                out[split][law][arm]=r
    return encode(out)


def verify_reviewed_metadata(final,draft):
    permitted={"status","root_review_pin","execution_environment_selected_by_root","reviewed_draft_pin"}
    need({k:v for k,v in final.items() if k not in permitted}==
         {k:v for k,v in draft.items() if k not in permitted},"only four approval fields may change after reviewed draft")
    return True

def primary_sign_tests(worlds):
    rows=[]
    for split in ("iid","ood"):
        group=[w for w in worlds if w["split"]==split]
        need(len(group)==64,"64 fixed worlds per primary sign endpoint")
        for law in ("learned","independent"):
            ds=[w["laws"][law]["candidate_939b"]["root"]-w["laws"][law]["f32_576"]["root"] for w in group]
            pos=sum(d>0 for d in ds);neg=sum(d<0 for d in ds);n=pos+neg
            p=min(F(1),F(2*sum(math.comb(n,k) for k in range(min(pos,neg)+1)),2**n)) if n else F(1)
            rows.append({"split":split,"law":law,"positive":pos,"negative":neg,"zero":64-n,"two_sided_exact_p":p})
    adjusted=F(0)
    for rank,i in enumerate(sorted(range(4),key=lambda i:rows[i]["two_sided_exact_p"])):
        adjusted=max(adjusted,min(F(1),(4-rank)*rows[i]["two_sided_exact_p"]))
        rows[i]["Holm_adjusted_p"]=adjusted;rows[i]["reject_sign_null_at_0_05"]=adjusted<=F(1,20)
    return encode({"family_size":4,"null":"conditional on nonzero root difference, positive and negative signs are equiprobable","contrast":["candidate_939b","f32_576"],"world_level_only":True,"mean_utility_null_not_tested":True,"endpoints":rows})
