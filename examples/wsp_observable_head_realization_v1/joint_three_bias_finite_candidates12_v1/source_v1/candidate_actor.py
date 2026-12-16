"""Actual original Actor, up to three Q-bias word edits; no head rewrite."""
import copy,gzip,hashlib,struct
from fractions import Fraction as F
from common import need,canonical,identity,parse,read
from data import word,first
from binary64_grid import value
from wordbox import word as checkedword
from limits import MAX_CANDIDATES,MAX_PREDICT

def encode(parent,point):
    original=tuple(word(v) for v in parent["network"]["b2"][:3])
    proposed=tuple(checkedword(v) for v in point["bias_word_tuple_hex"])
    need(len(proposed)==3 and [f"{w:016x}" for w in original]==point["original_bias_word_tuple_hex"],
         "bound original three support words")
    need(all(abs(value(proposed[j])-value(original[j]))<=F(1,16) for j in range(3)),
         "closed actual stored-word radius, no clipping")
    model=copy.deepcopy(parent)
    for j,w in enumerate(proposed):model["network"]["b2"][j]=struct.unpack("<d",w.to_bytes(8,"little"))[0]
    raw=canonical(model);recovered=parse(raw)
    need(tuple(word(v) for v in recovered["network"]["b2"][:3])==proposed,"exact JSON float word roundtrip")
    restored=copy.deepcopy(recovered)
    restored["network"]["b2"][:3]=parent["network"]["b2"][:3]
    need(canonical(restored)==canonical(parent),"all other canonical parent content unchanged")
    return recovered,raw,{"original_words":[f"{w:016x}" for w in original],
      "proposed_words":[f"{w:016x}" for w in proposed],
      "changed_b2_indices":[j for j in range(3) if proposed[j]!=original[j]],
      "changed_row_augmented_4x49_head_indices":[49*j+48 for j in range(3) if proposed[j]!=original[j]],
      "actual_deltas_exact":[str(value(proposed[j])-value(original[j])) for j in range(3)],
      "outside_b2_first3_canonical_content_unchanged":True,
      "B_bias_and_all_weight_matrices_unchanged":True}

def write_model(parent,point,evidence,cost):
    model,raw,receipt=encode(parent,point);encoded=gzip.compress(raw,compresslevel=1,mtime=0)
    name=f"private/candidate_{point['ordinal']:02d}.json.gz"
    cost["candidate_checkpoint_writes_started"]=cost.get("candidate_checkpoint_writes_started",0)+1
    need(cost["candidate_checkpoint_writes_started"]<=MAX_CANDIDATES,"fixed maximum12 original-A-derived artifacts")
    pin=evidence.raw(name,encoded)
    back=read(str(evidence.path/name),pin,1024*1024)
    need(back==encoded,"whole create-only candidate gzip readback")
    model2=parse(gzip.decompress(back))
    need(canonical(model2)==raw,"the full forward consumes exactly serialized candidate bytes")
    cost["candidate_checkpoint_writes_completed"]=cost.get("candidate_checkpoint_writes_completed",0)+1
    return model2,{**receipt,"gzip":pin,"canonical":identity(raw),"path":name}

def forward_world(np,Actor,models,x,old,summary,cost,check):
    need(next(iter(models))=="A" and 1<=len(models)<=1+MAX_CANDIDATES,"A first; fixed finite model set")
    actors={k:Actor(v) for k,v in models.items()};n=len(x["states"])
    actions={k:[] for k in models};scores={k:[] for k in models}
    belief={k:[] for k in models};logit={k:[] for k in models}
    reps={k:hashlib.sha256() for k in models};different={k:0 for k in models if k!="A"}
    for i,state in enumerate(x["states"]):
        if i%16==0:check()
        arep=None
        for k,actor in actors.items():
            cost["actual_predict_started"]=cost.get("actual_predict_started",0)+1
            need(cost["actual_predict_started"]<=MAX_PREDICT,"fixed A+at-most12 full forward cap")
            r=actor.predict(x["public"],state)
            cost["actual_predict_returned"]=cost.get("actual_predict_returned",0)+1
            q=np.asarray(r["q"],dtype="<f8");mass=np.asarray(r["mass"],dtype="<f8");bank=np.asarray(r["bank"],dtype="<f8")
            need(q.shape==(6,) and mass.shape==(actor.n_grid+2,) and bank.shape==(9,)
                 and np.isfinite(q).all() and np.isfinite(mass).all() and np.isfinite(bank).all(),
                 "complete finite original output")
            need(np.isfinite(r["belief"]) and np.isfinite(r["logit"]) and 0<=r["belief"]<=1,"belief/logit domain")
            rep=mass.tobytes()+bank.tobytes();reps[k].update(rep)
            bits=[word(v) for v in q.tolist()]
            a=first([value(b) for b in bits],x["masks"][i])
            if k=="A":
                need(bits==[word(v) for v in old["scores"]["A"][i]] and a==old["actions"]["A"][i]
                     and word(r["belief"])==word(old["returned_belief"]["A"][i])
                     and word(r["logit"])==word(old["returned_logit"]["A"][i]),
                     "complete actual A score/action/belief/logit word admission")
                arep=rep
            else:
                different[k]+=int(rep!=arep)
                need(rep==arep and all(bits[j]==word(old["scores"]["A"][i][j]) for j in (0,4,5))
                     and word(r["belief"])==word(old["returned_belief"]["A"][i])
                     and word(r["logit"])==word(old["returned_logit"]["A"][i]),
                     "Q-bias support preserves actual mass/bank/terminal/B words")
            scores[k].append(q.tolist());actions[k].append(a)
            belief[k].append(float(r["belief"]));logit[k].append(float(r["logit"]))
    need(reps["A"].hexdigest()==old["returned_representation_sha256"]["A"],"complete actual A representation gate")
    return {"actions":actions,"scores":scores,"returned_belief":belief,"returned_logit":logit,
      "returned_representation_sha256":{k:v.hexdigest() for k,v in reps.items()},
      "candidate_representation_different_from_A_state_count":different,
      "all_A_word_gates_pass":True,"independent_H_audit_calls":0,
      "original_MatMult_AST_unchanged":True}
