"""Exact captured-t4 point checks. No NumPy, Actor, model forward or DP."""
import hashlib, math, struct
from fractions import Fraction as F
from wordbox import need, word, value, key, hexword, add_word, radius_interval
from common import canonical, identity, parse, gunzip
PARENT_CANONICAL={"bytes":384439,"sha256":"a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2"}
AXIS_CANONICAL={"bytes":384439,"sha256":"84686df0b9716ab436078484f54b2e5da7c273e9201e66574e1cf962f9763ee3"}
AXIS_WORD="bf8480383956717e"
WORLD_ORDER=tuple(f"{split}_{i:02d}" for split in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
def fword(x):
    need(type(x) in (float,int) and math.isfinite(x),"finite stored numeric word")
    y=float(x);need(type(x) is not int or int(y)==x,"exact integer to binary64")
    return int.from_bytes(struct.pack("<d",y),"little")
def first_words(scores,mask):
    need(len(scores)==len(mask)==6 and all(type(b) is bool for b in mask) and any(mask),
         "complete legal six-action row")
    best=None
    for a,legal in enumerate(mask):
        if legal and (best is None or value(scores[a])>value(scores[best])):best=a
    return best
def models(parent_raw,axis_raw):
    a=parse(gunzip(parent_raw,1024*1024));b=parse(gunzip(axis_raw,1024*1024))
    need(identity(canonical(a))==PARENT_CANONICAL and identity(canonical(b))==AXIS_CANONICAL,
         "complete original A and accepted AXIS1 canonical identities")
    need(a["schema"]=="joint-policy-v1" and a["family"]!="gru"
         and a["head_dimensions"]==[85,48,4] and a["public_dimensions"]==43
         and a["n_grid"]==31,"fixed original non-GRU model")
    aw=tuple(fword(x) for x in a["network"]["b2"])
    bw=tuple(fword(x) for x in b["network"]["b2"])
    need(len(aw)==len(bw)==4 and bw[1]==word(AXIS_WORD),"fixed four-bias layout and AXIS1 word")
    need(all(aw[j]==bw[j] for j in (0,2,3)) and aw[1]!=bw[1],"single stored READ bias edit")
    b["network"]["b2"][1]=a["network"]["b2"][1]
    need(canonical(b)==canonical(a),"all other complete artifact content identical")
    box=tuple(radius_interval(x,F(1,16)) for x in aw[:3])
    need(all(lo<=key(bw[j])<=hi for j,(lo,hi) in enumerate(box)),"AXIS1 in same actual word box")
    return aw,bw,box
def fwd_extent(fwd,n):
    need(set(fwd["actions"])==set(fwd["scores"])==set(fwd["returned_belief"])
         ==set(fwd["returned_logit"])==set(fwd["returned_representation_sha256"])=={"A","0","1"},
         "completed two-proposal Actor schema")
    for k in ("A","1"):
        need(len(fwd["actions"][k])==len(fwd["scores"][k])
             ==len(fwd["returned_belief"][k])==len(fwd["returned_logit"][k])==n,"whole point extent")
    need(fwd["all_A_word_gates_pass"] is True and fwd["independent_H_audit_calls"]==0
         and fwd["candidate_representation_different_from_A_state_count"]["1"]==0,
         "retained point provenance; not a new H audit")
def point_world(t4_raw,x,old,summary,fwd,biases,counters,check):
    n=len(x["states"]);need(len(t4_raw)==n*32,"complete little-endian T4 extent")
    fwd_extent(fwd,n)
    need(all(fwd["returned_representation_sha256"][k]==old["returned_representation_sha256"]["A"]
             for k in ("A","1")),"retained A/AXIS1 whole mass-bank word digest")
    report={"rows":n,"RNE_additions":0,"A_readout_word_mismatches":0,
            "AXIS1_readout_word_mismatches":0,"A_score_word_mismatches":0,
            "AXIS1_score_word_mismatches":0,"A_action_mismatches":0,
            "AXIS1_action_mismatches":0,"first_witnesses":[]}
    views=[];actual_actions={"A":[],"1":[]};predicted_actions={"A":[],"1":[]}
    hashes={k:hashlib.sha256() for k in ("t4","A_rne_readout","AXIS1_rne_readout",
                                         "A_actual_scores","AXIS1_actual_scores")}
    for s in range(n):
        if s%32==0:check()
        chunk=t4_raw[s*32:(s+1)*32]
        t=tuple(int.from_bytes(chunk[j*8:(j+1)*8],"little") for j in range(4))
        for v in t:value(v)
        hashes["t4"].update(chunk)
        base=tuple(fword(v) for v in old["scores"]["A"][s])
        need(len(base)==6 and base[0]==0,"original +0 STOP word")
        mask=x["masks"][s]
        need(first_words(base,mask)==old["actions"]["A"][s],"original A first-index rule")
        views.append({"t3":[hexword(v) for v in t[:3]],
                      "fixed":{str(a):hexword(base[a]) for a in (0,4,5)},"mask":list(mask)})
        for k,bias,tag in (("A",biases[0],"A"),("1",biases[1],"AXIS1")):
            actual=tuple(fword(v) for v in fwd["scores"][k][s])
            need(len(actual)==6 and all(actual[a]==base[a] for a in (0,4,5)),
                 "point fixed terminal and STOP words preserved")
            p=fword(fwd["returned_belief"][k][s]);z=fword(fwd["returned_logit"][k][s])
            need(p==fword(old["returned_belief"]["A"][s])
                 and z==fword(old["returned_logit"]["A"][s]),"point p/logit equal original A")
            if k=="A":
                need(actual==base and fwd["actions"][k][s]==old["actions"]["A"][s],
                     "retained actual A output words")
            need(type(fwd["actions"][k][s]) is int and first_words(actual,mask)==fwd["actions"][k][s],
                 "actual first legal-index action")
            rounded=[]
            for j in range(4):
                counters["RNE_additions_started"]+=1
                need(counters["RNE_additions_started"]<=120528,"fixed two-point addition cap")
                rounded.append(add_word(t[j],bias[j]))
                counters["RNE_additions_completed"]+=1
            rounded=tuple(rounded);expected=actual[1:4]+(z,)
            predicted=(base[0],*rounded[:3],base[4],base[5])
            action=first_words(predicted,mask)
            read_bad=sum(a!=b for a,b in zip(rounded,expected,strict=True))
            score_bad=sum(a!=b for a,b in zip(predicted,actual,strict=True))
            action_bad=int(action!=fwd["actions"][k][s])
            report[tag+"_readout_word_mismatches"]+=read_bad
            report[tag+"_score_word_mismatches"]+=score_bad
            report[tag+"_action_mismatches"]+=action_bad
            report["RNE_additions"]+=4
            if (read_bad or score_bad or action_bad) and len(report["first_witnesses"])<8:
                report["first_witnesses"].append({"state":s,"point":k,
                    "t4_words":[hexword(v) for v in t],"bias_words":[hexword(v) for v in bias],
                    "RNE_readout_words":[hexword(v) for v in rounded],
                    "actual_readout_words":[hexword(v) for v in expected],
                    "predicted_action":action,"actual_action":fwd["actions"][k][s]})
            hashes[tag+"_rne_readout"].update(b"".join(v.to_bytes(8,"little") for v in rounded))
            hashes[tag+"_actual_scores"].update(b"".join(v.to_bytes(8,"little") for v in actual))
            actual_actions[k].append(fwd["actions"][k][s]);predicted_actions[k].append(action)
            counters["point_state_rows_compared"]+=1
        counters["state_rows_completed"]+=1
    report["all_words_and_actions_align"]=all(report[k]==0 for k in report if k.endswith("_mismatches"))
    report["digests"]={k:h.hexdigest() for k,h in hashes.items()}
    report["original_state_order_sha256"]=summary["state_order_sha256"]
    report["mask_sha256"]=summary["mask_sha256"]
    return report,{"schema":"captured-t4-fixed-terminal-point-spool-v1","views":views,
        "actual_actions":actual_actions,"captured_model_actions":predicted_actions,
        "state_order_sha256":summary["state_order_sha256"],"mask_sha256":summary["mask_sha256"],
        "all_words_and_actions_align":report["all_words_and_actions_align"]}
