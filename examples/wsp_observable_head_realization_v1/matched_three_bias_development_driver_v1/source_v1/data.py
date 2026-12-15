"""Load only bound original data; original cached A values/risk are never recomputed."""
from fractions import Fraction as F
import hashlib,math,struct
from common import need,canonical,identity,gunzip
from binary64_grid import value
from finite_pool import rational,ROOTS
from audit_view import public_view,state_view,initial_state

def word(x):
    need(type(x) in (float,int) and math.isfinite(x),"finite numeric F64 word")
    y=float(x);need(type(x) is not int or int(y)==x,"exact integer/F64 conversion")
    return int.from_bytes(struct.pack("<d",y),"little")
def first(scores,mask):
    best=None
    for a in range(6):
        if mask[a] and (best is None or scores[a]>scores[best]):best=a
    need(best is not None,"at least one legal action");return best
def parent(raw,pin):
    model=__import__("common").parse(gunzip(raw))
    need(identity(canonical(model))==pin and model["schema"]=="joint-policy-v1"
         and model["head_dimensions"]==[85,48,4] and model["public_dimensions"]==43,
         "complete original A canonical/architecture")
    n=model["network"]
    need(len(n["w2"])==len(n["b2"])==4 and all(len(r)==48 for r in n["w2"]),"original head shape")
    words=tuple(word(x) for x in n["b2"][:3])
    weights=tuple(tuple(value(word(v)) for v in row) for row in n["w2"][:3])
    return model,words,weights
def load_world(reader,w,cost,check):
    x=reader.get(w+"/INPUTS");old=reader.get(w+"/FORWARD");summary=reader.get(w+"/SUMMARY")
    n=len(x["states"])
    need(x["schema"]=="additional-frozen-fit53-new-graph-v1" and
         set(x)=={"schema","public","states","masks","raw","state_keys"}
         and 0<n<=1024 and n==len(x["masks"])==len(x["state_keys"])==summary["states"],
         "whole original world extent")
    need(set(x["raw"])=={"learned","independent"} and
         canonical(x["states"][0])==canonical(initial_state()),"original initial state/two laws")
    need(identity(canonical(x["public"]))["sha256"]==summary["public_sha256"] and
         identity(canonical(x["state_keys"]))["sha256"]==summary["state_order_sha256"],
         "original public/order")
    need(old["complete_original_predict_calls"]==4*n and old["first_legal_index_tie"] is True,
         "actual old complete forward owner")
    ss=old["scores"]["A"];aa=old["actions"]["A"]
    need(len(ss)==len(aa)==n,"complete original A")
    score_h=hashlib.sha256();act_h=hashlib.sha256();mask_h=hashlib.sha256()
    keys=[];pkey=public_view(x["public"])
    for i,s in enumerate(x["states"]):
        if i%16==0:check()
        need(canonical(s).decode()==x["state_keys"][i],"original state-key identity")
        ck,mask,tick=state_view(x["public"],s,pkey)
        need(list(mask)==x["masks"][i] and all(type(b) is bool for b in x["masks"][i]),
             "source-derived legality")
        need(len(ss[i])==6 and type(aa[i]) is int and 0<=aa[i]<6,"old action schema")
        ws=tuple(word(v) for v in ss[i]);q=tuple(map(value,ws))
        need(ws[0]==0 and first(q,mask)==aa[i],"original stored score first-index policy")
        for b in ws:score_h.update(b.to_bytes(8,"little"))
        act_h.update(struct.pack("<q",aa[i]));mask_h.update(bytes(mask));keys.append(ck)
    need(score_h.hexdigest()==summary["full_forward"]["scores_sha256"]["A"] and
         act_h.hexdigest()==summary["full_forward"]["actions_sha256"]["A"] and
         mask_h.hexdigest()==summary["mask_sha256"],"all original numeric word hashes")
    cost["worlds_read"]=cost.get("worlds_read",0)+1;cost["state_rows_read"]=cost.get("state_rows_read",0)+n
    return x,old,summary,keys
def reference(x,old,hraw,weights,bias,cost,check):
    n=len(x["states"]);need(len(hraw)==n*49*8,"whole H49 local-capture extent")
    out=[];mis=[]
    for i in range(n):
        if i%16==0:check()
        h=tuple(value(int.from_bytes(hraw[(49*i+j)*8:(49*i+j+1)*8],"little")) for j in range(49))
        need(h[-1]==1 and all(-1<=z<=1 for z in h[:-1]),"captured tanh/bias words")
        q=[value(word(v)) for v in old["scores"]["A"][i]]
        for j in range(3):
            q[j+1]=sum((weights[j][k]*h[k] for k in range(48)),F(0))+value(bias[j])
        if first(q,x["masks"][i])!=old["actions"]["A"][i]:mis.append(i)
        out.append(tuple(q))
    cost["H49_words_decoded"]=cost.get("H49_words_decoded",0)+49*n
    cost["exact_head_products"]=cost.get("exact_head_products",0)+144*n
    cost["exact_head_bias_adds"]=cost.get("exact_head_bias_adds",0)+3*n
    cost["reference_baseline_rows"]=cost.get("reference_baseline_rows",0)+n
    cost["reference_baseline_action_disagreements"]=cost.get("reference_baseline_action_disagreements",0)+len(mis)
    return out,mis
def baseline_values(reader,w,law,old,summary):
    d=reader.get(w+"/"+law+"/VALUES")
    need(d["actions"]["A"]==old["actions"]["A"],"cached value policy is actual A")
    vals=list(map(rational,d["values"]["normalized"]["A"]))
    need(len(vals)==len(old["actions"]["A"]) and
         identity(canonical([str(v) for v in vals]))["sha256"]==
         summary["laws"][law]["arms"]["A"]["normalized_value"]["exact_vector_sha256"]
         and str(vals[0])==summary["laws"][law]["arms"]["A"]["normalized_value"]["root_exact"],
         "complete original A normalized values")
    return vals
def delta_report(values,baseline):
    d=[x-y for x,y in zip(values,baseline,strict=True)]
    return {"root_exact":str(values[0]),"root_delta_exact":str(d[0]),
      "negative":sum(v<0 for v in d),"zero":sum(v==0 for v in d),"positive":sum(v>0 for v in d),
      "minimum_delta_exact":str(min(d)),"maximum_delta_exact":str(max(d)),
      "value_vector_sha256":identity(canonical([str(v) for v in values]))["sha256"]}
class RewardMatrix:
    def __init__(self,rows):self.rows=rows
    def __getitem__(self,k):return self.rows[k[0]][k[1]] if isinstance(k,tuple) else self.rows[k]
def risk_world(x):
    raw={law:dict(g,terminal_rewards=RewardMatrix(g["terminal_rewards"])) for law,g in x["raw"].items()}
    return dict(public=x["public"],states=x["states"],masks=x["masks"],raw=raw)
def baseline_risk(reader,w,law,x,summary,baseline,cost):
    import legacy_risk as risk
    r=reader.get(w+"/"+law+"/RISK")
    need(r["payoff"]=="terminal Bernoulli +/-1, or STOP0, minus stored terminal charge"
         and r["normalization"]=="exact normalized original stored edges","original risk object")
    metrics=r["all_state_metrics"]["A"];root=r["root_distributions"]["A"]
    need(len(metrics)==len(baseline) and risk.digest(metrics)==
         summary["laws"][law]["secondary_risk"]["arms"]["A"]["all_state_metrics_sha256"],
         "complete original A risk metric vector")
    exact=risk.distribution_metrics([(rational(a),rational(p)) for a,p in root])
    need({k:str(v) for k,v in exact.items()}==metrics[0]["absolute_terminal_charge"]
         and risk.digest(root)==metrics[0]["absolute_terminal_distribution_sha256"],
         "original complete root risk distribution")
    for i,m in enumerate(metrics):
        expected=baseline[i]+rational(m["expected_fee_roundoff_eta_exact"])+rational(
            m["expected_terminal_reward_roundoff_correction_exact"])-F(float(x["states"][i]["charges"]))
        need(expected==rational(m["absolute_terminal_charge"]["mean"]),"cached baseline risk mean correction")
    cost["baseline_risk_metric_substitutions"]=cost.get("baseline_risk_metric_substitutions",0)+len(metrics)
    cost["baseline_root_risk_distribution_checks"]=cost.get("baseline_root_risk_distribution_checks",0)+1
    return root,metrics
