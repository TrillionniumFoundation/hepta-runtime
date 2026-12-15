"""Eighteen bounded synthetic admission/math cases; no original data or RNG."""
from fractions import Fraction as F
import copy,struct
from common import need
from models import subset,support,word
from catalogue import signature
from world import first
from aggregate import pool,gate
from legacy_risk import distribution_metrics

def run(request,here,evidence,cost,check):
    results=[]
    def passed(name,fn):
        check();fn();results.append({"name":name,"passed":True})
        evidence.save("checks/"+f"{len(results):02d}.json",results[-1]);cost["checks"]=len(results)
    def refuses(fn):
        try:fn()
        except ValueError:return
        raise AssertionError("required refusal absent")
    parent={"network":{"b2":[-0.0,0.0,1.0,0.25],"w2":[[2.0],[3.0],[4.0],[5.0]]},"other":[1,2]}
    raw=copy.deepcopy(parent);raw["network"]["b2"][:3]=[1/32,-1/64,1+1/128]
    for mask in range(1,7):
        def case(mask=mask):
            model,info=subset(parent,raw,mask)
            need(all(word(model["network"]["b2"][j])==word(raw["network"]["b2"][j] if mask&(1<<j) else parent["network"]["b2"][j]) for j in range(3)),"exact toy mask words")
            need(info["non_editable_canonical_content_identical"],"toy non-support")
        passed("stored_word_subset_"+str(mask),case)
    passed("subset_zero_refusal",lambda:refuses(lambda:subset(parent,raw,0)))
    passed("subset_full_refusal",lambda:refuses(lambda:subset(parent,raw,7)))
    def badsupport():
        changed=copy.deepcopy(parent);changed["other"][0]=8;support(changed,parent)
    passed("non_bias_mutation_refusal",lambda:refuses(badsupport))
    passed("first_legal_signed_zero_tie",lambda:need(first([-0.0,0.0,0.0,0.0,0.0,0.0],[True]*6)==0,"first tie"))
    passed("illegal_larger_action_ignored",lambda:need(first([5.0,3.0,3.0,2.0,1.0,0.0],[False,True,True,True,True,True])==1,"masked first tie"))
    pub={"schema":"toy","id":"a","packets":["a"],"packet_sha256":["0"*64],"physical":1.0}
    changed=dict(pub,id="b",packets=["b"],packet_sha256=["1"*64])
    passed("nonphysical_fields_excluded",lambda:need(signature(pub)==signature(changed),"original signature omissions"))
    passed("physical_numeric_words_retained",lambda:need(signature(pub)!=signature(dict(pub,physical=2.0)),"physical field"))
    def pooled():
        c={};t=pool([[["-1","1"]]]*8+[[["1","1"]]]*8,c);m=distribution_metrics(t.items())
        need(m["mean"]==0 and m["lower_CVaR_5_percent"]==-1 and c["root_mixture_input_terms"]==16,"mix first, not mean per-world CVaR")
    passed("mixture_before_CVaR",pooled)
    passed("fractional_boundary_atom",lambda:need(distribution_metrics([(F(0),F(1,100)),(F(1),F(99,100))])["lower_CVaR_5_percent"]==F(4,5),"partial atom"))
    groups={g:{"primary":F(0),"risk":{"lower_CVaR_5_percent":F(0),"expected_shortfall_at_zero":F(1)}} for g in ("iid/learned","iid/independent","ood/learned","ood/independent")}
    base={"mean":F(0),"groups":groups}
    candidate=copy.deepcopy(base);candidate["mean"]=F(1,100)
    for row in candidate["groups"].values():row["primary"]=F(1,100)
    bad=copy.deepcopy(candidate);bad["groups"]["iid/learned"]["risk"]["lower_CVaR_5_percent"]=F(-1,100)
    passed("positive_primary_tail_failure",lambda:need(not gate(bad,base)["four_group_mixture_CVaR_non_drop"],"tail rejection"))
    passed("frozen_five_gates_no_per_root_extra",lambda:need(all(gate(candidate,base).values()),"no added all-state/root gate"))
    passed("A_alias_no_strict_improvement",lambda:need(not gate(base,base)["strict_equal64_mean_gain"],"alias is not independent success"))
    need(len(results)==18,"fixed qualification size")
    cost.update(real_model=0,world_generation=0,entropy_draws=0,real_checkpoint_decodes=0,NPZ_decodes=0,
                new_DP=0,solver=0,native=0,toy_subsets=6,toy_root_atom_inputs=16)
    return {"status":"PASS_FRESH_HOLDOUT_PURE_LINKS","source_seal":request["source_seal"],
            "protocol":request["protocol"],"counts":cost,"checks":results}
