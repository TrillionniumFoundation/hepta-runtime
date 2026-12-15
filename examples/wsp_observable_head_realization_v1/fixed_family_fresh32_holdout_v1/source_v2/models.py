"""Deterministic pre-entropy artifact freeze; no Actor, H, training or policy call."""
from fractions import Fraction as F
import copy,gzip,struct
from pathlib import Path
from common import need,read,parse,canonical,identity,gunzip
from limits import ARM_ORDER
from binary64_grid import value

def word(x):
    need(type(x) in (int,float) and not isinstance(x,bool),"numeric model word")
    w=struct.unpack("<Q",struct.pack("<d",x))[0]
    value(w)
    return w
def support(model,parent):
    before=copy.deepcopy(model)
    need(len(before["network"]["b2"])==4 and len(parent["network"]["b2"])==4,"four head biases")
    words=[word(x) for x in before["network"]["b2"]]
    old=[word(x) for x in parent["network"]["b2"]]
    before["network"]["b2"][:3]=parent["network"]["b2"][:3]
    need(canonical(before)==canonical(parent),"all non-three-bias canonical content exact A")
    deltas=[value(a)-value(b) for a,b in zip(words[:3],old[:3],strict=True)]
    need(all(abs(x)<=F(1,16) for x in deltas),"actual finite three-word closed box")
    return dict(bias_words_hex=[f"{x:016x}" for x in words[:3]],
                actual_delta_exact=list(map(str,deltas)),actual_Linf_exact=str(max(map(abs,deltas))),
                non_editable_canonical_content_identical=True)
def subset(parent,raw,mask):
    need(type(mask) is int and 1<=mask<=6,"all six fixed nonempty proper subsets")
    model=copy.deepcopy(parent)
    for j in range(3):
        if mask&(1<<j):model["network"]["b2"][j]=raw["network"]["b2"][j]
    info=support(model,parent)
    need(all(word(model["network"]["b2"][j])==word(
        raw["network"]["b2"][j] if mask&(1<<j) else parent["network"]["b2"][j]) for j in range(3)),
        "direct stored-word selection, no rounded delta addition")
    return model,info
def prior_reports(paths,pins,cost):
    need(set(paths)==set(pins),"three fixed prior result paths")
    reports={}
    for k,p in pins.items():
        reports[k]=parse(read(paths[k],p,1024*1024))
        cost["prior_report_reads"]=cost.get("prior_report_reads",0)+1
    need(reports["B4"]["status"]=="COMPLETE_ACTUAL_FIXED_POINTS" and
         reports["B4"]["accepted_pool_ordinal"]==4,"original B4 selection")
    need(reports["AXIS"]["status"]=="COMPLETE_ACTUAL_AXIS_PROPOSALS" and
         reports["AXIS"]["fixed_reference_proposal_indices"]==[0,1] and
         reports["AXIS"]["accepted_reference_proposal_index"]==1,"original two axis endpoints, no new choice")
    need(reports["PG3"]["status"]=="COMPLETE_ACTUAL_PG3_POINTS" and
         reports["PG3"]["accepted_pool_ordinal"] is None and reports["PG3"]["PG3_is_A_alias"] is True,
         "original PG3 rejection keeps A")
    return reports
def freeze(paths,pins,report_paths,evidence,cost):
    need(set(paths)==set(pins["inputs"]),"all five original checkpoint paths")
    reports=prior_reports(report_paths,pins["prior_reports"],cost)
    models={};records={}
    for name,p in pins["inputs"].items():
        cost["checkpoint_gzip_reads_started"]=cost.get("checkpoint_gzip_reads_started",0)+1
        raw=read(paths[name],p["gzip"],1024*1024)
        model=parse(gunzip(raw,1024*1024));cb=canonical(model)
        need(identity(cb)==p["canonical"],"original complete canonical model identity")
        models[name]=model
        records[name]={"gzip":evidence.raw("private/models/"+name+".json.gz",raw),
                       "canonical":identity(cb),"source":"original completed artifact"}
        cost["original_checkpoints_decoded"]=cost.get("original_checkpoints_decoded",0)+1
    parent=models["A"]
    for name,model in models.items():
        records[name]["support"]=support(model,parent)
        if name in ("B4","AXIS0","AXIS1"):
            need(all(word(model["network"]["b2"][j])==word(parent["network"]["b2"][j]) for j in (0,2)),
                 "each fixed direct arm is READ-bias only")
        p=pins["inputs"][name]
        if "READ_bias_word" in p:need(records[name]["support"]["bias_words_hex"][1]==p["READ_bias_word"],"frozen axis endpoint word")
        if "actual_delta_exact" in p:need(records[name]["support"]["actual_delta_exact"]==p["actual_delta_exact"],"frozen PG4 actual three deltas")
    for mask in range(1,7):
        name="PG_SUBSET"+str(mask);model,info=subset(parent,models["PG4_RAW"],mask)
        cb=canonical(model);raw=gzip.compress(cb,mtime=0)
        p=evidence.raw("private/models/"+name+".json.gz",raw)
        check=parse(gunzip(read(str(evidence.path/("private/models/"+name+".json.gz")),p),1024*1024))
        need(canonical(check)==cb and support(check,parent)==info,"full subset word roundtrip")
        models[name]=model;records[name]={"gzip":p,"canonical":identity(cb),"support":info,
                                        "source":"fixed PG4 subset word selection","subset_mask":mask}
        cost["derived_subset_first_writes"]=cost.get("derived_subset_first_writes",0)+1
    need(len(set(r["canonical"]["sha256"] for r in records.values()))==11,"eleven distinct fixed artifacts")
    records["PG_ACCEPTED_A"]={"alias":"A","gzip":records["A"]["gzip"],"canonical":records["A"]["canonical"],
                             "source":"original full PG3 outcome, not selected using holdout"}
    need(set(records)==set(ARM_ORDER),"complete twelve fixed labels")
    return {"schema":"fresh-holdout-model-freeze-v1","models":records,"model_order":list(ARM_ORDER),
            "unique_models":11,"alias":{"PG_ACCEPTED_A":"A"},"all_candidates_pre_entropy":True,
            "entropy_draws":0,"new_worlds":0,"original_Actor_calls":0,"new_H":0,
            "prior_reports":pins["prior_reports"],"production_adoption":False}
