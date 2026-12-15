"""Retained full-world owner checks; no original model imports or execution."""
from fractions import Fraction as F
import hashlib, struct
from common import (LAWS,TERMINAL,need,canonical,digest,sha,word,number,fword,
 integer,boolean,exact,bounded_fraction,vector_report,first_legal,terminal_winner,bump)
from view import public_view,state_view,initial_state
def globals_bound(reader,pins):
    data={n:reader.read(n) for n in pins["selected_globals"]}
    result=data["RESULTS.json"];complete=data["COMPLETE.json"]
    need(result["status"]==complete["status"]=="COMPLETE_MEASUREMENT_NO_AUTOMATIC_ADOPTION",
         "original completed measurement")
    need(complete["results"]==reader.records["RESULTS.json"],"original COMPLETE result link")
    cc=result["actual_counts"]
    need(cc==complete["actual_counts"],"original complete counters")
    for k,v in {"worlds_completed":32,"states_enumerated":15066,"actual_predict_calls":60264,
                "schedule_generator_calls":1,"law_graph_calls":64}.items():
        need(cc[k]==v,"original full cohort count")
    for k in ("LP_QP_calls","gradient_updates","native_calls","parameter_or_scale_search"):
        need(cc[k]==0,"original fixed evaluation owner")
    need(result["protocol_sha256"]==data["RUN_STARTED.json"]["protocol_sha256"]
         ==pins["original_protocol_sha256"],"original protocol owner")
    need(data["RUN_STARTED.json"]["source_binding"]["seal_sha256"]==
         pins["original_source_seal_sha256"],"original source owner")
    need(result["frozen_schedules"]==reader.records["FRESH_SCHEDULES.json"],
         "original schedule identity")
    need(reader.records["NUMERIC_PROFILE.json"]["sha256"]==
         pins["original_numeric_profile_sha256"],"original numeric profile provenance")
    aa=data["CANDIDATES_FROZEN.json"]["identities"]["identities"]["A"]
    need(aa["canonical_sha256"]==pins["A_canonical_sha256"],"same original A parent")
    schedules=data["FRESH_SCHEDULES.json"]
    need(type(schedules) is list and len(schedules)==32
         and [s["split"] for s in schedules]==["iid"]*16+["ood"]*16,
         "original32 schedule order")
    return data,schedules

def load_world(reader,name,schedule,c,check):
    row=reader.read("worlds/"+name+".json")
    x=reader.read("private/"+name+"/INPUTS.json")
    f=reader.read("private/"+name+"/FORWARD.json")
    vv={law:reader.read("private/"+name+"/"+law+"_VALUES.json") for law in LAWS}
    need(x["schema"]=="additional-frozen-fit53-new-graph-v1","retained graph schema")
    need(canonical(x["public"])==canonical(schedule["public"]),"original public schedule bytes")
    p=x["public"];states=x["states"];n=len(states)
    need(type(states) is list and 0<n<=1024 and row["states"]==n,"world state extent")
    need(row["split"]==schedule["split"]==name.split("_")[0],"original split identity")
    bump(c,"states_loaded",n)
    keys=x["state_keys"]
    need(type(keys) is list and len(keys)==n and len(set(keys))==n
         and all(type(k) is str and k==canonical(s) for k,s in zip(keys,states,strict=True)),
         "canonical full-state keys")
    need(digest(keys)==row["state_order_sha256"] and digest(p)==row["public_sha256"]
         and p["id"]==row["world_id"],"original public/state order identities")
    need(canonical(states[0])==canonical(initial_state()),"original root state")
    pkey=public_view(p)
    masks=x["masks"];score_rows=f["scores"]["A"];actions=f["actions"]["A"]
    need(type(masks) is list and type(score_rows) is list and type(actions) is list
         and len(masks)==len(score_rows)==len(actions)==n,"retained A extents")
    need(f["complete_original_predict_calls"]==4*n
         and f["separate_hidden_audit_calls"]==0 and f["first_legal_index_tie"] is True,
         "original A forward authority, no independent H")
    views=[];ticks=[];scores=[];score_words=[];legal_rows=[];taus=[]
    sh=hashlib.sha256();mh=hashlib.sha256();ah=hashlib.sha256()
    for i,s in enumerate(states):
        if i%64==0:check()
        key,legal,tick=state_view(p,s,pkey)
        need(type(masks[i]) is list and len(masks[i])==6
             and tuple(boolean(z) for z in masks[i])==legal,"retained legal mask")
        bump(c,"legal_mask_rows");bump(c,"consumed_view_rows")
        need(type(score_rows[i]) is list and len(score_rows[i])==6,"six retained scores")
        sc=tuple(number(z) for z in score_rows[i])
        a=integer(actions[i],0,5)
        need(a==first_legal(sc,legal),"retained A first legal first-index tie")
        need(word(sc[0])==word(0.),"original STOP score")
        bump(c,"first_tie_rows")
        tau=terminal_winner(sc,legal);
        sw=b"".join(word(z) for z in sc)
        sh.update(sw);mh.update(bytes(legal));ah.update(struct.pack("<q",a))
        views.append(key);ticks.append(tick);scores.append(sc)
        score_words.append(sw);legal_rows.append(legal);taus.append(tau)
    need(ticks==sorted(ticks),"topological tick order")
    need(sh.hexdigest()==row["full_forward"]["scores_sha256"]["A"]
         and ah.hexdigest()==row["full_forward"]["actions_sha256"]["A"]
         and mh.hexdigest()==row["mask_sha256"],"retained A word and mask hashes")
    need(type(x["raw"]) is dict and set(x["raw"])==set(LAWS),"exact two point laws")
    w={"name":name,"split":row["split"],"row":row,"public":p,"states":states,
       "state_keys":keys,"masks":legal_rows,"scores":scores,"score_words":score_words,
       "actions":actions,"views":views,"ticks":ticks,"terminal_winners":taus,
       "raw":x["raw"],"value_files":vv}
    return w

