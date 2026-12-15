"""Original32 owner and cached-A action provenance without FORWARD payload reads."""
from fractions import Fraction as F
import hashlib,struct
from oracle_common import (LAWS,need,canonical,digest,sha,number,word,integer,boolean,
 action_word_sha,bump)
from audit_view import public_view,state_view,initial_state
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
    vv={law:reader.read("private/"+name+"/"+law+"_VALUES.json") for law in LAWS}
    need(x["schema"]=="additional-frozen-fit53-new-graph-v1","retained graph schema")
    need(canonical(x["public"])==canonical(schedule["public"]),"original public schedule")
    p=x["public"];states=x["states"];n=len(states)
    need(type(states) is list and 0<n<=1024 and row["states"]==n,"fixed world state extent")
    need(row["split"]==schedule["split"]==name.split("_")[0],"fixed split")
    bump(c,"states_loaded",n);keys=x["state_keys"]
    need(type(keys) is list and len(keys)==n and len(set(keys))==n and
         all(type(k) is str and k==canonical(s) for k,s in zip(keys,states,strict=True)),
         "full canonical state order")
    need(digest(keys)==row["state_order_sha256"] and digest(p)==row["public_sha256"]
         and p["id"]==row["world_id"],"original state/public identities")
    need(canonical(states[0])==canonical(initial_state()),"original root")
    pkey=public_view(p);masks=x["masks"]
    need(type(masks) is list and len(masks)==n,"all source masks")
    actions=vv["learned"]["actions"]["A"]
    need(type(actions) is list and len(actions)==n and
         vv["independent"]["actions"]["A"]==actions,"one original A policy across both laws")
    views=[];ticks=[];legal_rows=[];mh=hashlib.sha256()
    for i,s in enumerate(states):
        if i%64==0:check()
        key,legal,tick=state_view(p,s,pkey)
        need(type(masks[i]) is list and len(masks[i])==6 and
             tuple(boolean(z) for z in masks[i])==legal,"source legal mask")
        a=integer(actions[i],0,5);need(legal[a],"cached A action legal")
        for law in LAWS:integer(vv[law]["actions"]["A"][i],0,5)
        bump(c,"cached_A_action_rows",2)
        bump(c,"legal_mask_rows");bump(c,"consumed_view_rows")
        views.append(key);ticks.append(tick);legal_rows.append(legal);mh.update(bytes(legal))
    need(ticks==sorted(ticks),"original topological tick order")
    need(action_word_sha(actions)==row["full_forward"]["actions_sha256"]["A"] and
         mh.hexdigest()==row["mask_sha256"],"cached A words tied to actual original full-forward")
    need(type(x["raw"]) is dict and set(x["raw"])==set(LAWS),"two fixed point laws")
    return {"name":name,"split":row["split"],"row":row,"public":p,"states":states,
      "state_keys":keys,"masks":legal_rows,"actions":actions,"views":views,
      "ticks":ticks,"raw":x["raw"],"value_files":vv}
