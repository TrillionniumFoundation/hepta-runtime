"""World-at-a-time retained identities, one-step advantages and residuals."""
from fractions import Fraction as F
import hashlib, struct
from audit_common import (LAWS,TERMINAL,need,canonical,digest,sha,word,number,fword,
    integer,boolean,exact,bounded_fraction,vector_report,first_legal,terminal_winner,
    bump,Ledger)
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
    f=reader.read("private/"+name+"/FORWARD.json")
    vv={law:reader.read("private/"+name+"/"+law+"_VALUES.json") for law in LAWS}
    need(x["schema"]=="additional-frozen-fit53-new-graph-v1","retained graph schema")
    need(canonical(x["public"])==canonical(schedule["public"]),"original public schedule bytes")
    p=x["public"];states=x["states"];n=len(states)
    need(type(states) is list and 0<n<=15066 and row["states"]==n,"world state extent")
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
        tau=terminal_winner(sc,legal);bump(c,"terminal_actuator_rows")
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

def audit_law(w,law,c,check,adv_ledger):
    n=len(w["states"]);raw=w["raw"][law];saved=w["value_files"][law]
    need(type(raw) is dict and set(raw)=={"edges","terminal_rewards","posterior",
         "probability_sum_error_max"},"raw point-law four fields")
    producer_mass_error=number(raw["probability_sum_error_max"])
    need(0<=producer_mass_error<2e-11,"original producer mass-error diagnostic domain")
    need(len(raw["edges"])==len(raw["terminal_rewards"])==len(raw["posterior"])==n,
         "raw graph extents")
    vraw=saved["values"]["normalized"]["A"];draw=saved["occupancy"]["A"]
    need(type(vraw) is list and type(draw) is list and len(vraw)==len(draw)==n,
         "retained value/occupancy extents")
    v=tuple(exact(x) for x in vraw);d=tuple(exact(x) for x in draw)
    need(all(F(0)<=x<=F(1) for x in d) and d[0]==1,"retained occupancy domain")
    aa=saved["actions"]["A"]
    need(type(aa) is list and len(aa)==n and all(type(a) is int for a in aa)
         and aa==w["actions"],"retained value policy ownership")
    public=w["row"]["laws"][law]["arms"]["A"]
    need(vector_report(v)==public["normalized_value"],"full retained A value vector identity")
    need(digest(list(map(str,d)))==public["occupancy"]["candidate_occupancy_sha256"],
         "retained A occupancy vector identity")
    incoming=[F(0)]*n;incoming[0]=F(1);terminal_mass=F(0)
    advantages=[];flow_ledger=Ledger("baseline-flow-residual-v1")
    value_ledger=Ledger("baseline-value-residual-v1")
    edges=rows=0;max_mass_error=F(0)
    for i in range(n):
        if i%32==0:check()
        bump(c,"law_state_rows_started")
        residual=d[i]-incoming[i]
        flow_ledger.add([i,str(residual)])
        need(residual==0,"baseline occupancy flow residual")
        bump(c,"baseline_flow_residual_rows")
        need(F(0)<=fword(raw["posterior"][i])<=F(1),"retained posterior domain")
        tr=raw["terminal_rewards"][i];er=raw["edges"][i]
        need(type(tr) is list and len(tr)==6 and type(er) is list and len(er)==3,
             "six-action point graph row")
        terminal=tuple(fword(x) for x in tr)
        adv=[None]*6;baseline=w["actions"][i]
        for a in range(6):
            if a in TERMINAL:
                need(w["masks"][i][a],"legal terminal")
                adv[a]=bounded_fraction(terminal[a]-v[i])
                if a==baseline:terminal_mass=bounded_fraction(terminal_mass+d[i])
            else:
                outgoing=er[a-1]
                need(type(outgoing) is list and len(outgoing)<=64,"bounded raw edge list")
                if not w["masks"][i][a]:
                    need(not outgoing,"illegal continuation has no edges")
                else:
                    need(bool(outgoing),"legal continuation needs edges")
                    converted=[];total=F(0)
                    for e in outgoing:
                        need(type(e) in (list,tuple) and len(e)==3,"edge triple")
                        pp=fword(e[0]);child=integer(e[1],i+1,n-1);fee=fword(e[2])
                        need(pp>=0 and fee>=0 and w["ticks"][child]==w["ticks"][i]+1,
                             "nonnegative one-tick DAG edge")
                        total+=pp;converted.append((pp,child,fee))
                        edges+=1;bump(c,"raw_edge_visits")
                    need(total>0,"positive normalization mass")
                    max_mass_error=max(max_mass_error,abs(total-1))
                    rows+=1;bump(c,"continuation_rows")
                    q=F(0)
                    for pp,child,fee in converted:
                        norm=pp/total
                        q+=norm*(v[child]-fee)
                        if a==baseline:
                            incoming[child]=bounded_fraction(incoming[child]+d[i]*norm)
                            bump(c,"selected_baseline_edge_flows")
                    adv[a]=bounded_fraction(q-v[i])
            if adv[a] is not None:bump(c,"legal_advantages_completed")
            adv_ledger.add([w["name"],law,i,a,
                            None if adv[a] is None else str(adv[a])])
            bump(c,"action_slots_hashed")
        value_ledger.add([i,str(adv[baseline])])
        need(adv[baseline]==0,"baseline Bellman value residual")
        bump(c,"baseline_value_residual_rows")
        advantages.append(tuple(adv));bump(c,"law_state_rows_completed")
    need(terminal_mass==1,"baseline normalized terminal mass")
    gv=w["row"]["laws"][law]["graph_validation"]
    need(gv["continuation_rows"]==rows and gv["edges"]==edges
         and gv["topological_graph"] is True
         and gv["raw_row_mass_deviation_max_exact"]==str(max_mass_error),
         "original graph topology/mass summary")
    return {"advantages":advantages,"values":v,"occupancy":d,
            "report":{"law":law,"states":n,"raw_edges_checked":edges,
              "continuation_rows_checked":rows,"one_tick_antichain_condition":True,
              "baseline_value_residual_all_zero":True,"baseline_flow_residual_all_zero":True,
              "value_residual_ledger":value_ledger.report(),
              "flow_residual_ledger":flow_ledger.report(),
              "retained_value_sha256":public["normalized_value"]["exact_vector_sha256"],
              "retained_occupancy_sha256":public["occupancy"]["candidate_occupancy_sha256"],
              "new_value_DP_or_occupancy_solver":False,
              "original_fee_eta_fields_not_recomputed":True,
              "producer_probability_sum_error_word_sha256":sha(word(producer_mass_error)),
              "producer_float_mass_error_not_equated_to_exact_raw_mass_error":True}}

def world_audit(reader,name,schedule,c,check,adv_ledger):
    w=load_world(reader,name,schedule,c,check)
    laws={law:audit_law(w,law,c,check,adv_ledger) for law in LAWS}
    records=[]
    for i in range(len(w["states"])):
        records.append({"world":name,"split":w["split"],"index":i,
            "state_key_sha256":sha(w["state_keys"][i].encode()),
            "key":w["views"][i],"tick":w["ticks"][i],"mask":w["masks"][i],
            "score_words":w["score_words"][i],"baseline":w["actions"][i],
            "terminal_winner":w["terminal_winners"][i],
            "advantages":tuple(laws[law]["advantages"][i] for law in LAWS),
            "occupancy":tuple(laws[law]["occupancy"][i] for law in LAWS),
            "values":tuple(laws[law]["values"][i] for law in LAWS)})
    report={"schema":"retained-observable-world-audit-v1","world_name":name,
        "states":len(records),"retained_A_first_tie_and_word_hashes_pass":True,
        "source_consumed_view_assembled":True,
        "laws":{law:laws[law]["report"] for law in LAWS},
        "input_roles":{n:reader.records[n] for n in (
            "worlds/"+name+".json","private/"+name+"/INPUTS.json",
            "private/"+name+"/FORWARD.json","private/"+name+"/learned_VALUES.json",
            "private/"+name+"/independent_VALUES.json")},
        "same_H_or_new_forward_claim":False}
    return records,report
