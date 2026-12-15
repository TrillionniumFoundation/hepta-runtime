"""Exact common-safe action sets on the fixed tick5 antichain; no value DP."""
from fractions import Fraction as F
from audit_common import (TERMINAL,LAWS,WORLDS,need,number,fword,integer,exact,
 bounded_fraction,vector_report,digest,canonical,sha,parse,Ledger)
from audit_view import public_view,state_view,initial_state
CAPS={"law_state_rows_started":30132,"law_state_rows_completed":30132,
 "baseline_value_residual_rows":30132,"baseline_flow_residual_rows":30132,
 "source_edges":32486,"source_legal_actions":113374,"continuation_rows":22978,
 "source_probability_normalizations":32486,"source_fee_products":32486,
 "selected_baseline_edge_flows":32486,"baseline_value_edge_products":32486,
 "safety_state_view_checks":15066,"safe_T_state_rows":15066,
 "safe_advantage_action_rows":113374,"safe_advantage_edge_products":32486,
 "safe_A_zero_advantage_checks":30132,"fixed_positive_witness_checks":2}
def bump(c,key,n=1):
    need(type(n) is int and n>=0,"counter increment")
    c[key]+=n
    if key in CAPS:need(c[key]<=CAPS[key],"bounded safety arithmetic: "+key)
def action_word_sha(actions):
    import struct
    return sha(b"".join(struct.pack("<q",integer(int(a),0,5)) for a in actions))
def bind_globals(payload,pins,c):
    source=pins["source_owner_pins"];objects={}
    for name in source["selected_globals"]:
        objects[name]=parse(payload.pop(name));c["original_global_JSON_decodes"]+=1
    r=objects["RESULTS.json"];co=objects["COMPLETE.json"];st=objects["RUN_STARTED.json"]
    need(r["status"]==co["status"]=="COMPLETE_MEASUREMENT_NO_AUTOMATIC_ADOPTION",
         "original complete measurement, no adoption")
    need(co["results"]==pins["selected_files"]["RESULTS.json"] and
         co["actual_counts"]==r["actual_counts"],"original complete/result")
    for key,value in {"worlds_completed":32,"states_enumerated":15066,
          "actual_predict_calls":60264,"schedule_generator_calls":1,"law_graph_calls":64}.items():
        need(r["actual_counts"][key]==value,"original execution counts")
    need(r["protocol_sha256"]==st["protocol_sha256"]==source["original_protocol_sha256"]
         and st["source_binding"]["seal_sha256"]==source["original_source_seal_sha256"],
         "original protocol/source owner")
    need(r["frozen_schedules"]==pins["selected_files"]["FRESH_SCHEDULES.json"] and
         pins["selected_files"]["NUMERIC_PROFILE.json"]["sha256"]==
             source["original_numeric_profile_sha256"],"original schedules/profile")
    need(objects["CANDIDATES_FROZEN.json"]["identities"]["identities"]["A"]
         ["canonical_sha256"]==source["A_canonical_sha256"]==
         pins["parent_canonical"]["sha256"],"actual A parent")
    schedules=objects["FRESH_SCHEDULES.json"]
    need(type(schedules) is list and len(schedules)==32 and
         [s["split"] for s in schedules]==["iid"]*16+["ood"]*16,"fixed32 schedules")
    return schedules

def bound_law(w,law,c,check):
    n=len(w["states"]);raw=w["raw"][law];saved=w["value_files"][law]
    need(type(raw) is dict and set(raw)=={"edges","terminal_rewards","posterior",
         "probability_sum_error_max"},"original four-key law graph")
    diagnostic=number(raw["probability_sum_error_max"])
    need(0<=diagnostic<2e-11,"original producer mass diagnostic")
    need(len(raw["edges"])==len(raw["terminal_rewards"])==len(raw["posterior"])==n,
         "all graph row extents")
    vr=saved["values"]["normalized"]["A"];dr=saved["occupancy"]["A"]
    need(type(vr) is list and type(dr) is list and len(vr)==len(dr)==n,"retained A V/d")
    v=tuple(exact(z) for z in vr);d=tuple(exact(z) for z in dr)
    need(all(F(0)<=z<=F(1) for z in d) and d[0]==1,"A occupancy domain")
    pub=w["row"]["laws"][law]["arms"]["A"]
    need(vector_report(v)==pub["normalized_value"] and
         digest(list(map(str,d)))==pub["occupancy"]["candidate_occupancy_sha256"],
         "all original V and occupancy identities")
    incoming=[F(0)]*n;incoming[0]=F(1);terminal_mass=F(0)
    rows=[];edges_count=continuations=0;max_mass=F(0)
    row_ledger=Ledger("headfree64-original-normalized-legal-rows-v1")
    residual_ledger=Ledger("headfree64-retained-A-Bellman-flow-v1")
    for i in range(n):
        if i%32==0:check()
        bump(c,"law_state_rows_started")
        need(d[i]==incoming[i],"cached A flow residual")
        bump(c,"baseline_flow_residual_rows")
        need(F(0)<=fword(raw["posterior"][i])<=F(1),"stored posterior domain")
        tr=raw["terminal_rewards"][i];er=raw["edges"][i]
        need(type(tr) is list and len(tr)==6 and type(er) is list and len(er)==3,
             "all original action storage")
        terminal=tuple(fword(z) for z in tr)
        need(terminal[0]==0,"original STOP value zero")
        rr={}
        for a in range(6):
            if a in TERMINAL:
                need(w["masks"][i][a],"all three original terminal actuators legal")
                b=terminal[a];edges=()
            else:
                raw_edges=er[a-1]
                need(type(raw_edges) is list and len(raw_edges)<=64,"bounded original edge list")
                if not w["masks"][i][a]:
                    need(not raw_edges,"illegal continuation empty");continue
                need(bool(raw_edges),"legal continuation nonempty")
                converted=[];mass=F(0)
                for e in raw_edges:
                    need(type(e) in (list,tuple) and len(e)==3,"original edge triple")
                    pp=fword(e[0]);j=integer(e[1],i+1,n-1);fee=fword(e[2])
                    need(pp>=0 and fee>=0 and w["ticks"][j]==w["ticks"][i]+1,
                         "exact source one-tick DAG, nonnegative probabilities/fees")
                    mass+=pp;converted.append((pp,j,fee))
                    bump(c,"source_edges");edges_count+=1
                need(mass>0,"positive exact row mass")
                max_mass=max(max_mass,abs(mass-1));continuations+=1
                bump(c,"continuation_rows")
                edges=tuple((bounded_fraction(pp/mass),j,fee) for pp,j,fee in converted)
                bump(c,"source_probability_normalizations",len(edges))
                need(sum((p for p,j,fee in edges),F(0))==1,"exact normalized point law")
                b=-sum((p*fee for p,j,fee in edges),F(0))
                bump(c,"source_fee_products",len(edges))
            b=bounded_fraction(b);rr[a]=(b,edges);bump(c,"source_legal_actions")
            row_ledger.add([i,a,str(b),[[str(p),j,str(fee)] for p,j,fee in edges]])
        b,edges=rr[w["actions"][i]]
        residual=b+sum((p*v[j] for p,j,fee in edges),F(0))-v[i]
        bump(c,"baseline_value_edge_products",len(edges))
        need(residual==0,"cached A Bellman equation, original normalized fee target")
        bump(c,"baseline_value_residual_rows")
        residual_ledger.add([i,str(residual),str(d[i]-incoming[i])])
        if edges:
            for p,j,fee in edges:
                incoming[j]=bounded_fraction(incoming[j]+d[i]*p)
                bump(c,"selected_baseline_edge_flows")
        else:terminal_mass+=d[i]
        rows.append(rr);bump(c,"law_state_rows_completed")
    need(terminal_mass==1,"A total terminal occupancy")
    gv=w["row"]["laws"][law]["graph_validation"]
    need(gv["continuation_rows"]==continuations and gv["edges"]==edges_count and
         gv["topological_graph"] is True and
         gv["raw_row_mass_deviation_max_exact"]==str(max_mass),
         "complete original topology/mass summary")
    return {"rows":tuple(rows),"A_values":v,"A_occupancy":d,
            "source_rows_ledger":row_ledger.report(),"A_residual_ledger":residual_ledger.report(),
            "states":n,"source_edges":edges_count,
            "legal_action_count":sum(map(len,rows))}

def audit_world(name,inp,summary,schedule,values,actions,witness,c,check):
    n=len(inp["states"]);states=inp["states"];keys=inp["state_keys"]
    need(type(states) is list and 0<n<=1024 and len(keys)==n==len(inp["masks"]),
         "original bounded full world")
    need(canonical(inp["public"])==canonical(schedule["public"]) and
         summary["split"]==schedule["split"]==name.split("_")[0],"original public/split")
    need(len(set(keys))==n and all(type(k) is str and k==canonical(s)
         for k,s in zip(keys,states,strict=True)) and digest(keys)==summary["state_order_sha256"],
         "full original state order")
    need(canonical(states[0])==canonical(initial_state()) and
         digest(inp["public"])==summary["public_sha256"],"original root/public")
    pkey=public_view(inp["public"]);ticks=[];masks=[];views=[]
    for i,state in enumerate(states):
        if i%64==0:check()
        key,legal,tick=state_view(inp["public"],state,pkey)
        need(list(legal)==inp["masks"][i],"source-derived complete legal mask")
        ticks.append(tick);masks.append(legal);views.append(key)
        bump(c,"safety_state_view_checks")
    need(ticks==sorted(ticks) and set(inp["raw"])==set(LAWS),"one-tick DAG laws")
    aa=[int(x) for x in actions]
    for law in LAWS:
        saved=values[law]["actions"]["A"]
        need(type(saved) is list and len(saved)==n and
             all(type(a) is int and a==aa[i] for i,a in enumerate(saved)),
             "both VALUES retain the same actual A policy")
    w={"states":states,"ticks":ticks,"masks":masks,"actions":aa,"raw":inp["raw"],
       "value_files":values,"row":summary}
    laws={law:bound_law(w,law,c,check) for law in LAWS}
    safe=[];advantages=[];occupancies=[];private=[];safe_actions=unsafe_actions=0
    for i,tick in enumerate(ticks):
        if i%64==0:check()
        if tick!=5:
            safe.append(tuple(a==aa[i] for a in range(6)))
            advantages.append(None);occupancies.append(None);continue
        bump(c,"safe_T_state_rows");adv={};occ={}
        for law in LAWS:
            z=laws[law];vv=z["A_values"];row=[]
            for a in range(6):
                if not masks[i][a]:row.append(None);continue
                b,edges=z["rows"][i][a]
                value=bounded_fraction(b+sum((p*vv[j] for p,j,_fee in edges),F(0))-vv[i])
                row.append(value);bump(c,"safe_advantage_action_rows")
                bump(c,"safe_advantage_edge_products",len(edges))
            need(row[aa[i]]==0,"A in safe set by exact Bellman")
            bump(c,"safe_A_zero_advantage_checks")
            adv[law]=tuple(row);occ[law]=z["A_occupancy"][i]
        mask=tuple(bool(masks[i][a] and all(adv[l][a]>=0 for l in LAWS)) for a in range(6))
        need(mask[aa[i]],"nonempty common safe set containing A")
        safe_actions+=sum(mask);unsafe_actions+=sum(masks[i])-sum(mask)
        safe.append(mask);advantages.append(adv);occupancies.append(occ)
        private.append({"state":i,"tick":5,"A_action":aa[i],"safe":list(mask),
          "advantages_exact":{l:[None if x is None else str(x) for x in adv[l]] for l in LAWS},
          "A_root_occupancy_exact":{l:str(occ[l]) for l in LAWS}})
    target_proof=None
    if name=="iid_00":
        need(n>245 and ticks[245]==5 and aa[245]==3 and safe[245][1],
             "fixed target WAIT is common safe")
        member=witness["members"][0]
        need(member["world"]==name and member["state_index"]==245 and
             member["baseline_action"]==3 and member["selected_action"]==1 and
             sha(keys[245].encode())==member["state_key_sha256"] and
             views[245]==witness["consumed_view_canonical_json"].encode(),
             "same preselected target, no reselection")
        target_proof={}
        for law in LAWS:
            adv=advantages[245][law][1];occ=occupancies[245][law]
            mm=member["laws"][law]
            need(adv>0 and occ>0 and adv==exact(mm["advantage_exact"]) and
                 occ==exact(mm["baseline_root_occupancy_exact"]) and
                 laws[law]["A_values"][245]==exact(mm["baseline_value_exact"]) and
                 adv*occ==exact(mm["unweighted_root_delta_contribution_exact"]),
                 "both original strictly positive target contributions")
            bump(c,"fixed_positive_witness_checks")
            target_proof[law]=str(adv*occ)
    report={"world":name,"states":n,"tick5_states":len(private),
      "tick5_safe_action_count":safe_actions,"tick5_unsafe_action_count":unsafe_actions,
      "fixed_target_contribution_exact":target_proof,
      "all_A_Bellman_and_flow_residuals_zero":True,"all_source_actions_and_topology_checked":True,
      "rows":{l:{"source":laws[l]["source_rows_ledger"],"A_residuals":laws[l]["A_residual_ledger"]}
              for l in LAWS},
      "new_value_DP":False,"safe_set_is_deployment_input":False}
    return {"ticks":ticks,"safe":safe,"advantages":advantages,"occupancies":occupancies,
            "private_rows":private,"report":report}
