# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Original stored-law rows -> three fixed-policy packets; no host value DP."""
from fractions import Fraction as F
import api
from common import (need,fword,number,word,integer,rne,digest,vector_report,
                    action_word_sha,Ledger)
from lpm_support import K,S,exact,bound,bump,OBJECTIVES

TERMINAL=(0,4,5)
def terminal_lpm(a,charge,posterior,tau):
    if a==0:return max(F(0),tau+charge)
    correct=posterior if a==5 else 1-posterior
    return bound(correct*max(F(0),tau-1+charge)
                 +(1-correct)*max(F(0),tau+1+charge))

def prepare(w,law,actual,bvalue,tau,c,check):
    n=len(w["states"]);raw=w["raw"][law];saved=w["value_files"][law]
    need(type(raw) is dict and set(raw)=={"edges","terminal_rewards","posterior",
         "probability_sum_error_max"},"whole original four-key fixed law")
    diagnostic=number(raw["probability_sum_error_max"])
    need(0<=diagnostic<2e-11 and len(raw["edges"])==len(raw["terminal_rewards"])
         ==len(raw["posterior"])==n,"original law extents/diagnostic")
    aa=w["actions"];bb=actual["actions"]["1"]
    va=tuple(exact(x) for x in saved["values"]["normalized"]["A"])
    vb=tuple(exact(x) for x in bvalue["values"]["1"])
    metrics=bvalue["all_state_risk_metrics"]["1"]
    need(saved["actions"]["A"]==aa and all(type(a) is int for a in aa)
         and len(va)==len(vb)==len(bb)==len(metrics)==n,"same full policy/value extents")
    need(vector_report(va)==w["row"]["laws"][law]["arms"]["A"]["normalized_value"],
         "original whole A value identity")
    rows=[];qedges=[];source=Ledger("axis1-original-normalized-law-v1")
    residual=Ledger("axis1-retained-pointwise-Bellman-and-fee-identity-v1")
    continuation_rows=all_edges=0;max_mass_error=F(0);all_actions=0
    charges=tuple(fword(s["charges"]) for s in w["states"])
    posterior=tuple(fword(x) for x in raw["posterior"])
    need(all(x>=0 for x in charges) and all(0<=q<=1 for q in posterior),
         "finite nonnegative charges/stored posterior")
    for i in range(n):
        if i%32==0:check()
        tr,er=raw["terminal_rewards"][i],raw["edges"][i]
        need(type(tr) is list and len(tr)==6 and type(er) is list and len(er)==3,
             "original action axes")
        reward=tuple(fword(x) for x in tr);rr={};qr={}
        need(reward[0]==0,"original STOP immediate reward exactly zero")
        for a in range(6):
            if a in TERMINAL:
                need(w["masks"][i][a],"original terminal always legal")
                b=reward[a];edges=()
            else:
                rawrow=er[a-1]
                need(type(rawrow) is list and len(rawrow)<=64,"complete bounded raw row")
                if not w["masks"][i][a]:
                    need(not rawrow,"illegal continuation empty")
                    continue
                need(rawrow,"legal continuation nonempty")
                converted=[]
                for pp,ch,fee in rawrow:
                    p=fword(pp);j=integer(ch,i+1,n-1);fee=fword(fee)
                    need(p>=0 and fee>=0 and w["ticks"][j]==w["ticks"][i]+1,
                         "nonnegative strict one-tick original edge")
                    converted.append((p,j,fee))
                total=sum((p for p,_,_ in converted),F(0))
                need(total>0,"positive mass")
                max_mass_error=max(max_mass_error,abs(total-1))
                edges=tuple((bound(p/total),j,fee) for p,j,fee in converted)
                need(sum((p for p,_,_ in edges),F(0))==1,"exact original normalization")
                b=-sum((p*fee for p,_,fee in edges),F(0))
                continuation_rows+=1;all_edges+=len(edges)
            b=bound(b);need(abs(b)<=4,"S16 fixed primary reward domain")
            ge=tuple(api.Edge(j,(K*p.numerator)//p.denominator) for p,j,_ in edges)
            need(sum(e.weight for e in ge)<=K,"floor row substochastic")
            if edges:
                deficit=1-F(sum(e.weight for e in ge),K)
                need(0<=deficit<=F(len(edges)-1,K),"integer-floor row mass bound")
            rr[a]=(b,edges);qr[a]=ge;all_actions+=1
            source.add([i,a,str(b),[[str(p),j,str(fee),e.weight]
                        for (p,j,fee),e in zip(edges,ge,strict=True)]])
        for acts,values,key in ((aa,va,"primary_A_residual_rows"),
                                (bb,vb,"primary_AXIS1_residual_rows")):
            a=integer(acts[i],0,5);need(a in rr,"fixed legal policy")
            b,edges=rr[a]
            rho=bound(b+sum((p*values[j] for p,j,_ in edges),F(0))-values[i])
            need(rho==0,"retained value direct row substitution")
            bump(c,key)
        m=metrics[i];absolute=m["absolute_terminal_charge"]
        eta=exact(m["expected_fee_roundoff_eta_exact"])
        delta=exact(m["expected_terminal_reward_roundoff_correction_exact"])
        need(exact(absolute["mean"])==vb[i]+eta+delta-charges[i],
             "stored primary vs absolute Bernoulli payoff identity")
        need(exact(m["expected_stored_fee_exact"])==
             exact(m["expected_terminal_charge_exact"])-charges[i]+eta,
             "stored fee vs absolute charge and eta identity")
        need(exact(absolute["expected_shortfall_at_zero"])>=0,"retained ES0 nonnegative")
        bump(c,"AXIS1_fee_reward_identity_rows")
        residual.add([i,"0","0",str(eta),str(delta),str(charges[i])])
        rows.append(rr);qedges.append(qr)
    gv=w["row"]["laws"][law]["graph_validation"]
    need(gv["continuation_rows"]==continuation_rows and gv["edges"]==all_edges
         and gv["topological_graph"] is True
         and gv["raw_row_mass_deviation_max_exact"]==str(max_mass_error),
         "original all-row graph summary")
    need(all_actions<=4096 and all_edges<=8192,"original complete DAG capacity")
    bump(c,"all_original_edges",all_edges);bump(c,"law_graphs");bump(c,"law_states",n)
    esvalues=tuple(exact(m["absolute_terminal_charge"]["expected_shortfall_at_zero"])
                   for m in metrics)
    plans=[]
    for objective in OBJECTIVES:
        threshold=tau if objective=="lpm_tau_A" else F(0)
        states=[];selected_rows=[];offset=0;terminal_targets=[]
        for i,a in enumerate(bb):
            if a in TERMINAL:
                r=rows[i][a][0] if objective=="primary" else terminal_lpm(
                    a,charges[i],posterior[i],threshold)
                if objective!="primary":
                    need(0<=r<=4,"fixed nonnegative LPM terminal domain; never rescale")
                rw=rne(K*r/S);need(abs(rw)<=1<<30,"Q32 reward capacity")
                terminal_targets.append(r)
                states.append(api.State(1,rw,()))
                selected_rows.append(api.c.NO_ACTION)
            else:
                # Absolute charges are already included only at terminal for LPM/ES0.
                r=rows[i][a][0] if objective=="primary" else F(0)
                rw=rne(K*r/S);need(abs(rw)<=1<<30,"Q32 reward capacity")
                terminal_targets.append(None)
                states.append(api.State(0,0,(api.Action(1,rw,qedges[i][a]),)))
                selected_rows.append(offset);offset+=1
        zero=[False]*n
        if objective!="primary":
            # Fixed before all native calls. Boolean structural induction only:
            # terminal target exactly zero, or every original positive-mass child zero.
            # Native zero alone is never used as evidence for this property.
            for i in reversed(range(n)):
                a=bb[i]
                zero[i]=(terminal_targets[i]==0 if a in TERMINAL else
                         all(zero[j] for p,j,_ in rows[i][a][1] if p>0))
                bump(c,"zero_case_boolean_rows")
        graph=api.Graph(tuple(states))
        packet=api.encode_graph(graph);bump(c,"packet_encodes")
        plans.append({"world":w["name"],"law":law,"objective":objective,
            "tau_exact":str(threshold),"graph":graph,"packet":packet,
            "expected_choice_rows":tuple(selected_rows),"actions":tuple(bb),
            "ticks":tuple(w["ticks"]),"charges":charges,"A_values":va,"AXIS1_values":vb,
            "ES0_values":esvalues,
            "source_rows":source.report(),"pointwise_residuals":residual.report(),
            "AXIS1_action_sha256":action_word_sha(bb),
            "primary_AXIS1_value_sha256":digest(list(map(str,vb))),
            "original_all_legal_actions":all_actions,"original_all_legal_edges":all_edges,
            "selected_rows_only":True,"exact_zero_by_original_support":tuple(zero),
            "zero_induction_rule":"exact terminal g==0, or all original positive-P children true; continuation0",
            "terminal_targets_sha256":digest([None if z is None else str(z) for z in terminal_targets])})
    return plans
