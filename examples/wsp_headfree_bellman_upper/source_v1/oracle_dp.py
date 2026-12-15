"""One exact law oracle DP, followed by a nonrecursive Bellman certificate check."""
from fractions import Fraction as F
from oracle_common import (TERMINAL,need,number,fword,integer,exact,bounded_fraction,
 vector_report,digest,bump,Ledger,action_word_sha)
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

def optimize(rows,c,check):
    """Exactly one reverse recurrence; labels are private oracle witnesses only."""
    bump(c,"oracle_DP_call_intents")
    n=len(rows);values=[None]*n;actions=[None]*n
    for i in range(n-1,-1,-1):
        if i%32==0:check()
        best=None;best_action=None
        for a in sorted(rows[i]):
            b,edges=rows[i][a];q=b
            for p,j,_fee in edges:
                need(j>i and values[j] is not None,"previously solved strict child")
                q+=p*values[j];bump(c,"oracle_DP_edge_products")
            q=bounded_fraction(q);bump(c,"oracle_DP_action_evaluations")
            if best is None or q>best:best=q;best_action=a
        need(best is not None and best_action is not None,"nonempty legal action set")
        values[i]=best;actions[i]=best_action;bump(c,"oracle_DP_state_updates")
    bump(c,"oracle_DP_calls_returned")
    return tuple(values),tuple(actions)

def verify(rows,values,actions,A_values,c,check):
    """Independent direction: substitute the finished vector, never solve another DP."""
    n=len(rows);need(len(values)==len(actions)==len(A_values)==n,"complete oracle vectors")
    certificate=[];row_ledger=Ledger("headfree64-all-Bellman-inequalities-v1")
    for i in range(n):
        if i%32==0:check()
        need(actions[i] in rows[i],"oracle witness action legal")
        qs=[];selected=None;maximum=None;first=None
        for a in sorted(rows[i]):
            b,edges=rows[i][a]
            q=b+sum((p*values[j] for p,j,_fee in edges),F(0))
            bump(c,"oracle_certificate_edge_products",len(edges))
            residual=bounded_fraction(values[i]-q)
            need(residual>=0,"oracle supersolution for every legal action")
            bump(c,"oracle_certificate_action_inequalities")
            if a==actions[i]:selected=residual
            if maximum is None or q>maximum:maximum=q;first=a
            qs.append([a,str(q),str(residual)])
            row_ledger.add([i,a,str(q),str(residual)])
        need(selected==0 and maximum==values[i] and first==actions[i],
             "oracle maximizing row equality and first-legal tie convention")
        need(values[i]>=A_values[i] and values[i]>=0,"all-state source A dominance and legal STOP0")
        bump(c,"oracle_all_state_A_dominance_checks")
        bump(c,"oracle_certificate_state_rows")
        certificate.append(qs)
    return {"schema":"headfree64-exact-Bellman-certificate-v1",
       "oracle_values_exact":list(map(str,values)),
       "oracle_action_witnesses":list(actions),"A_values_exact":list(map(str,A_values)),
       "all_action_rows_columns":["source_action","one_step_oracle_Q_exact","oracle_minus_Q_exact"],
       "all_action_rows":certificate,"all_Bellman_inequalities_and_selected_equalities":True,
       "all_state_A_dominance":True,"inequality_ledger":row_ledger.report(),
       "oracle_action_witness_is_model_candidate":False,"law_deployment_input_allowed":False,
       "new_reference_DP_in_this_verifier":False}
