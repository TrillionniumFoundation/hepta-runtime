"""Complete original legal rows, exact P-fee collapse, fixed S=16 and floor Q32."""
from fractions import Fraction as F
import struct
import api
from common import (LAWS,TERMINAL,K,VALUE_SCALE,need,number,fword,integer,exact,
 bounded_fraction,vector_report,digest,sha,word,bump,Ledger,rne,action_word_sha)

def graph_for(rows,policy):
    states=[];mapping=[];offsets=[];ai=0
    for i,rr in enumerate(rows):
        offsets.append(ai);actions=[]
        for a,(reward,ee) in sorted(rr.items()):
            actions.append(api.Action(int(a==policy[i]),reward,ee))
            mapping.append((i,a));ai+=1
        states.append(api.State(0,0,tuple(actions)))
    return api.Graph(tuple(states)),tuple(mapping),tuple(offsets)

def prepare_law(w,law,target,c,check):
    n=len(w["states"]);raw=w["raw"][law];saved=w["value_files"][law]
    need(type(raw) is dict and set(raw)=={"edges","terminal_rewards","posterior",
         "probability_sum_error_max"},"raw point-law four fields")
    diagnostic=number(raw["probability_sum_error_max"])
    need(0<=diagnostic<2e-11,"original producer diagnostic domain")
    need(len(raw["edges"])==len(raw["terminal_rewards"])==len(raw["posterior"])==n,
         "raw graph extents")
    vraw=saved["values"]["normalized"]["A"];draw=saved["occupancy"]["A"]
    need(type(vraw) is list and type(draw) is list and len(vraw)==len(draw)==n,
         "retained value and occupancy extents")
    v=tuple(exact(x) for x in vraw);d=tuple(exact(x) for x in draw)
    need(all(F(0)<=x<=F(1) for x in d) and d[0]==1,"original occupancy domain")
    need(saved["actions"]["A"]==w["actions"] and
         all(type(a) is int for a in saved["actions"]["A"]),"same A policy for values")
    public=w["row"]["laws"][law]["arms"]["A"]
    need(vector_report(v)==public["normalized_value"] and
         digest(list(map(str,d)))==public["occupancy"]["candidate_occupancy_sha256"],
         "full retained V and d identities")
    incoming=[F(0)]*n;incoming[0]=F(1);terminal_mass=F(0)
    rows=[];qrows=[];edge_count=continuations=0;max_mass_error=F(0)
    source=Ledger("normalized-source-all-legal-rows-v1")
    residuals=Ledger("retained-A-value-flow-residual-v1")
    for i in range(n):
        if i%32==0:check()
        bump(c,"law_state_rows_started")
        need(d[i]==incoming[i],"retained A flow residual")
        bump(c,"baseline_flow_residual_rows")
        need(F(0)<=fword(raw["posterior"][i])<=F(1),"stored posterior domain")
        tr=raw["terminal_rewards"][i];er=raw["edges"][i]
        need(type(tr) is list and len(tr)==6 and type(er) is list and len(er)==3,
             "six original action rows")
        terminal=tuple(fword(x) for x in tr);rr={};qrr={}
        for a in range(6):
            if a in TERMINAL:
                need(w["masks"][i][a],"original legal terminal")
                b=terminal[a];edges=()
            else:
                outgoing=er[a-1]
                need(type(outgoing) is list and len(outgoing)<=64,"all edge lists bounded")
                if not w["masks"][i][a]:
                    need(not outgoing,"illegal continuation empty");continue
                need(bool(outgoing),"legal continuation nonempty")
                converted=[];total=F(0)
                for e in outgoing:
                    need(type(e) in (list,tuple) and len(e)==3,"original edge triple")
                    pp=fword(e[0]);j=integer(e[1],i+1,n-1);fee=fword(e[2])
                    need(pp>=0 and fee>=0 and w["ticks"][j]==w["ticks"][i]+1,
                         "strict one-tick nonnegative edge")
                    total+=pp;converted.append((pp,j,fee))
                    bump(c,"raw_edge_visits");edge_count+=1
                need(total>0,"positive source normalization mass")
                max_mass_error=max(max_mass_error,abs(total-1))
                edges=tuple((bounded_fraction(p/total),j,fee) for p,j,fee in converted)
                need(sum((p for p,j,fee in edges),F(0))==1,"exact normalized source row")
                b=-sum((p*fee for p,j,fee in edges),F(0))
                continuations+=1;bump(c,"continuation_rows")
            b=bounded_fraction(b)
            need(abs(b)<=4,"fixed S16 original reward domain; no rescaling")
            R=rne(K*b/VALUE_SCALE)
            need(abs(R)<=1<<30,"stored signed reward domain")
            bump(c,"reward_round_operations")
            weights=[]
            for p,j,fee in edges:
                g=(K*p.numerator)//p.denominator
                need(0<=g<=K and F(g,K)<=p,"downward coefficient")
                weights.append(g);bump(c,"probability_floor_operations")
            need(sum(weights)<=K,"substochastic row, missing mass zero cemetery")
            rr[a]=(b,edges)
            qrr[a]=(R,tuple(api.Edge(j,g) for (p,j,fee),g in zip(edges,weights,strict=True)))
            bump(c,"source_legal_actions")
            source.add([i,a,str(b),R,[[str(p),j,str(fee),g] for
                         (p,j,fee),g in zip(edges,weights,strict=True)]])
        b,edges=rr[w["actions"][i]]
        residual=b+sum((p*v[j] for p,j,_fee in edges),F(0))-v[i]
        need(residual==0,"retained A normalized Bellman residual")
        bump(c,"baseline_value_residual_rows")
        residuals.add([i,str(residual),str(d[i]-incoming[i])])
        if edges:
            for p,j,_fee in edges:
                incoming[j]=bounded_fraction(incoming[j]+d[i]*p)
                bump(c,"selected_baseline_edge_flows")
        else:terminal_mass+=d[i]
        rows.append(rr);qrows.append(qrr);bump(c,"law_state_rows_completed")
    need(terminal_mass==1,"original A terminal occupancy mass")
    gv=w["row"]["laws"][law]["graph_validation"]
    need(gv["continuation_rows"]==continuations and gv["edges"]==edge_count and
         gv["topological_graph"] is True and
         gv["raw_row_mass_deviation_max_exact"]==str(max_mass_error),
         "original all-legal topology/mass summary")
    base,mapping,offsets=graph_for(qrows,w["actions"])
    changed,cm,co=graph_for(qrows,target)
    need(mapping==cm and offsets==co,"all rows and source action mapping preserved")
    packets=[]
    for graph in (base,changed):
        bump(c,"packet_encodes")
        packet=api.encode_graph(graph);packets.append(packet)
        bump(c,"packet_bytes_encoded",len(packet))
    pa,pc=packets
    changed_ids=[i for i,(a,b) in enumerate(zip(w["actions"],target,strict=True)) if a!=b]
    if changed_ids:
        need(w["name"]=="iid_00" and changed_ids==[245],"fixed changed packet")
        old=offsets[245]+list(sorted(qrows[245])).index(3)
        new=offsets[245]+list(sorted(qrows[245])).index(1)
        expected=bytearray(pa)
        struct.pack_into("<Q",expected,48+32*n+32*old,0)
        struct.pack_into("<Q",expected,48+32*n+32*new,1)
        need(bytes(expected)==pc,"only two fixed native legal u64 words differ")
    else:
        need(tuple(w["actions"])==tuple(target) and pa==pc,
             "alias needs original source policy and full packet equality")
        bump(c,"unchanged_label_aliases")
    return {"world":w["name"],"law":law,"rows":rows,
       "A_graph":base,"label_graph":changed,"A_packet":pa,"label_packet":pc,
       "mapping":mapping,"offsets":offsets,"values":v,"occupancy":d,
       "ticks":tuple(w["ticks"]),"A_actions":tuple(w["actions"]),"label_actions":target,
       "changed":bool(changed_ids),"source_rows_ledger":source.report(),
       "residual_ledger":residuals.report(),"raw_edges":edge_count,
       "source_legal_actions":len(mapping),"producer_diagnostic_word_sha256":sha(word(diagnostic)),
       "alias_is_original_policy_P_b_and_mapping_equality":not bool(changed_ids),
       "missing_mass_semantics":"zero continuation cemetery; original-P immediate fee retained"}
