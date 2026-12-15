"""Filtered safe-witness Q147 geometry. Exact cached affine scores, not model execution."""
from fractions import Fraction as F
import gzip,hashlib,io
from typing import NamedTuple
from capture_io import need,canonical,sha
from physical_words import head,TAU
class Row(NamedTuple):
    flat:int
    target:int
    competitor:int
    strict:bool
    m:F
def first_pass(target,rival,gap):
    return gap>0 if rival<target else gap>=0
def allowed(data,i):
    if i==data["target_flat"]:return (1,)
    if data["ticks"][i]!=5:return (int(data["A_actions"][i]),)
    return tuple(a for a in range(6) if data["safe"][i][a])
def compared(data,i):
    target=int(data["target"][i])
    all_rivals=tuple(a for a in range(6) if data["masks"][i,a] and a!=target)
    if i==data["target_flat"] or data["ticks"][i]!=5:
        return target,all_rivals,len(all_rivals)
    witness=int(data["A_actions"][i])
    need(target==witness and data["safe"][i][witness],"original A common-safe witness")
    rivals=tuple(a for a in all_rivals if not data["safe"][i][a])
    return witness,rivals,len(all_rivals)
def same_H_obstruction(data,c,check):
    h,q,m=data["H"],data["q"],data["masks"];fixed=data["target_flat"]
    key=(h[fixed].tobytes(),bytes(map(int,m[fixed])),q[fixed,[0,4,5]].tobytes())
    first=None
    for i in range(len(h)):
        if i%64==0:check()
        if i==fixed:continue
        c["same_H_comparison_rows"]+=1
        other=(h[i].tobytes(),bytes(map(int,m[i])),q[i,[0,4,5]].tobytes())
        if other==key and 1 not in allowed(data,i) and first is None:
            first={"target_flat":fixed,"other_flat":i,
              "target_location":data["locations"][fixed],"other_location":data["locations"][i],
              "required_target_action":1,"other_allowed_actions":list(allowed(data,i)),
              "H49_words_sha256":sha(key[0]),"mask_hex":key[1].hex(),
              "fixed_terminal_words_hex":key[2].hex(),
              "proof":"Identical exact affine score vector and mask has the same first-index winner.",
              "scope":"Only the fixed safe-set/outside-A/target-WAIT action contract at retained exact H.",
              "whole_F64_impossibility":False}
    return first
def scores_exact(h,q,theta,c,key,mask):
    hf=None
    out=[None,None,None]
    for r in range(3):
        if not mask[r+1]:continue
        if hf is None:hf=[F(float(x)) for x in h[:48]]
        total=F(0)
        for j in range(48):
            total+=theta[r][j]*hf[j]
            c[key+"_affine_products_completed"]+=1
        out[r]=total+theta[r][48]
        c[key+"_affine_readouts_completed"]+=1
    # Q has scale 1. The two fixed terminal scores already contain original 1-2p/2p-1.
    return [F(float(q[0])),*out,F(float(q[4])),F(float(q[5]))]
def build_rows(data,c,out,check):
    theta=[[F(v) for v in r] for r in head(data["parent"])[:3]]
    rows=[];fixed_rows=strict_rows=potential=retained=removed=0
    stream=io.BytesIO();logical=0;digest=hashlib.sha256()
    with gzip.GzipFile(fileobj=stream,mode="wb",mtime=0) as gz:
        for i,(h,q,mask) in enumerate(zip(data["H"],data["q"],data["masks"],strict=True)):
            if i%32==0:check()
            c["parent_exact_state_rows_started"]+=1
            scores=scores_exact(h,q,theta,c,"parent",mask)
            witness,rivals,old_count=compared(data,i)
            potential+=old_count;retained+=len(rivals);removed+=old_count-len(rivals)
            c["pre_filter_comparison_pairs"]+=old_count
            c["filtered_comparison_pairs"]+=len(rivals)
            c["deleted_safe_rival_pairs"]+=old_count-len(rivals)
            for rival in rivals:
                gap=scores[witness]-scores[rival];strict=rival<witness
                variable=witness in (1,2,3) or rival in (1,2,3)
                if not variable:
                    fixed_rows+=1;c["fixed_terminal_rows_checked"]+=1
                    if not first_pass(witness,rival,gap):
                        out.save("private/FIXED_WITNESS_TERMINAL_FAILURE.json",{
                          "flat":i,"location":data["locations"][i],"witness":witness,
                          "competitor":rival,"gap_exact":str(gap),"strict":strict,
                          "scope":"Chosen A-witness comparison domain only; not complete safe-action OR domain."})
                        raise ValueError("CHOSEN_WITNESS_FIXED_TERMINAL_GATE_FAILED")
                    continue
                need(len(rows)<75330,"variable-row budget")
                rows.append(Row(i,witness,rival,strict,gap))
                c["exact_variable_rows_assembled"]+=1;strict_rows+=int(strict)
                item={"row":len(rows)-1,"flat":i,"location":data["locations"][i],
                  "target":witness,"competitor":rival,"strict":strict,"m_exact":str(gap),
                  "role":"full-target-or-outside" if i==data["target_flat"] or data["ticks"][i]!=5
                         else "safe-A-witness-versus-unsafe"}
                raw=(canonical(item)+"\n").encode();logical+=len(raw)
                need(logical<=32*1024*1024,"logical row-table budget")
                digest.update(raw);gz.write(raw)
            c["parent_exact_state_rows_completed"]+=1
    need(rows and retained==len(rows)+fixed_rows and retained+removed==potential,
         "complete nonempty filtered comparison accounting")
    rr=out.write("private/ORIGINAL_FILTERED_ROWS.jsonl.gz",stream.getvalue())
    return rows,{"rows":len(rows),"strict_rows":strict_rows,"weak_rows":len(rows)-strict_rows,
      "fixed_terminal_rows":fixed_rows,"pre_filter_pairs":potential,"retained_pairs":retained,
      "deleted_safe_rival_pairs":removed,"strict_feasible_set_inclusion_proven":False,
      "row_table":rr,"uncompressed_bytes":logical,"uncompressed_sha256":digest.hexdigest(),
      "original_exact_rhs_used":True,"Q_scale":1,"all_t_coefficients":1,
      "fixed_fixed_rule":"first-index only; uniform tau applies to variable rows",
      "domain":"A-safe-witness convex inner region, not full safe-action disjunction"}

def policy_check(data,actions,c,check):
    need(len(actions)==len(data["H"]),"complete proposed ideal action vector")
    outside=unsafe=target_fail=0;changes=0
    for i,a in enumerate(actions):
        if i%64==0:check()
        need(type(a) is int and 0<=a<6 and data["masks"][i,a],"legal ideal policy")
        c["candidate_safety_action_checks"]+=1
        changes+=int(a!=int(data["A_actions"][i]))
        if data["ticks"][i]!=5:outside+=int(a!=int(data["A_actions"][i]))
        else:unsafe+=int(not data["safe"][i][a])
        if i==data["target_flat"]:target_fail+=int(a!=1)
    safe_pass=outside==unsafe==target_fail==0
    certificate=None
    if safe_pass:
        worlds={w["world"]:{l:F(0) for l in ("learned","independent")} for w in data["worlds"]}
        target_lower={l:F(0) for l in ("learned","independent")}
        for i,a in enumerate(actions):
            if data["ticks"][i]!=5:continue
            for law in ("learned","independent"):
                value=data["adv_T"][i][law][a]
                need(value>=0,"same exact common safe set at value gate")
                contribution=data["occ_T"][i][law]*value
                worlds[data["locations"][i][0]][law]+=contribution
                c["candidate_antichain_root_terms"]+=1
                if i==data["target_flat"]:
                    need(contribution>0,"fixed strictly positive target survives")
                    target_lower[law]=contribution
        total=sum((v for row in worlds.values() for v in row.values()),F(0))/64
        lower=sum(target_lower.values(),F(0))/64
        need(total>=lower>0,"fixed finite mean lower bound")
        certificate={"world_root_delta_exact":{w:{l:str(v) for l,v in row.items()} for w,row in worlds.items()},
          "equal64_root_delta_exact":str(total),"fixed_single_target_lower_exact":str(lower),
          "all_retained_state_law_non_drop_by_antichain":True,
          "new_value_DP":False,"scope":"Exact affine candidate labels only; actual F64/H first-tie still pending.",
          "CVaR_generalization_or_deployment":False}
    return {"outside_T_A_violations":outside,"tick5_unsafe_action_violations":unsafe,
      "fixed_target_WAIT_violations":target_fail,"changed_state_labels":changes,
      "ideal_label_safety_pass":safe_pass,"ideal_antichain_value_certificate":certificate}

def verify_candidate(data,candidate,delta,rows,c,out,check):
    from physical_words import ACTUAL_R
    theta=[[F(v) for v in r] for r in head(candidate)[:3]]
    cursor=0;least=None;first_failures=uniform_failures=0;examples=[];actions=[]
    digest=hashlib.sha256()
    for i,(h,q,mask) in enumerate(zip(data["H"],data["q"],data["masks"],strict=True)):
        if i%32==0:check()
        c["candidate_exact_state_rows_started"]+=1
        scores=scores_exact(h,q,theta,c,"candidate",mask)
        winner=None
        for a in range(6):
            if mask[a] and (winner is None or scores[a]>scores[winner]):winner=a
        need(winner is not None,"first legal exact affine winner");actions.append(winner)
        witness,rivals,_=compared(data,i)
        for rival in rivals:
            gap=scores[witness]-scores[rival];passed=first_pass(witness,rival,gap)
            first_failures+=int(not passed)
            variable=witness in (1,2,3) or rival in (1,2,3)
            if variable:
                row=rows[cursor]
                need((row.flat,row.target,row.competitor)==(i,witness,rival),"filtered original row order")
                least=gap if least is None else min(least,gap)
                uniform_failures+=int(gap<TAU)
                digest.update((str(cursor)+":"+str(gap)+"\n").encode())
                c["actual_delta_exact_rows_checked"]+=1;cursor+=1
            if (not passed or variable and gap<TAU) and len(examples)<32:
                examples.append({"flat":i,"location":data["locations"][i],"witness":witness,
                  "competitor":rival,"gap_exact":str(gap),"strict":rival<witness,
                  "first_index_pass":passed,"uniform_tau_pass":gap>=TAU})
        c["candidate_exact_state_rows_completed"]+=1
    need(cursor==len(rows) and least is not None,"complete serialized-delta rows")
    safety=policy_check(data,actions,c,check)
    box=all(abs(v)<=ACTUAL_R for v in delta)
    report={"scope":"Serialized F64 words in exact stored-H affine geometry, not model execution",
      "filtered_variable_rows_checked":cursor,"first_index_comparison_violations":first_failures,
      "uniform_margin_violations":uniform_failures,"required_uniform_tau_exact":str(TAU),
      "minimum_variable_margin_exact":str(least),"signed_capped_margin_exact":str(min(F(1),least)),
      "first_index_pass":first_failures==0,"uniform_exact_margin_pass":uniform_failures==0,
      "actual_box_pass":box,"gap_vector_sha256":digest.hexdigest(),"safety":safety,
      "eligible_for_separate_full_forward":bool(box and first_failures==0 and uniform_failures==0
                                                   and safety["ideal_label_safety_pass"]),
      "first32_failed_comparisons":examples,"actual_full_forward_calls":0,
      "physical_F64_policy_certified":False,"production":False}
    out.save("private/IDEAL_AFFINE_ACTIONS.json",{"actions":actions,"safety":safety})
    out.save("private/ACTUAL_DELTA_GEOMETRY.json",report)
    return report
