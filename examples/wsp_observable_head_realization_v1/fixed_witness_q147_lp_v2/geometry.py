"""Exact-real cached-head geometry. No model calls or optimizer."""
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
def first_pass(target,rival,gap):return gap>0 if rival<target else gap>=0
def same_H_obstruction(data,c,check):
    """One predeclared sufficient obstruction scan; no alternate target selection."""
    h,q,m,y=data["H"],data["q"],data["masks"],data["target"]
    fixed=data["target_flat"]
    key=(h[fixed].tobytes(),bytes(map(int,m[fixed])),q[fixed,[0,4,5]].tobytes())
    first=None
    for i in range(len(h)):
        if i%64==0:check()
        if i==fixed:continue
        c["same_H_comparison_rows"]+=1
        other=(h[i].tobytes(),bytes(map(int,m[i])),q[i,[0,4,5]].tobytes())
        if other==key and int(y[i])!=int(y[fixed]) and first is None:
            first={"target_flat":fixed,"other_flat":i,
                   "target_location":data["locations"][fixed],"other_location":data["locations"][i],
                   "target_label":int(y[fixed]),"other_label":int(y[i]),
                   "H49_words_sha256":sha(key[0]),"mask_hex":key[1].hex(),
                   "fixed_terminal_words_hex":key[2].hex(),
                   "proof":"Identical affine six-score vector and mask has one first-index winner.",
                   "scope":"Exact-real stored-H model only; no whole-F64 impossibility claim."}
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
    rows=[];fixed_rows=0;strict_rows=0;stream=io.BytesIO();logical=0
    digest=hashlib.sha256()
    with gzip.GzipFile(fileobj=stream,mode="wb",mtime=0) as gz:
        for i,(h,q,mask,target) in enumerate(zip(data["H"],data["q"],data["masks"],data["target"],strict=True)):
            if i%32==0:check()
            c["parent_exact_state_rows_started"]+=1
            scores=scores_exact(h,q,theta,c,"parent",mask)
            target=int(target)
            for rival in range(6):
                if rival==target or not mask[rival]:continue
                gap=scores[target]-scores[rival];strict=rival<target
                variable=target in (1,2,3) or rival in (1,2,3)
                if not variable:
                    fixed_rows+=1;c["fixed_terminal_rows_checked"]+=1
                    if not first_pass(target,rival,gap):
                        failure={"flat":i,"location":data["locations"][i],"target":target,
                                 "competitor":rival,"gap_exact":str(gap),"strict":strict}
                        out.save("private/FIXED_TERMINAL_FAILURE.json",failure)
                        raise ValueError("FIXED_TERMINAL_NECESSARY_GATE_FAILED")
                    continue
                need(len(rows)<75330,"variable-row budget")
                row=Row(i,target,rival,strict,gap);rows.append(row)
                c["exact_variable_rows_assembled"]+=1;strict_rows+=int(strict)
                item={"row":len(rows)-1,"flat":i,"location":data["locations"][i],
                      "target":target,"competitor":rival,"strict":strict,"m_exact":str(gap)}
                raw=(canonical(item)+"\n").encode();logical+=len(raw)
                need(logical<=32*1024*1024,"logical row-table budget")
                digest.update(raw);gz.write(raw)
            c["parent_exact_state_rows_completed"]+=1
    need(rows,"nonempty variable system")
    row_pin=out.write("private/ORIGINAL_ROWS.jsonl.gz",stream.getvalue())
    return rows,{"rows":len(rows),"strict_rows":strict_rows,"weak_rows":len(rows)-strict_rows,
                 "fixed_terminal_rows":fixed_rows,"row_table":row_pin,
                 "uncompressed_bytes":logical,"uncompressed_sha256":digest.hexdigest(),
                 "original_exact_rhs_used":True,"Q_scale":1,"all_t_coefficients":1}
def verify_candidate(data,candidate,delta,rows,c,out,check):
    from physical_words import ACTUAL_R,head
    theta=[[F(v) for v in r] for r in head(candidate)[:3]]
    row_cursor=0;least=None;first_failures=0;uniform_failures=0;examples=[]
    digest=hashlib.sha256()
    for i,(h,q,mask,target) in enumerate(zip(data["H"],data["q"],data["masks"],data["target"],strict=True)):
        if i%32==0:check()
        c["candidate_exact_state_rows_started"]+=1
        scores=scores_exact(h,q,theta,c,"candidate",mask);target=int(target)
        for rival in range(6):
            if rival==target or not mask[rival]:continue
            gap=scores[target]-scores[rival]
            passed=first_pass(target,rival,gap)
            first_failures+=int(not passed)
            variable=target in (1,2,3) or rival in (1,2,3)
            if variable:
                row=rows[row_cursor]
                need((row.flat,row.target,row.competitor)==(i,target,rival),"original row order")
                least=gap if least is None else min(least,gap)
                uniform_failures+=int(gap<TAU)
                digest.update((str(row_cursor)+":"+str(gap)+"\n").encode())
                c["actual_delta_exact_rows_checked"]+=1;row_cursor+=1
            if (not passed or variable and gap<TAU) and len(examples)<32:
                examples.append({"flat":i,"location":data["locations"][i],"target":target,
                                 "competitor":rival,"gap_exact":str(gap),"strict":rival<target,
                                 "first_index_pass":passed,"uniform_tau_pass":gap>=TAU})
        c["candidate_exact_state_rows_completed"]+=1
    need(row_cursor==len(rows) and least is not None,"complete actual-delta row check")
    box=all(abs(v)<=ACTUAL_R for v in delta)
    report={"scope":"Original exact H/F64-word affine problem, not original machine execution",
        "original_rows_checked":row_cursor,"first_index_violations":first_failures,
        "uniform_margin_violations":uniform_failures,"required_uniform_tau_exact":str(TAU),
        "minimum_variable_margin_exact":str(least),"signed_capped_margin_exact":str(min(F(1),least)),
        "first_index_pass":first_failures==0,"uniform_exact_margin_pass":uniform_failures==0,
        "actual_box_pass":box,"gap_vector_sha256":digest.hexdigest(),
        "eligible_for_separate_full_forward":box and first_failures==0 and uniform_failures==0,
        "first32_failed_comparisons":examples,"actual_full_forward_calls":0}
    out.save("private/ACTUAL_DELTA_GEOMETRY.json",report)
    return report
