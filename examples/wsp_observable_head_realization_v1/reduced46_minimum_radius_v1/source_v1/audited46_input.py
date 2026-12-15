"""Reconstruct only the already-audited 46 rows; no full H/table scan."""
import gzip,io,math,struct
from fractions import Fraction as F
from typing import NamedTuple
from capture_io import need,parse,canonical,record,read_exact
class Row(NamedTuple):
    flat:int
    target:int
    competitor:int
    strict:bool
    m:F
    original_row:int
def frac(x):
    need(isinstance(x,str) and len(x)<=8192,"bounded exact fraction string")
    z=F(x);need(str(z)==x,"canonical exact fraction");return z
def fword(x):
    need(type(x) in (int,float),"real stored word")
    z=float(x);need(math.isfinite(z),"finite stored word")
    if type(x) is int:need(int(z)==x,"exact integer stored word")
    return F.from_float(z)
def load(request,pins,original,counts,check):
    audit=parse(read_exact(request["paths"]["audited46_export"],pins["audited46_export"]))
    counts["audited_export_JSON_decodes"]+=1
    need(set(audit)=={"beta","public_summary","q","support"},"fixed audited export schema")
    support=audit["support"];need(isinstance(support,list) and len(support)==46,"preselected46 support")
    pub=parse(pins["prior_audit_result_text"])
    need(pub["status"]=="PASS_ORIGINAL_46_ROW_EXACT_CERTIFICATE"
         and pub["summary"]["private_reconstruction"]==pins["audited46_export"],
         "completed independent audit ownership")
    need(pub["summary"]==dict(audit["public_summary"],
         private_reconstruction=pins["audited46_export"]),"same public audit summary")
    need(pub["source_sha256"]==pins["prior_audit_source_sha256"]
         and pub["plan_sha256"]==pins["prior_audit_plan_sha256"]
         and pub["new_LP_QP_calls"]==pub["new_candidates"]==pub["new_model_forwards"]==0,
         "prior audit scope")
    raw=read_exact(request["paths"]["parent_gzip"],original["parent_gzip"])
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:decoded=gz.read(2*1024*1024+1)
    need(len(decoded)<=2*1024*1024,"bounded A JSON")
    parent=parse(decoded);counts["parent_gzip_JSON_decodes"]+=1
    need(record(canonical(parent).encode())==original["parent_canonical"],"same complete A canonical")
    w,b=parent["network"]["w2"],parent["network"]["b2"]
    need(len(w)==len(b)==4 and all(len(r)==48 for r in w),"original 4x48 plus bias")
    theta=[[fword(x) for x in w[i]]+[fword(b[i])] for i in range(3)]
    counts["parent_Q_words_rationalized"]=147
    del parent,decoded,raw
    cb=original["capture_binding"];worlds=[f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16)]
    offsets={};n=0
    for world in worlds:
        hp=cb["files"][f"private/{world}.H49.f64"];yp=cb["files"][f"private/{world}.target.i64"]
        need(hp["bytes"]%392==0 and yp["bytes"]==hp["bytes"]//49,"frozen original cache extents")
        offsets[world]=(n,hp["bytes"]//392);n+=hp["bytes"]//392
    need(n==15066,"original full cache metadata")
    rows=[];H={};seen={};mu_rows=[];row_ids=set();derived_q=[F(0)]*147;beta=F(0);cached_scores={}
    for item in support:
        check();s=item["original_support"];counts["selected_support_rows_validated"]+=1
        need(set(s)=={"competitor","flat","location","mu_exact","original_m_exact","row",
                     "solver_row_dual_word","strict","target"},"original support schema")
        rid,flat,y,j=s["row"],s["flat"],s["target"],s["competitor"]
        need(type(rid) is int and 0<=rid<18655 and rid not in row_ids,"unique original row")
        row_ids.add(rid)
        need(type(flat) is int and type(y) is int and type(j) is int and 0<=y<6 and 0<=j<6
             and y!=j and (y in (1,2,3) or j in (1,2,3)),"original variable row role")
        world,index=s["location"];need(world in offsets and type(index) is int,"original location")
        start,size=offsets[world];need(0<=index<size and flat==start+index,"original flat mapping")
        need(item["H_source"]==cb["files"][f"private/{world}.H49.f64"]
             and item["target_source"]==cb["files"][f"private/{world}.target.i64"],"inherited original H/target SHA")
        mask=item["original_mask"]
        need(type(mask) is list and len(mask)==6 and all(type(x) is bool for x in mask)
             and mask[y] and mask[j],"audited legal mask")
        need(type(s["strict"]) is bool and s["strict"] is (j<y)
             and item["first_index_strict"] is (j<y),"original first-index rule")
        aa=item["A_action"];need(type(aa) is int and 0<=aa<6 and mask[aa],"audited A action")
        target=1 if (world,index)==("iid_00",245) else aa
        need(y==target and ((world,index)!=("iid_00",245) or aa==3),"same fixed single target")
        hx=item["H49_words_hex"];need(isinstance(hx,str) and len(hx)==784,"49 stored binary64 words")
        same={"hex":hx,"mask":mask,"A_action":aa,"H_source":item["H_source"],
              "target_source":item["target_source"],"state_key_sha256":item["state_key_sha256"]}
        if flat not in H:
            hv=struct.unpack("<49d",bytes.fromhex(hx))
            need(all(math.isfinite(x) and abs(x)<=1 for x in hv[:48])
                 and struct.pack("<d",hv[48])==struct.pack("<d",1.0),"original tanh/bias words")
            H[flat]=hv;seen[flat]=same
            counts["unique_H_rows_decoded"]+=1;counts["H_words_decoded"]+=49
        else:need(seen[flat]==same,"same flat row repeated without changed identity")
        def exact_score(action,reported):
            z=frac(reported)
            if action not in (1,2,3):
                need(math.isfinite(float(z)) and F.from_float(float(z))==z,"audited terminal is one original F64 word")
                counts["fixed_terminal_score_words_reused"]+=1
                return z
            key=(flat,action)
            if key not in cached_scores:
                hh=[F.from_float(x) for x in H[flat]]
                cached_scores[key]=sum((theta[action-1][k]*hh[k] for k in range(49)),F(0))
                counts["parent_exact_score_products"]+=49
            need(cached_scores[key]==z,"parent/H independent exact score")
            return z
        sy=exact_score(y,item["independent_target_score_exact"])
        sj=exact_score(j,item["independent_competitor_score_exact"])
        m=frac(s["original_m_exact"])
        need(sy-sj==m==frac(item["independent_margin_exact"]),"original exact RHS margin")
        mu=frac(s["mu_exact"]);need(mu==frac(item["mu_exact"]) and mu>0,"old positive membership")
        need(math.isfinite(float.fromhex(s["solver_row_dual_word"]))
             and float.fromhex(s["solver_row_dual_word"])>0,"old positive solver word role")
        mu_rows.append(mu);beta+=mu*m
        for action,sign in ((y,1),(j,-1)):
            if action not in (1,2,3):continue
            for k,x in enumerate(H[flat]):
                derived_q[(action-1)*49+k]+=mu*sign*F.from_float(x)
                counts["prior_audit_coefficient_products"]+=1
        rows.append(Row(flat,y,j,j<y,m,rid))
    need(len(row_ids)==46 and len(H)==43 and counts["H_words_decoded"]==2107,"46 rows /43 H rows")
    need(sum(mu_rows,F(0))==1 and beta==frac(audit["beta"]),"audited old simplex/beta")
    need(len(audit["q"])==147 and derived_q==[frac(x) for x in audit["q"]],"audited original q reconstruction")
    need(audit["public_summary"]["supported_rows"]==46
         and audit["public_summary"]["unique_supported_states"]==43
         and audit["public_summary"]["whole_F64_program_infeasibility_proven"] is False,"limited inherited audit")
    need(counts["parent_exact_score_products"]<=4508
         and counts["prior_audit_coefficient_products"]<=4508,"bounded retained arithmetic")
    return {"rows":rows,"H":H,"membership_original_rows":[r.original_row for r in rows],
            "retained_original_rows":18655,"parent_canonical":original["parent_canonical"],
            "trust_boundary":"Fixed audited export inherits original full-row/H/terminal ownership; originals are not reread."}
