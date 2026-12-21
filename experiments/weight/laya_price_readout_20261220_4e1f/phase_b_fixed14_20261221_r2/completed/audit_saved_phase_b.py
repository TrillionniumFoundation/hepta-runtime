#!/usr/bin/env python3
"""Read and verify saved Phase B bytes; no Torch/NumPy/model/optimizer/native calls."""
import argparse, collections, csv, hashlib, json, math, struct, time
from pathlib import Path
from datetime import datetime, timezone
from fractions import Fraction

REMOTE = "/home/alex/wsp_price_phaseB_fixed14_4e1f_20261221_r2"
PINS = {
 "prelaunch": "6a7c8852b734e29749d2e38db6f45804260f2be962e9065ad1dbeb9691bd1195",
 "outputs": "e4d17642f85734bd155945630e8fe22db4394f787cdb84309f5d144a45f5556d",
 "calibration": "67f73113a867d1d7ef84bc5fe0c0716f9db6887a636266f64902b307ebe52997",
 "worker": "c372cc0703015ec264ad7fd6ae1beddb2f0150c3a156d08acadf110f6c155597",
 "protocol": "8a8b6dcf08185e48eb490b0f86383c62a026cd662d10e7bb9f9d7803e2828eca",
}
def data(p): return json.loads(p.read_bytes())
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def put(p, d):
    b=(json.dumps(d,sort_keys=True,ensure_ascii=False,allow_nan=False,indent=2)+"\n").encode()
    with p.open("xb") as f: f.write(b)
    return {"path":p.name,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def avg(v): return math.fsum(v)/len(v)
def close(a,b): assert abs(a-b)<=1e-12*max(1.0,abs(a),abs(b)),(a,b)
def fields(row): return (row["index"],row["row_id"],row["input_id"],row["target_class"])
def words(h,n):
    b=bytes.fromhex(h);assert len(b)==4*n
    v=struct.unpack("<"+"f"*n,b);assert all(map(math.isfinite,v))
    return b,v
def manifest(base, doc, remote=False):
    seen=set();total=0
    for x in doc["files"]:
        path=Path(x["path"])
        rel=path.relative_to(REMOTE) if remote else path
        assert not rel.is_absolute() and ".." not in rel.parts and str(rel) not in seen
        seen.add(str(rel));p=base/rel;assert p.is_file() and not p.is_symlink()
        assert p.stat().st_size==x["bytes"] and sha(p)==x["sha256"],str(rel)
        total+=x["bytes"]
    return {"files":len(seen),"bytes":total,"all_SHA256_and_sizes_match":True}
def guard_summary(ds):
    return {
      "rows":len(ds),
      "PRICE_eps8_failed_rows":sum(not d["price"]["within_declared_residual"] for d in ds),
      "ACT_eps8_failed_rows":sum(not d["ACT"]["within_declared_residual"] for d in ds),
      "PRICE_argmax_changed_rows":sum(not d["price_decision"]["argmax_equal"] for d in ds),
      "finite_point_margin_certificate_failed_rows":sum(not d["price_decision"]["finite_point_stability_certified"] for d in ds),
      "v2_recommendation_changed_rows":sum(not d["original_v2_research_recommendation_equal"] for d in ds),
      "combined_point_guard_failed_rows":sum(not d["protected_pass"] for d in ds),
      "max_PRICE_absolute_drift":max(d["price"]["max_absolute_drift"] for d in ds),
      "max_ACT_absolute_drift":max(d["ACT"]["max_absolute_drift"] for d in ds),
      "PRICE_rows_with_changed_F32_words":sum(not d["price"]["exact_F32_word_equality"] for d in ds),
      "ACT_rows_with_changed_F32_words":sum(not d["ACT"]["exact_F32_word_equality"] for d in ds),
      "PRICE_changed_F32_words":sum(d["price"]["changed_F32_words"] for d in ds),
      "ACT_changed_F32_words":sum(d["ACT"]["changed_F32_words"] for d in ds),
    }
def verify_guard(noop,row,g):
    for field,key,n in [("price_unmerged_hex","price",7),("action_hex","ACT",2)]:
        b,x=words(noop[field],n);c,y=words(row[field],n)
        dv=[abs(a-z) for a,z in zip(x,y)]
        tol=[8.0*2**-23*max(1.0,abs(a)) for a in x]
        assert g[key]["within_declared_residual"]==all(d<=t for d,t in zip(dv,tol))
        assert g[key]["max_absolute_drift"]==max(dv)
        assert g[key]["exact_F32_word_equality"]==(b==c)
        assert g[key]["changed_F32_words"]==sum(b[j:j+4]!=c[j:j+4] for j in range(0,4*n,4))
    _,x=words(noop["price_unmerged_hex"],7);_,y=words(row["price_unmerged_hex"],7)
    win=max(range(7),key=lambda j:x[j]);new=max(range(7),key=lambda j:y[j])
    xf=list(map(Fraction.from_float,x));yf=list(map(Fraction.from_float,y))
    margin=min(xf[win]-xf[j] for j in range(7) if j!=win)
    bound=2*max(abs(a-b) for a,b in zip(xf,yf))
    cert=noop["price_unmerged_hex"]==row["price_unmerged_hex"] or margin>bound
    same=noop["action_decision"]["recommendations"]==row["action_decision"]["recommendations"]
    assert g["price_decision"]["argmax_equal"]==(win==new)
    assert g["price_decision"]["finite_point_stability_certified"]==cert
    assert g["original_v2_research_recommendation_equal"]==same
    assert g["protected_pass"]==(g["price"]["within_declared_residual"] and g["ACT"]["within_declared_residual"] and win==new and cert and same)
def paired(metrics, saved, model):
    ds_ce=[x-r["models"][model]["nll"] for x,r in zip(metrics["per_row_CE"],saved)]
    ds_br=[x-r["models"][model]["brier"] for x,r in zip(metrics["per_row_Brier"],saved)]
    a=[bool(x) for x in metrics["per_row_correct"]];b=[r["models"][model]["hit"] for r in saved]
    return {
      "rows":len(saved),"candidate_raw_minus_saved_reference":model,
      "mean_CE_delta":avg(ds_ce),"mean_Brier_delta":avg(ds_br),
      "candidate_only_correct":sum(x and not y for x,y in zip(a,b)),
      "reference_only_correct":sum(y and not x for x,y in zip(a,b)),
      "both_correct":sum(x and y for x,y in zip(a,b)),
      "both_wrong":sum(not x and not y for x,y in zip(a,b)),
      "CE_lower_equal_higher":[sum(x<0 for x in ds_ce),sum(x==0 for x in ds_ce),sum(x>0 for x in ds_ce)],
      "Brier_lower_equal_higher":[sum(x<0 for x in ds_br),sum(x==0 for x in ds_br),sum(x>0 for x in ds_br)],
      "not_a_reapplication_or_refit_of_calibrator":True,
    },ds_ce,ds_br
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--root",type=Path,required=True);ap.add_argument("--output",type=Path,required=True);args=ap.parse_args()
    start=time.monotonic();cpu=time.process_time();r=args.root;p=r/"expanded/prelaunch/prepared";a=r/"completed/actual_output";w=a/"worker";c=r/"expanded/calibration/event/run";o=args.output
    o.mkdir(parents=True,exist_ok=False)
    archives=[
       (r/"archives/Hepta_PRICE_PhaseB_Fixed14_Final_Prelaunch_R2_20261221.private.zip",PINS["prelaunch"]),
       (r/"collected/PHASE_B_ACTUAL_OUTPUTS.zip",PINS["outputs"]),
       (r/"archives/Hepta_WSP_PRICE512_Fixed_Calibration_Description_Completed_20261220.private.zip",PINS["calibration"])]
    for f,h in archives: assert sha(f)==h
    verified={
      "final_prelaunch":manifest(p,data(p/"FINAL_PRELAUNCH_FREEZE.json")),
      "sources":manifest(p,data(p/"preparation/SOURCE_MANIFEST.json"),True),
      "inputs":manifest(p,data(p/"preparation/INPUT_MANIFEST.private.json"),True),
      "owner_outputs":manifest(a,data(a/"OWNER_MANIFEST.json")),
      "worker_outputs":manifest(w,data(w/"MANIFEST.json"))}
    assert verified["sources"]["files"]==10 and verified["inputs"]["files"]==4367
    result=data(w/"RESULT.json");owner=data(a/"OWNER_RESULT.json");summary=data(r/"collected/SUMMARY.json")
    assert sha(w/"RESULT.json")==PINS["worker"] and sha(p/"PROTOCOL_FROZEN.json")==PINS["protocol"]
    assert result["status"]=="FIXED14_PHASE_B_COMPLETE" and owner["status"]=="COMPLETE" and owner["exit_code"]==0
    assert owner["identity_recheck_error"] is None and owner["terminal_parse_or_binding_error"] is None
    assert result["six_original_factor_arrays_restored_word_equal"] is True
    assert result["parent480_metrics"] is None and result["production_or_quality_admission"] is False
    assert len(result["unique_results"])==14
    roster=data(p/"preparation/CANDIDATES_FIXED_24_TO_14_R2.private.json")
    old=data(p/"inputs/PHASE_A_RESULT.original.private.json")
    assert sha(p/"inputs/PHASE_A_RESULT.original.private.json")==roster["phase_A_result_sha256"]
    old_by={x["arm"]:x for x in old["arms"]};assert len(old_by)==24
    cal_result=data(c/"RESULT.json");cal_rows=data(c/"other480_ROWS.private.json")["rows"]
    assert len(cal_rows)==480
    noop=data(w/"unique_00/ROWS.private.json");assert len(noop)==480
    assert [fields(x) for x in noop]==[fields(x) for x in cal_rows]
    assert len({x["row_id"] for x in noop})==480
    assert all(x["parent_prediction"] is None for x in cal_rows)
    audit=[];private=[];allslots=[];max_saved_mean_difference=0.0
    for u in roster["unique"]:
        i=u["index"];d=w/f"unique_{i:02d}";z=data(d/"RESULT.json");rows=data(d/"ROWS.private.json");drift=data(d/"DRIFT.private.json")
        assert z==result["unique_results"][i] and len(rows)==len(drift)==480
        assert z["artifact_sha256"]==u["sha256"] and z["source_slots"]==u["slots"]
        assert sha(p/"inputs/adapters"/(u["sha256"]+".safetensors"))==u["sha256"]
        assert [fields(x) for x in rows]==[fields(x) for x in noop]
        m=z["new480_raw_metrics"];assert m["rows"]==480
        predictions=[];confusion=[[0]*7 for _ in range(7)]
        for j,(row,n,g) in enumerate(zip(rows,noop,drift)):
            verify_guard(n,row,g)
            _,ls=words(row["price_unmerged_hex"],7);k=max(range(7),key=lambda t:ls[t]);predictions.append(k);confusion[row["target_class"]][k]+=1
            assert bool(m["per_row_correct"][j])==(k==row["target_class"])
        assert confusion==m["confusion"] and sum(map(int,m["per_row_correct"]))==m["correct"]
        for key,per in [("raw_logit_CE","per_row_CE"),("Brier","per_row_Brier")]:
            close(avg(m[per]),m[key]);max_saved_mean_difference=max(max_saved_mean_difference,abs(avg(m[per])-m[key]))
        refs={};perrefs={}
        for model in ["latest_raw","frozen_train_prior","latest_fixed_calibrated"]:
            refs[model],ce,br=paired(m,cal_rows,model);perrefs[model]={"per_row_CE_delta":ce,"per_row_Brier_delta":br}
        g=guard_summary(drift)
        p_act=[x["action_decision"]["action_correct_probs"][0] for x in rows]
        base_p=[x["action_decision"]["action_correct_probs"][0] for x in noop]
        _,acts0=words(noop[0]["action_hex"],2)
        margin_drifts=[]
        for row,n in zip(rows,noop):
            _,av=words(row["action_hex"],2);_,bv=words(n["action_hex"],2)
            margin_drifts.append(abs((av[0]-av[1])-(bv[0]-bv[1])))
        g["max_ACT_margin_drift"]=max(margin_drifts)
        g["max_saved_v2_ACT_probability_drift"]=max(abs(x-y) for x,y in zip(p_act,base_p))
        g["ACT_probability_min"]=min(p_act);g["ACT_probability_max"]=max(p_act)
        act_counts=dict(collections.Counter(x["action_decision"]["recommendations"][0] for x in rows))
        entry={"unique_index":i,"artifact_sha256":u["sha256"],"representative_arm":u["representative_arm"],"source_slots":u["slots"],
          "rows":480,"correct":m["correct"],"accuracy":m["accuracy"],"CE":m["raw_logit_CE"],"Brier":m["Brier"],
          "prediction_counts":[predictions.count(k) for k in range(7)],"confusion":confusion,
          "paired_vs_same_CPU_noop":{k:v for k,v in z["paired_vs_noop"].items() if not k.startswith("per_row")},
          "paired_vs_saved_baselines":refs,"point_drift":g,
          "ACT_recommendations":act_counts,"within_original_budget":z["within_original_budget"],
          "original_norm_report":z["original_norm_report"],"merged_unmerged":z["merged_unmerged"],"old32_old40":[]}
        for slot in [x for x in roster["slots"] if x["unique_index"]==i]:
            prior=old_by[slot["arm"]]
            assert prior["train32_metrics"]==slot["old32_metrics"]
            assert bool(prior["protection_pass"])==slot["old40_protection_pass"]
            gs=guard_summary(prior["original40_protection"])
            s={"arm":slot["arm"],"unique_index":i,"artifact_sha256":u["sha256"],
               "old32_correct":slot["old32_metrics"]["correct"],"old32_CE":slot["old32_metrics"]["raw_logit_CE"],"old40_protection_pass":slot["old40_protection_pass"],"old40_guards":gs,
               "old_budget_pass":slot["old_budget_pass"],"other480_correct":m["correct"],"other480_CE":m["raw_logit_CE"],"other480_Brier":m["Brier"],"other480_guards":g}
            entry["old32_old40"].append(s);allslots.append(s)
        audit.append(entry);private.append({"unique_index":i,"row_keys":[dict(index=x["index"],row_id=x["row_id"],input_id=x["input_id"],target_class=x["target_class"]) for x in rows],"saved_reference_differences":perrefs})
    assert len(allslots)==24
    order={x["arm"]:j for j,x in enumerate(roster["slots"])};allslots.sort(key=lambda x:order[x["arm"]])
    assert [x["arm"] for x in allslots]==[x["arm"] for x in roster["slots"]]
    scope={"model_forward_calls":0,"encoder_calls":0,"head_calls":0,"new_fit_or_gradient":0,"new_RNG":0,"new_calibrator_calls":0,"native_calls":0,"only_saved_F32_words_and_saved_metrics":True}
    report={"schema":"hepta.price-phaseB-saved-output-audit.v1","status":"COMPLETE_SAVED_OUTPUT_AUDIT",
      "source_sha256":sha(Path(__file__)),"source_identity":PINS,"verified":verified,
      "numeric_environment_reexecuted":False,"saved_metric_mean_max_roundoff_difference":max_saved_mean_difference,
      "NOOP_compatibility":summary["NOOP_compatibility"],"all24_slots":allslots,"unique14":audit,
      "saved_calibration_other480":cal_result["cohorts"]["other480"]["model_summaries"],
      "saved_calibration_train32":cal_result["cohorts"]["train32"]["model_summaries"],
      "old_calibrator_not_applied_to_candidate_logits":True,
      "raw_probability_arithmetic_caveat":"Saved capture raw probabilities are original GPU F32; Phase B stable metrics use original CPU F32 logits and F64 statistics. Same argmax is verified, bitwise numeric equality is not claimed.",
      "owner_cost_and_counts":owner,"actual_worker_counts":result["counts"],
      "parent480_metrics":None,"production_or_quality_admission":False,"temporal_holdout":False,
      "statistical_unit":"480 already exposed historical rows, not 14*480 independent samples; no confidence interval or hypothesis test",
      "audit_counts":scope,"audit_CPU_to_result_sample":time.process_time()-cpu,"audit_wall_to_result_sample":time.monotonic()-start,
      "audit_UTC":datetime.now(timezone.utc).isoformat()}
    put(o/"PAIRED_ROWS.private.json",private);put(o/"SAVED_OUTPUT_AUDIT.json",report)
    with (o/"ALL_24_SLOTS.csv").open("x",newline="") as f:
        cols=["arm","unique_index","artifact_sha256","old32_correct","old32_CE","old40_protection_pass","old_budget_pass","other480_correct","other480_CE","other480_Brier"]
        cw=csv.DictWriter(f,fieldnames=cols,extrasaction="ignore");cw.writeheader();cw.writerows(allslots)
    print(json.dumps({"status":report["status"],"rows":480,"unique":14,"slots":24,"verified":verified,
       "rows_summary":[{k:x[k] for k in ["unique_index","correct","CE","point_drift"]} for x in audit],
       "audit_CPU":report["audit_CPU_to_result_sample"],"audit_wall":report["audit_wall_to_result_sample"]},sort_keys=True))
if __name__=="__main__":main()

