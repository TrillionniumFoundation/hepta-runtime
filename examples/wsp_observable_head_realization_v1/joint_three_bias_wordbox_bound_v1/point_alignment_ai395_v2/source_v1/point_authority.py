"""Whole immutable execution chains for the two existing points. No producer imports."""
from fractions import Fraction as F
from common import need,canonical,identity
from point_alignment import WORLD_ORDER,LAWS,PARENT_CANONICAL,AXIS_CANONICAL

def rat(x):
    need(type(x) is str and 0<len(x)<=32768,"bounded exact rational")
    y=F(x);need(str(y)==x,"canonical Fraction");return y

def owner_ok(o,root,request_pin,stage):
    need(o["status"]=="CHILD_SUCCEEDED" and o["child_started"] is True
         and o["reaped"] is True and o["exit_code"]==0 and o["error"] is None
         and o["new_key_retry"] is False and o["partial_files_retained"] is True
         and o["child_evidence_directory"]==root and o["request"]==request_pin
         and o["stage"]==stage,"exact prior successful owner chain")

def authority(reader,pins):
    p=pins["roles"]
    om=reader.take("original_manifest")
    need(om["schema"]=="new32-original-evidence-archive-v1","original source manifest")
    for role,member in pins["original_manifest_members"].items():
        need(om["files"][member]==p[role],"complete original source role")
    cm=reader.take("t4_manifest");cr=reader.take("t4_results")
    cc=reader.take("t4_complete");co=reader.take("t4_owner");ci=reader.take("t4_index")
    need(cm["files"]["RESULTS.json"]==cc["results"]==p["t4_results"]
         and cc["manifest"]==p["t4_manifest"]
         and cm["files"]["private/CAPTURE_INDEX.json"]==p["t4_index"],"t4 full metadata joins")
    need(cr["status"]==cc["status"]=="PASS_ORIGINAL_A_PREBIAS_CAPTURE_WITH_H49_AND_OUTPUT_WORD_GATES"
         and cr["source_seal"]==pins["t4_source_seal"] and cr["request"]==pins["t4_request"]
         and cr["zero_tolerance_gates"] is True and cr["parent_preserved"] is True
         and cr["all_bound_existing_local_H49_words_matched"] is True
         and cr["all_bias_Actor_invariance_claimed"] is False,"original complete t4 authority")
    owner_ok(co,pins["t4_evidence_root"],pins["t4_request"],"CAPTURE_PARENT_PREBIAS_ONLY")
    need(ci["schema"]=="original-A-prebias4-and-X85-word-capture-v1"
         and ci["rows"]==15066 and ci["prebias_dimensions"]==4 and ci["prebias_bytes"]==482112
         and ci["parent_canonical"]==PARENT_CANONICAL
         and ci["all_existing_local_H49_words_matched"] is True
         and ci["all_bias_Actor_invariance_claimed"] is False
         and ci["worlds"]==cr["worlds"],"capture index is original unmodified complete chain")
    counts=cr["counts"]
    for name,n in {"actual_predict_started":15066,"actual_predict_returned":15066,
        "H49_words_compared":738234,"actual_A_score_words_compared":90396,
        "actual_A_belief_logit_words_compared":30132,"actual_A_actions_compared":15066,
        "prebias_words_copied":60264,"prebias_bytes_written":482112,"prebias_worlds_completed":32}.items():
        need(counts[name]==n,"whole original capture counter")
    need([x["world"] for x in ci["worlds"]]==list(WORLD_ORDER),"exact captured world order")
    for x in ci["worlds"]:
        w=x["world"];n=x["states"]
        need(cm["files"]["private/"+w+".T4.f64"]==x["prebias_capture"]==p[w+"/T4"]
             and x["prebias_shape"]==[n,4] and x["prebias_dtype"]=="<f8"
             and p[w+"/T4"]["bytes"]==n*32,"exact per-world t4 source")
        for k,f in (("INPUTS","inputs"),("FORWARD","forward"),("SUMMARY","summary")):
            need(x[f]==p[w+"/"+k],"t4 same original input/support")
    am=reader.take("axis_manifest");ar=reader.take("axis_results")
    ac=reader.take("axis_complete");ao=reader.take("axis_owner")
    need(am["files"]["RESULTS.json"]==ac["results"]==p["axis_results"]
         and ac["manifest"]==p["axis_manifest"]
         and ar["status"]==ac["status"]=="COMPLETE_ACTUAL_AXIS_PROPOSALS"
         and ar["accepted_reference_proposal_index"]==1
         and ar["production_adoption"] is False,"actual fixed AXIS1 authority")
    owner_ok(ao,pins["axis_evidence_root"],pins["axis_request"],"VALIDATE")
    for w in WORLD_ORDER:
        need(am["files"]["private/"+w+"/ACTUAL_FORWARD.json.gz"]==p[w+"/AXIS_FORWARD"],
             "all retained actual forward originals")
    need(am["files"]["private/candidate_01.json.gz"]==p["axis1_gzip"]
         and ar["checkpoint_identities"]["1"]["canonical"]==AXIS_CANONICAL,
         "same accepted AXIS1 complete artifact")
    keys={w+"/"+law for w in WORLD_ORDER for law in LAWS}
    candidate=ar["candidate_evaluations"]["1"]
    need(set(ar["baseline_roots_exact"])==set(candidate["root_values_exact"])==keys,
         "exact64 baseline and actual point roots")
    baseline={k:rat(v) for k,v in ar["baseline_roots_exact"].items()}
    roots={k:rat(v) for k,v in candidate["root_values_exact"].items()}
    base=sum(baseline.values(),F(0))/64;lower=sum(roots.values(),F(0))/64
    need(lower-base==rat(candidate["delta_J_exact"]),"reaggregate actual root objective")
    for split in ("iid","ood"):
        for law in LAWS:
            g=split+"/"+law
            diff=sum((roots[w+"/"+law]-baseline[w+"/"+law] for w in WORLD_ORDER if w.startswith(split+"_")),F(0))/16
            need(diff==rat(candidate["group_primary_delta_exact"][g]) and diff>=0,
                 "same four original group means")
            need(rat(candidate["group_legacy_CVaR_delta_exact"][g])>=0
                 and rat(candidate["group_legacy_shortfall_delta_exact"][g])<=0,
                 "original independently audited risk scalar signs; no new risk computation")
    need(lower>base and candidate["status"]=="LOCAL_RESEARCH_ACCEPT"
         and set(candidate["gates"])=={"evidence_complete","four_group_legacy_CVaR_non_drop",
             "four_group_legacy_shortfall_non_increase","four_group_primary_mean_non_drop",
             "strict_primary_mean_gain"} and all(v is True for v in candidate["gates"].values()),
         "existing local research acceptance")
    return {"schema":"captured-t4-existing-point-authority-v1",
        "capture_results":p["t4_results"],"capture_index":p["t4_index"],"capture_owner":p["t4_owner"],
        "axis_results":p["axis_results"],"axis_owner":p["axis_owner"],
        "A_equal64_exact":str(base),"AXIS1_equal64_exact":str(lower),
        "AXIS1_delta_equal64_exact":str(lower-base),"_capture_worlds":ci["worlds"],
        "baseline_roots_exact":ar["baseline_roots_exact"],
        "AXIS1_roots_exact":candidate["root_values_exact"],
        "risk_basis":"whole original actual authority plus preexisting independent root audit; numerical delta signs checked here",
        "new_risk_distribution_computation":False,"all_Actor_box_invariance_proved":False}
