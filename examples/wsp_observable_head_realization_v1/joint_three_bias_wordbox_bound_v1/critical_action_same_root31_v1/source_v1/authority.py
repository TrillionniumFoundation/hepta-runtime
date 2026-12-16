"""Bind existing point/upper authorities; no forward, risk DP, or value DP."""
from fractions import Fraction as F
from common import need
from bound_certificate import rational as rat
from wordbox import word,key,radius_interval
from limits import WORLD_ORDER,LAWS

ALIGN="COMPLETE_A_AXIS1_CAPTURED_RNE_POINT_ALIGNMENT"
GATES={"evidence_complete","four_group_legacy_CVaR_non_drop",
       "four_group_legacy_shortfall_non_increase","four_group_primary_mean_non_drop",
       "strict_primary_mean_gain"}
def admit(reader,pins,link):
    p=pins["roles"];om=reader.take("original_manifest")
    need(om["schema"]=="new32-original-evidence-archive-v1","original manifest schema")
    for role,member in pins["original_manifest_members"].items():
        need(om["files"][member]==p[role],"whole original role provenance")
    ar=reader.take("alignment_results");am=reader.take("alignment_manifest")
    ac=reader.take("alignment_complete");auth=reader.take("point_authority")
    domain=reader.take("point_domain")
    need(ar["status"]==ac["status"]==ALIGN
         and ar["all_words_and_actions_align"] is True
         and ar["A_and_AXIS1_value_authority_transfer_allowed"] is True
         and ar["all_Actor_box_invariance_claimed"] is False,
         "completed actual two-point bridge, no whole-Actor expansion")
    need(ac["results"]==am["files"]["RESULTS.json"]==p["alignment_results"]
         and ac["manifest"]==p["alignment_manifest"]
         and am["files"]["EXISTING_POINT_AUTHORITY.json"]==p["point_authority"]
         and am["files"]["private/POINT_DOMAIN.json"]==p["point_domain"],
         "whole actual alignment metadata crosslinks")
    need(ar["request"]==pins["alignment_request"] and
         ar["source_seal"]==pins["alignment_source_seal"] and
         ar["point_authority"]==auth,"original execution/source and full authority")
    need(ar["counts"]["RNE_additions_completed"]==120528
         and ar["counts"]["point_state_rows_compared"]==30132
         and ar["counts"]["worlds_completed"]==32,"whole two-point observation")
    need(domain["schema"]=="captured-t4-three-bias-domain-v1"
         and domain["radius_exact"]=="1/16"
         and domain["both_points_word_aligned"] is True
         and domain["all_Actor_box_invariance_claimed"] is False
         and len(domain["parent_bias_words"])==len(domain["AXIS1_bias_words"])==4,
         "fixed captured-prefix domain")
    aw=tuple(word(x) for x in domain["parent_bias_words"])
    bw=tuple(word(x) for x in domain["AXIS1_bias_words"])
    need(bw[1]==word("bf8480383956717e") and
         all(aw[j]==bw[j] for j in (0,2,3)),"one existing accepted READ word")
    box=tuple(radius_interval(x,F(1,16)) for x in aw[:3])
    need(domain["root_box"]==[[str(x),str(y)] for x,y in box]
         and all(lo<=key(bw[j])<=hi for j,(lo,hi) in enumerate(box)),
         "actual finite-word radius and incumbent membership; signed zero retained")
    need(set(domain["point_spools"])==set(ar["point_spools"])==set(WORLD_ORDER),
         "all original 32 point spools")
    for w in WORLD_ORDER:
        need(domain["point_spools"][w]==ar["point_spools"][w]==p[w+"/POINTS"]==
             am["files"]["private/"+w+".POINTS.json.gz"],"complete point spool identity")
    xr=reader.take("axis_results");xm=reader.take("axis_manifest")
    xc=reader.take("axis_complete");xo=reader.take("axis_owner")
    need(xr["status"]==xc["status"]=="COMPLETE_ACTUAL_AXIS_PROPOSALS"
         and xr["accepted_reference_proposal_index"]==1
         and xr["production_adoption"] is False,"existing AXIS1 outcome only")
    need(xm["files"]["RESULTS.json"]==xc["results"]==p["axis_results"]
         and xc["manifest"]==p["axis_manifest"]
         and auth["axis_results"]==p["axis_results"]
         and auth["axis_owner"]==p["axis_owner"],"original actual point whole-byte chain")
    need(xo["status"]=="CHILD_SUCCEEDED" and xo["exit_code"]==0
         and xo["child_started"] is True and xo["reaped"] is True and xo["error"] is None
         and xo["request"]==pins["axis_request"]
         and xo["child_evidence_directory"]==pins["axis_original_evidence_root"]
         and xo["stage"]=="VALIDATE" and xo["new_key_retry"] is False,
         "original owner retained unchanged; relocated files are not new execution")
    cp=xr["checkpoint_identities"]["1"]
    need(cp["canonical"]==pins["incumbent_canonical"] and
         cp["gzip"]==pins["incumbent_gzip"],"same complete actual AXIS1 artifact")
    rr=xr["candidate_evaluations"]["1"]
    keys={w+"/"+l for w in WORLD_ORDER for l in LAWS}
    need(set(rr["root_values_exact"])==set(xr["baseline_roots_exact"])==keys
         and rr["root_values_exact"]==auth["AXIS1_roots_exact"]
         and xr["baseline_roots_exact"]==auth["baseline_roots_exact"],
         "all64 roots are original actual point roots")
    lower=sum((rat(x) for x in rr["root_values_exact"].values()),F(0))/64
    base=sum((rat(x) for x in xr["baseline_roots_exact"].values()),F(0))/64
    need(lower==rat(auth["AXIS1_equal64_exact"])==rat(link["axis1_J_exact"])
         and base==rat(auth["A_equal64_exact"])==rat(link["A_exact"])
         and lower-base==rat(rr["delta_J_exact"])==rat(auth["AXIS1_delta_equal64_exact"]),
         "independent exact scalar reaggregation, not a new value recurrence")
    need(lower>base and rr["status"]=="LOCAL_RESEARCH_ACCEPT" and
         set(rr["gates"])==GATES and all(x is True for x in rr["gates"].values()),
         "unchanged original five-gate incumbent authority")
    for s in ("iid","ood"):
        for l in LAWS:
            k=s+"/"+l
            d=sum((rat(rr["root_values_exact"][w+"/"+l])-
                   rat(xr["baseline_roots_exact"][w+"/"+l])
                   for w in WORLD_ORDER if w.startswith(s+"_")),F(0))/16
            need(d==rat(rr["group_primary_delta_exact"][k]) and d>=0
                 and rat(rr["group_legacy_CVaR_delta_exact"][k])>=0
                 and rat(rr["group_legacy_shortfall_delta_exact"][k])<=0,
                 "retained four-group value and independently audited risk signs")
    hu=reader.take("headfree_results")
    need(p["headfree_results"]=={k:link["bindings"]["oracle"][k] for k in ("bytes","sha256")}
         and hu["status"]=="COMPLETE_EXACT_RELAXED_UPPER_BOUND_NO_MODEL_CANDIDATE"
         and hu["production"] is False,"published original head-free upper identity")
    hrows=hu["result"]["roots"]
    need(type(hrows) is list and len(hrows)==64,"complete old oracle root list")
    hmap={}
    for row in hrows:
        k=row["world"]+"/"+row["law"]
        need(k not in hmap and k in keys,"unique original law/world")
        need(rat(row["A_root_exact"])==rat(auth["baseline_roots_exact"][k]),
             "prior upper uses the same original actual A roots")
        hmap[k]=rat(row["head_free_oracle_upper_root_exact"])
    prior=sum(hmap.values(),F(0))/64
    need(set(hmap)==keys and prior==rat(link["headfree_U_exact"])==
         rat(hu["result"]["equal64_root_average"]["head_free_oracle_upper_root_exact"])
         and prior>=lower,"original oracle upper scalar chain")
    need(hu["counts_at_scientific_acceptance"]["oracle_certificate_action_inequalities"]==113374
         and hu["counts_at_scientific_acceptance"]["oracle_DP_calls_returned"]==64,
         "whole prior upper authority, no second replay")
    return {"box":box,"parent_words":aw,"incumbent_words":bw,
            "lower":lower,"base":base,"prior_upper":prior,
            "lower_roots":auth["AXIS1_roots_exact"],"point_domain":domain,
            "alignment_worlds":{x["world"]:x for x in ar["worlds"]},
            "authority_receipt":{"lower_basis":"existing complete actual AXIS1 and actual captured-point word alignment",
              "prior_upper_basis":"existing independently checked head-free Bellman certificate",
              "prior_upper_independent_ref":link["bindings"]["oracle"]["original_independent_verification_ref"],
              "risk_basis":"retained complete actual authority and independent published audit; scalar joins only here",
              "new_lower_DP":0,"new_risk_DP":0,"all_Actor_box_invariance_claimed":False,
              "alignment_original_job":"1a27c9e5680-10ced-1edb4",
              "alignment_full_archive_root_readback_ref":"5e73d574e762b1377d907f6a0313923897204a01",
              "whole_original_actor_history_trusted_not_reexecuted":True}}
