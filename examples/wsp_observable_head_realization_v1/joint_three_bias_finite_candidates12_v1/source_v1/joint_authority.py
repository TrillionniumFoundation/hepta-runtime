"""Original incumbent and original31 metadata only; no new upper/value recurrence."""
from fractions import Fraction as F
from common import need
from incumbent_authority import admit
from bound_certificate import verify_partition,decode_box,rational
from joint_pool import build_pool
def load(reader,pins,link):
    cache={}
    class SameReader:
        def take(self,k,decode=True):
            v=reader.get(k,decode)
            if k in ("point_authority","axis_results"):cache[k]=v
            return v
    auth=admit(SameReader(),pins["incumbent_authority_pins"],link)
    auth["baseline_roots"]=cache["point_authority"]["baseline_roots_exact"]
    auth["baseline_risk"]=cache["axis_results"]["root_mixture_risk_metrics"]["A"]
    auth["incumbent_risk"]=cache["axis_results"]["root_mixture_risk_metrics"]["1"]
    r=reader.get("old31_RESULTS");m=reader.get("old31_MANIFEST")
    c=reader.get("old31_COMPLETE");o=reader.get("old31_OWNER");cover=reader.get("old31_COVER")
    p=pins["roles"];fixed=pins["old31"]
    need(r["status"]==c["status"]=="COMPLETE_BOUNDED_CAPTURED_PREFIX_CERTIFICATE"
         and r["request"]==o["request"]==fixed["request"]
         and r["source_seal"]==fixed["source_seal"],"fixed completed original numeric-midpoint run")
    need(c["results"]==m["files"]["RESULTS.json"]==p["old31_RESULTS"]
         and c["manifest"]==p["old31_MANIFEST"]
         and m["files"]["private/COVERAGE_031.json"]==p["old31_COVER"],
         "original final cover whole-byte custody")
    need(o["status"]=="CHILD_SUCCEEDED" and o["child_started"] is True and
         o["exit_code"]==0 and o["reaped"] is True and o["error"] is None and
         o["child_evidence_directory"]==fixed["original_evidence_root"] and
         o["stage"]=="BOUND_ONLY_31" and o["new_key_retry"] is False,"original owner unchanged")
    bs=r["bounded_search"]
    need(bs["completed_batches"]==bs["splits"]==31 and
         bs["strategy"]=="exact-real-width-dyadic-midpoint-with-zero-pair-fallback-v2"
         and bs["last_committed_cover"]["path"]=="private/COVERAGE_031.json"
         and bs["last_committed_cover"]["identity"]==p["old31_COVER"]
         and r["whole_network_or_Actor_box_optimum_claimed"] is False,
         "same original31, no later critical diagnostic used")
    need(cover["schema"]=="captured-three-bias-complete-cover-v1" and
         cover["committed_batches_proposed"]==cover["splits_proposed"]==31 and
         decode_box(cover["root_domain"])==auth["box"] and
         rational(cover["lower_exact"])==auth["lower"]==rational(r["lower_exact"]),
         "same finite radius and retained actual incumbent")
    checked={k:(decode_box(v["box"]),rational(v["upper_exact"]))
             for k,v in cover["checked_bounds"].items()}
    need(len(checked)==32,"one prior and31 old bound summaries")
    partition=verify_partition(cover["tree"],auth["box"],checked,auth["lower"],63)
    need(partition==cover["verified_partition"]==bs["certificate"] and
         partition["nodes"]==63 and partition["frontier"]==32,"complete old disjoint cover metadata")
    frontier=[{"id":k,"box":decode_box(v["box"]),"upper_exact":v["upper"]}
              for k,v in cover["tree"]["nodes"].items() if v["kind"]=="frontier"]
    rows,selected=build_pool(auth["parent_words"][:3],auth["incumbent_words"][:3],auth["box"],frontier)
    receipt={"original31":{k:p[k] for k in ("old31_RESULTS","old31_MANIFEST","old31_COMPLETE","old31_OWNER","old31_COVER")},
      "selected_frontier_ids":[r["id"] for r in selected],"complete_partition_metadata":partition,
      "upper_values_trusted_from_pinned_completed_original_for_selection_only":True,
      "old_Bellman_certificates_not_recomputed":True,"new_upper_claim":False,
      "old_point_authority":auth["authority_receipt"],"fresh12_reads":0,
      "later_critical_memo_or_diagnostic_reads":0,
      "policy_labels_from_relaxed_witness_not_used_as_weight_candidate":True}
    return auth,rows,receipt
