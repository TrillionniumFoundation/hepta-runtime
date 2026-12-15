"""One post-failure endpoint continuation; never runs an optimizer or model."""
import sys
sys.dont_write_bytecode=True
import argparse
from fractions import Fraction as F
from pathlib import Path
import time
from common import (Ledger,Refusal,canonical,counters,file_manifest,fresh_dir,identity,parse,
 pin_one_cpu,regular_bytes,resource_limits,sha,source_seal,wall_limit,write_json)
from candidate import create,head
from exact import certify,lp_simplex,pack_words,unpack_words
from evidence import load,SLOT
from exact_packet import load as load_packet

def purity():
    if any(n==p or n.startswith(p+".") for n in sys.modules for p in ("numpy","scipy","torch","jax")):
        raise Refusal("endpoint continuation must remain stdlib")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--request",type=Path,required=True)
    ap.add_argument("--request-sha256",required=True)
    ap.add_argument("--source-seal-sha256",required=True)
    args=ap.parse_args()
    root=Path(__file__).absolute().parent
    seal=source_seal(root,args.source_seal_sha256)
    protocol_raw=regular_bytes(root/"SOURCE_PROTOCOL.json",128*1024)
    protocol=parse(protocol_raw)
    req_raw=regular_bytes(args.request.absolute(),128*1024,args.request_sha256)
    req=parse(req_raw)
    if (set(req)!={"schema","source_seal_sha256","protocol_sha256","original_root","original_source_root","out"}
        or req["schema"]!="fair-margin-lp-endpoint-recovery-request-v1"
        or req["source_seal_sha256"]!=seal or req["protocol_sha256"]!=sha(protocol_raw)):
        raise Refusal("exact recovery request")
    original=Path(req["original_root"]).absolute();old_source=Path(req["original_source_root"]).absolute()
    out_path=Path(req["out"]).absolute()
    if any(out_path==p or p in out_path.parents or out_path in p.parents for p in (root,original,old_source)):
        raise Refusal("recovery output must not overlap original source/evidence")
    resource_limits(120,1024*1024*1024);cpu=pin_one_cpu();purity()
    out=fresh_dir(out_path);public=fresh_dir(out/"public");private=fresh_dir(out/"private")
    c=counters()
    for k in ("original_file_reads_started","original_file_reads_completed","original_bytes_read",
        "original_slot_directory_lists","packet_members_verified","A_words_decoded",
        "exact_RHS_terms_decoded","b64_words_decoded","parent_Q_words_decoded",
        "recovered_raw_delta_words","recovered_marginal_words","certificate_passes_started",
        "certificate_passes_completed"):
        c[k]=0
    ledger=Ledger(public/"LEDGER.jsonl",c);start_cpu,start_wall=time.process_time(),time.monotonic()
    try:
        with wall_limit(180):
            write_json(public/"STARTED.json",{"request":identity(req_raw),"source_seal_sha256":seal,
                "CPU":cpu,"original_worker_success":False,"new_solver_budget":0})
            if source_seal(old_source,protocol["original_source_seal_sha256"])!=protocol["original_source_seal_sha256"]:
                raise Refusal("old source identity")
            old_raw=regular_bytes(root/"ORIGINAL_SOURCE_PROTOCOL.json",128*1024,protocol["original_protocol_sha256"])
            old={"parsed":parse(old_raw),"sha256":sha(old_raw)}
            ledger.emit("original_owner_validation")
            cache,ownership,old_pair=load(original,protocol,c)
            ledger.emit("sealed_endpoint_decode_intent")
            data=load_packet(cache[SLOT+"/INPUT.packet.zip"],old,protocol["original_source_seal_sha256"],c)
            c["prepared_parent_JSON_decodes"]+=1
            parent=parse(cache["prepared_v1/PARENT_CANONICAL.json"])
            if (sha(canonical(parent))!=old["parsed"]["input"]["parent"]["canonical_sha256"]
                or pack_words(sum(head(parent)[:3],[]))!=pack_words(data["parent_q"])):
                raise Refusal("same original parent/Q")
            raw=unpack_words(cache[SLOT+"/out/RAW_DELTA.f64"],147);c["recovered_raw_delta_words"]+=147
            marginal=unpack_words(cache[SLOT+"/out/MARGINALS.f64"],1500);c["recovered_marginal_words"]+=1500
            p,method=lp_simplex(marginal,1500)
            proposed,actual,candidate=create(parent,raw,data["parent_q"],data["R"],data["R0"],
                F(old["parsed"]["problem"]["earlier_frobenius_cap"]),
                private/"direct_lp_RECOVERED_CANDIDATE.json.gz",c)
            certificates={}
            for name,radius,delta in (("work_certificate",data["R"],proposed),
                                      ("actual_certificate",data["R0"],actual)):
                c["certificate_passes_started"]+=1
                certificates[name]=certify(data["rows"],data["rhs"],147,radius,delta,p,data["required"])
                c["certificate_passes_completed"]+=1
            witness=write_json(private/"EXACT_WITNESS.json",{
                "problem_identity":data["header"]["problem_identity"],
                "projected_recommendation":list(map(str,proposed)),
                "actual_stored_delta":list(map(str,actual)),"simplex_including_cap":list(map(str,p))})
            comparisons={}
            for name in ("work_certificate","actual_certificate"):
                pg=old_pair["arms"]["projected_supergradient"][name];lp=certificates[name]
                U=min(F(pg["upper"]),F(lp["upper"]))
                for r in (pg,lp):
                    if r["signed_margin"] is not None and F(r["signed_margin"])>U:
                        raise AssertionError("joined exact upper contradicts a retained primal")
                comparisons[name]={"shared_upper":str(U),"direct_lp":lp,
                    "projected_supergradient_original_report":pg,
                    "scope":"LP endpoint re-certified now; PG certificate retained from original pair, not recomputed.",
                    "source_original_pair_results":ownership["original_pair_results"]}
            purity()
            if source_seal(root,args.source_seal_sha256)!=seal:raise Refusal("recovery source changed")
            ledger.emit("endpoint_continuation_complete");ledger.close()
            report={"schema":"fair-margin-post-failure-lp-endpoint-v1",
                "status":"POST_FAILURE_LP_ENDPOINT_OBSERVED",
                "source_seal_sha256":seal,"protocol_sha256":sha(protocol_raw),"request":identity(req_raw),
                "original_source_seal_sha256":protocol["original_source_seal_sha256"],
                "original_pair_results":ownership["original_pair_results"],
                "original_output_seal":ownership["original_output_seal"],
                "original_worker_success":False,"original_worker_status":"WORKER_FAILED_NO_RETRY",
                "original_pair_worker_status":"NO_TIMELY_COMPLETE_WORKER_RESULT",
                "original_records_modified":False,"original_candidate_existed_before_recovery":False,
                "recommendation_source":"Sole already-sealed original RAW_DELTA/MARGINALS; no recomputation or selection.",
                "raw_recommendation_identity":identity(cache[SLOT+"/out/RAW_DELTA.f64"]),
                "raw_marginal_identity":identity(cache[SLOT+"/out/MARGINALS.f64"]),
                "problem_identity":data["header"]["problem_identity"],"candidate":candidate,
                "own_dual_method":method,**certificates,"private_witness":witness,
                "joined_endpoint_comparison":comparisons,"ownership":ownership,
                "original_PG_identity":protocol["original_PG"],"new_counters":dict(c),
                "original_LP_calls_observed":1,"additional_LP_calls":0,"additional_PG_steps":0,
                "recovery_CPU_seconds":time.process_time()-start_cpu,
                "recovery_wall_seconds":time.monotonic()-start_wall,
                "unrecovered_metrics":["original solver t","iterations","solver message","original in-function CPU/wall"],
                "first_candidate_serialization_is_new_work":True,
                "full_forward_status":"NOT_RUN","NDU_status":"NOT_RUN",
                "model_quality_acceptance":False,"production_adoption":False}
            rid=write_json(public/"RESULTS.json",report)
            mid=write_json(public/"MANIFEST.json",{"files":file_manifest(out,
                omit=("public/MANIFEST.json","public/COMPLETE.json"))})
            write_json(public/"COMPLETE.json",{"status":report["status"],"results":rid,"manifest":mid})
            print(canonical({"status":report["status"],"results":rid,"original_worker_success":False}).decode(),flush=True)
    except BaseException as error:
        try:ledger.emit("endpoint_continuation_failed",exception=type(error).__name__)
        except Exception:pass
        ledger.close()
        try:write_json(public/"FAILURE.json",{"status":"FAILED_NO_RETRY","exception":type(error).__name__,
            "message":str(error)[:600],"new_counters":dict(c),"original_worker_success":False,"additional_LP_calls":0})
        except Exception:pass
        raise
    finally:ledger.close()

if __name__=="__main__":main()
