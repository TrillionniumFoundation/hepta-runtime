"""Sequential paired optimizer observation. No full-forward, DP, or acceptance."""
import sys
sys.dont_write_bytecode = True
import argparse
from fractions import Fraction as F
import os
from pathlib import Path
import time
from common import (Ledger, Refusal, canonical, counters, cpu_guard, file_manifest,
                    fresh_dir, identity, parse, pin_one_cpu, regular_bytes,
                    resource_limits, sha, source_seal, thread_env, wall_limit,
                    write_json, write_raw, pending_quality, digest_string)
from exact import (certify, conditional_projected_bound, count_simplex, fraction_text,
                   lp_simplex, mean_from_record, pack_words, perturbation_bound,
                   sparse_rows)

RUN_KEYS={"schema","source_seal_sha256","protocol_sha256","input_binding_sha256",
          "prepare_complete_sha256","prepare_manifest_sha256","prepare_receipt_sha256",
          "packet_sha256","parent_carrier_sha256","environment"}

def prepared_input(directory, binding_raw, run, protocol, seal):
    root=Path(directory)
    binding=parse(binding_raw)
    if (binding["schema"]!="fair-margin-input-binding-v1"
        or binding["status"]!="INPUTS_BOUND_OPTIMIZERS_NOT_RUN"
        or binding["source_seal_sha256"]!=seal or binding["protocol_sha256"]!=run["protocol_sha256"]
        or binding["full_forward_or_value_quality_evaluated"] is not False):
        raise Refusal("prepared input owner")
    complete_raw=regular_bytes(root/"COMPLETE.json",128*1024,run["prepare_complete_sha256"])
    manifest_raw=regular_bytes(root/"MANIFEST.json",2*1024*1024,run["prepare_manifest_sha256"])
    receipt_raw=regular_bytes(root/"PREPARATION_RECEIPT.json",128*1024,run["prepare_receipt_sha256"])
    complete,manifest,receipt=parse(complete_raw),parse(manifest_raw),parse(receipt_raw)
    if (complete["status"]!=binding["status"] or complete["input_binding"]!=identity(binding_raw)
        or complete["receipt"]!=identity(receipt_raw) or complete["manifest"]!=identity(manifest_raw)
        or receipt["input_binding"]!=identity(binding_raw) or receipt["source_seal_sha256"]!=seal):
        raise Refusal("prepared complete/receipt/manifest links")
    cache={}
    for name,expected in manifest["files"].items():
        if Path(name).name!=name:
            raise Refusal("prepared manifest flat path")
        raw=regular_bytes(root/name,16*1024*1024,expected["sha256"])
        if identity(raw)!=expected:
            raise Refusal("prepared manifest member")
        cache[name]=raw
    if cache.get("INPUT_BINDING.json")!=binding_raw or cache.get("PREPARATION_RECEIPT.json")!=receipt_raw:
        raise Refusal("prepared manifest owner records")
    if set(binding["files"])!={"COMMON_PACKET.zip","PARENT_CANONICAL.json"}:
        raise Refusal("prepared scientific payload set")
    for name,expected in binding["files"].items():
        if name not in cache or identity(cache[name])!=expected:
            raise Refusal("prepared scientific payload identity")
    if (sha(cache["COMMON_PACKET.zip"])!=run["packet_sha256"]
        or sha(cache["PARENT_CANONICAL.json"])!=run["parent_carrier_sha256"]
        or run["parent_carrier_sha256"]!=protocol["input"]["parent"]["canonical_sha256"]):
        raise Refusal("prepared packet/parent request pins")
    counts=binding["counters"]
    for name,value in {"snapshot_arrays_decoded":20,"original_parent_JSON_decodes":1,
                       "cached_argmax_checks":1004,"editable_rows_assembled":1500,
                       "fixed_terminal_rows_checked":1284}.items():
        if counts.get(name)!=value:
            raise Refusal("prepare declared count: "+name)
    for name in ("LP_calls_started","projected_runs_started","model_forwards","DP_calls","native_calls"):
        if counts.get(name)!=0:
            raise Refusal("prepare had out-of-scope work")
    return binding,cache["COMMON_PACKET.zip"],cache["PARENT_CANONICAL.json"],receipt

def certify_arm(arm, observed, data, rows, parent_model, protocol, private, c):
    from candidate import create
    required,R,R0=data["required"],data["R"],data["R0"]
    raw=observed.get("raw_delta")
    details={}
    if observed["status"]!="TIMELY_COMPLETE_WORKER_RESULT":
        p=[F(0)]*1500+[F(1)]
        own_dual="trivial_cap_no_timely_worker_output"
        result={"worker_status":observed["status"],"observed_worker_counters":None}
    else:
        result={"worker_status":observed["status"],"observed_worker_counters":observed["observed_counters"],
                "worker_summary":{k:v for k,v in observed["result"].items()
                    if k not in {"active_counts","private_files","counters"}}}
        if arm=="direct_lp":
            p,own_dual=lp_simplex(observed["marginals"],1500)
        else:
            K=observed["result"]["completed_steps"]
            if K:
                p=count_simplex(observed["result"]["active_counts"],K,1500)
                mean=mean_from_record(parse(observed["contents"]["DYADIC_SUM.json"]),147,K)
                if pack_words([float(x) for x in mean])!=pack_words(raw):
                    raise Refusal("PG recommendation is not rounded exact dyadic mean")
                if any(abs(x)>R for x in mean):
                    raise Refusal("PG dyadic mean outside convex work box")
                details["conditional_convergence"]=conditional_projected_bound(
                    rows,data["rhs"],data["b64"],R,R/128,K)
                details["mean"]=mean
                own_dual="exact_this_run_active_counts_including_cap"
            else:
                p=[F(0)]*1500+[F(1)]; own_dual="trivial_cap_no_complete_projected_step"
    proposed,actual=None,None
    candidate=None
    if raw is not None:
        proposed,actual,candidate=create(parent_model,raw,data["parent_q"],R,R0,
            F(protocol["problem"]["earlier_frobenius_cap"]),private/(arm+"_CANDIDATE.json.gz"),c)
    work=certify(rows,data["rhs"],147,R,proposed,p,required)
    actual_report=certify(rows,data["rhs"],147,R0,actual,p,required)
    result.update(own_dual_method=own_dual,recommendation_available=raw is not None,
                  work_certificate=work,actual_certificate=actual_report,candidate=candidate,
                  full_forward_status="NOT_RUN",hidden_audit_status="NOT_RUN",NDU_status="NOT_RUN",
                  local_acceptance=False,production_adoption=False)
    if "conditional_convergence" in details and proposed is not None:
        average_error=[x-y for x,y in zip(proposed,details["mean"],strict=True)]
        stored_error=[x-y for x,y in zip(actual,proposed,strict=True)]
        bound=details["conditional_convergence"]
        Ea=perturbation_bound(rows,average_error); Es=perturbation_bound(rows,stored_error)
        bound.update(reference_optimum="work_box",reference_radius=str(R),
                     actual_box_optimum_referenced=False,
                     average_to_recommendation_bound=str(Ea),recommendation_to_stored_delta_bound=str(Es),
                     conditional_final_bound=str(F(bound["conditional_stored_iterate_average_bound"])+Ea+Es))
        result["conditional_convergence"]=bound
    witness={"schema":"fair-margin-private-endpoint-witness-v1","arm":arm,
             "problem_identity":data["header"]["problem_identity"],
             "projected_recommendation":None if proposed is None else [str(x) for x in proposed],
             "actual_stored_delta":None if actual is None else [str(x) for x in actual],
             "simplex_including_cap":[str(x) for x in p]}
    result["private_witness"]=write_json(private/(arm+"_EXACT_WITNESS.json"),witness)
    return result

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--prepared-dir",type=Path,required=True)
    ap.add_argument("--run-binding",type=Path,required=True)
    ap.add_argument("--run-binding-sha256",required=True)
    ap.add_argument("--out",type=Path,required=True)
    ap.add_argument("--source-seal-sha256",required=True)
    args=ap.parse_args()
    root=Path(__file__).absolute().parent
    sealed=source_seal(root,args.source_seal_sha256)
    protocol_raw=regular_bytes(root/"SOURCE_PROTOCOL.json",128*1024)
    protocol=parse(protocol_raw)
    run_raw=regular_bytes(args.run_binding.absolute(),128*1024,args.run_binding_sha256)
    run=parse(run_raw)
    if (set(run)!=RUN_KEYS or run["schema"]!="fair-margin-pair-execution-binding-v1"
        or run["source_seal_sha256"]!=sealed or run["protocol_sha256"]!=sha(protocol_raw)):
        raise Refusal("exact execution binding")
    for key in RUN_KEYS - {"schema","environment"}:
        digest_string(run[key])
    out_path=args.out.absolute()
    if out_path==root or root in out_path.parents or out_path==args.prepared_dir.absolute():
        raise Refusal("output overlaps source/prepared input")
    resource_limits(420,1024*1024*1024)
    cpu=pin_one_cpu(); os.environ.update(thread_env())
    out=fresh_dir(out_path)
    private=fresh_dir(out/"private"); slots=fresh_dir(private/"workers")
    public=fresh_dir(out/"public")
    c=counters(); ledger=Ledger(public/"PARENT_LEDGER.jsonl",c)
    start_cpu,start_wall=time.process_time(),time.monotonic()
    try:
        with wall_limit(810):
            write_json(public/"STARTED.json",{"schema":"fair-margin-pair-start-v1",
                "run_binding_sha256":sha(run_raw),"source_seal_sha256":sealed,
                "protocol_sha256":sha(protocol_raw),"CPU":cpu,"full_evaluation_enabled":False})
            ledger.emit("pair_input_validation")
            with wall_limit(90):
                binding_raw=regular_bytes(args.prepared_dir.absolute()/"INPUT_BINDING.json",
                                          512*1024,run["input_binding_sha256"])
                binding,packet_raw,carrier,preparation_receipt=prepared_input(args.prepared_dir.absolute(),binding_raw,run,protocol,sealed)
                from environment import capture
                parent_env=capture(run["environment"])
                write_json(public/"OPTIMIZER_ENVIRONMENT.json",parent_env)
                from packet import load
                data=load(packet_raw,protocol,sealed,sha(protocol_raw),c)
                c["prepared_parent_JSON_decodes"]+=1
                parent_model=parse(carrier)
                from candidate import head
                if canonical(parent_model)!=carrier or pack_words(sum(head(parent_model)[:3],[]))!=pack_words(data["parent_q"]):
                    raise Refusal("canonical parent/Q packet binding")
                cpu_guard(start_cpu,60)
            from supervise import run_worker
            records=[]
            for arm in ("direct_lp","projected_supergradient"):
                records.append(run_worker(root,slots,arm,packet_raw,sealed,sha(protocol_raw),
                                          run["environment"],c,ledger))
            # No metric/parameter output is decoded until both workers have terminated and are sealed.
            from outputs import read_completed
            observed=[read_completed(x,sha(packet_raw),sealed) for x in records]
            known_environments=[x["environment"] for x in observed if "environment" in x]
            if any(canonical(x)!=canonical(parent_env) for x in known_environments):
                raise Refusal("paired optimizer fingerprints differ")
            rows,width=sparse_rows(data["A"])
            if width!=147:
                raise Refusal("certificate dimension")
            arms={}
            for arm,obs in zip(("direct_lp","projected_supergradient"),observed,strict=True):
                cert_cpu=time.process_time()
                with wall_limit(240):
                    arms[arm]=certify_arm(arm,obs,data,rows,parent_model,protocol,private,c)
                    cpu_guard(cert_cpu,180)
            shared={}
            for kind in ("work_certificate","actual_certificate"):
                U=min(F(arms[a][kind]["upper"]) for a in arms)
                shared[kind]={"upper":str(U),"scope":"Post-output shared reference; never returned to an optimizer."}
                for arm in arms:
                    L=arms[arm][kind]["signed_margin"]
                    if L is not None and F(L)>U:
                        raise AssertionError("shared exact upper below a checked primal")
                    arms[arm][kind]["shared_reference_maxmin_gap"]=None if L is None else str(U-F(L))
            ledger.emit("paired_optimizer_observation_complete")
            ledger.close()
            report={
                "schema":"fair-margin-pair-observation-v1","status":"OPTIMIZER_OBSERVATIONS_ONLY",
                "run_binding_sha256":sha(run_raw),"source_seal_sha256":sealed,
                "input_binding_sha256":sha(binding_raw),"packet_sha256":sha(packet_raw),
                "problem_identity":data["header"]["problem_identity"],
                "arms":arms,"shared_reference":shared,"parent_only_counters":dict(c),
                "quality_gates":pending_quality(),
                "shared_preparation_receipt":preparation_receipt,
                "supervisor_costs":[{"arm":x["supervisor"]["arm"],"wall_seconds":x["supervisor"]["wall_seconds"],
                    "reaped_child_CPU_seconds":x["supervisor"]["reaped_child_CPU_seconds"]} for x in records],
                "worker_budget_upper":{"LP_calls":1,"projected_steps":16384},
                "parent_CPU_seconds":time.process_time()-start_cpu,"wall_seconds":time.monotonic()-start_wall,
                "full_model_forward_calls":0,"DP_calls":0,"native_calls":0,"build_calls":0,
                "NDU_quality_compared":False,"model_quality_acceptance":False,"production_adoption":False,
                "remaining_gate":"Original complete forward/H/profile and fixed-law NDU evaluation remain unexecuted.",
                "privacy":"All worker results, active counts, candidates and witnesses remain under private/."
            }
            rid=write_json(public/"RESULTS.json",report)
            manifest=file_manifest(out,omit=("public/MANIFEST.json","public/COMPLETE.json"))
            mid=write_json(public/"MANIFEST.json",{"files":manifest})
            write_json(public/"COMPLETE.json",{"status":report["status"],"results":rid,"manifest":mid})
            print(canonical({"status":report["status"],"results":rid,
                             "model_quality_acceptance":False}).decode(),flush=True)
    except BaseException as error:
        try:
            ledger.emit("pair_failed",exception=type(error).__name__)
        except Exception:
            pass
        ledger.close()
        try:
            write_json(public/"FAILURE.json",{"status":"FAILED_OR_UNRESOLVED_NO_RETRY",
                "exception":type(error).__name__,"message":str(error)[:600],"parent_only_counters":dict(c),
                "possible_scientific_upper":{"LP_calls":1,"projected_steps":16384},
                "model_quality_acceptance":False,"production_adoption":False})
        except Exception:
            pass
        raise
    finally:
        ledger.close()

if __name__=="__main__":
    main()
