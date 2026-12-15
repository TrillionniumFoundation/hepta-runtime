"""One safe-antichain filtered Q147 LP; no original Actor, DP or gradient calls."""
import argparse,gzip,importlib.metadata,math,os,platform,resource,shutil,signal,sys,time
from pathlib import Path
from fractions import Fraction as F
from capture_io import need,canonical,parse,record,file_pin,source_seal,Output
from physical_words import TAU,pack,encode_once
def counters():
    names=("whole_ZIP_hashes_started whole_ZIP_hashes_completed whole_ZIP_bytes_hashed "
      "selected_byte_reads_started selected_byte_reads_completed selected_private_decompressions "
      "selected_payload_bytes checkpoint_gzip_decodes_started checkpoint_gzip_decodes_completed "
      "H_cache_file_reads_started H_cache_file_reads_completed H_cache_numeric_rows_decoded "
      "H_cache_bytes_read target_file_reads_started target_file_reads_completed target_cache_bytes_read "
      "original_INPUTS_JSON_decodes original_raw_graph_objects_JSON_decoded "
      "original_FORWARD_JSON_decodes original_world_summary_JSON_decodes cached_label_rows_validated "
      "input_binding_complete same_H_comparison_rows parent_exact_state_rows_started "
      "parent_exact_state_rows_completed parent_affine_products_completed parent_affine_readouts_completed "
      "fixed_terminal_rows_checked exact_variable_rows_assembled numeric_LP_rows_constructed "
      "LP_API_calls_started LP_API_calls_returned actual_HiGHS_h_run_attempts "
      "exact_dual_rows_completed exact_dual_H_products_completed "
      "candidate_encodings_started candidate_encodings_completed candidate_files_written "
      "candidate_roundtrips_completed private_candidate_Q_word_assignments "
      "candidate_exact_state_rows_started candidate_exact_state_rows_completed "
      "candidate_affine_products_completed candidate_affine_readouts_completed actual_delta_exact_rows_checked "
      "complete_original_Actor_calls hidden_recomputation_calls gradient_updates QP_calls "
      "new_truth_graph_calls new_value_DP_calls new_occupancy_calls new_seed_or_schedule_calls "
      "HIA_native_calls H_remote_requests selected_model_pointer_writes").split()
    names+=("original_global_JSON_decodes original_VALUES_JSON_decodes "
      "law_state_rows_started law_state_rows_completed baseline_value_residual_rows "
      "baseline_flow_residual_rows source_edges source_legal_actions continuation_rows "
      "source_probability_normalizations source_fee_products selected_baseline_edge_flows "
      "baseline_value_edge_products safety_state_view_checks safe_T_state_rows "
      "safe_advantage_action_rows safe_advantage_edge_products safe_A_zero_advantage_checks "
      "fixed_positive_witness_checks pre_filter_comparison_pairs filtered_comparison_pairs "
      "deleted_safe_rival_pairs candidate_safety_action_checks candidate_antichain_root_terms").split()
    need(len(names)==len(set(names)),"unique bounded counter names")
    return {n:0 for n in names}
def environment(plan,expected):
    available=sorted(os.sched_getaffinity(0));need(available,"available CPU")
    os.sched_setaffinity(0,{available[0]})
    for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS",
              "VECLIB_MAXIMUM_THREADS"):os.environ[k]="1"
    limits=plan["limits"]
    resource.setrlimit(resource.RLIMIT_AS,(limits["address_space_bytes"],)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(limits["CPU_seconds"],)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,)*2)
    need(file_pin(Path(sys.executable).resolve())==expected["python_elf"],
         "frozen proposal Python ELF")
    need(sys.version==expected["python"] and platform.machine()==expected["machine"]=="x86_64"
         and sys.byteorder=="little" and list(platform.libc_ver())==expected["libc"],
         "frozen proposal profile")
    for name,version in expected["package_versions"].items():
        need(importlib.metadata.version(name)==version,"frozen package version")
    for f in expected["native_files"]:
        need(file_pin(f["path"])=={"bytes":f["bytes"],"sha256":f["sha256"]},
             "frozen native library bytes")
    return {"python":sys.version,"libc":list(platform.libc_ver()),"CPU_affinity":[available[0]],
            "numeric_proposal_profile_only":True,"original_model_executed":False,
            "same_ROG_hidden_identity_claim":False}
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--source-seal-sha256",required=True)
    ap.add_argument("--request-id",required=True);args=ap.parse_args()
    here=Path(__file__).resolve().parent
    start_wall,start_cpu=time.perf_counter(),time.process_time()
    c=counters();out=None;data=None;profile=None;dual=None;geom=None;encoded=None
    solver_summary=None;proposal=None;rows_report=None;obstruction=None;error=None
    status="NOT_STARTED";scientific_acceptance_elapsed=None;deadline=None
    plan=parse((here/"PLAN.json").read_bytes());need(args.request_id==plan["request_id"],"one request")
    sealed=source_seal(here,args.source_seal_sha256)
    try:
        execution_profile=parse((here/"EXECUTION_PROFILE.json").read_bytes())
        binding=parse((here/"CACHE_BINDING.json").read_bytes())
        profile=environment(plan,execution_profile)
        def alarm_handler(_s,_f):raise TimeoutError("fixed LP-stage wall deadline")
        signal.signal(signal.SIGALRM,alarm_handler)
        signal.alarm(plan["limits"]["inner_wall_seconds"])
        deadline=start_wall+plan["limits"]["inner_wall_seconds"]
        def check():
            need(time.perf_counter()<deadline,"fixed LP-stage deadline")
            need(time.process_time()-start_cpu<plan["limits"]["science_CPU_soft_seconds"],
                 "fixed scientific CPU reserve")
        path=Path(plan["paths"]["output"])
        need(path.parent.is_dir() and shutil.disk_usage(path.parent).free>=256*1024*1024,
             "prepared output parent and256MiB admission")
        out=Output(path)
        out.save("STARTED.json",{"request_id":args.request_id,"source_seal":sealed,
                 "profile":profile,"counts":dict(c),"one_attempt":True})
        pins=parse((here/"INPUT_PINS.json").read_bytes())
        import numpy as np
        need(np.__version__=="2.3.5","pinned NumPy")
        from retained_cache import load
        data=load(plan,pins,binding,np,c,check)
        out.save("INPUT_AUDIT.json",{"counts":dict(c),"cache_binding":record((here/"CACHE_BINDING.json").read_bytes()),
                 "original_inputs_bound":True,"target_flat":data["target_flat"],
                 "no_cross_platform_old_H_identity_claim":True})
        need(c["selected_byte_reads_completed"]==166 and c["selected_private_decompressions"]==128
             and c["selected_payload_bytes"]==41092689 and c["original_VALUES_JSON_decodes"]==64
             and c["original_global_JSON_decodes"]==6 and c["safety_state_view_checks"]==15066
             and c["law_state_rows_completed"]==c["baseline_value_residual_rows"]==
                 c["baseline_flow_residual_rows"]==30132
             and c["source_edges"]==c["source_probability_normalizations"]==
                 c["source_fee_products"]==32486 and c["source_legal_actions"]==113374
             and c["continuation_rows"]==22978 and c["fixed_positive_witness_checks"]==2,
             "complete original source and safety arithmetic counts")
        safe_raw=canonical({"schema":"fixed-tick5-common-safe-actions-v1",
              "original_objective_owner":data["witness"]["owner"],
              "worlds":data["safety_private"],"all_outside_T_actions_fixed_to_A":True,
              "safety_not_deployment_input":True}).encode()
        out.write("private/SAFE_ACTIONS.json.gz",gzip.compress(safe_raw,mtime=0))
        out.save("SAFETY_INPUT_AUDIT.json",{"worlds":data["safety_reports"],"counts":dict(c),
          "all_A_Bellman_and_flow_residuals_zero":True,"new_DP":False,
          "safe_class_is_two_normalized_fixed_law_advantage_intersection":True})
        from geometry import same_H_obstruction,build_rows,verify_candidate
        obstruction=same_H_obstruction(data,c,check)
        if obstruction is not None:
            out.save("private/SAME_H_CONTRADICTION.json",obstruction)
            status="EXACT_CACHED_H_TARGET_VERSUS_ALLOWED_SET_CONTRADICTION_NO_LP"
        else:
            rows,rows_report=build_rows(data,c,out,check)
            out.save("ROW_ASSEMBLY.json",{"report":rows_report,"counts":dict(c)})
            need(deadline-time.perf_counter()>45 and
                 plan["limits"]["science_CPU_soft_seconds"]-(time.process_time()-start_cpu)>40,
                 "fixed remaining solver/certificate reserve")
            out.save("LP_INTENT.json",{"maximum_h_run_attempts":1,"counts":dict(c),
                     "signed_t_unbounded_below":True,"time_limit_seconds":30.0})
            from lp_proposal import run
            solver,proposal=run(data,rows,np,c,check)
            out.save("private/SOLVER_RETURN.json",solver)
            solver_summary={k:v for k,v in solver.items() if k not in ("col_value","row_dual","col_dual")}
            from certificate import upper_certificate
            dual=upper_certificate(data,rows,solver,c,check)
            out.save("private/ORIGINAL_EXACT_DUAL.json",dual)
            upper=F(dual["upper_nominal_exact"])
            if upper<0:
                status="CHOSEN_SAFE_WITNESS_CLOSED_COMPARISON_BOX_EXCLUDED"
            elif upper<TAU:
                status="CHOSEN_SAFE_WITNESS_UNIFORM_TAU_SUBDOMAIN_EXCLUDED_FULL_SAFE_DOMAIN_UNRESOLVED"
            else:
                x=solver.get("col_value")
                valid=solver.get("value_valid") is True and isinstance(x,list) and len(x)==148 and all(
                    type(v) in (int,float) and math.isfinite(float(v)) for v in x)
                if not valid:
                    status="NO_QUALIFIED_SOLVER_POINT_UNRESOLVED"
                else:
                    out.write("private/RAW_DELTA.f64",pack(x[:147]))
                    candidate,delta,encoded=encode_once(data["parent"],x[:147],out,c)
                    if not (encoded["actual_box_pass"] and encoded["Frobenius_cap_pass"]):
                        status="ENCODED_BOX_REJECTED_NO_FORWARD"
                    else:
                        geom=verify_candidate(data,candidate,delta,rows,c,out,check)
                        lower=F(geom["signed_capped_margin_exact"])
                        need(lower<=upper,"exact feasible point exceeds original weak dual")
                        geom["nominal_box_signed_maxmin_gap_upper_exact"]=str(upper-lower)
                        geom["chosen_witness_nominal_box_maxmin_optimum_proven"]=upper==lower
                        status=("ENCODED_SAFE_AFFINE_GEOMETRY_PASS_FULL_FORWARD_PENDING"
                            if geom["eligible_for_separate_full_forward"]
                            else "ENCODED_GEOMETRY_OR_ANTICHAIN_SAFETY_REJECTED")
        need(record(canonical(data["parent"]).encode())==pins["parent_canonical"],
             "original A object unchanged")
        check();scientific_acceptance_elapsed=time.perf_counter()-start_wall
    except BaseException as exc:
        status=("CHOSEN_SAFE_WITNESS_FIXED_TERMINAL_CONTRADICTION"
            if type(exc) is ValueError and str(exc)=="CHOSEN_WITNESS_FIXED_TERMINAL_GATE_FAILED"
            else "FAILED_UNRESOLVED_NO_RETRY")
        if status=="CHOSEN_SAFE_WITNESS_FIXED_TERMINAL_CONTRADICTION":
            if deadline is not None and time.perf_counter()<deadline and (
                time.process_time()-start_cpu<plan["limits"]["science_CPU_soft_seconds"]):
                scientific_acceptance_elapsed=time.perf_counter()-start_wall
            else:status="FAILED_UNRESOLVED_NO_RETRY"
        error={"type":type(exc).__name__,"message":str(exc)[:1000]}
    finally:
        signal.alarm(0)
        adapter=sys.modules.get("highs_adapter_v2")
        if adapter is not None:c["actual_HiGHS_h_run_attempts"]=getattr(adapter,"RUN_CALLS",0)
        dual_public=None if dual is None else {k:v for k,v in dual.items() if k not in ("q","support")}
        result={"schema":"safe-antichain-Q147-one-LP-v1","request_id":args.request_id,
            "source_seal":sealed,"status":status,"counts":c,"error":error,"profile":profile,
            "scientific_acceptance_elapsed_seconds":scientific_acceptance_elapsed,
            "RESULTS_does_not_override_external_bad_exit_or_deadline":True,
            "row_assembly":rows_report,"numeric_proposal":proposal,"solver":solver_summary,
            "exact_dual":dual_public,"encoding":encoded,"actual_delta_geometry":geom,
            "same_H_obstruction_observed":obstruction is not None,
            "selected_parent_modified":False,"full_forward_executed":False,"accepted":False,
            "eligible_for_separate_full_forward":
                status=="ENCODED_SAFE_AFFINE_GEOMETRY_PASS_FULL_FORWARD_PENDING",
            "necessary_domain_scope":"Only the filtered chosen-A-safe-witness comparison system at retained exact H.",
            "full_safe_action_OR_domain_excluded":False,
            "original_fixed_label_exclusion_overwritten":False,
            "nominal_radius_exact":"1/16","serialization_guard_radius_exact":"268435455/4294967296",
            "prior_fixed_label_LP_or_dual_used_as_input":False,
            "whole_F64_program_infeasibility_claim":False,
            "captured_local_H_not_old_ROG_H":True,"same_local_model_full_forward_still_required":True,
            "new_truth_graph_reward_or_value_DP":False,"original_safety_advantage_arithmetic_new_and_counted":True,
            "wall_seconds":time.perf_counter()-start_wall,"CPU_seconds":time.process_time()-start_cpu}
        if out is not None:
            out.save("RESULTS.json",result)
            out.save("OUTPUT_MANIFEST.json",{"files":dict(out.files),
                     "private_proposals_never_adopted":True,"preserve_failure_outputs":True})
        else:print(canonical(result))
    return 0 if status!="FAILED_UNRESOLVED_NO_RETRY" else 1
if __name__=="__main__":raise SystemExit(main())
