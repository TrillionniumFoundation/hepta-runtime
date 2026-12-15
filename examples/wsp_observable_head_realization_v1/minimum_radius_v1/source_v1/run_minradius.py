"""New single minimum-radius question. Old fixed-box attempt remains unchanged."""
import argparse,collections,math,shutil,signal,sys,time
from fractions import Fraction as F
from pathlib import Path
from capture_io import need,parse,canonical,record,source_seal,Output
from execution_profile import environment
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--source-seal-sha256",required=True)
    ap.add_argument("--request-id",required=True);args=ap.parse_args();here=Path(__file__).resolve().parent
    wall,cpu=time.perf_counter(),time.process_time();c=collections.Counter({k:0 for k in ("LP_API_calls_started","LP_API_calls_returned","actual_HiGHS_h_run_attempts","candidate_encodings_started","candidate_encodings_completed","candidate_files_written","candidate_roundtrips_completed","private_candidate_Q_word_assignments","exact_candidate_products","exact_candidate_rows_checked","exact_dual_rows","dual_coefficient_products","q_norm2_products","original_rows_loaded","H_words_decoded","H_bytes_read","target_words_decoded","parent_gzip_decodes")});out=None;data=None
    status="FAILED_UNRESOLVED_NO_RETRY";error=None;profile=None;numeric=None;dual=None;encoded=None;point=None;solver_public=None
    plan=parse((here/"PLAN.json").read_bytes());need(args.request_id==plan["request_id"],"one new request")
    sealed=source_seal(here,args.source_seal_sha256)
    try:
        profile=environment(plan,parse((here/"EXECUTION_PROFILE.json").read_bytes()))
        def timeout(_s,_f):raise TimeoutError("minimum-radius fixed wall budget")
        signal.signal(signal.SIGALRM,timeout);signal.alarm(plan["limits"]["inner_wall_seconds"])
        def check():
            need(time.perf_counter()-wall<plan["limits"]["inner_wall_seconds"]
                 and time.process_time()-cpu<plan["limits"]["science_CPU_soft_seconds"],"frozen science reserve")
        path=Path(plan["paths"]["output"])
        need(path.parent.is_dir() and shutil.disk_usage(path.parent).free>=268435456,"256MiB output admission")
        out=Output(path);out.save("STARTED.json",{"request_id":args.request_id,"source_seal":sealed,
            "one_attempt":True,"new_problem_not_old_retry":True})
        pins=parse((here/"INPUT_PINS.json").read_bytes())
        import numpy as np
        need(np.__version__=="2.3.5","pinned NumPy")
        from cached_problem import load
        data=load(plan,pins,np,c,check)
        out.save("INPUT_AUDIT.json",{"counts":dict(c),"exact_problem":data["original_exact_row_data"],
            "reference_margins_reused_not_new_A_forward":True,"old_fixed_fixed_gate_provenance":True})
        need(plan["limits"]["science_CPU_soft_seconds"]-(time.process_time()-cpu)>40
             and plan["limits"]["inner_wall_seconds"]-(time.perf_counter()-wall)>45,"solver/certificate reserve")
        out.save("LP_INTENT.json",{"maximum_h_run":1,"objective":"min rho","tau":"1/65536",
            "old_radius_cap":False,"counts":dict(c)})
        from minimum_radius_lp import solve
        solver,numeric=solve(data,np,c,check)
        out.save("private/SOLVER_RETURN.json",solver)
        solver_public={k:v for k,v in solver.items() if k not in ("col_value","row_dual","col_dual")}
        from radius_certificate import certify,check_point
        dual=certify(data,solver,c,check);out.save("private/EXACT_RADIUS_CERTIFICATE.json",dual)
        if dual["global_uniform_reference_excluded"]:
            status="GLOBAL_REFERENCE_UNIFORM_DOMAIN_EXCLUDED"
        elif dual["reference_Frobenius1_uniform_excluded"]:
            status="REFERENCE_FROBENIUS1_UNIFORM_DOMAIN_EXCLUDED"
        else:
            values=solver.get("col_value")
            valid=solver.get("value_valid") is True and isinstance(values,list) and len(values)==148 and all(type(x) in (float,int) and math.isfinite(float(x)) for x in values)
            if not valid:status="NO_QUALIFIED_POINT_UNRESOLVED"
            else:
                from parameter_words import encode_once,pack
                out.write("private/RAW_DELTA.f64",pack(values[:147]))
                candidate,delta,encoded=encode_once(data["parent"],values[:147],out,c)
                point=check_point(data,delta,c,check)
                radius=max(map(abs,delta));point["actual_radius_exact"]=str(radius)
                point["reference_uniform_feasible"]=point["uniform_tau_pass"] and point["first_index_pass"]
                if point["reference_uniform_feasible"]:
                    lower=F(dual["lower_radius_exact"])
                    need(lower<=radius,"original exact lower bound exceeds verified point")
                    point["minimum_radius_gap_upper_exact"]=str(radius-lower)
                    point["reference_minimum_radius_exactly_proven"]=radius==lower
                out.save("private/ENCODED_POINT_CHECK.json",point)
                if not encoded["Frobenius_cap_pass"]:
                    status="ENCODED_FROBENIUS_CAP_REJECTED"
                elif not point["reference_uniform_feasible"]:
                    status="ENCODED_ORIGINAL_GEOMETRY_REJECTED"
                else:status="ENCODED_REAL_GEOMETRY_PASS_FULL_FORWARD_PENDING"
        need(record(canonical(data["parent"]).encode())==pins["parent_canonical"],"parent A unchanged")
    except BaseException as exc:
        status="FAILED_UNRESOLVED_NO_RETRY";error={"type":type(exc).__name__,"message":str(exc)[:1000]}
    finally:
        signal.alarm(0)
        mod=sys.modules.get("highs_adapter_v2")
        if mod is not None:c["actual_HiGHS_h_run_attempts"]=getattr(mod,"RUN_CALLS",0)
        pubdual=None if dual is None else {k:v for k,v in dual.items() if k not in ("q","support")}
        pubpoint=None if point is None else {k:v for k,v in point.items() if k!="first32_failures"}
        result={"schema":"fixed-target-Q147-minimum-radius-result-v1","request_id":args.request_id,
            "source_seal":sealed,"status":status,"error":error,"counts":dict(c),"profile":profile,
            "numeric_proposal":numeric,"solver":solver_public,"exact_certificate":pubdual,
            "encoding":encoded,"reference_point":pubpoint,"old_experiment_unchanged":True,
            "accepted":False,"eligible_for_separate_full_forward":status=="ENCODED_REAL_GEOMETRY_PASS_FULL_FORWARD_PENDING",
            "whole_F64_domain_excluded":False,"reference_scope_only":True,
            "model_forward_calls":0,"new_A_calls":0,"new_DP_graph_calls":0,"new_training_or_seed":0,
            "wall_seconds":time.perf_counter()-wall,"CPU_seconds":time.process_time()-cpu}
        if out is not None:
            out.save("RESULTS.json",result);out.save("OUTPUT_MANIFEST.json",{"files":dict(out.files),"preserve_partial_outputs":True})
        else:print(canonical(result))
    return 1 if status=="FAILED_UNRESOLVED_NO_RETRY" else 0
if __name__=="__main__":raise SystemExit(main())
