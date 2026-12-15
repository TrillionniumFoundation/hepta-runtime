"""One child: audited46 input, one tiny LP, original rational dual certificate."""
import argparse,collections,os,resource,signal,sys,time
from pathlib import Path
from capture_io import need,parse,read_exact
from reduced_common import Evidence,load_request,process_identity
ZERO=("actual_HiGHS_h_run_attempts","LP_API_calls_started","LP_API_calls_returned",
      "audited_export_JSON_decodes","parent_gzip_JSON_decodes","parent_Q_words_rationalized",
      "selected_support_rows_validated","unique_H_rows_decoded","H_words_decoded",
      "fixed_terminal_score_words_reused","parent_exact_score_products","prior_audit_coefficient_products",
      "numeric_selected_rows_built","numeric_box_rows_built","dual_coefficient_products",
      "exact_dual_rows","q_norm2_products","candidate_encodings","candidate_files",
      "model_forward_calls","DP_calls","full_H_file_reads","original_row_table_reads","new_training")
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--request",required=True);ap.add_argument("--request-sha256",required=True)
    args=ap.parse_args();here=Path(__file__).resolve().parent
    request,rpin,sealed=load_request(args.request,args.request_sha256,here)
    plan=parse((here/"PLAN.json").read_bytes());wall=time.monotonic();cpu=time.process_time()
    resource.setrlimit(resource.RLIMIT_AS,(plan["limits"]["address_space_bytes"],)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(plan["limits"]["CPU_seconds"],)*2)
    def alarm(_s,_f):raise TimeoutError("child hard finalization deadline")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(plan["limits"]["child_alarm_seconds"])
    line=sys.stdin.buffer.readline(32769);need(len(line)<=32768 and line.endswith(b"\n"),"bounded owner GO")
    message=parse(line);need(set(message)=={"binding_path","binding_pin"},"owner GO schema")
    expected_path=Path(request["paths"]["output"])/"CHILD_BINDING.json"
    need(Path(message["binding_path"])==expected_path,"binding under unique owner attempt")
    binding=parse(read_exact(expected_path,message["binding_pin"],32768))
    need(binding["request"]==rpin and binding["source_seal"]==sealed
         and binding["child"]==process_identity()
         and binding["owner"]==process_identity(os.getppid()),"same live owner/child/start/namespaces")
    out=Evidence(Path(request["paths"]["output"])/"science")
    c=collections.Counter({key:0 for key in ZERO});status="FAILED_UNRESOLVED_NO_RETRY";error=None
    profile=descriptor=solver_public=certificate=None;stage_name="startup";accepted_at=None
    def check():
        need(time.monotonic()-wall<=plan["limits"]["science_acceptance_seconds"]
             and time.process_time()-cpu<=plan["limits"]["science_CPU_soft_seconds"],"science acceptance deadline")
    def stage(name):
        nonlocal stage_name
        stage_name=name;out.stage(name,c,wall,cpu)
    try:
        out.save("STARTED.json",{"request":rpin,"source_seal":sealed,"owner_binding":message["binding_pin"],
            "process":process_identity(),"only46_original_rows":True,"candidate_encoding_forbidden":True})
        stage("startup")
        from execution_profile import environment
        profile=environment(plan,parse((here/"EXECUTION_PROFILE.json").read_bytes()))
        stage("profile_verified");check()
        from audited46_input import load
        pins=parse((here/"INPUT_PINS.json").read_bytes())
        original=parse((here/"ORIGINAL_INPUT_PINS.json").read_bytes())
        data=load(request,pins,original,c,check)
        out.save("INPUT_AUDIT.json",{"counts":dict(c),"audited_export":pins["audited46_export"],
            "parent_canonical":original["parent_canonical"],"trust_boundary":data["trust_boundary"],
            "original_full_row_or_H_reverification":False,"row_count":46,"unique_H_rows":43,
            "full_original_comparison_count":18655,"exact_parent_score_and_margin_checked":True})
        stage("inputs_reconstructed");check()
        import numpy as np
        need(np.__version__=="2.3.5","frozen proposal NumPy")
        from reduced_radius_lp import solve
        stage("numeric_imported");check()
        need(time.monotonic()-wall<=40 and time.process_time()-cpu<=35,"solver and certificate reserve")
        def intent(desc):
            out.save("LP_INTENT.json",{"maximum_h_run":1,"time_limit_seconds":10,
                "possible_h_run_if_interrupted":[0,1],"request":rpin,"descriptor":desc})
            stage("pre_solver")
        solver,descriptor=solve(data,np,c,check,stage,intent);check()
        out.save("private/SOLVER_RETURN.json",solver)
        solver_public={k:v for k,v in solver.items() if k not in ("col_value","row_dual","col_dual")}
        from reduced_certificate import make_certificate,public_certificate
        exact=make_certificate(data,solver,c,check)
        out.save("private/EXACT_RADIUS_CERTIFICATE.json",exact)
        certificate=public_certificate(exact)
        need(c["actual_HiGHS_h_run_attempts"]==1 and c["exact_dual_rows"]<=46
             and c["dual_coefficient_products"]<=4508 and c["q_norm2_products"]<=147,
             "complete fixed solve/certificate counters")
        stage("certificate_complete");check();accepted_at=time.monotonic()-wall
        status=("EXACT_REFERENCE_UNIFORM_DOMAIN_EXCLUDED" if exact["global_uniform_reference_excluded"]
                else "EXACT_NECESSARY_RADIUS_BOUND" if exact["kind"]=="ORIGINAL_NONNEGATIVE_ROW_COMBINATION"
                else "TRIVIAL_RHO_GE_ZERO_ONLY")
    except BaseException as exc:
        error={"type":type(exc).__name__,"stage":stage_name}
    finally:
        adapter=sys.modules.get("highs_adapter_reduced")
        if adapter is not None:c["actual_HiGHS_h_run_attempts"]=getattr(adapter,"RUN_CALLS",0)
        result={"schema":"reduced46-necessary-radius-result-v1","status":status,"error":error,
            "request":rpin,"source_seal":sealed,"owner_binding":message["binding_pin"],
            "process":process_identity(),"counts":dict(c),"profile":profile,"numeric_proposal":descriptor,
            "solver":solver_public,"exact_certificate":certificate,
            "scientific_acceptance_seconds":accepted_at,"science_acceptance_deadline_seconds":60,
            "finalization_may_continue_until_child_alarm_seconds":70,
            "wall_seconds":time.monotonic()-wall,"CPU_seconds":time.process_time()-cpu,
            "ru_maxrss_KiB":int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss),
            "reduced_primal_is_not_a_full_problem_candidate":True,"accepted_model":False,
            "whole_F64_program_excluded":False,"original_full_minradius_attempt_unchanged":True}
        out.save("RESULTS.json",result)
        out.save("OUTPUT_MANIFEST.json",{"files":dict(out.files),"private_vectors_remain_private":True})
        if error is None:
            out.save("COMPLETE.json",{"status":status,"result":out.files["RESULTS.json"],
                "manifest":out.files["OUTPUT_MANIFEST.json"],"science_accepted_at_seconds":accepted_at,
                "no_model_or_candidate_acceptance":True})
        signal.alarm(0)
    return 0 if error is None else 1
if __name__=="__main__":raise SystemExit(main())
