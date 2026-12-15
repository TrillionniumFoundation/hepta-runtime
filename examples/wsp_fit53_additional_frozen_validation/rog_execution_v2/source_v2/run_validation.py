"""Single additional frozen32 evaluation; no fitting, old qualification or resampling."""
from pathlib import Path
import argparse,datetime,gzip,hashlib,json,os,resource,sys,time,traceback
from common import need,save,verify_sources,verify_research,sha,numeric_profile,fresh_progress,digest,syncdir
HERE=Path(__file__).resolve().parent

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--research",type=Path,required=True)
    ap.add_argument("--private-heads",type=Path,required=True)
    ap.add_argument("--output",type=Path,required=True)
    args=ap.parse_args()
    os.umask(0o077)
    for key in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS"):os.environ[key]="1"
    if hasattr(os,"sched_getaffinity"):
        available=sorted(os.sched_getaffinity(0));need(bool(available),"available CPU")
        os.sched_setaffinity(0,{available[0]})
    resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3))
    resource.setrlimit(resource.RLIMIT_CPU,(350,355))
    args.output.mkdir(parents=True,exist_ok=False);syncdir(args.output.parent);syncdir(args.output)
    started=time.perf_counter();cpu=time.process_time()
    progress=fresh_progress();stage="source_verification"
    def check_budget():
        if time.perf_counter()-started>350:raise TimeoutError("frozen scientific acceptance budget")
    def tick():
        save(args.output/"PROGRESS.json",{"stage":stage,"counts":progress,"elapsed_seconds":time.perf_counter()-started},replace=True)
    try:
        binding=verify_sources(HERE);progress["source_verifications"]+=1
        protocol_bytes=(HERE/"PROTOCOL_FROZEN.json").read_bytes();protocol=json.loads(protocol_bytes)
        candidates=json.loads((HERE/"CANDIDATES_PRESEED.json").read_text())
        schedule=json.loads((HERE/"SCHEDULE_DEFINITION.json").read_text())
        need(sha((HERE/"CANDIDATES_PRESEED.json").read_bytes())==protocol["candidates_preseed_sha256"],"candidate-before-seed manifest")
        need(sha((HERE/"SCHEDULE_DEFINITION.json").read_bytes())==protocol["schedule_definition_sha256"],"seed declaration")
        need(hashlib.sha256(schedule["seed_material"].encode()).hexdigest()==schedule["seed_digest"]
             and int(schedule["seed_digest"][:12],16)==schedule["schedule"]["seed"],"fixed48bit seed derivation")
        save(args.output/"RUN_STARTED.json",{"schema":"fit53-additional-frozen-validation-start-v1",
            "utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"source_binding":binding,
            "protocol_sha256":sha(protocol_bytes),"counts":progress,"no_new_schedule_generated":True,
            "old32_not_replayed":True,"candidate_weight_search":False})
        stage="new_numeric_profile";tick()
        import numpy as np
        import scipy
        actual={"python":list(sys.version_info[:3]),"numpy":np.__version__,"scipy":scipy.__version__}
        need(actual==protocol["execution"]["environment"],"frozen Colab package profile")
        save(args.output/"NUMERIC_PROFILE.json",numeric_profile(np,scipy))
        research_count=verify_research(args.research,protocol)
        save(args.output/"RESEARCH_READBACK.json",{"verified_original_files":research_count,"new_downloads":0})
        import candidates as candidate_module
        from world import evaluate
        from summary import summarize
        import legacy_holdout as legacy
        stage="complete_candidate_identity_before_generation";tick()
        models,receipt=candidate_module.load(args.research,args.private_heads,candidates)
        save(args.output/"CANDIDATES_FROZEN.json",{"public_preseed_manifest_sha256":protocol["candidates_preseed_sha256"],
            "identities":receipt,"no_new_schedule_generated":True,"new_schedule_calls":0})
        check_budget()
        sys.path.insert(0,str(args.research/"guard_weight_compile"))
        import run_compile as original_compile
        audit=original_compile.audit
        from task_graph import backward_values
        ctx=audit.p.load_context(audit.SOURCE/"vendor/frozen_joint")
        Actor=original_compile.actual_policy_class(ctx)
        train=audit.read_gzip(audit.SOURCE/"inputs/fit_53_TRAIN_PUBLICS.json.gz")
        exposed=json.loads((args.research/"fresh_law_audit/FRESH_SCHEDULES.json").read_text())
        previous=(args.research/"prior_fresh32.json").read_bytes()
        need(sha(previous)==protocol["prior_fresh32"]["sha256"],"old32 duplicate exclusions")
        old32=json.loads(previous)
        need(len(train)==64 and len(exposed)==16 and len(old32)==32,"fixed exclusion set cardinalities")
        stage="single_new_schedule_generation";progress["schedule_generator_calls"]+=1;tick()
        schedules=legacy.generate_schedules({"schedule":schedule["schedule"]},ctx,train,exposed+old32,audit)
        need(len(schedules)==32 and [x["split"] for x in schedules]==["iid"]*16+["ood"]*16,"fixed16+16 schedule order")
        schedule_receipt=save(args.output/"FRESH_SCHEDULES.json",schedules)
        progress["new_schedules_frozen"]=32
        stage="new_full_forward_and_fixed_law_evaluation";tick()
        rows=[]
        for index,item in enumerate(schedules):
            check_budget()
            name=item["split"]+"_"+str(index%16).zfill(2)
            private=args.output/"private"/name
            row=evaluate(ctx,Actor,models,item["public"],item["split"],audit,backward_values,
                         progress,protocol,private,check_budget)
            save(args.output/"worlds"/(name+".json"),row)
            rows.append(row);progress["worlds_completed"]+=1;tick()
            print(json.dumps({"stage":"world_complete","world":name,"states":row["states"],
                "total_predict_calls":progress["actual_predict_calls"]}),flush=True)
        check_budget()
        need(progress["worlds_completed"]==32 and progress["world_enumerations"]==32
             and progress["law_graph_calls"]==64 and progress["actual_predict_calls"]==4*progress["states_enumerated"],"complete new-data counters")
        for field in ("exact_normalized_value_world_passes","exact_raw_words_value_world_passes",
                      "original_binary64_DP_world_passes","exact_normalized_root_occupancy_world_passes",
                      "risk_distribution_passes"):
            need(progress[field]==256,"complete four-arm two-law finite passes")
        stage="complete_additional_validation";tick()
        report={"schema":"fit53-additional-frozen-validation-results-v1",
            "status":"COMPLETE_MEASUREMENT_NO_AUTOMATIC_ADOPTION","protocol_sha256":sha(protocol_bytes),
            "frozen_schedules":schedule_receipt,"summary":summarize(rows),"actual_counts":progress,
            "scientific_wall_seconds":time.perf_counter()-started,"scientific_cpu_seconds":time.process_time()-cpu,
            "scope":protocol["scope"],"all_negative_and_zero_results_retained":True,
            "primary_value_code_unchanged":True,"new_secondary_exact_risk_code_declared":True}
        results=save(args.output/"RESULTS.json",report)
        save(args.output/"COMPLETE.json",{"status":report["status"],"results":results,"actual_counts":progress,
            "32_worlds_4_fixed_arms_2_fixed_laws":True,"candidate_selection_or_installation":False})
        print(json.dumps({"stage":"complete_additional_validation","counts":progress}),flush=True)
    except BaseException as error:
        save(args.output/"FAILURE.json",{"status":"INCOMPLETE_FAIL_CLOSED","stage":stage,
            "error_type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc(),
            "confirmed_counts":progress,"elapsed_seconds":time.perf_counter()-started,
            "counts_are_last_in_process_confirmed_not_a_timeout_upper_bound":True,
            "no_retry_or_schedule_redraw":True})
        raise
if __name__=="__main__":main()
