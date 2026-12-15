"""One fixed LP/PG full-forward evaluation on the already completed new32 cohort."""
from pathlib import Path
import argparse,datetime,json,os,resource,signal,sys,time,traceback
from common import need,sha,syncdir
from io_contract import ARMS,LAWS,WORLDS,Output,OriginalInputs,raw_read,parse,record,fresh_counts
HERE=Path(__file__).resolve().parent
BINDING_KEYS={"schema","source_seal_sha256","protocol_sha256","original_run_dir",
              "research_dir","checkpoint_paths","out_dir"}
def sources(expected,c):
    path=HERE/"SOURCE_SEAL.json"
    raw=path.read_bytes();need(len(raw)<=1024**2 and sha(raw)==expected,"external source seal pin")
    c["source_file_hash_reads"]+=1
    seal=parse(raw);loaded={}
    for name,rec in seal["files"].items():
        need(Path(name).name==name,"flat source filenames")
        loaded[name]=raw_read(HERE/name,rec,1024**2);c["source_file_hash_reads"]+=1
    return seal,loaded
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binding",required=True,type=Path)
    ap.add_argument("--binding-sha256",required=True)
    ap.add_argument("--source-seal-sha256",required=True)
    args=ap.parse_args();os.umask(0o077);sys.dont_write_bytecode=True
    need(args.binding.is_absolute(),"absolute binding")
    braw=args.binding.read_bytes()
    need(len(braw)<=65536 and sha(braw)==args.binding_sha256,"binding bytes")
    b=parse(braw)
    need(set(b)==BINDING_KEYS and b["schema"]=="fair-fixed-endpoints-new32-binding-v1","binding schema")
    need(b["source_seal_sha256"]==args.source_seal_sha256,"source binding")
    c=fresh_counts();seal,src=sources(args.source_seal_sha256,c)
    p=parse(src["PROTOCOL_FROZEN.json"])
    need(sha(src["PROTOCOL_FROZEN.json"])==b["protocol_sha256"],"protocol binding")
    need(record(src["ORIGINAL_INPUT_MANIFEST.json"])==p["original_member_manifest"]
         and record(src["ORIGINAL_NUMERIC_PROFILE.json"])==p["original_numeric_profile"]
         and sha(src["ORIGINAL_SOURCE_PROTOCOL.json"])==p["original_protocol_sha256"]
         and sha(src["CANDIDATE_IDENTITIES.json"])==p["candidate_identities_sha256"],
         "all original source/metadata crosslinks")
    need(b["original_run_dir"]==p["original_run_dir"]
         and b["research_dir"]==p["original_research_dir"],"exact original ROG context")
    out=Path(b["out_dir"]);need(out.is_absolute(),"absolute output")
    for path in (Path(b["original_run_dir"]),Path(b["research_dir"]),HERE):
        need(not out.resolve().is_relative_to(path.resolve())
             and not path.resolve().is_relative_to(out.resolve()),"isolated output namespace")
    for path in b["checkpoint_paths"].values():
        need(not Path(path).resolve().is_relative_to(out.resolve()),"read-only checkpoint outside output")
    out.mkdir(parents=False,exist_ok=False);syncdir(out.parent);syncdir(out)
    output=Output(out,c);started=time.perf_counter();cpu0=time.process_time();stage="resources";ctx=None
    def check():
        if time.perf_counter()-started>p["limits"]["scientific_acceptance_seconds"]:
            raise TimeoutError("fixed science acceptance deadline")
    def alarm(signum,frame):raise TimeoutError("independent inner wall deadline")
    try:
        resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3))
        resource.setrlimit(resource.RLIMIT_CPU,(180,185))
        signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,240)
        from profile_and_actor import configure,capture,bootstrap
        preflight=parse(src["ORIGINAL_DEPENDENCY_PREFLIGHT.json"])
        original_profile=parse(src["ORIGINAL_NUMERIC_PROFILE.json"])
        configure(preflight)
        output.save("RUN_STARTED.json",{"schema":"fair-fixed-endpoints-new32-start-v1",
            "utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"binding":record(braw),
            "source_seal_sha256":args.source_seal_sha256,"protocol_sha256":b["protocol_sha256"],
            "candidates_predeclared_before_THIS_evaluation":True,
            "new32_four_arm_results_previously_exposed":True,"production":False})
        stage="original_profile_before";check()
        output.save("PROFILE_BEFORE.json",capture(original_profile,preflight,c,check_disk=True))
        stage="original_execution_and_checkpoint_owners";check()
        reader=OriginalInputs(b["original_run_dir"],parse(src["ORIGINAL_INPUT_MANIFEST.json"]),c)
        from retained_inputs import global_evidence,world
        pins=parse(src["CANDIDATE_IDENTITIES.json"])
        old,schedules=global_evidence(reader,p,pins)
        need(old["NUMERIC_PROFILE.json"]==original_profile,"whole original profile evidence")
        from checkpoint_inputs import load
        models,model_receipt=load(b["checkpoint_paths"],pins,c)
        need(model_receipt["A"]["head_binary64_sha256"]==
             old["CANDIDATES_FROZEN.json"]["identities"]["identities"]["A"]["head_binary64_sha256"],
             "same original full A head")
        output.save("CANDIDATES_FROZEN.json",{"identities":model_receipt,
            "original_pair_results_sha256":pins["original_paired_result_sha256"],
            "LP_post_failure_recovery_results_sha256":pins["lp_post_failure_recovery_result_sha256"],
            "original_LP_worker_success":False,"new_candidates_serialized":0,
            "original_optimizer_reruns":0,"chronology_scope":pins["chronology_scope"]})
        stage="original_full_actor_bootstrap";check()
        ctx,Actor,bootstrap_receipt=bootstrap(b["research_dir"],parse(src["ORIGINAL_STAGE_RECEIPT.json"]),c)
        output.save("ACTOR_SOURCE_BINDING.json",bootstrap_receipt)
        import complete_forward
        import measure
        rows=[];stage="two_fixed_endpoints_new32"
        for index,name in enumerate(WORLDS):
            check();c["worlds_started"]+=1
            w,baseline,oldrow=world(reader,name,schedules[index],ctx,c)
            scores,actions,forward_report,private_forward=complete_forward.run(w,baseline,models,Actor,c,check)
            output.save("private/"+name+"/FORWARD.json",private_forward)
            law_reports=measure.evaluate(w,baseline,oldrow,scores,actions,c,check,output,name)
            row={"name":name,"world_id":oldrow["world_id"],"split":schedules[index]["split"],
                 "states":len(w["states"]),"original_public_sha256":oldrow["public_sha256"],
                 "original_state_order_sha256":oldrow["state_order_sha256"],
                 "original_mask_sha256":oldrow["mask_sha256"],
                 "complete_forward":forward_report,"laws":law_reports}
            output.save("worlds/"+name+".json",row);rows.append(row);c["worlds_completed"]+=1
            output.save("progress/"+name+".json",{"stage":stage,"counts":dict(c),
                "elapsed_seconds":time.perf_counter()-started})
            print(json.dumps({"world":name,"states":row["states"],
                  "new_predicts_returned":c["actual_predict_calls_returned"]}),flush=True)
        reader.finish();check()
        for name,expected in {
            "worlds_started":32,"worlds_completed":32,"states_loaded":15066,
            "legal_mask_checks":15066,"actual_predict_calls_started":30132,
            "actual_predict_calls_returned":30132,
            "exact_normalized_value_passes_started":128,"exact_normalized_value_passes_completed":128,
            "exact_normalized_value_state_updates_completed":60264,
            "exact_normalized_occupancy_passes_started":128,"exact_normalized_occupancy_passes_completed":128,
            "risk_distribution_passes":128,"risk_distribution_passes_completed":128,
            "original_file_reads_started":232,"original_file_reads_completed":232,
            "checkpoint_JSON_decodes":3,"context_initializations_completed":1}.items():
            need(c[name]==expected,"complete exact counter "+name)
        stage="profile_after_and_summary"
        ctx.truth_tables.close();ctx=None
        output.save("PROFILE_AFTER.json",capture(original_profile,preflight,c))
        summary=measure.summarize(rows);check()
        results={"schema":"fair-fixed-endpoints-new32-results-v1",
            "status":"COMPLETE_MEASUREMENT_NO_AUTOMATIC_ADOPTION",
            "protocol_sha256":b["protocol_sha256"],"source_seal_sha256":args.source_seal_sha256,
            "binding":record(braw),"summary":summary,"actual_counts_at_RESULT_serialization":dict(c),
            "scientific_wall_seconds":time.perf_counter()-started,
            "scientific_CPU_seconds":time.process_time()-cpu0,
            "original_A_reuse":{"original_result":reader.files["RESULTS.json"],
                "same_full_canonical_A":True,"original_full_A_predict_calls_reused":15066,
                "original_normalized_value_passes_reused":64,"original_risk_passes_reused":64,
                "new_A_predict_or_DP_or_risk_calls":0,
                "authority":"Pinned prior complete execution+232 member SHA ledger; original A values not independently recomputed in this run.",
                "old_four_arm_whole_measurement_wall_seconds":old["RESULTS.json"]["scientific_wall_seconds"],
                "old_four_arm_whole_measurement_CPU_seconds":old["RESULTS.json"]["scientific_cpu_seconds"],
                "whole_old_four_arm_cost_not_charged_as_A_only_cost":True},
            "cost_scope":"Original shared prepare, failed LP, PG and post-failure certificate costs remain separately owned by their original receipts; this child measures two fixed endpoint evaluation only. Unknown queue/setup cost is not zero.",
            "all_positive_zero_negative_results_retained":True,"scope":p["scope"]}
        rr=output.save("RESULTS.json",results)
        mm=output.save("MANIFEST.json",{"schema":"fair-fixed-endpoints-new32-output-manifest-v1",
            "files":dict(output.files),"source_seal_sha256":args.source_seal_sha256,
            "all_source_inputs_read_only":True})
        scientific_acceptance_elapsed=time.perf_counter()-started
        need(scientific_acceptance_elapsed<=p["limits"]["scientific_acceptance_seconds"],
             "fixed scientific acceptance deadline before completion I/O")
        output.save("COMPLETE.json",{"status":results["status"],"results":rr,"manifest":mm,
            "worlds":32,"new_candidate_predict_calls":30132,"new_normalized_DP_passes":128,
            "new_occupancy_passes":128,"new_risk_distribution_passes":128,
            "native_solver_gradient_or_candidate_creation":0,"production":False,
            "scientific_acceptance_elapsed_seconds":scientific_acceptance_elapsed,
            "completion_fsync_deadline_230_seconds_claimed":False,
            "complete_execution_also_requires_original_job_success_and_readback":True})
        signal.setitimer(signal.ITIMER_REAL,0)
        print(json.dumps({"status":results["status"],"results":rr}),flush=True)
    except BaseException as error:
        signal.setitimer(signal.ITIMER_REAL,0)
        if ctx is not None:
            try:ctx.truth_tables.close()
            except BaseException:pass
        try:
            output.save("FAILURE.json",{"status":"INCOMPLETE_NO_RETRY","stage":stage,
                "error_type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc(),
                "last_in_process_counts":dict(c),"outer_kill_may_prevent_failure_write":True,
                "counter_started_and_returned_are_distinct":True,
                "partial_world_subset_is_not_complete_measurement":True,
                "elapsed_seconds":time.perf_counter()-started,"production":False})
        except BaseException:pass
        raise
if __name__=="__main__":main()
