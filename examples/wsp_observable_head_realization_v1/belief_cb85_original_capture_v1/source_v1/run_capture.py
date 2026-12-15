"""One fixed A capture, exact old output gates, and complete private x85 words."""
from pathlib import Path
import argparse,hashlib,os,resource,signal,struct,sys,time,traceback
from common import need,read,parse,identity,canonical,source_verify,OriginalInputs,Evidence
from limits import *
from capture_io import parent,load_world,actual_words
from numeric_profile import numeric_profile
from actor_tap import make_actor,TAP_KEY
from represent_tap import RepresentTap
from runtime_binding import verify as verify_runtime_binding

ZERO_WORK=("branch_evaluations","parameter_edits","candidate_checkpoints",
           "separate_hidden_forward_calls","separate_represent_calls","new_value_DP_calls","new_risk_DP_calls","new_occupancy_calls",
           "solver_calls","gradient_updates","training_steps","new_worlds","new_seeds",
           "teacher_posterior_calls","latent_truth_calls","projection_or_rank_calls")
def counts():
    c={k:0 for k in ZERO_WORK}
    for k in ("input_reads_started","input_reads_completed","input_bytes_hashed",
              "JSON_role_decodes_started","JSON_role_decodes_completed",
              "parent_gzip_decodes_started","parent_gzip_decodes_completed",
              "worlds_loaded","worlds_completed","retained_state_rows_validated",
              "actual_predict_started","actual_predict_returned","original_represent_started",
              "original_represent_returned","representation_snapshots",
              "capture_returned_representation_word_gates","actual_A_score_words_compared",
              "actual_A_belief_logit_words_compared","actual_A_actions_compared",
              "actual_A_mass_bank_digest_gates","captured_x85_rows","captured_x85_words",
              "captured_x85_bytes","network_integrity_checks","H49_words_compared",
              "hidden_alias_rows_observed","old_H_digest_gates","actor_AST_loader_started",
              "actor_AST_loader_completed","actor_constructors_started","actor_constructors_completed",
              "factory_source_reads_completed","original_raw_graph_objects_JSON_decoded",
              "actual_A_row_gate_started","actual_A_row_gate_passed","H49_row_gate_started","H49_row_gate_passed"):
        c[k]=0
    return c
def network_image(np,actor):
    need(actor.family!="gru" and actor.n_grid==31,"fixed non-GRU Actor")
    shape={"w1":(48,85),"b1":(48,),"w2":(4,48),"b2":(4,)}
    need(set(actor.network)==set(shape),"complete original network field set")
    h=hashlib.sha256()
    for k in ("w1","b1","w2","b2"):
        a=actor.network[k]
        need(a.shape==shape[k] and a.dtype==np.dtype("float64") and np.isfinite(a).all(),
             "fixed original network word layout")
        h.update(k.encode()+b"\0");h.update(a.tobytes(order="C"))
    return h.hexdigest()

def main():
    begin=time.monotonic();cpu0=time.process_time();c=counts()
    ap=argparse.ArgumentParser();ap.add_argument("--request",required=True)
    ap.add_argument("--request-bytes",type=int,required=True);ap.add_argument("--request-sha256",required=True)
    a=ap.parse_args();here=Path(__file__).resolve().parent
    request_raw=read(a.request,{"bytes":a.request_bytes,"sha256":a.request_sha256},1024*1024)
    r=parse(request_raw)
    need(r["schema"]=="belief-CB85-one-parent-capture-request-v1"
         and r["stage"]=="CAPTURE_A_ONLY" and r["source_directory"]==str(here),
         "frozen single parent capture request")
    expected_limits={"cpu_seconds":CPU_SECONDS,"science_seconds":SCIENCE_SECONDS,
       "alarm_seconds":ALARM_SECONDS,"memory_bytes":MEMORY_BYTES,
       "owner_wait_seconds":OWNER_WAIT_SECONDS,"owner_reap_seconds":OWNER_REAP_SECONDS}
    need(r["limits"]==expected_limits and r["cpu_affinity"]==[0],"fixed execution limits")
    need(0 in os.sched_getaffinity(0),"fixed physical CPU available")
    os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_AS,(MEMORY_BYTES,MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU,(CPU_SECONDS,CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_FSIZE,(OUTPUT_FILE_BYTES,OUTPUT_FILE_BYTES))
    def alarm(_s,_f):raise TimeoutError("capture finalization alarm")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(ALARM_SECONDS)
    def check():
        need(time.monotonic()-begin<=SCIENCE_SECONDS,"frozen scientific wall deadline")
    e=None;active=None;last_compare=None;reports=[];accepted_at=None
    try:
        source=source_verify(here,r["source_seal"]);check()
        binding=parse((here/"RUNTIME_BINDING.json").read_bytes())
        need(r["python"]==binding["python"],"fixed original interpreter binding")
        need(Path(sys.executable).resolve()==Path(r["python"]["path"]).resolve(),"actual bound interpreter")
        need(all(os.environ.get(k)=="1" for k in THREAD_KEYS),"frozen six single-thread env fields")
        e=Evidence(r["evidence_directory"])
        e.save("STARTED.json",{"request":identity(request_raw),"source_seal":source,
             "maximum_predict":TOTAL_STATES,"capture_only":True,
             "original_mass_bank_gate":"per-world SHA of each mass33 then bank9 in original row order",
             "old_x85_word_identity_claimed":False,"zero_work":list(ZERO_WORK)})
        e.save("RUNTIME_ADMISSION.json",verify_runtime_binding(here,r,c))
        pins=parse((here/"INPUT_PINS.json").read_bytes())
        paths=parse((here/"ROLE_PATHS.json").read_bytes())
        reader=OriginalInputs(paths,pins,c,check)
        manifest=reader.take("original_manifest")
        need(manifest["schema"]=="new32-original-evidence-archive-v1",
             "original archive manifest schema")
        for role,member in pins["original_manifest_members"].items():
            need(manifest["files"][member]==pins["roles"][role],"original member identity link")
        hmanifest=reader.take("capture_manifest")
        hresults=reader.take("capture_results")
        need(hmanifest["files"]["RESULTS.json"]==pins["roles"]["capture_results"]
             and hresults["schema"]=="observable-fixed-witness-hidden-capture-v1"
             and hresults["status"]=="BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE"
             and hresults["counts"]["hidden_rows_copied"]==TOTAL_STATES
             and hresults["counts"]["actual_word_gated_rows"]==TOTAL_STATES
             and hresults["counts"]["hidden_words_written"]==TOTAL_STATES*49,
             "existing actual local H capture provenance")
        hrows={z["world"]:z for z in hresults["worlds"]}
        need(len(hrows)==WORLD_COUNT and set(hrows)==set(pins["world_order"]),
             "complete old H world metadata")
        for world in pins["world_order"]:
            need(hmanifest["files"]["private/"+world+".H49.f64"]==pins["roles"][world+"/H49"]
                 and hrows[world]["H"]==pins["roles"][world+"/H49"],
                 "old whole H file identities")
        raw_parent=reader.take("parent_gzip",False)
        model=parent(raw_parent,pins["parent_canonical"],c)
        need(pins["total_states"]==TOTAL_STATES and len(pins["world_order"])==WORLD_COUNT,
             "fixed total capture workload")
        import numpy as np
        profile_before=numeric_profile(np,binding["numeric_profile"])
        e.save("NUMERIC_PROFILE_BEFORE.json",profile_before);check()
        actor_pins=parse((here/"ACTOR_SOURCE_PINS.json").read_bytes())["files"]
        vendor=Path(binding["actor_source_paths"]["joint_deploy.py"]).parent
        need(all(Path(binding["actor_source_paths"][name])==vendor/name
                 for name in ("joint_deploy.py","joint_task.py","legacy_task.py")),
             "three original vendor files share the bound directory")
        read(binding["actor_source_paths"]["run_compile.py"],
             {k:actor_pins["run_compile.py"][k] for k in ("bytes","sha256")},1024*1024)
        c["factory_source_reads_completed"]+=1
        c["actor_AST_loader_started"]+=1
        Actor,tap_report=make_actor(np,vendor)
        c["actor_AST_loader_completed"]+=1
        need(tap_report==hresults["tap"] and tap_report["exact_inverse_AST_identity"] is True,
             "same previously used inverse-checked hidden alias instrumentation")
        e.save("ACTOR_TAP_ADMISSION.json",tap_report)
        c["actor_constructors_started"]+=1
        actor=Actor(model);c["actor_constructors_completed"]+=1
        network_before=network_image(np,actor)
        c["network_integrity_checks"]+=1
        need(actor.predict.__func__ is Actor.predict,"frozen inverse-checked original predict instrumentation")
        tap=RepresentTap(np,actor,c)
        for world in pins["world_order"]:
            check();x,old,summary=load_world(reader,world,c,check)
            n=len(x["states"]);hraw=reader.take(world+"/H49",False)
            need(len(hraw)==n*49*8 and hrows[world]["H_shape"]==[n,49]
                 and hrows[world]["H_dtype"]=="<f8"
                 and hrows[world]["state_order_sha256"]==summary["state_order_sha256"],
                 "exact retained H49 alignment to original states")
            buffer=bytearray();active={"world":world,"buffer":buffer,"rows":0}
            rep=hashlib.sha256();score_hash=hashlib.sha256();action_hash=hashlib.sha256()
            hidden_hash=hashlib.sha256()
            for i,state in enumerate(x["states"]):
                if i%16==0:check()
                tap.begin(x["public"],state,world,i)
                c["actual_predict_started"]+=1
                need(c["actual_predict_started"]<=TOTAL_STATES,"fixed A predict call cap")
                result=actor.predict(x["public"],state)
                c["actual_predict_returned"]+=1
                got=tap.end(result)
                last_compare={"world":world,"row":i,"state_tick":state["tick"],
                    "mask":x["masks"][i],"actual":{k:result[k] for k in ("q","belief","logit")},
                    "recorded":{"q":old["scores"]["A"][i],
                        "belief":old["returned_belief"]["A"][i],
                        "logit":old["returned_logit"]["A"][i],
                        "action":old["actions"]["A"][i]},
                    "captured_x85_bytes_hex":got["x85"].hex()}
                qb,_,_,action=actual_words(np,result,old,i,x["masks"][i],c)
                hidden=result[TAP_KEY];c["H49_row_gate_started"]+=1
                need(type(hidden) is np.ndarray and hidden.shape==(48,)
                     and hidden.dtype==np.dtype("float64") and np.isfinite(hidden).all()
                     and np.all(np.abs(hidden)<=1),"actual original w2 input hidden alias")
                actual_h49=hidden.tobytes(order="C")+struct.pack("<d",1.0)
                last_compare["actual_h49_bytes_hex"]=actual_h49.hex()
                last_compare["retained_h49_bytes_hex"]=hraw[i*49*8:(i+1)*49*8].hex()
                need(actual_h49==hraw[i*49*8:(i+1)*49*8],
                     "all original captured H49 words exactly equal current actual hidden alias")
                c["H49_row_gate_passed"]+=1;c["H49_words_compared"]+=49;c["hidden_alias_rows_observed"]+=1
                hidden_hash.update(actual_h49)
                rep.update(got["mass_bank"]);score_hash.update(qb)
                action_hash.update(struct.pack("<q",action))
                buffer.extend(got["x85"]);active["rows"]+=1
                c["captured_x85_rows"]+=1;c["captured_x85_words"]+=INPUT_DIM
                c["captured_x85_bytes"]+=8*INPUT_DIM
            need(rep.hexdigest()==old["returned_representation_sha256"]["A"],
                 "old world-level original mass33-bank9 combined digest gate")
            c["actual_A_mass_bank_digest_gates"]+=1
            need(hidden_hash.hexdigest()==pins["roles"][world+"/H49"]["sha256"],
                 "whole current H49 digest equals existing bound local capture")
            c["old_H_digest_gates"]+=1
            need(score_hash.hexdigest()==summary["full_forward"]["scores_sha256"]["A"]
                 and action_hash.hexdigest()==summary["full_forward"]["actions_sha256"]["A"],
                 "full actual A score and action digests")
            need(network_image(np,actor)==network_before,"no A network word changed")
            c["network_integrity_checks"]+=1
            need(len(buffer)==n*INPUT_DIM*8,"complete one-world capture extent")
            capture=e.raw("private/"+world+".X85.f64",bytes(buffer))
            report={"world":world,"states":n,"capture":capture,"word_layout":"row-major <f8 [public43,mass33,bank9]",
                    "inputs":pins["roles"][world+"/INPUTS"],"forward":pins["roles"][world+"/FORWARD"],
                    "summary":pins["roles"][world+"/SUMMARY"],
                    "state_order_sha256":summary["state_order_sha256"],
                    "actual_score_sha256":score_hash.hexdigest(),
                    "actual_action_sha256":action_hash.hexdigest(),
                    "actual_mass_then_bank_sha256":rep.hexdigest(),
                    "matched_existing_H49":pins["roles"][world+"/H49"],
                    "actual_H49_sha256":hidden_hash.hexdigest(),
                    "all_existing_H49_words_match":True,"old_output_word_gates_pass":True}
            e.save("worlds/"+world+".json",report);reports.append(report)
            c["worlds_completed"]+=1;active=None;last_compare=None
            del x,old,summary,buffer,hraw
        tap.close();reader.finish(pins)
        need(identity(canonical(model))==pins["parent_canonical"],"all parent canonical content unchanged")
        profile_after=numeric_profile(np,binding["numeric_profile"])
        need(profile_after==profile_before,"same complete numerical profile before and after")
        e.save("NUMERIC_PROFILE_AFTER.json",profile_after)
        need(c["worlds_completed"]==WORLD_COUNT and c["retained_state_rows_validated"]==TOTAL_STATES
             and all(c[k]==TOTAL_STATES for k in ("actual_predict_started","actual_predict_returned",
              "original_represent_started","original_represent_returned","representation_snapshots",
              "capture_returned_representation_word_gates","actual_A_actions_compared","captured_x85_rows"))
             and c["captured_x85_bytes"]==CAPTURE_BYTES and c["captured_x85_words"]==TOTAL_STATES*INPUT_DIM
             and c["actual_A_score_words_compared"]==TOTAL_STATES*6
             and c["actual_A_belief_logit_words_compared"]==TOTAL_STATES*2
             and c["actual_A_mass_bank_digest_gates"]==WORLD_COUNT
             and c["network_integrity_checks"]==WORLD_COUNT+1
             and all(c[k]==TOTAL_STATES for k in ("actual_A_row_gate_started","actual_A_row_gate_passed",
              "H49_row_gate_started","H49_row_gate_passed"))
             and c["original_raw_graph_objects_JSON_decoded"]==2*WORLD_COUNT
             and c["H49_words_compared"]==TOTAL_STATES*49
             and c["hidden_alias_rows_observed"]==TOTAL_STATES and c["old_H_digest_gates"]==WORLD_COUNT
             and c["actor_AST_loader_completed"]==c["actor_constructors_completed"]==1
             and all(c[k]==0 for k in ZERO_WORK),"complete bounded capture counts")
        check();accepted_at=time.monotonic()-begin
        e.save("private/CAPTURE_INDEX.json",{"schema":"original-A-CB85-word-capture-v1",
            "worlds":reports,"rows":TOTAL_STATES,"dimensions":INPUT_DIM,"word_bytes":8,
            "feature_slices":{"public":[0,43],"mass":[43,76],"bank":[76,85]},
            "nuisance_columns_declared_for_future_only":list(NUISANCE_COLUMNS),
            "projection_executed":False,"branch_executed":False,"network_word_sha256":network_before,
            "parent_canonical":pins["parent_canonical"],"numeric_profile":profile_after,
            "old_local_H_capture":{"manifest":pins["roles"]["capture_manifest"],
                                  "results":pins["roles"]["capture_results"]},
            "all_existing_local_H49_words_matched":True})
        result={"status":"PASS_ORIGINAL_A_X85_CAPTURE_AND_RECORDED_OUTPUT_WORD_GATES",
           "request":identity(request_raw),"source_seal":source,"counts":c,"scientific_seconds":accepted_at,
           "cpu_seconds":time.process_time()-cpu0,"capture_bytes":CAPTURE_BYTES,
           "worlds":reports,"zero_tolerance_gates":True,
           "x85_provenance":"new one-pass original Actor represent outputs on this bound numerical profile",
           "prior_x85_word_identity_claimed":False,"unsaved_original_dataset_H_word_identity_claimed":False,
           "all_bound_existing_local_H49_words_matched":True,
           "mass_bank_gate":"original world digest only; newly captured words equal this predict's returned mass/bank",
           "no_branch_candidate_or_value_claim":True,"parent_preserved":True}
        e.complete(result);print(result["status"],flush=True)
    except BaseException as exc:
        if e is not None:
            try:
                if active is not None and active["buffer"]:
                    e.raw("private/"+active["world"]+".PARTIAL_X85.f64",bytes(active["buffer"]))
                if last_compare is not None:e.save("private/LAST_WORD_GATE_CONTEXT.json",last_compare)
                e.save("FAILURE.json",{"status":"FAILED_RETAIN_PARTIAL_NO_RETRY",
                     "exception_type":type(exc).__name__,"message":str(exc)[:512],
                     "counts":c,"elapsed_seconds":time.monotonic()-begin,
                     "partial_files":dict(e.files),"scientific_acceptance_completed":accepted_at is not None})
                e.raw("private/TRACEBACK.txt",traceback.format_exc().encode()[:65536])
            except BaseException as write_error:
                print("EVIDENCE_FINALIZATION_ERROR",type(write_error).__name__,flush=True)
        raise
    finally:
        signal.alarm(0)
if __name__=="__main__":main()
