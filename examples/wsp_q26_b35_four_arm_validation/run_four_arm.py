"""Evaluate the four fixed arms without optimizer, scale choice or new worlds."""
from pathlib import Path
from fractions import Fraction as F
import argparse, datetime, gzip, os, sys, time
import numpy as np
import scipy
from common import bound,canonical,compare_profile,parse,prepare_profile_modules,sha,write
import snapshot_io,profile_runtime,frozen_context,fourarm_inputs,edit_words,forward_arms,finite_value

HERE=Path(__file__).resolve().parent

def compressed(path,value):
    payload=gzip.compress(canonical(value).encode(),mtime=0)
    with path.open("xb") as f:f.write(payload)
    return dict(bytes=len(payload),sha256=sha(payload))

def current_profile(args,ref_public,ref_private,phase):
    public,private=profile_runtime.profile()
    result=compare_profile(public,private,ref_public,ref_private)
    write(args.private_output/("RUNTIME_"+phase+".json"),dict(public=public,private=private))
    write(args.output/("PROFILE_"+phase+".json"),result)
    if not result["all_declared_profile_gates_pass"]:raise ValueError("current numerical profile differs")
    return result

def source_checks(args,p):
    for name,expected in p["source_sha256"].items():bound(HERE/name,expected)
    bound(HERE/"QUALIFICATION.json",p["qualification_sha256"])
    bound(Path(sys.executable),p["python_executable_sha256"])
    for name in ("common","snapshot_io","profile_runtime","frozen_context",
                 "fourarm_inputs","edit_words","forward_arms","finite_value"):
        if Path(sys.modules[name].__file__).resolve()!=HERE/(name+".py"):
            raise ValueError("local module shadowing: "+name)
    if sorted(os.sched_getaffinity(0))!=[0]:
        raise ValueError("same original CPU affinity required")

def save_private_forward(args,partial):
    if not partial:return
    coordinates=[];scores=[];belief=[];logit=[];hidden=[];h_present=[]
    for row in partial:
        coordinates.append((("B35","Q26_B35").index(row["arm"]),row["world"],row["state"]))
        scores.append(row["scores"]);belief.append(row["belief"]);logit.append(row["logit"])
        h=row["hidden_audit"];h_present.append(h is not None)
        hidden.append([0.]*49 if h is None else h)
    with (args.private_output/"NEW_FORWARD.npz").open("xb") as f:
        np.savez_compressed(f,arm_world_state=np.asarray(coordinates,dtype="<i8"),
            scores=np.asarray(scores,dtype="<f8"),belief=np.asarray(belief,dtype="<f8"),
            logit=np.asarray(logit,dtype="<f8"),hidden_audit=np.asarray(hidden,dtype="<f8"),
            hidden_audit_present=np.asarray(h_present,dtype=bool))

def run(args,p,progress,partial):
    started=time.perf_counter()
    source_checks(args,p)
    follow,ctx,Policy=frozen_context.bind(args,p)
    # Read the existing public/private profile before candidate construction or forward.
    c30,_observation,t30=snapshot_io.archive(args.snapshot,p)
    if t30["scientific_cpu_affinity"]!=[0]:raise ValueError("fixed snapshot CPU")
    pub_ref,priv_ref=parse(c30["run/NUMERIC_PROFILE.json"]),parse(c30["private/RUNTIME_PROFILE.json"])
    prepare_profile_modules(pub_ref)
    before=current_profile(args,pub_ref,priv_ref,"BEFORE")
    base_raw,A=edit_words.load_checkpoint(args.baseline,p["baseline_gzip_sha256"],p["baseline_canonical_sha256"])
    progress["input_checkpoints_loaded"]+=1
    q_raw,Q=edit_words.load_checkpoint(args.Q26_checkpoint,p["Q26"]["gzip_sha256"],p["Q26"]["canonical_sha256"])
    progress["input_checkpoints_loaded"]+=1
    if len(base_raw)!=p["baseline_gzip_bytes"] or len(q_raw)!=p["Q26"]["gzip_bytes"]:
        raise ValueError("original checkpoint extent")
    q_identity=edit_words.assert_Q26(A,Q,p)
    worlds,beta,_snapshot,_transport,cache=fourarm_inputs.load(args,p,follow,ctx,progress)
    write(args.output/"CACHE_BINDING.json",cache)
    progress["stage"]="serialize_prescribed_B_variants"
    B,editB=edit_words.substitute(A,beta,args.private_output/"B35_CHECKPOINT.json.gz",progress)
    QB,editQB=edit_words.substitute(Q,beta,args.private_output/"Q26_B35_CHECKPOINT.json.gz",progress)
    if editB["B_binary64_sha256"]!=editQB["B_binary64_sha256"] or editB["B_binary64_sha256"]!=p["B35"]["beta_binary64_sha256"]:
        raise ValueError("prescribed B shared by the two new arms")
    edit_report=dict(Q26=q_identity,B35=editB,Q26_B35=editQB,
        no_scale_search=True,no_optimization=True,private_artifacts_only=True)
    write(args.output/"STORED_WORD_EDITS.json",edit_report)
    result,forward=forward_arms.run(dict(B35=B,Q26_B35=QB),worlds,Policy,
        ctx.ns["public_features"],p,progress,partial)
    write(args.output/"COMPLETE_FORWARD.json",forward)
    progress["stage"]="four_arm_two_law_finite_graph_values"
    summaries=[]
    for wi,world in enumerate(worlds):
        scores=dict(A=world["scores"]["A"],Q26=world["scores"]["Q26"],
            B35=result["B35"][wi]["scores"],Q26_B35=result["Q26_B35"][wi]["scores"])
        actions=dict(A=world["cached_actions"]["A"],Q26=world["cached_actions"]["Q26"],
            B35=result["B35"][wi]["actions"],Q26_B35=result["Q26_B35"][wi]["actions"])
        for law in ("learned","independent"):
            progress.update(world_index=wi,law=law)
            public,private=finite_value.compare(world,law,actions,scores,follow.backward_values,progress)
            q=public["arms"]["Q26"]
            prior=world["previous_Q26_forward"]["evaluations"][law]
            if (q["normalized_value"]["exact_vector_sha256"]!=world["expected"]["exact_value_sha256"][law]
                    or q["normalized_delta_from_A"]["root_exact"]!=prior["root_delta_exact"]
                    or q["normalized_delta_from_A"]["negative"]!=prior["all_state_negative_count"]
                    or q["normalized_delta_from_A"]["positive"]!=prior["all_state_positive_count"]
                    or q["normalized_delta_from_A"]["zero"]!=prior["all_state_zero_count"]):
                raise ValueError("cached Q26 normalized value reproduction")
            public.update(world_id=world["public"]["id"],Q26_previous_exact_value_and_delta_reproduced=True)
            # Only the new arms have directly retained historical predict-returned p.
            for arm in ("B35","Q26_B35"):
                ps=[F(float(x)) for x in result[arm][wi]["belief"]]
                truth=[F(float(x)) for x in world["raw"][law]["posterior"]]
                direct_soft,direct_expected=finite_value.bernoulli_losses(ps,truth)
                direct=sum(direct_soft,F(0))/len(ps)
                public["arms"][arm]["new_direct_returned_belief_all_state_brier_exact"]=str(direct)
                public["arms"][arm]["legacy_direct_brier_field_is_soft_target_squared_error"]=True
                public["arms"][arm]["new_direct_returned_belief_all_state_soft_target_squared_error_exact"]=str(direct)
                public["arms"][arm]["new_direct_returned_belief_all_state_expected_bernoulli_brier_exact"]=str(sum(direct_expected,F(0))/len(ps))
                public["arms"][arm]["direct_belief_metric_is_secondary_and_not_available_for_cached_arms"]=True
            name="WORLD_"+str(wi)+"_"+law+".json"
            write(args.output/name,public)
            compressed(args.private_output/("VALUES_"+str(wi)+"_"+law+".json.gz"),
                dict(world_id=world["public"]["id"],law=law,**private))
            summaries.append(dict(world_id=world["public"]["id"],law=law,public_file=name,
                public_sha256=sha((args.output/name).read_bytes()),
                arms={arm:dict(root_value_exact=r["normalized_value"]["root_exact"],
                    root_delta_from_A_exact=r["normalized_delta_from_A"]["root_exact"],
                    all_state_negative_delta_from_A=r["normalized_delta_from_A"]["negative"],
                    all_state_positive_delta_from_A=r["normalized_delta_from_A"]["positive"],
                    expected_terminal_reward_exact=r["occupancy"]["expected_terminal_reward_exact"],
                    expected_stored_fee_exact=r["occupancy"]["expected_stored_fee_exact"],
                    all_state_score_implied_brier_exact=r["calibration"]["all_state_mean_brier_exact"],
                    legacy_summary_brier_field_is_soft_target_squared_error=True,
                    all_state_score_implied_soft_target_squared_error_exact=r["calibration"]["all_state_mean_soft_target_squared_error_exact"],
                    all_state_score_implied_expected_bernoulli_brier_exact=r["calibration"]["all_state_mean_expected_bernoulli_brier_exact"])
                    for arm,r in public["arms"].items()},
                normalized_interaction_root_exact=public["interaction"]["normalized"]["root_exact"],
                raw_word_interaction_root_exact=public["interaction"]["raw_words"]["root_exact"]))
    after=current_profile(args,pub_ref,priv_ref,"AFTER")
    if bound(args.baseline,p["baseline_gzip_sha256"])!=base_raw or bound(args.Q26_checkpoint,p["Q26"]["gzip_sha256"])!=q_raw:
        raise ValueError("existing checkpoint mutated")
    bound(args.snapshot,p["snapshot"]["archive_sha256"])
    bound(args.Q26_forward_archive,p["Q26_forward_archive"]["sha256"])
    bound(args.B35_archive,p["B35_archive"]["sha256"])
    if any(progress[k]!=expected for k,expected in p["scientific_budget"].items()):
        raise ValueError("declared scientific accounting differs")
    progress["stage"]="measurement_complete"
    return dict(schema="four-arm-fixed-Q26-B35-results-v2",status="measurement_complete",
        protocol_sha256=args.protocol_sha256,source_checkpoint_unchanged=True,
        frozen_archives_unchanged=True,structural_execution_gates_pass=True,
        cache_binding=cache,stored_word_edits=edit_report,complete_forward=forward,
        evaluations=summaries,numeric_profile_before=before,numeric_profile_after=after,
        progress=dict(progress),whole_attempts=1,wall_seconds=time.perf_counter()-started,
        efficacy_selected=False,negative_value_results_retained=True,
        no_candidate_search_or_rescaling=True,no_new_holdout=True,
        production_adoption=False,original_WSP28_or_WSP29_pass_claim=False,
        general_NDU_or_real_profit_proof=False,law_conflict_joint_repair_claim=False,
        scope="fixed current-profile exposed finite graphs; normalized exact value primary, literal raw and original float DP separate")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for flag,dest in (("protocol","protocol"),("snapshot","snapshot"),("baseline","baseline"),
            ("q26-checkpoint","Q26_checkpoint"),("q26-forward-archive","Q26_forward_archive"),
            ("b35-archive","B35_archive"),("research-root","research_root"),
            ("output","output"),("private-output","private_output")):
        ap.add_argument("--"+flag,dest=dest,type=Path,required=True)
    ap.add_argument("--protocol-sha256",required=True)
    args=ap.parse_args()
    for dest in ("protocol","snapshot","baseline","Q26_checkpoint","Q26_forward_archive","B35_archive","research_root","output","private_output"):
        pth=getattr(args,dest)
        if not pth.is_absolute():raise ValueError("absolute input/output paths")
        setattr(args,dest,pth.absolute())
    if (args.output==args.private_output or args.output in args.private_output.parents
            or args.private_output in args.output.parents):
        raise ValueError("disjoint public/private output directories")
    for output in (args.output,args.private_output):
        for source in (HERE,args.research_root):
            if output==source or source in output.parents:raise ValueError("outputs overlap original sources")
    p=parse(bound(args.protocol,args.protocol_sha256))
    if p["schema"]!="wsp-four-arm-fixed-Q26-B35-v1" or p["stage"]!="frozen":
        raise ValueError("a root-reviewed frozen protocol is required")
    os.umask(0o077)
    args.output.mkdir(parents=True,exist_ok=False,mode=0o700)
    args.private_output.mkdir(parents=True,exist_ok=False,mode=0o700)
    progress={k:0 for k in p["scientific_budget"]}
    progress.update(stage="started",input_checkpoints_loaded=0)
    partial=[];result=None;failure=None
    write(args.output/"RUN_STARTED.json",dict(protocol_sha256=args.protocol_sha256,
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),whole_attempts=1,
        scientific_budget=p["scientific_budget"],new_holdout=False))
    try:
        result=run(args,p,progress,partial)
        write(args.output/"MEASUREMENT_COUNTERS.json",dict(stage="measurement_complete_before_artifact_finalization",progress=dict(progress)))
    except Exception as error:
        failure=dict(status="failed",exception=type(error).__name__,message=str(error),
            progress=dict(progress),no_retry=True,partial_predict_records=len(partial))
        write(args.output/"FAILURE.json",failure)
    finally:
        save_private_forward(args,partial)
        private_files={f.name:dict(bytes=f.stat().st_size,sha256=sha(f.read_bytes()))
            for f in sorted(args.private_output.iterdir()) if f.is_file()}
        if not set(private_files)<=set(p["private_output_allowlist"]):
            raise ValueError("private output names outside frozen allowlist")
        if result is not None and not set(p["private_required_complete"])<=set(private_files):
            raise ValueError("missing complete private evidence")
        write(args.private_output/"MANIFEST.json",dict(schema="four-arm-private-manifest-v1",
            files=private_files,partial_predict_records=len(partial),science_completed=failure is None))
    if failure is not None:
        print(canonical(dict(status="failed",progress=progress)),flush=True)
        raise SystemExit(1)
    write(args.output/"RESULTS.json",result)
    public_files={f.name:dict(bytes=f.stat().st_size,sha256=sha(f.read_bytes()))
        for f in sorted(args.output.iterdir()) if f.is_file()}
    if not set(public_files)<=set(p["public_output_allowlist"]):raise ValueError("public output names outside frozen allowlist")
    write(args.output/"MANIFEST.json",dict(schema="four-arm-public-manifest-v1",files=public_files))
    write(args.output/"COMPLETE.json",dict(status="measurement_complete",
        results_sha256=sha((args.output/"RESULTS.json").read_bytes()),
        public_manifest_sha256=sha((args.output/"MANIFEST.json").read_bytes()),
        private_manifest_sha256=sha((args.private_output/"MANIFEST.json").read_bytes())))
    print(canonical(dict(status="measurement_complete",new_complete_predicts=progress["candidate_predict_calls_completed"],
        hidden_audits=progress["hidden_audit_calls_completed"],LP_calls=0,native_calls=0,
        efficacy_selected=False)),flush=True)

if __name__=="__main__":main()
