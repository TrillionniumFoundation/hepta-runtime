"""Fixed 14-artifact Phase B. No fitting, encoder, new artifact or calibrator."""
from pathlib import Path
import argparse,ast,hashlib,json,os,resource,sys,time,traceback
from experiment_support import load_approved,verify_manifest,verify_runtime,verify_loaded_image_membership,Evidence,sha,cpu_runtime_boundary
from capture_contract import read_pin,read_stable,unique_json
from pinned_parent_death_guard import install
from runtime_bridge import load_bound_context
from storage_and_replay import effective_and_original_norm,raw_f32,price_row_replay,compile_original_act_tail,bind_act_receiver,replay_act_tail,restore_all_factors
from protection_guards import logit_drift,price_argmax_stability,protected_row_guard
from phase_b_capture import load_other480
from phase_b_metrics import price_metrics

def assert_true(v,m):
 if not v:raise ValueError(m)
def count_call(counts,name,call):
 counts[name+"_started"]+=1
 x=call();counts[name+"_completed"]+=1
 return x
def check_runtime(counts,pin,loaded=False):
 return count_call(counts,"numeric_full_validation",lambda:verify_runtime(pin,loaded=loaded))
def cpu_boundary(counts,evidence,name,torch,pin):
 return count_call(counts,"numeric_full_validation",lambda:cpu_runtime_boundary(evidence,name,torch,pin))
def unchanged_factor_bytes(ctx,original):
 return all(raw_f32(getattr(ctx["adapters"][path],f))==original.tensors["model."+path+"."+f].raw for path in ctx["adapters"] for f in ("A","B"))
def replay_rows(bound,rows,tail,receiver,evidence,index,counts):
 out=[];ctx=bound["context"]
 for i,row in enumerate(rows):
  p=count_call(counts,"PRICE_pair",lambda:price_row_replay(ctx,row["tensors"]["scorer3_input"]))
  a=count_call(counts,"ACT_tail_with_v2",lambda:replay_act_tail(ctx,tail,receiver,row["tensors"]["act_input"],p["unmerged"]))
  out.append({"index":i,"row_id":row["metadata"]["row_id"],"input_id":row["metadata"]["input_id"],
    "target_class":row["metadata"]["target_class"],"price_unmerged_hex":p["unmerged"].hex(),
    "price_merged_hex":p["merged"].hex(),"action_hex":a["action_logits"].hex(),"action_decision":a["decisions"]})
  if (i+1)%60==0:
   evidence.json(f"unique_{index:02d}/progress_{i+1:03d}.json",{"rows_completed_in_current_artifact":i+1,"counts":dict(counts),
    "prefix_is_lower_bound_if_worker_later_loses_terminal":True})
 return out
def capture_compatibility(bound,rows,baseline,counts):
 import torch
 ctx=bound["context"];items=[]
 for row,observed in zip(rows,baseline):
  pd=logit_drift(row["tensors"]["price_logits"],bytes.fromhex(observed["price_unmerged_hex"]),7,32.)
  pa=price_argmax_stability(row["tensors"]["price_logits"],bytes.fromhex(observed["price_unmerged_hex"]))
  ad=logit_drift(row["tensors"]["action_logits"],bytes.fromhex(observed["action_hex"]),2,32.)
  with torch.no_grad():
   gate=count_call(counts,"saved_capture_v2",lambda:ctx["modules"]["resident_action_v2_research"].v2_action_inference(ctx["tensor"](row["tensors"]["action_logits"],(1,2)),ctx["profile"]))
  same=gate["recommendations"]==observed["action_decision"]["recommendations"]
  items.append({"index":observed["index"],"price":pd,"ACT":ad,"PRICE_argmax_equal":pa["argmax_equal"],
    "ACT_research_recommendation_equal":same,"passed":pd["within_declared_residual"] and pa["argmax_equal"] and ad["within_declared_residual"] and same})
 return {"passed":all(x["passed"] for x in items),"rows":items,"scale_eps32":32,"word_parity_claimed":False}
def paired_metrics(baseline,observed):
 a=baseline["per_row_correct"];b=observed["per_row_correct"]
 return {"correct_gain_rows":sum(not x and y for x,y in zip(a,b)),"correct_loss_rows":sum(x and not y for x,y in zip(a,b)),
   "same_correctness_rows":sum(x==y for x,y in zip(a,b)),
   "mean_raw_CE_delta_vs_noop":observed["raw_logit_CE"]-baseline["raw_logit_CE"],
   "mean_Brier_delta_vs_noop":observed["Brier"]-baseline["Brier"],
   "per_row_CE_delta_vs_noop":[y-x for x,y in zip(baseline["per_row_CE"],observed["per_row_CE"])],
   "per_row_Brier_delta_vs_noop":[y-x for x,y in zip(baseline["per_row_Brier"],observed["per_row_Brier"])],
   "descriptive_history_only_no_CI_or_p_value":True}
def run(protocol_path,expected_parent):
 p,c,protocol_sha=load_approved(protocol_path,"phase_B_fixed14")
 lim=c["resources"]
 assert_true(lim=={"CPU_seconds":180,"CPU_hard_seconds":181,"wall_seconds":240,"AS_bytes":4294967296,"RSS_bytes":1073741824,"output_bytes":134217728},"RESOURCE_CONTRACT")
 resource.setrlimit(resource.RLIMIT_CPU,(180,181));resource.setrlimit(resource.RLIMIT_AS,(lim["AS_bytes"],lim["AS_bytes"]))
 resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_FSIZE,(4*1024**2,4*1024**2))
 os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
 if os.nice(0)<15:os.nice(15-os.nice(0))
 death=install(expected_parent);parent=Path(c["output_directory"]).parent
 assert_true(os.statvfs(parent).f_bavail*os.statvfs(parent).f_frsize>=c["minimum_free_bytes"],"FREE_SPACE")
 evidence=Evidence(c["output_directory"],lim["output_bytes"]-2*1024**2)
 counts={k+s:0 for k in ("numeric_full_validation","original_norm_and_adapter_load","PRICE_pair","ACT_tail_with_v2","saved_capture_v2") for s in ("_started","_completed")}
 counts.update({"context_construction_started":0,"context_construction_completed":0,"unique_artifacts_completed":0,
  "source_slots_retained":24,"saved480_rows_loaded":0,"capture480_loader_distinct_records":0,
  "new_encoder_calls":0,"scorer1_forward_calls":0,"new_fit_calls":0,"gradient_updates":0,
  "candidate_artifact_writes":0,"native_owner_calls":0,"calibrator_fit_or_apply_calls":0,
  "algorithmic_RNG_after_original_constructor":0,"dynamic_native_RNG_operator_counts":None})
 phase="VERIFY_INPUTS";failure=None;bound=None;summary=[];baseline=None;baseline_metrics=None;restored=None
 start=time.monotonic();cpu0=time.process_time()
 evidence.json("WORKER_STARTED.json",{"event_key":c["event_key"],"protocol_sha256":protocol_sha,"phase":phase,"counts":dict(counts),"parent_death_guard":death})
 try:
  verify_manifest(c["source_manifest_pin"]);verify_manifest(c["input_manifest_pin"])
  roster=unique_json(read_pin(c["roster_pin"]["path"],c["roster_pin"]["sha256"]))
  assert_true(len(roster["unique"])==14 and len(roster["slots"])==24,"FROZEN_14_24_COUNTS")
  assert_true([x["arm"] for x in roster["slots"]]==c["candidate_roster"],"FROZEN_24_ORDER")
  assert_true([x["sha256"] for x in roster["unique"]]==c["unique_artifact_sha256"],"FROZEN_14_ORDER")
  old_result=unique_json(read_pin(c["phase_A_result_pin"]["path"],c["phase_A_result_pin"]["sha256"]))
  assert_true(old_result["status"]=="CANDIDATES_COMPLETE_NO_480_READ" and old_result["new480_output_reads"]==0,"ORIGINAL_FIT_CLOSURE")
  old_by_name={x["arm"]:x for x in old_result["arms"]}
  check_runtime(counts,c["numeric_profile_pin"])
  phase="IMPORT_AND_CONSTRUCTOR"
  import numpy as np
  import torch
  torch.set_num_threads(1);torch.set_num_interop_threads(1)
  runtime=cpu_boundary(counts,evidence,"CPU_STATE_BEFORE_CONSTRUCTOR.json",torch,c["numeric_profile_pin"])
  rng_before=sha(torch.get_rng_state().numpy().tobytes())
  torch.random.default_generator.manual_seed(2026122010)
  rng_seeded=sha(torch.get_rng_state().numpy().tobytes())
  spec=unique_json(read_pin(c["runtime_spec_pin"]["path"],c["runtime_spec_pin"]["sha256"]))
  counts["context_construction_started"]+=1;cw=time.monotonic();cc=time.process_time()
  bound=load_bound_context(spec);counts["context_construction_completed"]+=1
  ctx=bound["context"];original=bound["original_adapter"]
  evidence.json("CONSTRUCTOR_ACCOUNTING.json",{"wall":time.monotonic()-cw,"CPU":time.process_time()-cc,
    "original_seed":2026122010,"CPU_RNG_before":rng_before,"CPU_RNG_after_seed":rng_seeded,
    "CPU_RNG_after_constructor":sha(torch.get_rng_state().numpy().tobytes()),
    "dynamic_native_RNG_operator_counts":None,"Kineto_profiler_used":False,"counts":dict(counts)})
  evidence.json("MAPPED_IMAGES_AFTER_CONSTRUCTOR.json",verify_loaded_image_membership(runtime))
  cpu_boundary(counts,evidence,"CPU_STATE_AFTER_CONSTRUCTOR_BEFORE_HEAD.json",torch,c["numeric_profile_pin"])
  tail,tail_ast=compile_original_act_tail(bound["common"],spec["common_source"]["sha256"])
  receiver=bind_act_receiver(ctx,bound["act0"]["act_head.0.weight"],bound["act0"]["act_head.0.bias"])
  # ACT receiver creation uses no random initializer; record membership before any row.
  evidence.json("MAPPED_IMAGES_AFTER_ACT_RECEIVER.json",verify_loaded_image_membership(runtime))
  phase="LOAD_FIXED_OTHER480"
  captured=load_other480(c["capture480_directory"],c["capture480_manifest_sha256"],c["capture480_binding_pin"],bound["old72"])
  rows=captured["rows"];counts["saved480_rows_loaded"]=len(rows);counts["capture480_loader_distinct_records"]=captured["record_files_read"]
  assert_true(read_pin(c["head480_manifest_pin"]["path"],c["head480_manifest_pin"]["sha256"])==read_pin(c["old_head_manifest_pin"]["path"],c["old_head_manifest_pin"]["sha256"]),"UNCHANGED_NINE_HEAD_MANIFEST")
  labels=[x["metadata"]["target_class"] for x in rows]
  evidence.json("FROZEN_ROW_SCOPE.json",{"rows":len(rows),"manifest_sha256":captured["manifest_sha256"],"parent480_available":False,
    "historically_exposed":True,"ACT_tail_AST_sha256":tail_ast,"counts":dict(counts)})
  for index,entry in enumerate(roster["unique"]):
   phase="UNIQUE_ARTIFACT_"+str(index)
   evidence.json(f"unique_{index:02d}/STARTED.json",{"entry":entry,"counts":dict(counts),"phase":phase})
   raw=read_pin(entry["path"],entry["sha256"]);assert_true(len(raw)==9988,"ARTIFACT_SIZE")
   candidate=type(original).parse(raw);changes=original.changes(candidate,{"model.scorer.3.A","model.scorer.3.B"})
   words,norm=count_call(counts,"original_norm_and_adapter_load",lambda:effective_and_original_norm(ctx,candidate))
   for name in entry["slots"]:
    assert_true(old_by_name[name]["artifact"]["sha256"]==entry["sha256"],"ORIGINAL_SLOT_ADAPTER")
   outputs=replay_rows(bound,rows,tail,receiver,evidence,index,counts)
   evidence.json(f"unique_{index:02d}/ROWS.private.json",outputs)
   if index==0:
    assert_true(entry["sha256"]==c["noop_adapter_sha256"],"NOOP_FIRST")
    compatibility=capture_compatibility(bound,rows,outputs,counts)
    evidence.json("NOOP_CAPTURE_COMPATIBILITY.json",compatibility)
    assert_true(compatibility["passed"],"NOOP_CAPTURE_COMPATIBILITY_FAILED_BEFORE_OTHER13")
    baseline=outputs
   metrics=price_metrics(outputs,labels)
   if index==0:baseline_metrics=metrics
   guards=[protected_row_guard(bytes.fromhex(b["price_unmerged_hex"]),bytes.fromhex(x["price_unmerged_hex"]),
    bytes.fromhex(b["action_hex"]),bytes.fromhex(x["action_hex"]),b["action_decision"],x["action_decision"]) for b,x in zip(baseline,outputs)]
   merged=[logit_drift(bytes.fromhex(x["price_unmerged_hex"]),bytes.fromhex(x["price_merged_hex"]),7) for x in outputs]
   item={"unique_index":index,"artifact_sha256":entry["sha256"],"source_slots":entry["slots"],
    "status":"FIXED_ARTIFACT_REPLAYED","allowed_factor_changes":changes,"original_norm_report":norm,
    "within_original_budget":norm["within_profile"],"new480_raw_metrics":metrics,
    "paired_vs_noop":paired_metrics(baseline_metrics,metrics),
    "ACT_and_PRICE_point_drift_diagnostics":{"PRICE_answers_changed":sum(not x["same_noop_PRICE_answer"] for x in guards),
      "v2_recommendations_changed":sum(not x["original_v2_research_recommendation_equal"] for x in guards),
      "ACT_rows_with_changed_F32_words":sum(not x["ACT"]["exact_F32_word_equality"] for x in guards),
      "all_original_eps8_point_guards_pass":all(x["protected_pass"] for x in guards),
      "not_a_new_protection_selection_gate":True,"edited_answer_ACT_cost_computed":False},
    "merged_unmerged":{"changed_F32_words":sum(x["changed_F32_words"] for x in merged),
      "max_abs_drift":max(x["max_absolute_drift"] for x in merged),"quality_uses_unmerged":True},
    "old32_metrics_and_old40_protection_referenced_not_recomputed":True,"quality_admission":False}
   evidence.json(f"unique_{index:02d}/DRIFT.private.json",guards)
   evidence.json(f"unique_{index:02d}/RESULT.json",item);summary.append(item);counts["unique_artifacts_completed"]+=1
  assert_true(counts["unique_artifacts_completed"]==14 and counts["PRICE_pair_completed"]==6720 and counts["ACT_tail_with_v2_completed"]==6720 and counts["saved_capture_v2_completed"]==480,"COMPLETION_COUNTS")
  phase="FINAL_IDENTITY_AND_CPU_BOUNDARY"
  verify_manifest(c["source_manifest_pin"]);verify_manifest(c["input_manifest_pin"])
  cpu_boundary(counts,evidence,"CPU_STATE_FINAL.json",torch,c["numeric_profile_pin"])
  assert_true(counts["numeric_full_validation_completed"]==4,"FOUR_FULL_NUMERIC_HASH_PASSES")
  assert_true(sha(read_stable(protocol_path))==protocol_sha,"PROTOCOL_CHANGED")
 except BaseException as exc:
  failure={"phase":phase,"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
 finally:
  if bound is not None:
   try:
    restore_all_factors(bound["context"],bound["original_adapter"])
    restored=unchanged_factor_bytes(bound["context"],bound["original_adapter"])
    if not restored:raise ValueError("FINAL_FACTOR_RESTORE_WORDS")
   except BaseException as exc:
    failure=failure or {"phase":"FINAL_RESTORE","type":type(exc).__name__,"message":str(exc)}
 result={"status":"FIXED14_PHASE_B_COMPLETE" if failure is None else "FAILED_NO_RETRY","protocol_sha256":protocol_sha,
  "event_key":c["event_key"],"failure":failure,"last_phase":phase,"counts":dict(counts),"unique_results":summary,
  "all_24_slots_retained":c["candidate_roster"],"parent480_metrics":None,"production_or_quality_admission":False,
  "six_original_factor_arrays_restored_word_equal":restored,
  "new_candidate_or_optimizer_or_calibrator":False,"worker_CPU_since_started_to_result_sample":time.process_time()-cpu0,
  "worker_wall_since_started_to_result_sample":time.monotonic()-start,
  "worker_process_CPU_to_result_sample":resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime,
  "timing_excludes_final_result_manifest_and_exit":True,"native_internal_partial_calls_not_assumed_complete":True,
  "scientific_unit":"fixed historical 480 rows; neither new future window nor independent fresh holdout"}
 evidence.json("RESULT.json",result);evidence.finish()
 return 0 if failure is None else 1
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--protocol",required=True);p.add_argument("--expected-parent",type=int,required=True)
 a=p.parse_args();raise SystemExit(run(a.protocol,a.expected_parent))
