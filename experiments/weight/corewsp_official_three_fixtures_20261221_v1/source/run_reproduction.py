"""One fixed official three-case reproduction. No scientific work on import."""
import importlib,json,os,resource,sys,time,traceback
from pathlib import Path
from byte_binding import CASES,ARCHIVE,materialize,verify_after,read_pin,need
from evidence_parts import Parts,RAW_CAP
from runtime_profile import before_import,loaded_profile,verify_images_after
from capture_official import Capture
KEY="wsp601614-corewsp-official-three-fixtures-20261221-v1"
EXPECTED_COUNTS={"evaluate_started":3,"evaluate_returned":3,"program_load_started":3,"program_load_returned":3,
 "task_load_started":3,"task_load_returned":3,"build_started":18,"build_returned":18,
 "run_build_started":18,"run_build_returned":18,"forward_started":15,"forward_returned":15,
 "auc_started":18,"auc_returned":18,"model_serialize_started":18,"model_serialize_returned":18,
 "serialized_model_readbacks":18,"locked_model_loads":3}
def object_limits():
 out={"INPUT_BINDING.json":131072,"PROFILE_BEFORE.json":131072,"PROFILE_AFTER.json":131072}
 for case,_,_ in CASES:
  for k in range(5):
   out[case+"/models/fold_%d.npz"%k]=1048576
   out[case+"/fold_%d_logits.bin"%k]=32768
  out[case+"/models/full_development.npz"]=1048576
  out[case+"/oof_logits.bin"]=32768
  out[case+"/SUMMARY.json"]=65536
  out[case+"/COMPARISON.json"]=262144
 need(len(out)==45 and sum(out.values())==RAW_CAP,"fixed complete object budget")
 return out
def fail(stage,e):
 return {"stage":stage,"type":type(e).__name__,"message":str(e)[:3000],"traceback":traceback.format_exc()[-12000:]}
def run(protocol,archive,work):
 need(protocol["scientific_key"]==KEY and protocol["budget"]=={"build":18,"forward":15,"auc":18,"serialized_model_readbacks":18,"locked_model_loads":3},"exact fixed contract")
 need(protocol["original_archive"]==ARCHIVE,"complete official archive commitment")
 cpu0=time.process_time_ns();wall0=time.monotonic_ns()
 root=Path(work).resolve();need(root.is_dir(),"entry work directory")
 parts=None;manifest=None;binding=None;capture=None;before=None;after=None
 modules=None;errors=[];stages=[];identity_after=False;runtime_after=False;counts_ok=False
 index=None;index_pin=None;result_pin=None;stage="evidence_create"
 official=root/"official";start_import=False;import_completed=False
 def mark(name):
  stages.append({"stage":name,"cpu_ns":time.process_time_ns()-cpu0,"wall_ns":time.monotonic_ns()-wall0})
  parts.event({"stage":"worker_stage","value":stages[-1]})
 try:
  parts=Parts(root/"scientific",object_limits())
  stage="official_byte_materialization";mark(stage)
  manifest,binding=materialize(archive,official);parts.json("INPUT_BINDING.json",binding)
  stage="admitted_dependency_metadata";mark(stage)
  base=before_import(protocol["expected_dependencies"])
  need("corewsp" not in sys.modules,"fresh official package")
  sys.path.insert(0,str(official/"src"))
  stage="dependency_and_official_imports";mark(stage);start_import=True
  np=importlib.import_module("numpy");pd=importlib.import_module("pandas")
  scipy=importlib.import_module("scipy");pa=importlib.import_module("pyarrow")
  threadpoolctl=importlib.import_module("threadpoolctl")
  pa.set_cpu_count(1);pa.set_io_thread_count(1)
  with threadpoolctl.threadpool_limits(limits=1):
   network=importlib.import_module("corewsp.network")
   rounds=importlib.import_module("corewsp.rounds")
   package=importlib.import_module("corewsp");contract=importlib.import_module("corewsp.contract")
   for module,relative in ((network,"src/corewsp/network.py"),(rounds,"src/corewsp/rounds.py"),
                           (package,"src/corewsp/__init__.py"),(contract,"src/corewsp/contract.py")):
    need(Path(module.__file__).resolve()==official/relative,"real original source origin")
   import_completed=True;modules=(np,pd,scipy,pa,threadpoolctl)
   stage="actual_loaded_profile_before";mark(stage)
   before=loaded_profile("before",base,*modules);parts.json("PROFILE_BEFORE.json",before)
   capture=Capture(np,rounds,network,official,parts);capture.install()
   try:
    for i in range(3):
     stage="official_case_"+str(i);mark(stage);capture.evaluate_case(i)
   finally:capture.restore()
   stage="actual_loaded_profile_after";mark(stage)
   after=loaded_profile("after",base,*modules);parts.json("PROFILE_AFTER.json",after)
   runtime_after=verify_images_after(before,after)
   need(capture.counts==EXPECTED_COUNTS,"all actual fixed calls and readbacks")
   counts_ok=True
 except BaseException as e:
  errors.append(fail(stage,e))
  if parts is not None and not parts.finished and parts.event_poisoned is None:
   try:parts.event({"stage":"worker_failure","failure":errors[-1],"actual_counts":None if capture is None else dict(capture.counts)})
   except BaseException as ee:errors.append(fail("failure_event",ee))
 finally:
  if manifest is not None:
   try:identity_after=verify_after(official,manifest);read_pin(archive,ARCHIVE)
   except BaseException as e:errors.append(fail("official_identity_after",e))
  if parts is not None:
   try:parts.event({"stage":"before_raw_finalization","counts":None if capture is None else dict(capture.counts),"known_errors":len(errors)})
   except BaseException as e:errors.append(fail("last_event",e))
   try:
    index=parts.finish();index_pin=parts.terminal_json("INDEX.json",index)
   except BaseException as e:errors.append(fail("raw_full_readback_or_index",e))
 counts={} if capture is None else dict(capture.counts)
 raw_complete=bool(index and not index["missing_complete_objects"] and not index["raw_poisoned"]
                   and not index["event_poisoned"] and not index["close_errors"] and index_pin)
 completed=bool(counts_ok and identity_after and runtime_after and raw_complete and not errors)
 case_reports=[] if capture is None else capture.case_reports
 reproduction_passed=bool(completed and len(case_reports)==3 and all(
  c["AUC_absolute_tolerance_passed"] and c["full_model_absolute_tolerance_passed"] for c in case_reports))
 exact_reproduction=bool(completed and len(case_reports)==3 and all(
  c["AUC_words_equal"] and c["full_model_words_equal"] for c in case_reports))
 result={"schema":"hepta.corewsp.official-three-fixtures.v1","scientific_key":KEY,
  "fixed_evaluation_completed":completed,"reproduction_within_abs_tolerance":reproduction_passed,
  "complete_numeric_words_equal":exact_reproduction,"actual_counts":counts,"fixed_counts":EXPECTED_COUNTS,
  "dependency_import_attempted":start_import,"dependency_import_completed":import_completed,
  "all_official_originals_unchanged_after":identity_after,"selected_runtime_identity_unchanged_after":runtime_after,
  "complete_original_objects_retained":raw_complete,"index":index_pin,"case_results":case_reports,
  "errors":list(errors),"stages":stages,"actual_call_records":[] if capture is None else capture.calls,
  "stage_costs":{} if capture is None else capture.stage_cost,
  "timing_scopes_overlap":["build is contained in run_build_inclusive","all stages are contained in worker CPU/wall","original evaluator CV timer includes evidence wrapper overhead"],
  "worker_cpu_ns":time.process_time_ns()-cpu0,"worker_wall_ns":time.monotonic_ns()-wall0,
  "ru_maxrss_KiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
  "normal_provider_terminal_and_attestations_required":True,"new_optimization_or_gradient_steps":0,
  "HIA_native_calls":0,"additional_full_development_forward_calls":0,
  "fixed_development_fixtures_only":True,"full_30_task_paper_replication":False,
  "matched_training_baseline_comparison":False,"production_eligible":False}
 if parts is not None and parts.finished:
  try:result_pin=parts.terminal_json("RESULT.json",result)
  except BaseException as e:errors.append(fail("terminal_result_retention",e));completed=False
 return (0 if completed else 2),{"fixed_evaluation_completed":completed,
    "reproduction_within_abs_tolerance":reproduction_passed and completed,
    "complete_numeric_words_equal":exact_reproduction and completed,
    "actual_counts":counts,"result_original":result_pin,"index_original":index_pin,
    "all_declared_scientific_files_exist":all((root/"scientific"/n).is_file() for n in
        [*(("PART_%02d.bin"%i) for i in range(6)),"EVENTS.jsonl","INDEX.json","RESULT.json"]),
    "errors":errors,"failure_prefix_is_not_a_complete_reproduction":not completed}


