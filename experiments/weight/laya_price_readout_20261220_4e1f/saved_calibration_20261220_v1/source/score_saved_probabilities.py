"""Score already-saved probabilities with frozen original calibration; no model evaluation."""
from pathlib import Path
import ast,argparse,hashlib,json,math,os,re,resource,struct,sys,time,traceback
import platform,_struct
from typing import Any
SNAPSHOT={}
def need(ok,why):
 if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(x):return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def read(p,cap=4*1024**2):
 if str(p) in SNAPSHOT:return SNAPSHOT[str(p)]
 s=p.lstat();need(p.is_file() and not p.is_symlink() and s.st_nlink==1 and s.st_size<=cap,"REGULAR_INPUT_CAP")
 b=p.read_bytes();t=p.lstat();need((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns) and len(b)==s.st_size,"INPUT_CHANGED")
 return b
def emit(out,name,value):
 b=enc(value);need(len(b)<=2*1024**2,"PER_FILE_OUTPUT")
 total=sum(p.stat().st_size for p in out.rglob("*") if p.is_file());need(total+len(b)<=4*1024**2,"TOTAL_OUTPUT")
 with (out/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 return {"name":name,"bytes":len(b),"sha256":sha(b)}
def verify_runtime(profile):
 need(sys.version==profile["python_version"] and str(Path(sys.executable).resolve())==profile["executable"] and platform.machine()==profile["machine"] and sys.byteorder=="little","RUNTIME_IDENTITY")
 need(str(Path(math.__file__).resolve())==profile["math_extension"] and str(Path(_struct.__file__).resolve())==profile["struct_extension"],"NUMERIC_EXTENSION_IDENTITY")
 for item in profile["images"]:
  b=read(Path(item["path"]),64*1024**2);need(len(b)==item["bytes"] and sha(b)==item["sha256"],"RUNTIME_IMAGE_SHA")
def original_functions(root):
 # Only these original AST nodes execute. No fit/forecast/model imports execute.
 ns={"math":math,"re":re,"Any":Any,"hashlib":hashlib,"json":json}
 specs=[
 ("integrity.py",["ContractError","canonical","digest"]),
 ("resident_row_accounting.py",["MIN_TRAINING_ROWS","MAX_TRAINING_ROWS","BATCH_SIZE","MAX_STEPS"]),
 ("resident_price_calibration_v3.py",["SCHEMA","OUTPUT","CHILD_SCOPE","PARENT_SCOPE","SPEC","PARENT_SPEC","_SHA","_need","_probabilities","_maximum_weight","validate","apply"]),
 ("resident_price_baselines.py",["probability_metrics"])]
 extraction=[]
 for filename,names in specs:
  p=root/"source/original"/filename;b=read(p);tree=ast.parse(b,filename=str(p));wanted=set(names);selected=[];seen=set()
  for n in tree.body:
   if isinstance(n,(ast.FunctionDef,ast.ClassDef)):keys=[n.name]
   elif isinstance(n,ast.Assign):keys=[x.id for x in n.targets if isinstance(x,ast.Name)]
   else:keys=[]
   if wanted.intersection(keys):selected.append(n);seen.update(keys)
  need(wanted<=seen,"AST_NODE_SET:"+filename)
  module=ast.Module(body=[ast.ImportFrom(module="__future__",names=[ast.alias(name="annotations")],level=0)]+selected,type_ignores=[])
  exec(compile(ast.fix_missing_locations(module),str(p),"exec"),ns)
  extraction.append({"source":filename,"sha256":sha(b),"names":names,"AST_sha256":sha(ast.dump(module,include_attributes=False).encode())})
 return ns,extraction
def stats(rows,arm):
 vals=[x["models"][arm] for x in rows];n=len(vals);counts=[0]*7;targets=[0]*7;conf=[[0]*7 for _ in range(7)]
 for x,v in zip(rows,vals):counts[v["prediction"]]+=1;targets[x["target_class"]]+=1;conf[x["target_class"]][v["prediction"]]+=1
 inf=sum(v["nll_is_infinite"] for v in vals)
 return {"rows":n,"hits":sum(v["hit"] for v in vals),"accuracy":sum(v["hit"] for v in vals)/n,
  "mean_brier":sum(v["brier"] for v in vals)/n,"mean_nll":None if inf else sum(v["nll"] for v in vals)/n,
  "infinite_nll_rows":inf,"prediction_counts":counts,"target_counts":targets,"confusion_true_rows_predicted_columns":conf,
  "recall_by_class":[None if targets[k]==0 else conf[k][k]/targets[k] for k in range(7)]}
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--contract",required=True);ap.add_argument("--contract-sha256",required=True);ap.add_argument("--output",required=True);a=ap.parse_args()
 root=Path(a.contract).parent;raw=read(Path(a.contract));need(sha(raw)==a.contract_sha256,"CONTRACT_SHA");c=json.loads(raw);out=Path(a.output)
 need(out.is_dir() and not (out/"WORKER_STARTED.json").exists(),"OWNED_NEW_OUTPUT")
 r=c["resources"];resource.setrlimit(resource.RLIMIT_CPU,(r["CPU_soft_seconds"],r["CPU_hard_seconds"]));resource.setrlimit(resource.RLIMIT_AS,(r["AS_bytes"],r["AS_bytes"]))
 start=time.monotonic();counts={"saved_rows_started":0,"saved_rows_completed":0,"calibration_apply_started":0,"calibration_apply_completed":0,"metric_calls_started":0,"metric_calls_completed":0,"model_forwards":0,"encoder_forwards":0,"fits":0,"gradient_steps":0,"explicit_RNG":0,"parameter_writes":0};results={};records=[];stage="INPUT_BINDING"
 emit(out,"WORKER_STARTED.json",{"contract_sha256":a.contract_sha256,"counts":counts,"status":"RUNNING"})
 try:
  for mkey in ("source_manifest","input_manifest"):
   pin=c[mkey];b=read(root/pin["path"]);need(sha(b)==pin["sha256"],mkey.upper())
   for z in json.loads(b)["files"]:
    b=read(root/z["path"]);need(len(b)==z["bytes"] and sha(b)==z["sha256"],"PIN:"+z["path"])
    SNAPSHOT[str(root/z["path"])]=b
  verify_runtime(c["runtime"])
  candidate=json.loads(read(root/"inputs/LATEST_CANDIDATE.original.json"));profile=candidate["price_calibration"]
  need(candidate["adapter_sha256"]==c["adapter_sha256"] and profile["profile_id"]==c["calibration_profile_id"],"FROZEN_CANDIDATE")
  need(profile["model_weight"]==c["fixed_model_weight"],"FROZEN_COEFFICIENT")
  funcs,extraction=original_functions(root);funcs["validate"](profile)
  need("numpy" not in sys.modules and "torch" not in sys.modules,"NO_FRAMEWORK_IMPORT")
  binding=json.loads(read(root/"inputs/CAPTURE480_BINDING.original.json"));need(len(binding["rows"])==480,"FIXED_NEW_ROWS")
  by480={x["row_id"]:x for x in binding["rows"]};all_ids=set();arm_names=c["models"]
  need(arm_names==["latest_raw","latest_fixed_calibrated","frozen_train_prior","uniform"],"FIXED_ROSTER")
  stage="SAVED_PROBABILITY_SCORING"
  for cohort,n in [("train32",32),("other480",480)]:
   rows=[]
   for i in range(n):
    counts["saved_rows_started"]+=1
    d=root/"inputs"/cohort;x=json.loads(read(d/f"{i:03d}_receipt.json"));need(x["kind"]=="PRICE" and x["index"]==i and type(x["target_class"]) is int and 0<=x["target_class"]<7,"ROW_METADATA")
    need(x["row_id"] not in all_ids,"DUPLICATE_ROW");all_ids.add(x["row_id"])
    if cohort=="other480":
     need(x["row_id"] in by480 and all(x[k]==by480[x["row_id"]][k] for k in ("kind","row_id","input_id","target_class","parent_correct","frozen_parent_probs")),"NEW_ROW_BINDING")
     need(x["parent_correct"] is None and x["frozen_parent_probs"] is None,"PARENT_UNAVAILABLE")
     need(x["current_forward_candidate_id"]==c["candidate_id"],"NEW_CANDIDATE")
    tensors={}
    for key in ("raw_price_probs","price_logits"):
     p=x["tensors"][key];b=read(d/p["name"]);need(p["shape"]==[1,7] and p["dtype"]=="torch.float32" and p["byte_order"]=="little" and len(b)==p["bytes"]==28 and sha(b)==p["sha256"],"F32_TENSOR_BINDING")
     tensors[key]=list(struct.unpack("<7f",b));need(all(math.isfinite(v) for v in tensors[key]),"FINITE_SAVED_WORDS")
    rawp=tensors["raw_price_probs"];counts["calibration_apply_started"]+=1
    cal=funcs["apply"](profile,rawp);counts["calibration_apply_completed"]+=1
    probs={"latest_raw":rawp,"latest_fixed_calibrated":cal,"frozen_train_prior":profile["train_prior_probs"][:],"uniform":[1/7]*7}
    scored={}
    for arm in arm_names:
     counts["metric_calls_started"]+=1;v=funcs["probability_metrics"](probs[arm],x["target_class"]);counts["metric_calls_completed"]+=1
     scored[arm]={**v,"prediction":max(range(7),key=lambda k:probs[arm][k]),"probabilities":probs[arm]}
    logit_pred=max(range(7),key=lambda k:tensors["price_logits"][k])
    rows.append({"index":i,"row_id":x["row_id"],"input_id":x["input_id"],"target_class":x["target_class"],"models":scored,"raw_logit_argmax":logit_pred,"raw_probability_logit_argmax_agree":logit_pred==scored["latest_raw"]["prediction"],"parent_prediction":None if cohort=="other480" else "OUTSIDE_FIXED_ROSTER_ORIGINAL_RECORD_RETAINED"})
    counts["saved_rows_completed"]+=1
   if cohort=="train32":
    need(set(x["row_id"] for x in rows)==set(binding["excluded_previous_PRICE32_row_ids"]),"OLD32_EXCLUSION")
    need(funcs["digest"](sorted(x["row_id"] for x in rows))==profile["training_row_ids_digest"],"CALIBRATION_TRAINING_SET")
   summary={arm:stats(rows,arm) for arm in arm_names}
   comparisons={}
   for arm,ref in [("latest_fixed_calibrated","latest_raw"),("latest_fixed_calibrated","frozen_train_prior"),("latest_raw","frozen_train_prior")]:
    b=[x["models"][arm]["brier"]-x["models"][ref]["brier"] for x in rows]
    nl=[None if x["models"][arm]["nll_is_infinite"] or x["models"][ref]["nll_is_infinite"] else x["models"][arm]["nll"]-x["models"][ref]["nll"] for x in rows]
    comparisons[arm+"-minus-"+ref]={"mean_brier_delta_lower_is_better":sum(b)/n,"brier_negative_zero_positive":[sum(v<0 for v in b),sum(v==0 for v in b),sum(v>0 for v in b)],"mean_nll_delta_lower_is_better":None if any(v is None for v in nl) else sum(nl)/n,"nll_difference_nonfinite_rows":sum(v is None for v in nl)}
   record=emit(out,cohort+"_ROWS.private.json",{"cohort":cohort,"rows":rows});records.append(record)
   results[cohort]={"rows":n,"model_summaries":summary,"paired_descriptive_differences":comparisons,"raw_probability_logit_argmax_mismatches":sum(not x["raw_probability_logit_argmax_agree"] for x in rows),"row_details":record,"temporal_or_independent_holdout":False,"new_forward":0}
  need(len(all_ids)==512 and counts["saved_rows_completed"]==512 and counts["calibration_apply_completed"]==512 and counts["metric_calls_completed"]==2048,"FIXED_COUNTS")
  need("numpy" not in sys.modules and "torch" not in sys.modules,"FINAL_NO_FRAMEWORK")
  verify_runtime(c["runtime"])
  result={"schema":"wsp.price512.saved-fixed-calibration-description.v1","status":"COMPLETE_DESCRIPTIVE_ONLY","cohorts":results,"counts":counts,"frozen_calibration_profile_id":profile["profile_id"],"frozen_model_weight":profile["model_weight"],"original_function_extraction":extraction,"historical_candidate_training_measurement_quoted_without_recompute":candidate["price_calibration_training_measurement"],"parent_480_predictions":None,"quality_or_production_admission":False,"label_exposure":"ALL_512_PREVIOUSLY_EXPOSED_HISTORICAL_ROWS","raw_probabilities_source":"ORIGINAL_CAPTURED_TORCH_F32_SOFTMAX_WORDS_NO_RECOMPUTED_SOFTMAX","calibration_population":"ORIGINAL_32_ONLY_NO_REFIT","cross_run_bitwise_encoder_identity_claimed":False,"confidence_intervals":None,"hypothesis_tests":None,"runtime_profile":c["runtime"],"CPU_seconds":resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime,"wall_seconds":time.monotonic()-start,"peak_rss_bytes":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024}
  p=emit(out,"RESULT.json",result);emit(out,"COMPLETE.json",{"status":"COMPLETE","result":p});print(json.dumps({"status":"COMPLETE_DESCRIPTIVE_ONLY","result":p}))
 except BaseException as e:
  emit(out,"FAILURE.json",{"status":"INCOMPLETE_NO_AUTOMATIC_RETRY","stage":stage,"type":type(e).__name__,"error":str(e),"traceback":traceback.format_exc(),"counts":counts,"completed_cohort_results":results,"completed_files":records,"wall_seconds":time.monotonic()-start});raise
if __name__=="__main__":main()
