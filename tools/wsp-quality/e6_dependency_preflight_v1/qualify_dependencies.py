"""Four predeclared dependency scenarios; no policy/world execution."""
import argparse,copy,gzip,hashlib,json,os,resource,subprocess,sys,time,traceback
from pathlib import Path
import e6_dependency as d
def put(p,x):
 b=x if isinstance(x,bytes) else (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
 with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def main():
 parser=argparse.ArgumentParser();parser.add_argument("--source",required=True);parser.add_argument("--output",required=True)
 a=parser.parse_args();src=Path(a.source).resolve(strict=True);out=Path(a.output).absolute();out.mkdir(mode=0o700)
 freeze=d.parse((src/"FROZEN_PROTOCOL.private.json").read_bytes())
 for name,pin in freeze["files"].items():assert d.pin((src/name).read_bytes())==pin,name
 for name,pin in freeze["inputs"].items():assert d.pin((src/"inputs"/name).read_bytes())==pin,name
 parent,pi=d.load_artifact(src/"inputs/CHECKPOINT.private.json.gz")
 b17,bi=d.load_artifact(src/"inputs/BELIEF17.private.json.gz")
 original={p.name:p.read_bytes() for p in (src/"inputs").iterdir()}
 before=d.COUNTS.copy();cases=[];t=time.monotonic();cpu=time.process_time();start_ns=time.time_ns()
 def execute(name,fn):
  c0=d.COUNTS.copy();s=time.process_time()
  try:
   answer=fn();passed=answer.pop("_case_passed")
   report={"name":name,"status":"passed" if passed else "failed","observation":answer}
  except Exception as e:
   report={"name":name,"status":"failed","exception":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
  report["counter_delta"]={k:d.COUNTS[k]-c0[k] for k in d.COUNTS};report["body_CPU_seconds"]=time.process_time()-s
  put(out/(name+".private.json"),report);cases.append(report)
 def baseline():
  argv=[sys.executable,str(src/"e6_dependency.py"),"inspect","--artifact",str(src/"inputs/CHECKPOINT.private.json.gz"),"--sources",str(src/"sources")]
  ru=resource.getrusage(resource.RUSAGE_CHILDREN);s=time.monotonic()
  p=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
  after=resource.getrusage(resource.RUSAGE_CHILDREN)
  put(out/"INSPECT.stdout.private.json",p.stdout);put(out/"INSPECT.stderr.private.log",p.stderr)
  put(out/"INSPECT.invocation.private.json",{"argv":argv,"exit_code":p.returncode,"complete_child_CPU_seconds":after.ru_utime+after.ru_stime-ru.ru_utime-ru.ru_stime,"wall_seconds":time.monotonic()-s})
  assert p.returncode==0 and not p.stderr
  inspected=json.loads(p.stdout)
  assert inspected["Torch_imported"] is False and all(v==0 for v in inspected["workload_counters"].values())
  check=d.numerical_check(parent,src/"sources")
  return {"_case_passed":check["passed"],"input":pi,"inspection":inspected,"dependency_check":check}
 def head():
  report=d.preflight(parent,b17,src/"sources")
  expected=report["status"]=="head_edit_inherits_exact_unchanged_core" and report["complete_core_value_identity"] and report["ready_for_isolated_evaluation"]
  return {"_case_passed":expected,"input":bi,"preflight":report,"core_exact_identity":d.value_pin(parent["core"]),
          "quality_proved":False,"baseline_replay_is_separate_case":True}
 def metadata_only():
  candidate=copy.deepcopy(parent);candidate["core"]["raw"][2]=float(candidate["core"]["raw"][2])+.25
  raw=d.encoded(candidate);put(out/"RAW_METADATA_ONLY.private.json.gz",gzip.compress(raw,mtime=0))
  untrusted={"status":"passed","raw_to_table_verified":True,"functional_repair":True,"quality_proved":True}
  put(out/"UNTRUSTED_SELF_REPORT.private.json",untrusted)
  report=d.preflight(parent,candidate,src/"sources",untrusted)
  expected=report["status"]=="rejected_no_executable_change" and report["execution_projection_identical"] and not report["ready_for_isolated_evaluation"] and not report["external_evidence_authoritative"] and not report["functional_repair_proved"]
  return {"_case_passed":expected,"candidate":d.value_pin(candidate),"preflight":report,
          "only_core_raw_changed":all(d.encoded(parent[k])==d.encoded(candidate[k]) for k in d.TOP if k!="core") and all(d.encoded(parent["core"][k])==d.encoded(candidate["core"][k]) for k in d.CORE if k!="raw")}
 def physical():
  candidate,materialization=d.materialize_engineering(parent,src/"sources")
  raw=d.encoded(candidate);put(out/"ENGINEERING_PHYSICS_CANDIDATE.private.json.gz",gzip.compress(raw,mtime=0))
  put(out/"ENGINEERING_MATERIALIZATION.private.json",materialization)
  report=d.preflight(parent,candidate,src/"sources")
  expected=report["status"]=="physics_dependencies_numerically_consistent" and report["ready_for_isolated_evaluation"] and report["live_rebuild_performed"] and not report["functional_repair_proved"]
  return {"_case_passed":expected,"candidate":d.value_pin(candidate),"materialization":materialization,
          "preflight":report,"quality_improvement_claim":False}
 execute("01_original_parent_replay",baseline)
 execute("02_actual_B17_inherited_core",head)
 execute("03_raw_metadata_only_rejected",metadata_only)
 execute("04_engineering_physics_rebuilt",physical)

 unchanged=all((src/"inputs"/name).read_bytes()==data for name,data in original.items())
 no_torch=not any(n=="torch" or n.startswith("torch.") for n in sys.modules)
 counts={k:d.COUNTS[k]-before[k] for k in d.COUNTS}
 all_cases=all(x["status"]=="passed" for x in cases)
 expected={"law_rebuilds":3,"generator_calls":9,"matrix_exponentials":36,"Actor_calls":0,"world_evaluations":0,"explicit_RNG_calls":0}
 passed=all_cases and unchanged and no_torch and counts==expected
 private={"schema":"hepta.wsp.e6-dependency-four-scenario-qualification.v1","status":"passed" if passed else "failed",
  "cases":cases,"counters":counts,"input_bytes_unchanged":unchanged,"Torch_imported":not no_torch,
  "started_ns":str(start_ns),"finished_ns":str(time.time_ns()),
  "qualification_body_CPU_seconds_excludes_waited_child":time.process_time()-cpu,
  "qualification_body_wall_seconds":time.monotonic()-t,"quality_proved":False,
  "functional_improvement_claim":False,"tolerances_changed_after_observation":False,
  "frozen_protocol":d.pin((src/"FROZEN_PROTOCOL.private.json").read_bytes())}
 put(out/"RESULT.private.json",private)
 summaries=[]
 for x in cases:
  obs=x.get("observation",{});item={k:x[k] for k in ("name","status","counter_delta","body_CPU_seconds")}
  if "dependency_check" in obs:item["maximum_dependency_errors"]=obs["dependency_check"]["maximum_errors"]
  if "preflight" in obs:
   p=obs["preflight"];item["preflight_status"]=p["status"];item["ready_for_isolated_evaluation"]=p["ready_for_isolated_evaluation"]
   item["execution_projection_identical"]=p["execution_projection_identical"];item["complete_core_value_identity"]=p["complete_core_value_identity"]
   if "dependency_check" in p:item["maximum_dependency_errors"]=p["dependency_check"]["maximum_errors"]
  if "exception" in x:item["exception"]=x["exception"];item["message"]=x["message"]
  summaries.append(item)
 public={k:v for k,v in private.items() if k!="cases"};public["cases"]=summaries
 public["scope"]=["Only numerical raw/physical/generator/table consistency or exact unchanged-core inheritance",
  "Independent SciPy method is not bitwise original Torch reconstruction",
  "Metadata-only source changes are not functional repairs; external passed JSON has no authority",
  "Engineering raw[2]+=1/4 is not a model-quality improvement",
  "No prior gauge experiment, training, Actor or world evaluation was repeated"]
 public["private_result"]=d.pin((out/"RESULT.private.json").read_bytes())
 put(out/"RESULT.public.json",public)
 print(json.dumps({"status":public["status"],"counters":counts,"public_result":d.pin((out/"RESULT.public.json").read_bytes())},sort_keys=True))
 raise SystemExit(0 if passed else 1)
if __name__=="__main__":main()
