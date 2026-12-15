"""Single frozen local hidden capture owner. No second launch or scientific retry."""
from pathlib import Path
import datetime,hashlib,json,os,subprocess,sys,time
ROOT=Path("/tmp/wsp_observable_head_realization_20261215_5177_v1")
SOURCE=ROOT/"source_v1"
DISPATCH=ROOT/"capture_dispatch_v1"
SEAL="48f6f63c658cc63dde1ffefd8742cdd84b949c4f27a8779d7694631324309cfc"
REQUEST="wsp-observable-head-capture-local-20261215-5177-v1"
PYTHON="/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3.12"
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(name,obj):
 raw=(json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
 with (DISPATCH/name).open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 fd=os.open(DISPATCH,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def main():
 start=time.monotonic()
 assert sha(SOURCE/"SOURCE_SEAL.json")==SEAL
 seal=json.loads((SOURCE/"SOURCE_SEAL.json").read_bytes())
 for name,pin in seal["files"].items():
  p=SOURCE/name;assert p.stat().st_size==pin["bytes"] and sha(p)==pin["sha256"]
 assert not (ROOT/"capture_attempt_v1").exists()
 DISPATCH.mkdir(exist_ok=False)
 request=json.loads((ROOT/"ROOT_REQUEST.json").read_bytes())
 save("CLAIM.json",{"request":request,"started_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"child_launch_count_max":1,"delete_or_retry_allowed":False})
 env=os.environ.copy()
 for k in ("PYTHONPATH","PYTHONHOME","PYTHONSTARTUP"):env.pop(k,None)
 env["PYTHONDONTWRITEBYTECODE"]="1"
 for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","BLIS_NUM_THREADS","VECLIB_MAXIMUM_THREADS","NUMEXPR_NUM_THREADS"):env[k]="1"
 argv=[PYTHON,"-B",str(SOURCE/"run_capture.py"),"--source-seal-sha256",SEAL,"--request-id",REQUEST]
 save("CHILD_REQUEST.json",{"argv":argv,"cwd":str(SOURCE),"outer_hard_timeout_seconds":100,"owner_acceptance_seconds":95,"process_group":"inherits GNU timeout group","thread_environment":{k:env[k] for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","BLIS_NUM_THREADS","VECLIB_MAXIMUM_THREADS","NUMEXPR_NUM_THREADS")},"adjacent_source_import_note":"Child omits -I because verified modules are adjacent; PYTHONPATH/PYTHONHOME/PYTHONSTARTUP removed."})
 child=None;timed_out=False
 try:
  with (DISPATCH/"stdout.txt").open("xb") as out,(DISPATCH/"stderr.txt").open("xb") as err:
   child=subprocess.Popen(argv,cwd=SOURCE,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=False)
   save("CHILD_STARTED.json",{"pid":child.pid,"child_launch_count":1,"elapsed_seconds":time.monotonic()-start})
   try:code=child.wait(timeout=max(.001,95-(time.monotonic()-start)))
   except subprocess.TimeoutExpired:
    timed_out=True;child.kill();code=child.wait(timeout=2)
   out.flush();os.fsync(out.fileno());err.flush();os.fsync(err.fileno())
  sources_unchanged=all((SOURCE/n).stat().st_size==p["bytes"] and sha(SOURCE/n)==p["sha256"] for n,p in seal["files"].items())
  result_path=ROOT/"capture_attempt_v1/RESULTS.json"
  result=json.loads(result_path.read_bytes()) if result_path.is_file() else None
  passed=code==0 and not timed_out and sources_unchanged and result is not None and result["status"]=="BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE"
  receipt={"status":"PASS_CAPTURE_ONLY" if passed else "FAILED_CAPTURE_PRESERVED_NO_RETRY","child_exit_code":code,"child_launch_count":1,"timed_out":timed_out,"source_after_unchanged":sources_unchanged,"elapsed_wall_seconds":time.monotonic()-start,"result_status":None if result is None else result["status"],"result_identity":None if result is None else {"bytes":result_path.stat().st_size,"sha256":sha(result_path)},"finished_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"solver_or_candidate_dispatched":False}
  save("OWNER_COMPLETE.json",receipt);print(json.dumps(receipt,sort_keys=True),flush=True)
  return 0 if passed else 1
 except BaseException as exc:
  if child is not None and child.poll() is None:child.kill();child.wait(timeout=2)
  save("OWNER_FAILURE.json",{"error":repr(exc),"child_launch_count":int(child is not None),"elapsed_seconds":time.monotonic()-start})
  raise
if __name__=="__main__":raise SystemExit(main())
