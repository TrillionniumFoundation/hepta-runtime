#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# Licensed under the Apache License, Version 2.0.
"""One bounded fixed-candidate HTTP owner. Unknown work is never redispatched."""
from pathlib import Path
import json,hashlib,os,resource,subprocess,time,signal,sys,traceback,stat
ROOT=Path(__file__).resolve().parent
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def unique(pairs):
 d={}
 for k,v in pairs:
  if k in d:raise ValueError("duplicate protocol member")
  d[k]=v
 return d
def strict(raw):return json.loads(raw,object_pairs_hook=unique,
 parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite JSON constant")))
def put(path,raw):
 with path.open("xb")as f:f.write(raw);f.flush();os.fsync(f.fileno())
 d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(d)
 finally:os.close(d)
def read_pin(p):
 path=Path(p["path"]);assert path.is_absolute()
 for q in (path,*path.parents):assert not q.is_symlink()
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 with os.fdopen(fd,"rb")as f:
  a=os.fstat(f.fileno())
  assert stat.S_ISREG(a.st_mode)and a.st_nlink==1 and 0<a.st_size<=32*1024*1024
  raw=f.read(32*1024*1024+1);b=os.fstat(f.fileno())
 assert all(getattr(a,k)==getattr(b,k)for k in ["st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns"])
 assert len(raw)==p["bytes"]==a.st_size and sha(raw)==p["sha256"],p["path"]
 return raw
def pin(path):
 raw=path.read_bytes();return {"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
def child_limits():
 signal.signal(signal.SIGXCPU,signal.SIG_DFL)
 resource.setrlimit(resource.RLIMIT_CPU,(90,91))
def interrupt(signum,frame):raise TimeoutError("Original owner interrupted; cleanup only")
def main():
 start=time.monotonic();r0=resource.getrusage(resource.RUSAGE_CHILDREN)
 process=None;intent_owned=False;out=None;protocol=None
 result={"schema":"hepta.single-bias.full244.http-owner-result.v1","status":"FAILED_OR_INCOMPLETE",
  "automatic_retry":False,"child_counts":"Unknown until original child result and complete receipts are checked."}
 try:
  raw=(ROOT/"PROTOCOL_FROZEN.json").read_bytes();protocol=strict(raw)
  assert protocol["schema"]=="hepta.single-bias.full244.actual-http.protocol.v1"
  assert sha(Path(__file__).read_bytes())==protocol["owner_sha256"]
  assert protocol["limits"]=={"observed_driver_descendant_cpu_seconds":90,"whole_owner_wall_seconds":180,
   "driver_cpu_soft_seconds":90,"driver_cpu_hard_seconds":91,"complete_stdout_stderr_bytes_each":1048576}
  for p in protocol["source_pins"]+protocol["evidence_pins"]:read_pin(p)
  read_pin(protocol["elf"]);read_pin(protocol["config"])
  result["protocol_sha256"]=sha(raw)
  soft,hard=resource.getrlimit(resource.RLIMIT_CPU)
  assert hard==resource.RLIM_INFINITY or hard>=91,"inherited CPU hard limit below frozen child requirement"
  out=ROOT/"owner_v1";out.mkdir(mode=0o700)
  put(out/"INTENT.json",canon({"schema":"hepta.single-bias.full244.http-owner-intent.v1",
   "protocol_sha256":sha(raw),"driver_sha256":protocol["driver_sha256"],
   "automatic_reexecution":False,"new_selection":False,"maximum_native_dispatches":3}))
  intent_owned=True
  with(out/"STDOUT.raw").open("xb")as so,(out/"STDERR.raw").open("xb")as se:
   process=subprocess.Popen(["/usr/bin/python3","-B",str(ROOT/"DRIVER.py")],cwd=ROOT,
    env={"PATH":"/usr/bin:/bin","OPENBLAS_NUM_THREADS":"1","OMP_NUM_THREADS":"1","PYTHONHASHSEED":"0",
         "PYTHONDONTWRITEBYTECODE":"1"},stdout=so,stderr=se,stdin=subprocess.DEVNULL,
    start_new_session=True,preexec_fn=child_limits)
   identity=Path(f"/proc/{process.pid}/stat").read_text();fields=identity[identity.rfind(")")+2:].split()
   put(out/"PROCESS.json",canon({"pid":process.pid,"pgrp":int(fields[2]),"start_ticks":int(fields[19]),
    "argv":["/usr/bin/python3","-B",str(ROOT/"DRIVER.py")],"owner_intent_sha256":sha((out/"INTENT.json").read_bytes())}))
   remaining=180-(time.monotonic()-start);assert remaining>0
   try:code=process.wait(timeout=remaining)
   except subprocess.TimeoutExpired:
    process.send_signal(signal.SIGTERM)
    try:process.wait(timeout=25)
    except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=5)
    raise TimeoutError("Original qualification exceeded frozen whole owner wall limit")
   assert code==0,("original driver exit",code)
  child_path=ROOT/"execution_v1/RESULT.json";child=strict(child_path.read_bytes())
  assert child["status"]=="PASS" and child["schema"]=="hepta.single-bias.full244.actual-authenticated-http.v1"
  assert child["protocol_sha256"]==result["protocol_sha256"]
  assert child["counts"]=={"native_dispatches_attempted":3,"completed_inspections":1,"completed_transactions":2,
   "verified_native_hidden_rows":2396,"verified_native_head_rows":2396,"verified_native_exact_dp":4,
   "independent_fraction_dp":2}
  assert child["fit"]==23 and child["old_GEN_world"]==0 and child["states"]==599
  assert child["fixed_mode"]=="ALL_STATE_SAFE_UNION_KEEP"
  calls=child["calls"];assert len(calls)==3 and [c["operation"]for c in calls]==["inspect","forward","reverse"]
  assert [c["status"]for c in calls]==["COMPLETED_INSPECTION","ACCEPTED_ON_SUPPLIED_EVIDENCE","REJECTED_AND_RESTORED"]
  assert len({c["receipt_id"]for c in calls})==3
  assert calls[1]["negative_states"]==0 and calls[2]["negative_states"]==calls[1]["positive_states"]>0
  assert calls[2]["positive_states"]==0
  assert calls[1]["complete_final_read_sha256"]==calls[2]["complete_final_read_sha256"]==child["actual_native_candidate_sha256"]
  assert child["parent_sha256"]==protocol["expected"]["parent_sha256"]
  assert child["sealed_python_candidate_sha256"]==protocol["expected"]["sealed_candidate_sha256"]
  for k in ["native_candidate_equals_sealed_candidate_complete_storage_and_semantics",
   "one_bias_changes_other_20750_numeric_leaves_and_all_structure_protected",
   "selected_all_states_nondecreasing","reverse_negative_gain_rejected_and_complete_parent_bytes_restored",
   "original_source_bytes_unchanged","whole_artifact_sha_verified_after_all_pages",
   "same_owner_restart_original_receipts_identical","reconcile_after_input_removal_without_execution",
   "other_owner_refused","credentials_excluded_from_evidence","no_private_token_bytes_in_other_retained_files",
   "fixed_original_charge_column_preserved"]:assert child[k]is True,k
  assert child["unverified_stdio_refused"]["status"]=="REFUSED_WITHOUT_VERIFIED_OPERATOR"
  for k in ["selection_repeated","physical_feature_truth_verified_here","held_out_quality_claim",
   "market_safety_claim","production_adoption"]:assert child[k]is False,k
  for k in ["new_graphs","fresh_entropy_bytes","gradient_steps","optimizer_steps"]:assert child[k]==0,k
  result.update(status="PASS",returncode=code,child_result=pin(child_path),
   child_counts=child["counts"],completed_receipts=[c["receipt_id"]for c in calls])
 except BaseException as error:
  result["error"]=repr(error)
  if intent_owned:put(out/"OWNER_ERROR.txt",traceback.format_exc().encode())
 finally:
  if process is not None and process.poll()is None:
   process.send_signal(signal.SIGTERM)
   try:process.wait(timeout=25)
   except subprocess.TimeoutExpired:
    os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=5)
    result.update(status="FAILED_OR_INCOMPLETE",forced_driver_kill=True,
     descendant_cleanup_and_complete_cpu_accounting="Unknown; do not redispatch or claim complete work.")
  if intent_owned:
   for label in ["STDOUT","STDERR"]:
    p=out/(label+".raw")
    if p.exists():
     raw=p.read_bytes();result[label.lower()]={"bytes":len(raw),"sha256":sha(raw)}
     if len(raw)>1048576:result.update(status="FAILED_LOG_BOUND",error="Complete retained log exceeds frozen limit")
   r1=resource.getrusage(resource.RUSAGE_CHILDREN);u=resource.getrusage(resource.RUSAGE_SELF)
   result.update(wall_seconds=time.monotonic()-start,
    child_cpu_seconds=r1.ru_utime+r1.ru_stime-r0.ru_utime-r0.ru_stime,
    owner_whole_process_cpu_seconds=u.ru_utime+u.ru_stime,
    cost_scope="Original driver and all reaped server/worker descendants; owner CPU shown separately.",
    per_worker_observed_cpu_claim=False,
    final_budget_check_stage="After input checks, child-result audit, cleanup and complete log reads; before terminal publication.")
   if result["status"]=="PASS"and not(result["child_cpu_seconds"]<=90 and result["wall_seconds"]<=180):
    result.update(status="FAILED_FINAL_RESOURCE_GATE",error="Final complete observed CPU/wall exceeds frozen bound")
   put(out/"RESULT.json",canon(result))
  else:result["shared_terminal_not_written_without_owned_intent"]=True
  print(json.dumps(result),flush=True)
 return 0 if result["status"]=="PASS"else 2
if __name__=="__main__":
 signal.signal(signal.SIGTERM,interrupt)
 sys.exit(main())
