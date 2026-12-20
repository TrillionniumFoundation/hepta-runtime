"""Continue the one already-patched failed owner workflow; never patch again."""
from pathlib import Path
import argparse,hashlib,json,os,resource,stat,sys,time,traceback,zipfile
sys.dont_write_bytecode=True
START=time.monotonic();CPU=time.process_time()
KEY="wsp601614-belief49-quality-rollback-schema-continuation-20261220-v2"
PARENT_KEY="wsp601614-belief49-quality-failure-rollback-20261220-v1"
OLD=Path("/home/qian-qi/.local/state/hepta-research/wsp601614-belief49-failure-rollback-20261220-v1")
ROOT=OLD/"schema-continuation-v2"
BASE_DRIVER_SHA="dd71e750ad0b809b4be40bfa27e35487112a5bea677e87e0ddb94d8c8cd8d6ca"
def need(v,m):
 if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def write(path,value):
 raw=value if isinstance(value,bytes) else enc(value)
 with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
def read(path,cap):
 need(path.is_absolute() and path.resolve()==path and not path.is_symlink(),"canonical regular file")
 a=path.stat();need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=cap,"bounded single-link file")
 with path.open("rb") as f:b=f.read(cap+1)
 z=path.stat();fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")
 need(len(b)==a.st_size and tuple(getattr(a,k) for k in fields)==tuple(getattr(z,k) for k in fields),"stable complete read")
 return b
def pinned(path,pin,cap=1<<20):
 b=read(path,cap);need((len(b),sha(b))==(pin["bytes"],pin["sha256"]),"pinned original bytes "+str(path));return b
def verify_prefix(p,require_exact_inventory):
 expected={v["path"] for v in p["original_root_prefix"]}
 if require_exact_inventory:
  actual={str(f.relative_to(OLD)) for f in OLD.rglob("*") if f.is_file() and ROOT not in f.parents}
  need(actual==expected,"exact original root before continuation; no hidden prior continuation")
 for v in p["original_root_prefix"]:
  relative=Path(v["path"]);need(not relative.is_absolute() and ".." not in relative.parts,"confined old prefix")
  pinned(OLD/relative,v,128<<20 if v["path"]=="executed-mcp" else 8<<20)
def archive_all(out,quiescent):
 files=[];total=0;binary=OLD/"executed-mcp"
 for path in sorted(OLD.rglob("*")):
  if not path.is_file() or path==binary:continue
  raw=read(path,8<<20);total+=len(raw);need(total<=16<<20,"retained complete old/new small-file cap")
  files.append((str(path.relative_to(OLD)),raw))
 manifest={"schema":"hepta.b49-quality-owner-continuation-complete-archive.v2","key":KEY,"parent_key":PARENT_KEY,
  "original_failed_state_preserved":True,"quiescent":quiescent,"may_be_incomplete_snapshot_if_unknown":not quiescent,
  "excluded":"Only the original94MB executed binary; full before/after SHA is required",
  "files":[{"path":n,"bytes":len(b),"sha256":sha(b)} for n,b in files]}
 target=ROOT/"CONTINUATION_OUTPUTS.private.zip"
 with zipfile.ZipFile(target,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for n,b in files:z.writestr(n,b)
  z.writestr("ARCHIVE_MANIFEST.json",enc(manifest))
 with zipfile.ZipFile(target) as z:
  need(len(z.namelist())==len(files)+1,"complete combined archive")
  for n,b in files:need(z.read(n)==b,"combined complete retained bytes")
 b=read(target,16<<20)
 return {"path":str(target),"bytes":len(b),"sha256":sha(b),"members":len(files)+1,"quiescent":quiescent,"all_bytes_verified":True}

def main():
 ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--sha256",required=True);args=ap.parse_args()
 protocol_path=Path(args.protocol);raw=read(protocol_path,65536);need(sha(raw)==args.sha256,"frozen continuation protocol")
 p=json.loads(raw);need(p["schema"]=="hepta.b49-quality-owner-continuation.v2" and p["key"]==KEY and p["parent_key"]==PARENT_KEY,"explicit stage lineage")
 assets=ROOT/"assets";out=ROOT/"output"
 need(protocol_path==assets/"PROTOCOL_FROZEN.json" and Path(__file__).resolve()==assets/"continue_failed_owner.py","fixed continuation entry")
 os.umask(0o077);out.mkdir(mode=0o700,exist_ok=False)
 write(out/"CLAIM.json",{"key":KEY,"parent_key":PARENT_KEY,"protocol_sha256":args.sha256,"pid":os.getpid(),
  "automatic_retry":False,"original_patch_will_not_be_dispatched":True})
 counts={"MCP_launch_attempts":0,"MCP_initialized":0,"new_tool_started":0,"new_tool_returned":0,"new_native49_receipts":0,
  "original_patch_receipt_reverified":0,"saved_quality_attempts":0,"saved_quality_completed":0,"saved_quality_rows":0,
  "new_patch_calls":0,"new_models_argmax_DP_optimizer_builds":0}
 result={"schema":"hepta.b49-quality-owner-continuation-result.v2","key":KEY,"parent_key":PARENT_KEY,"passed":False,
  "original_failure_preserved":True,"production_admission":False,"incumbent_pointer_modified":False,
  "crash_recovery_claimed":False,"quality_or_NDU_admission":False,"automatic_retry":False}
 client=None;closed=None;group=None;source_bytes={};old_inputs={};error=None;prefix_after=False
 try:
  need(p["maximum_new_native_batches"]==1 and p["maximum_new_tools"]==1 and p["maximum_saved_quality_validations"]==1
   and p["maximum_new_patch_calls"]==0,"one remaining inverse only")
  for spec in p["assets"]:source_bytes[spec["path"]]=pinned(assets/spec["path"],spec)
  need(set(source_bytes)=={f.name for f in assets.iterdir()}-{"PROTOCOL_FROZEN.json"},"complete new source inventory")
  opraw=pinned(OLD/"assets/PROTOCOL_FROZEN.json",p["original_protocol"],65536);op=json.loads(opraw)
  need(op["key"]==PARENT_KEY,"exact original workflow identity")
  base_path=OLD/"assets/run_b49_quality_rollback.py";base_source=read(base_path,65536)
  need(sha(base_source)==BASE_DRIVER_SHA,"exact original already executed helper source")
  base={"__name__":"_retained_owner_helpers_only","__file__":str(base_path)}
  exec(compile(base_source,str(base_path),"exec"),base)
  base.pop("main",None)
  base.update(KEY=KEY,OUT=out,START=START,CPU=CPU)
  group,limits=base["environment"]();write(out/"OBSERVED_RESOURCE_ENVELOPE.json",limits)
  verify_prefix(p,True)
  for spec in op["assets"]:old_inputs[spec["path"]]=pinned(OLD/"assets"/spec["path"],spec)
  original_result=json.loads(pinned(OLD/"output/RESULT.json",p["original_failed_result"]))
  original_complete=json.loads(pinned(OLD/"COMPLETION_RECEIPT.json",p["original_failed_completion"]))
  need(original_result["passed"] is False and original_result["sources_unchanged"] is True
   and original_result["error"]["message"]=="complete bound row provenance"
   and original_result["close"]["graceful_exit"] is True and original_complete["passed"] is False,
   "original known failed validator and normal MCP EOF")
  need(original_result["counts"]["tool_calls_returned"]==original_result["counts"]["native_patch_receipts_verified"]==1
   and original_result["counts"]["saved_quality_validation_attempts"]==1
   and original_result["counts"]["saved_quality_validation_completed"]==0,"prior exact effects not replayed")
  original_call=json.loads(pinned(OLD/"output/CALL_01.returned.private.json",p["original_patch_call"]))
  patched=original_call["parsed"];parent=old_inputs["BP4.safetensors"];candidate=old_inputs["CANDIDATE_B49.safetensors"]
  need(patched["artifact_id"]==p["original_candidate_artifact_id"] and patched["sha256"]==op["candidate_sha256"],"original exact existing artifact")
  first=base["verify_owner"](patched,candidate,op["parent_sha256"],op,OLD/"state")
  counts["original_patch_receipt_reverified"]=1
  original_request=json.loads(pinned(OLD/"output/PATCH_REQUEST_FROZEN.private.json",p["original_patch_request"]))
  need(first["request"]==original_request,"original forward request remains exact")
  # Corrected saved-data validation follows verification of the already created artifact.
  qns={"__name__":"_pinned_schema_corrected_quality"}
  exec(compile(source_bytes["validate_saved_quality_v2.py"],str(assets/"validate_saved_quality_v2.py"),"exec"),qns)
  counts["saved_quality_attempts"]+=1
  write(out/"QUALITY_VALIDATION_INTENT.json",{"ordinal_in_continuation":1,"prior_partial_attempts":1,
   "artifact_id":patched["artifact_id"],"candidate_sha256":op["candidate_sha256"],
   "original_result_sha256":sha(old_inputs["PAIRED2288_RESULT.json"]),"completed":False})
  quality=qns["validate_saved_quality"](old_inputs,op,read(Path(patched["artifact_path"]),32768),patched["artifact_id"])
  counts["saved_quality_completed"]=1;counts["saved_quality_rows"]=quality["new_integer_rows_validated"]
  write(out/"QUALITY_VALIDATION_RESULT.json",quality);result["quality_decision"]=quality
  if quality["decision"]=="rollback":
   need(quality["complete_binding_verified"] is True and quality["label_gate_passed"] is False,
    "one inverse requires verified actual saved-quality rejection")
   write(out/"RESTORE_DECISION.json",{"decision":"rollback","conditional_on_verified_quality_failure":True,
    "artifact_id":patched["artifact_id"],"quality_result_sha256":sha(enc(quality)),"computed_gates":quality["gates"],
    "computed_regressions":quality["summary"]["regressions"],"parent_failed_key":PARENT_KEY,
    "original_patch_repeated":False,"unconditional_cleanup_restore":False})
   class OneRemainingMcp(base["RecordedMcp"]):
    def request(self,method,params):
     need(self.sequence<3,"initialize/catalog/one-inverse three request cap")
     return super().request(method,params)
   counts["MCP_launch_attempts"]+=1
   client=OneRemainingMcp(OLD/"executed-mcp",OLD/"CONFIG.private.json",out/"MCP.stderr")
   counts["MCP_initialized"]=1
   catalog=client.request("tools/list",{});entries={x["name"]:x for x in catalog["tools"]}
   need("weight_cohort_restore" in entries,"same actual registered inverse")
   schema=entries["weight_cohort_restore"]["inputSchema"]
   need(schema.get("additionalProperties") is False and
    not any(k in schema["properties"] for k in ("kernel_path","profile_path","weight_cohort_hia")),
    "same closed original owner inverse schema")
   write(out/"ORIGINAL_RESTORE_CATALOG.json",entries["weight_cohort_restore"])
   inverse={"request_id":op["restore_request_id"],"artifact_id":patched["artifact_id"]}
   row={"tool":"weight_cohort_restore","arguments":inverse,"parent_key":PARENT_KEY}
   counts["new_tool_started"]+=1;write(out/"REMAINING_INVERSE.started.private.json",row)
   try:
    answer=client.request("tools/call",{"name":"weight_cohort_restore","arguments":inverse})
    counts["new_tool_returned"]+=1;row["response"]=answer
    need(not answer.get("isError"),"remaining inverse succeeded")
    restored=json.loads(answer["content"][0]["text"]);row["parsed"]=restored
   finally:write(out/"REMAINING_INVERSE.returned.private.json",row)
   second=base["verify_owner"](restored,parent,op["candidate_sha256"],op,OLD/"state")
   need(second["parent_artifact_id"]==patched["artifact_id"] and second["restored_source_sha256"]==op["parent_sha256"],
    "same original artifact lineage")
   need(restored["global_budget"]==patched["global_budget"],"same exact native inverse norm")
   inverse_expected=json.loads(json.dumps(original_request))
   inverse_expected.update(request_id=op["restore_request_id"],path=patched["artifact_path"],expected_sha256=op["candidate_sha256"])
   for member in inverse_expected["members"]:
    for edit in member["edits"]:edit["expected_hex"],edit["replacement_hex"]=edit["replacement_hex"],edit["expected_hex"]
   need(second["request"]==inverse_expected,"exact canonical original-owner inverse, original identity retained")
   counts["new_native49_receipts"]=1
   need(read(Path(patched["artifact_path"]),32768)==candidate,"original candidate retained byte-identically")
   need(read(OLD/"assets/BP4.safetensors",32768)==parent,"original parent file unchanged")
   need(client.sequence==3,"only three fixed continuation RPCs")
   write(out/"ROLLBACK_COMMITTED.json",{"parent_failed_key":PARENT_KEY,"candidate_artifact_id":patched["artifact_id"],
    "restored_artifact_id":restored["artifact_id"],"restored_sha256":sha(parent),"full_BP4_bytes_equal":True,
    "original_candidate_immutable":True,"incumbent_pointer_modified":False})
   result.update(passed=True,quality_failure_triggered_inverse=True,restored_artifact_id=restored["artifact_id"],
    candidate_artifact_id=patched["artifact_id"],full_restored_BP4_bytes_equal=True,
    original_candidate_retained=True,new_patch_calls=0,
    cumulative_native49_batches=2,cumulative_MCP_sessions=2,cumulative_saved_quality_attempts=2,
    cumulative_completed_saved_quality_validations=1)
  elif quality["decision"]=="retain_immutable_research_artifact":
   need(quality["label_gate_passed"] is True,"passed saved-label gate needed for retaining")
   result.update(passed=False,unexpected_fixed_receipt_outcome=True,no_inverse_dispatched=True)
  else:raise ValueError("unknown quality decision; no inverse")
 except BaseException as ex:
  error={"type":type(ex).__name__,"message":str(ex),"traceback":traceback.format_exc()};result["passed"]=False
 finally:
  if client is not None:
   try:closed=client.close()
   except BaseException as ex:result["passed"]=False;result["close_error"]={"type":type(ex).__name__,"message":str(ex)}
  try:
   verify_prefix(p,False);prefix_after=True
   for spec in p["assets"]:need(pinned(assets/spec["path"],spec)==source_bytes[spec["path"]],"new sources unchanged")
   need(read(protocol_path,65536)==raw,"continuation protocol unchanged")
  except BaseException as ex:result["passed"]=False;result["pin_error"]={"type":type(ex).__name__,"message":str(ex)}
 result.update(error=error,close=closed,counts=counts,all65_original_prefix_files_unchanged=prefix_after,
  parent_CPU_seconds=time.process_time()-CPU,wall_seconds=time.monotonic()-START,
  reaped_MCP_child_CPU_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
  parent_maxrss_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
  original_failed_result_sha256=p["original_failed_result"]["sha256"])
 if closed is None or not closed.get("graceful_exit") or counts["new_native49_receipts"]!=1:result["passed"]=False
 if group is not None:
  try:result["cgroup_snapshot_before_archive"]={n:(group/n).read_text() for n in ("cpu.stat","memory.peak","pids.current")}
  except BaseException as ex:result["passed"]=False;result["resource_readback_error"]=str(ex)
 write(out/"RESULT.json",result)
 try:
  quiescent=bool(closed is not None and closed.get("graceful_exit")) or counts["MCP_launch_attempts"]==0
  archive=archive_all(out,quiescent);write(ROOT/"CONTINUATION_OUTPUT_ARCHIVE_RECEIPT.json",archive)
 except BaseException as ex:
  archive=None;write(ROOT/"ARCHIVE_FAILURE.json",{"error":str(ex),"original_and_continuation_files_retained":True})
 good=bool(result["passed"] and archive is not None and archive["quiescent"] and archive["all_bytes_verified"])
 completion={"key":KEY,"parent_failed_key":PARENT_KEY,"passed":good,"functional_result_passed":result["passed"],
  "counts":counts,"error":error,"archive":archive,"result_path":str(out/"RESULT.json")}
 write(ROOT/"CONTINUATION_COMPLETION_RECEIPT.json",completion);print(json.dumps(completion,sort_keys=True),flush=True)
 return 0 if good else 2
if __name__=="__main__":sys.exit(main())

