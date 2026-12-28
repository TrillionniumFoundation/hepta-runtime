"""Read-only checks of old evidence plus in-memory malformed-link controls."""
import argparse,copy,hashlib,json,os,resource,subprocess,sys,time
from pathlib import Path
import verify_evidence_v2 as v
def put(p,d):
 b=d if isinstance(d,bytes) else (json.dumps(d,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
 with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def manifest(root):
 return {p.relative_to(root).as_posix():{"identity":v.identity(p.read_bytes()),"mode":p.stat().st_mode&0o777,
          "mtime_ns":str(p.stat().st_mtime_ns)} for p in root.rglob("*") if p.is_file()}
def main():
 p=argparse.ArgumentParser();p.add_argument("--workspace",required=True);p.add_argument("--v1-source",required=True);p.add_argument("--output",required=True)
 a=p.parse_args();root=Path(a.workspace).resolve(strict=True);source=Path(a.v1_source).resolve(strict=True)
 out=Path(a.output).absolute();out.mkdir(mode=0o700)
 start=time.process_time();before=manifest(root);source_before={n:v.identity((source/n).read_bytes()) for n in [*v.SOURCE_PINS,"DEPENDENCIES.json"]}
 cases=[];cmd=[sys.executable,str(Path(__file__).with_name("verify_evidence_v2.py")),"--workspace",str(root),"--v1-source",str(source)]
 ru=resource.getrusage(resource.RUSAGE_CHILDREN);t=time.monotonic()
 r=subprocess.run(cmd,capture_output=True,timeout=30,env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
 re=resource.getrusage(resource.RUSAGE_CHILDREN)
 put(out/"ACTUAL_VERIFY.stdout.private.json",r.stdout);put(out/"ACTUAL_VERIFY.stderr.private.log",r.stderr)
 put(out/"ACTUAL_VERIFY.invocation.private.json",{"argv":cmd,"exit_code":r.returncode,"complete_child_CPU_seconds":re.ru_utime+re.ru_stime-ru.ru_utime-ru.ru_stime,"complete_child_wall_seconds":time.monotonic()-t})
 assert r.returncode==0 and r.stderr==b""
 result=json.loads(r.stdout);assert result["status"]=="verified_complete_saved_binding" and result["new_native_calls"]==0
 cases.append({"name":"actual_v1_complete_linkage","status":"passed","new_native_calls":0})
 marker=v.decode((root/"RESEARCH_WORKSPACE.json").read_bytes());state=v.decode((root/"COORDINATOR_STATE.json").read_bytes());row=state["history"][0]
 trial=root/"trials"/row["trial"]
 files={p.name:p.read_bytes() for p in trial.iterdir() if p.is_file()}
 files["STORED_PLAN"]=(root/"plans"/(row["plan_id"]+".private.json")).read_bytes()
 modes={p.name:p.stat().st_mode&0o777 for p in trial.iterdir() if p.is_file()}
 parent=(root/"inputs/CURRENT_CANDIDATE.safetensors").read_bytes();target=(root/"inputs/ONE_SCORER_BIT_ENGINEERING_TARGET.safetensors").read_bytes()
 changes=[
  ("coordinator_generation","COORDINATOR_BINDING.private.json",lambda d:d.update(generation="2"),"CoordinatorBinding"),
  ("hia_transaction","HIA_BINDING.private.json",lambda d:d.update(transaction_id="0"*32),"HiaBinding"),
  ("inverse_adapter_invocation","HIA_CALL_0002.private.json",lambda d:d.update(adapter_invocation_id="0"*32),"NativeReceiptBinding"),
  ("forward_requires_null_transaction","HIA_CALL_0001.private.json",lambda d:d.update(transaction_id="0"*32),"HiaBinding"),
  ("inverse_expected_payload","HIA_CALL_0002.private.json",lambda d:d.update(expected_words=v.identity(parent[472:])),"NativeReceiptBinding"),
  ("quality_transaction","QUALITY_DECISION.private.json",lambda d:d.update(transaction_id="0"*32),"QualityBinding"),
  ("result_journal_reference","CLI_RESULT.private.json",lambda d:d.update(journal={"bytes":544,"sha256":"0"*64}),"ResultBinding"),
  ("result_receipt_reference","CLI_RESULT.private.json",lambda d:d["native_receipt_files"][1].update(sha256="0"*64),"ResultBinding")]
 mutations=[]
 for name,file,change,expected in changes:
  altered=dict(files);obj=v.decode(altered[file]);change(obj);altered[file]=v.encoded(obj)
  try:v.verify_complete(marker,row,altered,modes,parent,target)
  except v.EvidenceError as e:
   assert e.code==expected,(name,e.code,expected);cases.append({"name":name,"status":"rejected_as_expected","code":e.code,"new_native_calls":0})
  else:raise AssertionError(name+" was accepted")
  mutations.append({"name":name,"file":file,"mutated_bytes":altered[file].decode(),"expected_error":expected})
 # Preserve forward reference integrity so this case specifically reaches null ownership validation.
 altered=dict(files);forward=v.decode(altered["HIA_CALL_0001.private.json"]);forward["transaction_id"]="0"*32
 altered["HIA_CALL_0001.private.json"]=v.encoded(forward)
 binding=v.decode(altered["HIA_BINDING.private.json"]);binding["forward_native_receipt"]=v.record_ref(altered,"HIA_CALL_0001.private.json")
 altered["HIA_BINDING.private.json"]=v.encoded(binding)
 try:v.verify_complete(marker,row,altered,modes,parent,target)
 except v.EvidenceError as e:
  assert e.code=="NativeReceiptBinding";cases.append({"name":"forward_null_after_rebound_hash","status":"rejected_as_expected","code":e.code,"new_native_calls":0})
 else:raise AssertionError("forward ownership was accepted")
 mutations.append({"name":"forward_null_after_rebound_hash","files":{n:altered[n].decode() for n in ("HIA_CALL_0001.private.json","HIA_BINDING.private.json")},"expected_error":"NativeReceiptBinding"})
 altered=dict(files);events=[v.decode(x) for x in altered["EVENTS.jsonl"].splitlines()]
 events[-1]["backend"]="host_snapshot";altered["EVENTS.jsonl"]=b"".join(v.encoded(x) for x in events)
 try:v.verify_complete(marker,row,altered,modes,parent,target)
 except v.EvidenceError as e:
  assert e.code=="EventBinding";cases.append({"name":"final_restore_event","status":"rejected_as_expected","code":e.code,"new_native_calls":0})
 else:raise AssertionError("event alteration was accepted")
 mutations.append({"name":"final_restore_event","file":"EVENTS.jsonl","mutated_bytes":altered["EVENTS.jsonl"].decode(),"expected_error":"EventBinding"})
 for name,partial,count in [("missing_all_partial",{},0),("forward_only_partial",{"HIA_CALL_0001.private.json":files["HIA_CALL_0001.private.json"]},1)]:
  answer=v.verify_partial({**row,"outcome":"reserved"},partial)
  assert answer["status"]=="incomplete_saved_binding" and answer["saved_receipt_count_lower_bound"]==count and not answer["recorded_call_count_is_complete_for_this_writer_cycle"]
  cases.append({"name":name,"status":"incomplete_as_expected","saved_receipt_count_lower_bound":count,"new_native_calls":0})
 assert manifest(root)==before
 assert {n:v.identity((source/n).read_bytes()) for n in source_before}==source_before
 assert "ctypes" not in sys.modules and "native_parameter_transaction" not in sys.modules and "hia_backend" not in sys.modules
 put(out/"MUTATIONS.private.json",mutations)
 put(out/"SOURCE_AND_WORKSPACE_UNCHANGED.private.json",{"workspace":before,"source":source_before})
 final={"schema":"hepta.wsp.coordinator-readonly-verifier-qualification.v2","status":"passed","cases":cases,
  "case_count":len(cases),"actual_v1_readonly_CLI_invocations":1,"new_native_calls":0,"new_model_calls":0,
  "old_workspace_bytes_modes_mtimes_unchanged":True,"old_writer_source_and_dependency_bytes_unchanged":True,
  "trusted_writer_dependencies":v.DEP_PIN,"quality_proved":False,
  "verifier":v.identity(Path(v.__file__).read_bytes()),
  "qualifier_body_CPU_seconds_excludes_child":time.process_time()-start,
  "negative_cases_are_in_memory_metadata_controls_not_new_runtime_failures":True,
  "independent_reviewer":False,"scope":"Saved linkage only; no new native, interrupted-runtime, mathematical or model-quality proof"}
 put(out/"RESULT.public.json",final);print(json.dumps({"status":"passed","cases":len(cases),"new_native_calls":0,"result":v.identity((out/"RESULT.public.json").read_bytes())},sort_keys=True))
if __name__=="__main__":main()
