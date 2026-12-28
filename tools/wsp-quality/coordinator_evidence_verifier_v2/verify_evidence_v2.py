"""Read-only v2 evidence linker for the immutable, explicitly trusted v1 writer.

No old source, dependencies, workspace or journal is migrated or rewritten.
This verifies saved evidence linkage, not native execution anew or model quality.
"""
import argparse,contextlib,fcntl,hashlib,json,os,re,stat,struct,sys,time
from pathlib import Path
LIMIT=1<<20
DEP_PIN={"bytes":644,"sha256":"40c7ec24a25637b225d35f392b8e43fa7104f20d87e64b256271ac43029a9cb9"}
INPUT_PINS={
 "CURRENT_CANDIDATE.safetensors":{"bytes":9988,"sha256":"94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"},
 "ONE_SCORER_BIT_ENGINEERING_TARGET.safetensors":{"bytes":9988,"sha256":"2c8fe319f7e16c7848374eea6a8cbb073ecb0d9729daa2c9efdea6a82e781a3b"},
 "PARAMETER_TRANSACTION.so":{"bytes":17832,"sha256":"e0e6afb399f107f13763927d25551f23ce00ac95b059a0788565f6293bcbf96c"}}
HOST_SHA="22933aded875c129c404896233b7b33042e9a5aa66d0fd83fd0c4ecc9a001d8e"
SOURCE_PINS={
 "coordinator.py":{"bytes":25304,"sha256":"51f948b4db9031d815d55fa1c9f4b705bd60a81a40bf8c112993b26786cb528b"},
 "hia_backend.py":{"bytes":8842,"sha256":"6940c1acd5d7fc482be899dbe7c8763bed4aab3d17a5fa6c61c469fe677c702d"},
 "native_parameter_transaction.py":{"bytes":3025,"sha256":"dc965093951dbcf265b2ee52ab90f5b144a94bc2f3cbe653941fff0d830419cb"},
 "stored_patch_plan.py":{"bytes":8973,"sha256":"4fddc1aa2288efb30ee9c3afaa4e3573fb24c0ad1f2d20f054805cf7e6479b78"},
 "transaction_recovery.py":{"bytes":11443,"sha256":HOST_SHA}}
class EvidenceError(RuntimeError):
 def __init__(self,code,message):self.code=code;super().__init__(message)
def need(ok,code,message):
 if not ok:raise EvidenceError(code,message)
def encoded(x):return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def equal(a,b):return encoded(a)==encoded(b)
def unique(pairs):
 out={}
 for k,v in pairs:
  need(k not in out,"InvalidJSON","duplicate key");out[k]=v
 return out
def decode(b):
 try:return json.loads(b,object_pairs_hook=unique,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
 except (ValueError,UnicodeError) as e:raise EvidenceError("InvalidJSON","finite duplicate-free JSON required") from e
def u64(s):
 need(type(s) is str and re.fullmatch("0|[1-9][0-9]*",s) is not None,"InvalidGeneration","canonical generation")
 n=int(s);need(n<1<<64,"InvalidGeneration","u64 generation");return n
def hexid(x,n=32):return type(x) is str and re.fullmatch("[0-9a-f]{"+str(n)+"}",x) is not None
def read_file(path,missing=False):
 try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 except FileNotFoundError:
  if missing:return None
  raise
 try:
  a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=LIMIT,"InvalidFile","bounded independent regular file")
  chunks=[];total=0
  while True:
   b=os.read(fd,min(65536,LIMIT-total+1))
   if not b:break
   chunks.append(b);total+=len(b);need(total<=LIMIT,"InvalidFile","file grew")
  z=os.fstat(fd)
  need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"ChangedFile","read instability")
  return b"".join(chunks)
 finally:os.close(fd)
@contextlib.contextmanager
def read_locked(root):
 root=Path(root).absolute()
 need(root.resolve(strict=True)==root,"InvalidPath","no symlink traversal")
 s=root.stat();need(s.st_uid==os.getuid() and s.st_mode&0o077==0,"InvalidDirectory","owned private evidence directory")
 fd=os.open(root/"WRITER.lock",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  t=os.fstat(fd);need(stat.S_ISREG(t.st_mode) and t.st_nlink==1,"InvalidLock","independent existing lock")
  try:fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
  except BlockingIOError as e:raise EvidenceError("WriterBusy","evidence writer is active") from e
  yield root
 finally:os.close(fd)
def trusted_writer(source):
 source=Path(source).resolve(strict=True);raw=read_file(source/"DEPENDENCIES.json")
 need(identity(raw)==DEP_PIN,"UnsupportedWriter","old dependency identity not in fixed v2 trust profile")
 need(equal(decode(raw),{"schema":"hepta.wsp.research-coordinator-dependencies.v1","files":SOURCE_PINS}),"UnsupportedWriter","exact old dependency content")
 for name,pin in SOURCE_PINS.items():need(identity(read_file(source/name))==pin,"UnsupportedWriter","old source identity: "+name)
 return DEP_PIN.copy()
def kernel():
 return {**INPUT_PINS["PARAMETER_TRANSACTION.so"],"symbol":"wsp_f32_laya2379_transaction",
 "abi":"6u64 borrowed pointer/length words -> packed u64 status","required_lengths":[9988,9516,9516],"registered_mcp_tool":False}
def expected_plan(parent,target,wid,generation):
 body={"schema":"hepta.wsp.stored-f32-patch-plan.v1","workspace_id":wid,"expected_generation":generation,
  "parent":identity(parent),"candidate":identity(target),"header":identity(parent[:472]),
  "allowed_tensors":["model.scorer.1.A","model.scorer.1.B","model.scorer.3.A","model.scorer.3.B"],
  "protected_tensors":["model.act_head.2.A","model.act_head.2.B"],"protected_payload_range":[0,264],
  "changed_words":1,"changed_bytes":1,
  "patch_words":[{"payload_word_index":66,"tensor":"model.scorer.1.A","tensor_flat_index":0,
     "old_f32_le_hex":parent[736:740].hex(),"new_f32_le_hex":target[736:740].hex()}],
  "dependencies":DEP_PIN,"kernel":kernel(),"expected_native_calls":{"forward":1,"inverse_on_unproved_quality":1,"quality_gate":0},
  "quality_status":"unproved","promotion_supported":False,"research_only":True,
  "target_role":"new one-fraction-bit scorer perturbation; no historical-parent or model-quality claim",
  "planner_kind":"stored-parent-child-difference; not autonomous semantic optimization"}
 return {"plan_id":hashlib.sha256(encoded(body)).hexdigest(),**body}
def quality(files):
 raw=files.get("QUALITY_INPUT.private.json")
 if raw is None:return {"state":"unproved_missing_evidence","quality_proved":False,"input":None}
 data=decode(raw);negative=isinstance(data,dict) and data.get("status") in ("failed","not_qualified","rejected","unproved")
 return {"state":"unproved_external_negative" if negative else "unproved_external_assertion",
    "quality_proved":False,"input":identity(raw),"external_statement_not_verified":True}
def record_ref(files,name):return {"file":name,**identity(files[name])}
def receipt_check(r,sequence,parent,target,invocation,transaction):
 inp,out=(parent,target) if sequence==1 else (target,parent)
 expected={"schema":"hepta.wsp.laya-f32-durable-native-call.v1","adapter_invocation_id":invocation,
  "transaction_id":None if sequence==1 else transaction,"sequence":sequence,
  "operation":"forward" if sequence==1 else "inverse","native_sha256":kernel()["sha256"],"native_symbol":kernel()["symbol"],
  "packed_status":0,"abi_status":0,"core_status":0,"input_artifact":identity(inp),"expected_words":identity(inp[472:]),
  "replacement_words":identity(out[472:]),"output_artifact":identity(out),"read_only_inputs_preserved":True,"model_quality_evaluated":False}
 need(set(r)==set(expected)|{"argument_words_hex","recorded_unix_ns"},"NativeReceiptFields","native receipt fields")
 for k,v in expected.items():need(equal(r[k],v),"NativeReceiptBinding","native receipt "+k)
 need(type(r["recorded_unix_ns"]) is int and r["recorded_unix_ns"]>0,"NativeReceiptFields","recorded timestamp")
 words=r["argument_words_hex"]
 need(type(words) is list and len(words)==6 and all(hexid(w,16) for w in words),"NativeArguments","six exact u64 argument words")
 values=[int(w,16) for w in words]
 need(values[1::2]==[9988,9516,9516],"NativeArguments","fixed borrowed lengths")
 need(all(v>0 and v+n<1<<64 for v,n in zip(values[::2],values[1::2])),"NativeArguments","nonzero finite ranges")

def verify_complete(marker,row,files,modes,parent,target):
 def doc(name):
  need(name in files,"MissingCompleteEvidence",name)
  value=decode(files[name]);need(type(value) is dict,"InvalidDocument",name);return value
 plan=doc("PLAN.private.json")
 want=expected_plan(parent,target,marker["workspace_id"],str(u64(row["generation"])-1))
 need(equal(plan,want) and plan["plan_id"]==row["plan_id"],"PlanBinding","exact v1 plan reconstruction")
 need(files.get("STORED_PLAN")==files["PLAN.private.json"],"PlanBinding","workspace and trial plan raw bytes")
 cb=doc("COORDINATOR_BINDING.private.json")
 expected_cb={"schema":"hepta.wsp.research-coordinator-trial-binding.v1",
  "workspace_id":marker["workspace_id"],"generation":row["generation"],"plan_id":plan["plan_id"],
  "plan":identity(files["PLAN.private.json"]),"dependencies":DEP_PIN,
  "parent":identity(parent),"candidate":identity(target),"kernel":kernel(),
  "journal_owner":"unchanged host RecoveryStore; file publication and durability are host operations",
  "quality_evaluation_supported":False,"production_installation_supported":False}
 need(equal(cb,expected_cb),"CoordinatorBinding","workspace/generation/plan/dependency linkage")
 journal=doc("JOURNAL.json");transaction=journal.get("transaction_id")
 need(hexid(transaction),"JournalBinding","transaction ID")
 snapshots={role:{"file":role+"-"+identity(data)["sha256"]+".snapshot",**identity(data)}
            for role,data in (("parent",parent),("candidate",target))}
 expected_j={"schema":"hepta.wsp.recovery-journal.v1","transaction_id":transaction,
    "phase":"rolled_back",**snapshots,"last_recovery_backend":"already_parent"}
 need(equal(journal,expected_j),"JournalBinding","completed final journal")
 for role,data in (("parent",parent),("candidate",target)):
  name=snapshots[role]["file"]
  need(files.get(name)==data and modes.get(name)==0o400,"SnapshotBinding",role+" immutable snapshot")
 need(files.get("ACTIVE.safetensors")==parent,"ActiveBinding","complete active preimage")
 names=sorted(n for n in files if re.fullmatch("HIA_CALL_[0-9]{4}\\.private\\.json",n))
 need(names==["HIA_CALL_0001.private.json","HIA_CALL_0002.private.json"],"NativeReceiptCount","exactly two saved native receipts")
 refs=[record_ref(files,n) for n in names]
 hb=doc("HIA_BINDING.private.json");invocation=hb.get("adapter_invocation_id")
 need(hexid(invocation),"HiaBinding","adapter invocation identity")
 expected_hb={"schema":"hepta.wsp.laya-f32-durable-binding.v1","adapter_invocation_id":invocation,
   "transaction_id":transaction,"journal_owner":"unchanged host RecoveryStore","journal_owner_source_sha256":HOST_SHA,
   "parent_role":"observed current adapter preimage; target is a newly constructed one-word engineering perturbation",
   "parent_snapshot":snapshots["parent"],"candidate_snapshot":snapshots["candidate"],
   "forward_native_receipt":refs[0],"parameter_native":INPUT_PINS["PARAMETER_TRANSACTION.so"],
   "publication_scope":"isolated temporary engineering trial; no adoption API",
   "quality_evaluated":False,"complete_historical_parent_claimed":False}
 need(equal(hb,expected_hb),"HiaBinding","native ownership/snapshot/forward-reference linkage")
 for i,name in enumerate(names,1):receipt_check(doc(name),i,parent,target,invocation,transaction)
 q=quality(files)
 expected_decision={"schema":"hepta.wsp.research-coordinator-quality-decision.v1","transaction_id":transaction,**q,
   "decision":"rollback_required_quality_unproved","native_quality_gate_calls":0,
   "model_forward_calls":0,"quality_acceptance_supported":False}
 need(equal(doc("QUALITY_DECISION.private.json"),expected_decision),"QualityBinding","unproved quality ownership and supplied input")
 restored={"status":"rolled_back","previous_phase":"published","backend":"provided_exact_parent","active_changed":True,
    "active":identity(parent),"complete_parent_bytes_equal":True}
 expected_result={"schema":"hepta.wsp.research-coordinator-trial-result.v1","plan_id":plan["plan_id"],
    "generation":row["generation"],"outcome":"rolled_back_unproved","quality":q,"active":identity(parent),
    "complete_parent_bytes_equal":True,"native_calls":{"parameter":2,"quality":0,"model_forward":0},
    "native_inverse_publication":restored,"native_receipt_files":refs,"journal":identity(files["JOURNAL.json"]),
    "journal_owner":"host RecoveryStore","persistent_file_transaction_is_pure_HIA":False}
 need(equal(doc("CLI_RESULT.private.json"),expected_result),"ResultBinding","result journal/receipt identities and trial ownership")
 events=[decode(line) for line in files.get("EVENTS.jsonl",b"").splitlines()]
 expected_events=[
  {"event":"prepared","transaction_id":transaction,"parent":identity(parent),"candidate":identity(target)},
  {"event":"hia_backend_bound","transaction_id":transaction,"adapter_invocation_id":invocation,"forward_native_receipt":refs[0]},
  {"event":"published","transaction_id":transaction,"active":identity(target)},
  {"event":"coordinator_quality_unproved","plan_id":plan["plan_id"],"decision":expected_decision},
  {"event":"parent_restored","transaction_id":transaction,**restored},
  {"event":"parent_restored","transaction_id":transaction,"status":"rolled_back","previous_phase":"rolled_back",
   "backend":"already_parent","active_changed":False,"active":identity(parent),"complete_parent_bytes_equal":True}]
 need(equal(events,expected_events),"EventBinding","six ordered events and both restoration steps")
 return {"trial":row["trial"],"generation":row["generation"],"status":"verified_complete_saved_binding",
  "plan":identity(files["PLAN.private.json"]),"journal":identity(files["JOURNAL.json"]),
  "coordinator_binding":identity(files["COORDINATOR_BINDING.private.json"]),
  "hia_binding":identity(files["HIA_BINDING.private.json"]),"native_receipts":refs,
  "saved_native_receipt_count":2,"recorded_call_count_is_complete_for_this_writer_cycle":True,
  "complete_parent_bytes_equal":True,"quality_proved":False,"new_native_calls":0}

def verify_partial(row,files):
 names=sorted(n for n in files if re.fullmatch("HIA_CALL_[0-9]{4}\\.private\\.json",n))
 need(len(names)<=2,"PartialReceiptCount","bounded partial receipt set")
 well_formed=[]
 for name in names:
  r=decode(files[name])
  need(type(r) is dict and r.get("schema")=="hepta.wsp.laya-f32-durable-native-call.v1","PartialReceiptFormat","saved receipt schema")
  need(r.get("operation") in ("forward","inverse") and r.get("native_sha256")==kernel()["sha256"],
       "PartialReceiptFormat","saved receipt native identity")
  well_formed.append(record_ref(files,name))
 return {"trial":row["trial"],"generation":row["generation"],"status":"incomplete_saved_binding",
  "saved_receipt_files":well_formed,"saved_receipt_count_lower_bound":len(well_formed),
  "recorded_call_count_is_complete_for_this_writer_cycle":False,"ownership_linkage_complete":False,
  "missing_evidence_reconstructed":False,"quality_proved":False,"new_native_calls":0,
  "scope":"Partial/recovered/abandoned trials do not receive a complete binding verdict; a native call may precede its durable receipt."}

def state_check(state,marker):
 need(type(state) is dict and set(state)=={"schema","workspace_id","generation","history","pending_trial"},"StateBinding","state fields")
 need(state["schema"]=="hepta.wsp.research-coordinator-state.v1" and state["workspace_id"]==marker["workspace_id"],"StateBinding","state identity")
 hist=state["history"];pending=state["pending_trial"];gen=u64(state["generation"])
 need(type(hist) is list and len(hist)<=64 and gen==len(hist)+(pending is not None),"StateBinding","generation accounting")
 for i,row in enumerate(hist+([] if pending is None else [pending]),1):
  need(type(row) is dict and set(row)=={"trial","plan_id","generation","outcome"},"StateBinding","trial reference fields")
  need(hexid(row["plan_id"],64) and row["generation"]==str(i),"StateBinding","ordered generation")
  need(row["trial"]==f"trial-{i:020d}-{row['plan_id'][:16]}","StateBinding","owned trial basename")
  need(row["outcome"] in ("reserved","rolled_back_unproved","recovered_unproved","abandoned_before_publish"),"StateBinding","known outcome")
  if i<=len(hist):need(row["outcome"]!="reserved","StateBinding","reserved history entry")
 if pending is not None:need(pending["outcome"]=="reserved","StateBinding","pending outcome")
 return hist+([] if pending is None else [pending])

def verify_workspace(workspace,source):
 trusted_writer(source)
 with read_locked(workspace) as root:
  marker=decode(read_file(root/"RESEARCH_WORKSPACE.json"))
  need(type(marker) is dict and set(marker)=={"schema","workspace_id","parent","candidate","kernel","dependencies","research_only","promotion_supported","created_ns"},"WorkspaceBinding","marker fields")
  need(hexid(marker["workspace_id"]),"WorkspaceBinding","workspace ID")
  u64(marker["created_ns"])
  expected_marker={"schema":"hepta.wsp.research-workspace.v1","workspace_id":marker["workspace_id"],
   "parent":INPUT_PINS["CURRENT_CANDIDATE.safetensors"],"candidate":INPUT_PINS["ONE_SCORER_BIT_ENGINEERING_TARGET.safetensors"],
   "kernel":kernel(),"dependencies":DEP_PIN,"research_only":True,"promotion_supported":False,"created_ns":marker["created_ns"]}
  need(equal(marker,expected_marker),"WorkspaceBinding","trusted immutable v1 marker")
  inputs={n:read_file(root/"inputs"/n) for n in INPUT_PINS}
  for n,p in INPUT_PINS.items():need(identity(inputs[n])==p,"InputBinding",n)
  parent=inputs["CURRENT_CANDIDATE.safetensors"];target=inputs["ONE_SCORER_BIT_ENGINEERING_TARGET.safetensors"]
  need(read_file(root/"CURRENT.safetensors")==parent,"CurrentBinding","bound preimage")
  state=decode(read_file(root/"COORDINATOR_STATE.json"));rows=state_check(state,marker)
  results=[]
  for row in rows:
   trial=root/"trials"/row["trial"]
   if not trial.exists():
    need(row["outcome"]!="rolled_back_unproved","MissingCompleteEvidence","missing completed trial directory")
    results.append(verify_partial(row,{}));continue
   need(trial.resolve(strict=True)==trial,"InvalidPath","trial path")
   complete=row["outcome"]=="rolled_back_unproved"
   lock_exists=(trial/"WRITER.lock").exists()
   need(lock_exists or not complete,"MissingCompleteEvidence","missing completed trial lock")
   with read_locked(trial) if lock_exists else contextlib.nullcontext(trial):
    files={};modes={}
    for f in trial.iterdir():
     need(f.is_file(),"InvalidFile","only regular trial evidence entries")
     files[f.name]=read_file(f);modes[f.name]=f.stat().st_mode&0o777
    if complete:
     files["STORED_PLAN"]=read_file(root/"plans"/(row["plan_id"]+".private.json"))
     results.append(verify_complete(marker,row,files,modes,parent,target))
    else:results.append(verify_partial(row,files))
  complete=bool(results) and all(r["status"]=="verified_complete_saved_binding" for r in results)
  return {"schema":"hepta.wsp.coordinator-readonly-evidence-verifier.v2",
   "status":"verified_complete_saved_binding" if complete else "incomplete_or_no_completed_trial",
   "writer_profile":"immutable engineering writer v1","writer_dependencies":DEP_PIN,
   "verifier_mode":"separate read-only v2; no source or workspace migration","workspace_id":marker["workspace_id"],
   "generation":state["generation"],"trials":results,"new_native_calls":0,"model_calls":0,"quality_proved":False,
   "mathematical_or_hardware_execution_proof":False,
   "scope":"Cross-file integrity/ownership linkage of saved artifacts under the fixed writer-source trust profile; not proof against a hostile evidence owner."}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--workspace",required=True);p.add_argument("--v1-source",required=True)
 a=p.parse_args();t=time.process_time()
 try:
  out=verify_workspace(a.workspace,a.v1_source);code=0 if out["status"]=="verified_complete_saved_binding" else 4
 except (EvidenceError,OSError) as e:
  out={"schema":"hepta.wsp.coordinator-readonly-evidence-verifier.v2","status":"rejected",
       "error":{"code":getattr(e,"code",type(e).__name__),"message":str(e)},"new_native_calls":0,"quality_proved":False};code=3
 out["verification_body_CPU_seconds"]=time.process_time()-t
 print(json.dumps(out,sort_keys=True,allow_nan=False));return code
if __name__=="__main__":raise SystemExit(main())
