"""Audit saved r4 norm90 bytes only; no SDK, compiler, VM, native or model entry."""
import sys,time,signal,resource
START=time.monotonic()
def expired(*_):raise TimeoutError("SAVED_ONLY_AUDIT_DEADLINE")
signal.signal(signal.SIGALRM,expired);signal.signal(signal.SIGXCPU,expired)
signal.setitimer(signal.ITIMER_REAL,35)
resource.setrlimit(resource.RLIMIT_CPU,(25,26))
resource.setrlimit(resource.RLIMIT_AS,(384*1024**2,384*1024**2))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
import os,json,hashlib,zipfile,sqlite3,re,collections
from pathlib import Path
ROOT=Path("/dev/shm/bd719729_wsp/norm90_r4_custody")
ARCHIVE=ROOT/"NORM90_R4_METADATA_FAILED_PREFLIGHT_AND_COMPLETE_QUALIFICATION_20270101_bd7197.private.zip"
OUT=ROOT/"INDEPENDENT_ACTUAL_REVIEW.json"
def need(v,m):
 if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def wire(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def forbid(event,args):
 if event=="import" and args and str(args[0]).split(".")[0] in {"hepta","torch","numpy","scipy"}:raise PermissionError("SAVED_BYTES_ONLY")
 if event in {"subprocess.Popen","os.system","os.fork","socket.connect","ctypes.dlopen"}:raise PermissionError("SAVED_BYTES_ONLY")
sys.addaudithook(forbid)
raw=ARCHIVE.read_bytes()
need(len(raw)==1410817 and sha(raw)=="31ad41c08a99361c47e48eed62dc96e58214a4691b1e1d29c7cf8c6e8f584408","ORIGINAL_ARCHIVE")
z=zipfile.ZipFile(ARCHIVE);names=z.namelist()
need(len(names)==269 and len(set(names))==269 and z.testzip() is None,"COMPLETE_UNIQUE_CRC")
need(all(not n.startswith("/") and ".." not in Path(n).parts for n in names),"SAFE_MEMBERS")
def doc(n):return json.loads(z.read(n))
def desc(n):
 b=z.read(n);return {"member":n,"bytes":len(b),"sha256":sha(b)}
def check_ref(d,n):
 b=z.read(n)
 need(d["bytes"]==len(b) and d["sha256"]==sha(b)
      and d["path"].endswith("/"+n.split("/")[-1]),"ORIGINAL_DESCRIPTOR")
manifest=doc("custody/MEMBER_MANIFEST.json")
need(manifest["source_files"]==266 and manifest["source_bytes"]==9044207
     and len(manifest["source_rows"])==266,"CUSTODY_SCOPE")
index={r["path"]:r for r in manifest["source_rows"]}
need(len(index)==266 and set(names)-set(index)=={"custody/MEMBER_MANIFEST.json","custody/EXPORTER.py","custody/PROVIDER_AND_SERVICE_OBSERVATIONS.private.json"},"FULL_MEMBER_CLOSURE")
for n,d in index.items():
 b=z.read(n);need(len(b)==d["bytes"] and sha(b)==d["sha256"],"ALL_ORIGINAL_MEMBER_HASHES")
need(not any(n.endswith(("-wal","-shm")) for n in names),"CLOSED_SQL_NO_OMITTED_WAL")
fr=doc("source/SOURCE_FREEZE.json")
need(desc("source/SOURCE_FREEZE.json")=={"member":"source/SOURCE_FREEZE.json","bytes":16174,"sha256":"e257e416c455da60f43fce9bd83ddd8862c766e53a6ad81df0ab9fbab916b82e"},"FROZEN_R4_SOURCE")
need(len(fr["files"])==88,"88_BOUND_SOURCE_FILES")
for d in fr["files"]:
 b=z.read("source/"+d["path"])
 need(len(b)==d["bytes"] and sha(b)==d["sha256"],"SOURCE_ORIGINAL_BYTES")
provider=doc("custody/PROVIDER_AND_SERVICE_OBSERVATIONS.private.json")
p=provider["provider_terminal"];f=provider["earlier_preflight_terminal"]
need(p["job_id"]=="1a2d1511a16-5600-a89" and p["state"]=="succeeded" and p["exit_code"]==0
     and p["output_complete"] and p["output_durable"] and p["terminal_publication_confirmed"] and not p["timed_out"],"ACTUAL_PROVIDER_SUCCESS")
need(provider["root_reported_original_request_digest"]=="827406744377f02eedf168ea20c30d8c3f410fef6af0c5ed955a4f7ec4535555","ORIGINAL_SCIENCE_REQUEST")
need(f["job_id"]=="1a2d14b9114-5600-a31" and f["state"]=="failed" and f["exit_code"]==1 and f["output_complete"] and f["output_durable"] and f["terminal_publication_confirmed"] and not f["timed_out"],"OLD_FAILURE_RETAINED")
pins={
 "qualification/phase/RESULT.private.json":(78089,"58ca087c04128db7d7e98c3376f0f45a6e92ddd77bde8f987f4c2489e931ce37"),
 "qualification/external/EXTERNAL_TERMINAL.private.json":(1861,"299847fc6468cedc02fd156446d34e22f38161dc52924c74f6da8b4402c992ea"),
 "qualification/phase/SDK_CALLS.private.jsonl":(918899,"c160b1cc0b90dcd75665afc98276a1db501e637246cfdb2f6b2854bc43038694"),
 "metadata/phase/RESULT.private.json":(39002,"a2986bdea6eaf022af5c63302d90eaa05b832fd1c10f5e72c24898c4fa273b52"),
 "metadata/external/EXTERNAL_TERMINAL.private.json":(1838,"06d29577fdff69c091e695ec825c2ced02d3cb7578b675314bf0f7f74b0ab2b4"),
 "rejected_preflight/external/EXTERNAL_TERMINAL.private.json":(1451,"ed12ba4c8a29b9683137b87836693d7e694f8f53dbe5a446b1b2c6952db0c4ec"),
 "rejected_preflight/external/worker.stderr":(984,"a0e8b8f11dadc45cc34590471692a1fda3f676effcaa75190bf6e38760c41c12")}
for n,(size,h) in pins.items():need(len(z.read(n))==size and sha(z.read(n))==h,"ACTUAL_FIXED_ROLE")
result=doc("qualification/phase/RESULT.private.json")
outer=doc("qualification/external/EXTERNAL_TERMINAL.private.json")
meta=doc("metadata/phase/RESULT.private.json");mouter=doc("metadata/external/EXTERNAL_TERMINAL.private.json")
failed=doc("rejected_preflight/external/EXTERNAL_TERMINAL.private.json")
need(result["schema"]=="hepta.future-exact-norm.sdk-qualification-result.v1"
     and result["status"]=="completed_fixed_90_fixture_qualification"
     and result["counts_finalized"] and result["all_cases_qualified"]
     and result["all_new_leases_released"] and result["source_input_environment_postcheck"]
     and result["source_freeze_sha256"]==sha(z.read("source/SOURCE_FREEZE.json")),"COMPLETE_ORIGINAL_R4_RESULT")

for x,phase in ((outer,"qualification"),(mouter,"metadata")):
 need(x["status"]=="completed" and x["phase"]==phase and x["worker_exit_code"]==0
      and x["worker_observed_WNOWAIT"] and x["worker_reaped"] and x["owned_group_cleanup_once"]
      and x["deadline_pass"] and x["all_target_children_known_terminal"] is True
      and x["elapsed_before_terminal_fsync_seconds"]<x["success_wall_seconds"],"COMPLETE_ORIGINAL_OWNER")
need(outer["success_wall_seconds"]==240 and outer["absolute_extra_cleanup_seconds"]==8,"ORIGINAL_RESOURCE_CONTRACT")
check_ref(outer["result"],"qualification/phase/RESULT.private.json")
check_ref(result["phase_config"],"source/RUN_QUALIFICATION_R2_CONFIG.json")
check_ref(result["root_admission"],"source/ROOT_QUALIFICATION_R2_ADMISSION.json")
config=doc("source/RUN_QUALIFICATION_R2_CONFIG.json")
need(config["preflight"]["sha256"]==sha(z.read("metadata/phase/RESULT.private.json"))
     and config["preflight"]["bytes"]==len(z.read("metadata/phase/RESULT.private.json")),"ACTUAL_METADATA_DEPENDENCY")
need(sha(z.read("source/RUN_QUALIFICATION_R2_CONFIG.json"))==outer["run_config_sha256"]
     and sha(z.read("source/ROOT_QUALIFICATION_R2_ADMISSION.json"))==outer["root_admission_sha256"],"ACTUAL_ROOT_REQUEST_BINDING")
need(failed["status"]=="failed_or_unknown_not_retried" and failed["worker_exit_code"]==1
     and failed["worker_reaped"] and failed["all_target_children_known_terminal"] is None
     and failed["result"] is None and failed["evidence_manifest"] is None,"FAILED_PREFLIGHT_NULLS_PRESERVED")
need(not any(n.startswith("rejected_preflight/phase/") for n in names),"REJECTED_BEFORE_PHASE_CREATION")
need(b"ValueError: NEW_ROOT_SCOPE_ONLY" in z.read("rejected_preflight/external/worker.stderr"),"ACTUAL_REJECTION_REASON")
oldad=doc("source/ROOT_QUALIFICATION_ADMISSION.json")
newad=doc("source/ROOT_QUALIFICATION_R2_ADMISSION.json")
need(oldad.get("metadata_execution_admitted") is False and newad.get("metadata_execution_admitted") is True,"EXPLICIT_NEW_ROOT_ADMISSION_NOT_SOURCE_CHANGE")
need(sha(z.read("source/RUN_QUALIFICATION_CONFIG.json"))==failed["run_config_sha256"]
     and sha(z.read("source/ROOT_QUALIFICATION_ADMISSION.json"))==failed["root_admission_sha256"],"FAILED_ATTEMPT_OWN_IDENTITY")
em=doc("qualification/external/EVIDENCE_MANIFEST.private.json")
check_ref(outer["evidence_manifest"],"qualification/external/EVIDENCE_MANIFEST.private.json")
for d in em["files"]:
 absolute=d["path"]
 prefix=config["run_root"]+"/"
 need(absolute.startswith(prefix),"OWNER_MANIFEST_FIXED_ROOT")
 n="qualification/"+absolute[len(prefix):]
 need(n in index and len(z.read(n))==d["bytes"] and sha(z.read(n))==d["sha256"],"OWNER_COMPLETE_MANIFEST")
need(len(em["files"])==em["file_count"] and sum(d["bytes"] for d in em["files"])==em["bytes"],"OWNER_MANIFEST_TOTALS")
fixture_raw=z.read("source/upstream_exact_norm/stdlib_actual_once_v1/FIXED_NATIVE_CASES.json")
need(len(fixture_raw)==176479 and sha(fixture_raw)=="11d2668ac0aa1a3094ef1ecc61656bdd855ad66eecee69c758255ba34bbb247b","UNMODIFIED90_ORACLES")
fixtures=json.loads(fixture_raw)["cases"];need(len(fixtures)==90,"90_FROZEN_FIXTURES")
def journal(label):
 events=[json.loads(l) for l in z.read(label+"/phase/SDK_CALLS.private.jsonl").splitlines()]
 pairs=[];pending=None
 for e in events:
  if e["event"]=="TOOL_INTENT":
   need(pending is None,"SERIAL_TOOL_BOUNDARY");pending=e
  elif e["event"]=="TOOL_RETURN":
   need(pending is not None and e["tool"]==pending["tool"],"MATCHING_TOOL_RETURN")
   pairs.append((pending,e));pending=None
 need(pending is None,"NO_UNRETURNED_RECORDED_TOOL")
 return events,pairs
j,pairs=journal("qualification");mj,mpairs=journal("metadata")
need(len(j)==114 and len(pairs)==40,"FULL_QUALIFICATION_JOURNAL")
def audit_store(label,pairs,dbpath):
 original=z.read(label+"/phase/sdk_store/state.sqlite3")
 if not dbpath.exists():
  fd=os.open(dbpath,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  with os.fdopen(fd,"wb") as f:f.write(original);f.flush();os.fsync(f.fileno())
 need(dbpath.read_bytes()==original,"EXACT_ORIGINAL_SQL_COPY")
 c=sqlite3.connect("file:"+str(dbpath)+"?mode=ro&immutable=1",uri=True)
 c.execute("PRAGMA query_only=ON")
 need(c.execute("PRAGMA quick_check").fetchall()==[("ok",)],"READ_ONLY_SQL_INTEGRITY")
 sql=c.execute("SELECT key,tool,state,response FROM requests ORDER BY CAST(started_ns AS INTEGER)").fetchall()
 wanted=[p for p in pairs if p[0]["tool"] not in {"hia_describe","hia_read"}]
 need(len(sql)==len(wanted),"COMPLETE_PERSISTED_REQUEST_SET")
 safe=[]
 for (key,tool,state,response),(intent,returned) in zip(sql,wanted):
  ek=sha(json.dumps({"tool":tool,"key":intent["arguments"]["request_key"]},ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode())
  need(key==ek and tool==intent["tool"] and state=="completed" and response is not None
       and json.loads(response)==returned["answer"],"SQL_EQUALS_ORIGINAL_JOURNAL")
  safe.append({"tool":tool,"state":state,"response_status":returned["answer"]["status"]})
 artifacts={}
 for ident,h,uri,kind,metadata,key in c.execute("SELECT id,sha256,uri,kind,metadata,content_key FROM artifacts"):
  need(re.fullmatch("[0-9a-f]{64}",h) is not None,"ORIGINAL_ARTIFACT_SHA")
  need(key==sha(json.dumps({"sha256":h,"kind":kind,"metadata":json.loads(metadata)},ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode()),"ORIGINAL_CONTENT_KEY")
  b=z.read(label+"/phase/sdk_store/artifacts/"+h);need(sha(b)==h,"ALL_ORIGINAL_ARTIFACT_BYTES")
  artifacts[ident]={"sha256":h,"uri":uri,"kind":kind,"raw":b}
 costs=c.execute("SELECT tool,wall_ns,status,details FROM costs ORDER BY sequence").fetchall()
 need(len(costs)==len(pairs) and [r[0] for r in costs]==[a["tool"] for a,b in pairs],"EVERY_ORIGINAL_COST_ROW")
 need(all(int(r[1])>=0 and isinstance(json.loads(r[3]),dict) for r in costs),"COST_FIELDS")
 counts={t:c.execute("SELECT COUNT(*) FROM "+t).fetchone()[0] for t in ("artifacts","contexts","requests","costs","slots","versions","leases","execution_budgets")}
 info={"table_counts":counts,"all_artifact_bytes_sha_verified":True,
       "artifact_kind_counts":dict(c.execute("SELECT kind,COUNT(*) FROM artifacts GROUP BY kind").fetchall()),
       "all_SQL_responses_equal_journal":True,"requests":safe,
       "cost_rows":len(costs),"cost_status_counts":dict(collections.Counter(r[2] for r in costs))}
 return c,artifacts,info,sha(original)
c,artifacts,sql_info,sql_hash=audit_store("qualification",pairs,ROOT/"AUDIT_IMMUTABLE.sqlite3")
mc,martifacts,meta_sql,meta_sql_hash=audit_store("metadata",mpairs,ROOT/"METADATA_AUDIT_IMMUTABLE.sqlite3")
need(sql_info["table_counts"]=={"artifacts":83,"contexts":2,"requests":24,"costs":40,"slots":2,"versions":4,"leases":2,"execution_budgets":2},"FULL_QUALIFICATION_SQL_SCOPE")
need(all(meta_sql["table_counts"][k]==0 for k in ("contexts","slots","versions","leases","execution_budgets")),"METADATA_NO_TARGET_SQL")
need(not any(k in meta_sql["artifact_kind_counts"] for k in ("native","measurements","evaluation-receipt")),"METADATA_NO_NATIVE_ARTIFACT")
def artifact(ref,registry=artifacts):
 a=registry[ref["id"]]
 need(a["sha256"]==ref["sha256"] and a["uri"]==ref["uri"],"REAL_PRIVATE_REFERENCE_BINDING")
 return a["raw"]
verified=[];module_summaries={};all_leases=[];total_exact=total_unchanged=total_discard=0
for role,count in (("page",33),("merge",57)):
 subject=doc("qualification/phase/"+role+".SUBJECT.private.json")
 need(result["subjects"][role]==subject,"FINAL_SUBJECT_EQUALS_ORIGINAL_RECEIPT")
 checks=doc("qualification/phase/"+role+".CODE_CHECKS.private.json")
 measure=doc("qualification/phase/"+role+".MEASUREMENTS.private.json")
 cases=doc("qualification/phase/"+role+".CASE_QUALIFICATION.json")
 workload=doc("qualification/phase/"+role+".WORKLOAD.json")
 canonical=z.read("source/"+role+".WORKLOAD.canonical.json")
 need(json.loads(canonical)==workload,"SAME_FROZEN_CANONICAL_WORKLOAD")
 for key in ("build","candidate","context","core_admission","encoding","evaluation","workload","measurements","case_qualification","canonical_workload","path_capture"):
  need(subject[key]==checks[key],"PRE_ADOPTION_BINDINGS_UNCHANGED")
 for key,suffix in (("workload","WORKLOAD.json"),("measurements","MEASUREMENTS.private.json"),("case_qualification","CASE_QUALIFICATION.json"),("pre_adoption_checks","CODE_CHECKS.private.json")):
  check_ref(subject[key],"qualification/phase/"+role+"."+suffix)
 need(subject["label"]==role and subject["saved_fixtures"]==count
      and subject["actual_VM_cases"]==subject["actual_native_entries"]==2*count
      and subject["fixed_mathematical_pass_is_model_admission"] is False,"FIXED_SUBJECT_SCOPE")
 need(json.loads(artifact(subject["evaluation"]["measurements"]))==measure,"SDK_MEASUREMENTS_EXACT_ORIGINAL")
 need(artifact(measure["workload"])==canonical,"NORMAL_PATH_CAPTURE_PRESERVED_CANONICAL_BYTES")
 need(subject["build"]["native_artifact"]==subject["evaluation"]["baseline_artifact"]
      ==subject["evaluation"]["candidate_artifact"]==measure["baseline_artifact"]
      ==measure["candidate_artifact"],"SAME_FIXED_NATIVE_PROGRAM_TWICE")
 native_raw=artifact(subject["build"]["native_artifact"])
 for key,claim in (("core_admission","core_admission"),("encoding","encoding_check")):
  v=subject[key];need(len(v["checks"])==1 and v["checks"][0]["claim"]==claim
                   and v["checks"][0]["status"]=="proved","SAVED_PROOF_CLAIM")
  need(isinstance(json.loads(artifact(v["verification_receipt"])),dict),"RETAINED_VERIFICATION_ARTIFACT")
 ev=subject["evaluation"]
 need(ev["outcome"]=="unchanged" and ev["report_complete"] and ev["planned_workload_complete"] and ev["termination_confirmed"],"COMPLETE_ORIGINAL_EVALUATION")
 need(measure["outcome"]=="unchanged" and measure["planned_workload_complete"]
      and measure["planned_cases"]==count and len(measure["observations"])==count
      and measure["metric"]=="artifact_bytes" and measure["universal_equivalence_or_native_refinement_proved"] is False,"MEASUREMENT_SCOPE")
 need(len(workload["cases"])==count and workload["warmup_iterations"]==0 and workload["repetitions"]==1,"NO_HIDDEN_REPETITIONS")
 source_rows=[(i,f) for i,f in enumerate(fixtures) if f["module"]=="dyadic_norm_"+role]
 need(len(source_rows)==count and len(cases["cases"])==count
      and cases["actual_VM_cases"]==cases["actual_native_entries"]==2*count
      and cases["fixture_source_sha256"]==sha(fixture_raw),"ALL_SAVED_FIXED_CASES")
 for who in ("baseline","candidate"):
  vr=measure["reference_runs"][who];nr=measure["native_runs"][who];normal=nr["normal"]
  need(vr["status"]=="returned" and vr["termination_confirmed"] and vr["returncode"]==0
       and vr["report"]["complete"] and vr["report"]["completed_cases"]==count
       and len(vr["report"]["observations"])==count,"FULL_ORIGINAL_VM_BATCH")
  need(normal["status"]=="returned" and normal["termination_confirmed"] and normal["returncode"]==0
       and normal["report"]["complete"] and normal["report"]["warmup"]==0
       and normal["report"]["repetitions"]==1 and normal["report"]["measured_calls"]==count
       and normal["report"]["completed_cases"]==count and len(normal["report"]["observations"])==count
       and nr["traps"]==[],"FULL_ORIGINAL_NATIVE_BATCH")
 exact=unchanged=discard=0
 for ii,(gi,f) in enumerate(source_rows):
  initial=bytes.fromhex(f["initial_output_hex"]);inp=bytes.fromhex(f["input_hex"]);expected=None
  if f["expected_output_hex"] is not None:expected=bytes.fromhex(f["expected_output_hex"]);kind="complete_integer_output";exact+=1
  elif f["output_must_be_unchanged"]:expected=initial;kind="unchanged_sentinel_and_discard";unchanged+=1
  else:kind="status_input_and_discard_only";discard+=1
  if f["expected_status"]!=0:need(f["failure_output_must_be_discarded"],"FAILURE_OUTPUT_DISCARDED")
  expin={"argument":0,"kind":"readbuf","byte_length":len(inp),"sha256":sha(inp)}
  expout=None if expected is None else {"argument":1,"kind":"mutbuf","byte_length":len(initial),"sha256":sha(expected)}
  exp={"status":"returned","values":[f["expected_status"]]}
  if expout is not None:exp["buffers"]=[expin,expout]
  args=[{"bytes_hex":f["input_hex"]},{"bytes_hex":f["initial_output_hex"]}]
  fn="dyadic_norm_"+role+"_v1"
  ob=measure["observations"][ii];cr=cases["cases"][ii]
  need(ob["index"]==ii and ob["function"]==fn and ob["arguments"]==args,"EXACT_CASE_ORDER_INPUT")
  need(workload["cases"][ii]["function"]==fn and workload["cases"][ii]["arguments"]==args
       and workload["cases"][ii]["expected"]==exp,"FROZEN_ORACLE_WORKLOAD")
  hashes={}
  for who in ("baseline","candidate"):
   for mode in ("VM","native"):
    a=measure["reference_runs"][who]["report"]["observations"][ii] if mode=="VM" else measure["native_runs"][who]["normal"]["report"]["observations"][ii]
    need(a==ob[who+("_vm" if mode=="VM" else "_native")],"ORIGINAL_DETAIL_SUMMARY_EQUAL")
    need(a["status"]=="returned" and a["values"]==[f["expected_status"]]
         and len(a["buffers"])==2 and a["buffers"][0]==expin,"SAVED_STATUS_AND_READONLY_INPUT")
    got=a["buffers"][1]
    need(got["argument"]==1 and got["kind"]=="mutbuf" and got["byte_length"]==len(initial)
         and re.fullmatch("[0-9a-f]{64}",got["sha256"]) is not None,"COMPLETE_SAVED_OUTPUT_DESCRIPTOR")
    if expout is not None:need(got==expout,"INDEPENDENT_OUTPUT_ORACLE_MATCH")
    else:need(f["expected_status"]!=0 and f["failure_output_must_be_discarded"],"NO_NUMERIC_ORACLE_NO_ADOPTION")
    if mode=="native":need(a["mismatch"] is False,"RECORDED_VM_NATIVE_CONSISTENCY")
    hashes[who+"_"+mode]=got["sha256"]
  need(len(set(hashes.values()))==1,"FOUR_SAVED_OUTPUTS_CONSISTENT_NOT_NEW_ORACLE")
  need(cr["global_case_index"]==gi and cr["module_case_index"]==ii and cr["name"]==f["name"]
       and cr["expected_status"]==f["expected_status"] and cr["output_hashes"]==hashes
       and cr["qualified"] and cr["read_only_input_preserved_all_four"]
       and cr["full_expected_output_qualified"]==(expected is not None)
       and cr["original_output_unchanged_contract"]==f["output_must_be_unchanged"]
       and cr["scratch_must_be_discarded"]==f["failure_output_must_be_discarded"]
       and cr["scratch_numeric_value_has_no_mathematical_expectation"]==(expected is None),"RECORDED_QUALIFICATION_SCOPE")
  verified.append({"global_case_index":gi,"module":role,"name":f["name"],"status":f["expected_status"],"oracle_kind":kind,"saved_output_sha256":hashes["baseline_native"],"independent_numeric_or_unchanged_output_oracle":expected is not None,"all_four_saved_observations_qualified_within_declared_scope":True})
 total_exact+=exact;total_unchanged+=unchanged;total_discard+=discard
 lease=subject["qualification_lease"];all_leases.append(lease)
 need(subject["lease_release"]["released"] and subject["lease_release"]["artifact_retained"]
      and subject["lease_release"]["generation"]=="1","REAL_ORIGINAL_LEASE_RELEASE")
 row=c.execute("SELECT slot,generation,artifact,active FROM leases WHERE id=?",(lease["id"],)).fetchone()
 need(row is not None and row[0]==lease["slot"] and row[1]==lease["generation"]=="1"
      and json.loads(row[2])==lease["artifact"]==subject["build"]["native_artifact"]
      and row[3]==0,"RETAINED_SQL_LEASE_INACTIVE")
 slots=c.execute("SELECT context_id,generation,epoch FROM slots WHERE name=?",(lease["slot"],)).fetchall()
 need(slots==[(subject["context"]["id"],"1","1")],"RETAINED_ACTIVE_GENERATION_IDENTITY")
 versions=c.execute("SELECT generation,artifact FROM versions WHERE slot=? ORDER BY CAST(generation AS INTEGER)",(lease["slot"],)).fetchall()
 need(len(versions)==2 and [r[0] for r in versions]==["0","1"] and json.loads(versions[1][1])==lease["artifact"],"REAL_GENERATION_LINEAGE")
 budget=c.execute("SELECT used_native_ns,owner FROM execution_budgets WHERE context_id=?",(subject["context"]["id"],)).fetchone()
 need(budget is not None and budget[1] is None and 0<int(budget[0])<=10000000000,"RELEASED_REAL_EXECUTION_BUDGET")
 module_summaries[role]={"unique_fixtures":count,"complete_integer_oracles":exact,"unchanged_rejection_oracles":unchanged,"discard_only_without_numeric_oracle":discard,"retained_VM_cases":2*count,"retained_native_entries":2*count,"saved_observations_audited":4*count,"native_artifact_bytes":len(native_raw),"native_artifact_sha256":sha(native_raw),"slot_generation":"1","slot_epoch":"1","original_lease_inactive":True,"execution_budget_owner_null":True,"SDK_used_native_ns":budget[0],"measurements":desc("qualification/phase/"+role+".MEASUREMENTS.private.json"),"subject":desc("qualification/phase/"+role+".SUBJECT.private.json")}
need((total_exact,total_unchanged,total_discard)==(63,19,8) and len(verified)==90,"EXACT_63_19_8_EVIDENCE_BOUNDARY")
need(len({x["id"] for x in all_leases})==2 and c.execute("SELECT COUNT(*) FROM leases WHERE active!=0").fetchone()[0]==0,"TWO_DISTINCT_RELEASED_LEASES")
event_counts=collections.Counter(x["event"] for x in j)
need(event_counts=={"TOOL_INTENT":40,"TOOL_RETURN":40,"COMPILE_ENTRY":4,"COMPILE_RETURN":4,"RUNNER_ENTRY":8,"RUNNER_RETURN":8,"ACQUIRE_INTENT":2,"ACQUIRE_RETURN":2,"RELEASE_INTENT":2,"RELEASE_RETURN":2,"SUBJECT_COMPLETE":2},"COMPLETE_PHYSICAL_CALL_JOURNAL")
need(all(x["returned_tuple"] for x in j if x["event"]=="COMPILE_RETURN"),"FOUR_RETURNED_COMPILATIONS")
for role,n in (("page",33),("merge",57)):
 for mode in ("reference","native"):
  entries=[x for x in j if x["event"]=="RUNNER_ENTRY" and x["subject"]==role and x["kind"]==mode]
  returns=[x for x in j if x["event"]=="RUNNER_RETURN" and x["subject"]==role and x["kind"]==mode]
  need(len(entries)==len(returns)==2 and all(x["planned_cases"]==n for x in entries)
       and all(x["planned_cases"]==n and x["reported_completed_calls_or_cases"]==n
               and x["termination_confirmed"] and x["full_returned_report"]
               and x["unobserved_work_not_assigned_zero"] is False for x in returns),"ALL_EIGHT_BATCHES_COMPLETED")
counts=result["actual_route_counts"]
expected_counts={"compile_entries":4,"compile_returned_tuples":4,"reference_runner_entries":4,"reference_runner_terminal_returns":4,"native_runner_entries":4,"native_runner_terminal_returns":4,"VM_planned_cases_at_entry":180,"native_planned_cases_at_entry":180,"VM_cases_reported":180,"native_calls_reported":180,"VM_full_success_cases":180,"native_full_success_cases":180,"modules_completed":2,"sdk_acquire_attempts":2,"sdk_acquire_completed":2,"sdk_release_attempts":2,"sdk_release_completed":2,"fixture_records_loaded":90,"workload_serializations":2,"canonical_workload_serializations":2,"workload_path_artifact_attempts":2,"workload_path_artifact_returns":2,"workload_path_artifacts_verified":2,"service_constructor_attempts":1,"service_constructor_completed":1}
need(all(counts[k]==v for k,v in expected_counts.items()),"COUNTS_RECONCILED_TO_SAVED_RECORDS")
need(result["VM_actual_completed_cases"]==result["native_actual_completed_entries"]==180
     and result["unique_saved_cases"]==90 and result["independent_expected_full_integer_outputs"]==63
     and result["expected_unchanged_rejection_outputs"]==19 and result["rejected_discard_only_scratch_without_numeric_oracle"]==8,"RESULT_COUNTS_AGREE")
for k in ("whole_A_actual_domain_qualified","same_original_parent_complete_image_custody_proved","native_universal_refinement_proved","nested_matmul_forward_error_qualified","full_image_582_entry_step_executed","model_or_original_Pocket_arrays_read","Brier_ACT_NDU_profit_or_generalization_improvement_claimed"):
 need(result[k] is False,"NO_SCOPE_EXPANSION")
need(result["production_adoption_count"]==0 and result["scientific_random_samples_generated"]==0,"ZERO_MODEL_PRODUCTION")
mcounts=meta["actual_route_counts"]
need(meta["source_input_environment_postcheck"] and all(mcounts[k]==0 for k in ("compile_entries","reference_runner_entries","native_runner_entries","sdk_acquire_attempts","sdk_release_attempts","modules_completed"))
     and mcounts["workload_path_artifacts_verified"]==2 and mcounts["service_constructor_completed"]==1,"METADATA_ONLY_PATH_CAPTURE")
for label,registry,pp in (("metadata",martifacts,mpairs),("qualification",artifacts,pairs)):
 pathpairs=[(a,b) for a,b in pp if a["tool"]=="hia_artifact" and a["arguments"].get("source",{}).get("kind")=="path"]
 need(len(pathpairs)==2,"EXACT_TWO_FORMAL_PATH_CAPTURES_EACH_PHASE")
 for a,b in pathpairs:
  src=a["arguments"]["source"];fn=src["path"].rsplit("/",1)[-1]
  need(fn in ("page.WORKLOAD.canonical.json","merge.WORKLOAD.canonical.json"),"ONLY_FROZEN_PATH_WORKLOAD")
  raw=z.read("source/"+fn)
  need(src["expected_sha256"]==sha(raw) and src["max_bytes"]==len(raw)
       and b["answer"]["status"]=="completed","NORMAL_EXISTING_PROFILE_CAPTURE")
c.close();mc.close()
need(sha((ROOT/"AUDIT_IMMUTABLE.sqlite3").read_bytes())==sql_hash
     and sha((ROOT/"METADATA_AUDIT_IMMUTABLE.sqlite3").read_bytes())==meta_sql_hash
     ,"LOCAL_ORIGINAL_SQL_UNCHANGED")
need(sha(ARCHIVE.read_bytes())=="31ad41c08a99361c47e48eed62dc96e58214a4691b1e1d29c7cf8c6e8f584408","ARCHIVE_UNCHANGED")
report={
 "schema":"hepta.norm90.r4-saved-complete-run-independent-review.v1",
 "status":"completed_saved_full90_qualification_review","review_pass":True,
 "original_qualification_status":"completed_fixed_90_fixture_qualification",
 "full_90_case_qualification_pass":True,"new_scientific_execution_admitted":False,
 "archive":{"bytes":1410817,"sha256":"31ad41c08a99361c47e48eed62dc96e58214a4691b1e1d29c7cf8c6e8f584408","members":269,"original_files":266,"original_bytes":9044207,"all_member_hashes_and_CRC_verified":True,"non_atomic_independent_file_snapshot":True,"private_not_for_public_Git":True},
 "bindings":{"source_freeze":desc("source/SOURCE_FREEZE.json"),"fixture_file":desc("source/upstream_exact_norm/stdlib_actual_once_v1/FIXED_NATIVE_CASES.json"),"original_result":desc("qualification/phase/RESULT.private.json"),"outer":desc("qualification/external/EXTERNAL_TERMINAL.private.json"),"journal":desc("qualification/phase/SDK_CALLS.private.jsonl"),"SQL":desc("qualification/phase/sdk_store/state.sqlite3"),"owner_manifest":desc("qualification/external/EVIDENCE_MANIFEST.private.json"),"metadata_result":desc("metadata/phase/RESULT.private.json"),"metadata_SQL":desc("metadata/phase/sdk_store/state.sqlite3"),"failed_preflight_outer":desc("rejected_preflight/external/EXTERNAL_TERMINAL.private.json"),"failed_preflight_stderr":desc("rejected_preflight/external/worker.stderr")},
 "provider":{"host":"rog","job_id":p["job_id"],"state":p["state"],"exit_code":p["exit_code"],"output_complete":p["output_complete"],"output_durable":p["output_durable"],"terminal_publication_confirmed":p["terminal_publication_confirmed"],"timed_out":p["timed_out"],"request_digest_root_reported":provider["root_reported_original_request_digest"],"full_original_process_start_request_independently_read":False},
 "owner":{"worker_exit_code":0,"worker_WNOWAIT_observed":True,"worker_reaped":True,"all_target_children_known_terminal":True,"deadline_pass":True,"success_wall_seconds":240,"cleanup_extra_seconds":8,"elapsed_before_terminal_fsync_seconds":outer["elapsed_before_terminal_fsync_seconds"],"true_outer_exit_supplied_by_provider":True},
 "physical_counts":{"compile_returns":4,"VM_batch_returns":4,"native_batch_returns":4,"VM_cases":180,"native_entries":180,"distinct_fixed_cases":90,"saved_observations_compared":360,"qualification_constructor":1,"qualification_path_captures":2,"qualification_acquires":2,"qualification_releases":2,"active_leases":0,"unreturned_recorded_tool_calls":0,"journal_rows":len(j),"tool_calls":len(pairs)},
 "independent_oracle_coverage":{"full_integer_outputs":63,"unchanged_sentinel_plus_discard":19,"discard_only_no_numeric_output_oracle":8,"full_or_unchanged_output_hash_matches":328,"status_input_discard_only_observations":32,"same_program_VM_native_agreement_not_independent_oracle":True,"oracles_regenerated":False},
 "modules":module_summaries,"cases":sorted(verified,key=lambda x:x["global_case_index"]),
 "SQL":dict(sql_info,access="local original closed DB copy; mode=ro immutable=1, query_only; all original artifact bytes verified",original_database_modified=False,original_released_leases_not_reused=True),
 "metadata":dict(meta_sql,constructor_completed=1,formal_path_captures=2,target_compile_VM_native_lease_entries=0,profiles_discovery_can_parse_verify_builtin_example=True,source_input_environment_postcheck=True,original_database_modified=False),
 "earlier_preflight_failure":{"job_id":provider["earlier_preflight_terminal"]["job_id"],"state":"failed","exit_code":1,"reason":"NEW_ROOT_SCOPE_ONLY","wrong_metadata_execution_admitted":False,"new_attempt_metadata_execution_admitted":True,"source_unchanged":True,"phase_directory_absent_in_complete_custody":True,"target_count_basis":"frozen Boundary rejection before SDK construction/phase; no fabricated missing counters","original_outer_result":None,"original_outer_all_target_children_known_terminal":None,"original_failed_scope_replayed_or_retired":False,"original_null_fields_unchanged":True},
 "scope":{"full_image582_executed":False,"complete_original_parent_image_custody_qualified":False,"universal_native_refinement_proved":False,"Pocket_forward_or_norm_executed":False,"model_quality_or_NDU_or_profit_claimed":False,"production_adoption_count":0},
 "reviewer_work":{"saved_fixture_records_read":90,"saved_observations_audited":360,"new_SDK_compiler_VM_native":0,"new_model_forward_training_norm":0,"new_H_calls_by_this_local_audit":0,"new_samples_or_RNG":0,"original_data_or_compute_not_repeated":True},
 "audit_source":{"bytes":len(Path(__file__).read_bytes()),"sha256":sha(Path(__file__).read_bytes())},
 "reader_history":{"first_saved_only_reader_exit":1,"first_reader_source_sha256":"9a9282e9a9553296518c41cb06f4567e9a46db94a20355b5dfeacd00caf00a4c","reason":"assumed hia_artifact response status ok; actual fixed SDK wrapper status completed","first_reader_reached_four_path_capture_check_after_full90_SQL_and_oracle_checks":True,"original_science_not_repeated":True,"second_reader_source_sha256":"1f9d618a70f1e7579f03a6c7640edf38e6d9fc629418780ce67f0c1922a93c7e","second_reader_exit":1,"second_reader_failure":"report-only variable name shadowed by fixture loop; all evidence checks had passed"},
 "elapsed_before_report_fsync_seconds":time.monotonic()-START}
b=wire(report)
fd=os.open(OUT,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
need(time.monotonic()-START<35,"AUDIT_FULL_DEADLINE")
print(json.dumps({"review_pass":True,"bytes":len(b),"sha256":sha(b),"oracle_groups":[63,19,8],"VM_cases":180,"native_entries":180,"new_targets":0,"elapsed_seconds":time.monotonic()-START},sort_keys=True),flush=True)
