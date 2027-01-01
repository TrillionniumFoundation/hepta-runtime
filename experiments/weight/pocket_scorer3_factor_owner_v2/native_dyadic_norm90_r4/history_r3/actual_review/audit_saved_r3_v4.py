"""Saved norm90 r3 audit; no H, SDK, compiler, VM, native, model or norm execution."""
import sys,time,signal,resource
START=time.monotonic()
def timeout(*_):raise TimeoutError("saved norm90 audit deadline")
signal.signal(signal.SIGALRM,timeout);signal.signal(signal.SIGXCPU,timeout)
signal.setitimer(signal.ITIMER_REAL,25)
resource.setrlimit(resource.RLIMIT_CPU,(20,21))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
import os,json,hashlib,pathlib,zipfile,sqlite3,re,collections
ROOT=pathlib.Path("/dev/shm/bd719729_wsp/norm90_r3_custody")
ARCHIVE=ROOT/"NORM90_R3_METADATA_AND_PARTIAL_REJECTED_QUALIFICATION_20261231_bd7197.private.zip"
DATABASE=ROOT/"AUDIT_IMMUTABLE.sqlite3"
OUT=ROOT/"INDEPENDENT_PARTIAL_RUN_REVIEW.r4.json"
def need(v,m):
 if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def wire(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def no_work(event,args):
 if event=="import" and args and str(args[0]).split(".")[0] in {"hepta","numpy","torch","scipy"}:raise PermissionError("SAVED_BYTES_ONLY")
 if event in {"subprocess.Popen","os.system","os.fork","socket.connect","ctypes.dlopen"}:raise PermissionError("SAVED_BYTES_ONLY")
sys.addaudithook(no_work)
raw=ARCHIVE.read_bytes()
need(len(raw)==1038852 and sha(raw)=="ea4340c221d8c476f38bb3031c62f6229e5501e7ed4618185bcd8cc6229f3277","fixed archive")
z=zipfile.ZipFile(ARCHIVE);names=z.namelist()
need(len(names)==207 and len(set(names))==207 and z.testzip() is None,"unique complete CRC archive")
need(all(not n.startswith("/") and ".." not in pathlib.PurePosixPath(n).parts for n in names),"regular archive paths")
manifest=json.loads(z.read("custody/MEMBER_MANIFEST.json"))
need(len(manifest["source_rows"])==204 and manifest["source_files"]==204 and manifest["source_bytes"]==5475578,"complete custody scope")
index={r["path"]:r for r in manifest["source_rows"]}
need(len(index)==204 and set(names)-set(index)=={"custody/MEMBER_MANIFEST.json","custody/EXPORTER.py","custody/PROVIDER_AND_SERVICE_OBSERVATIONS.private.json"},"exact member closure")
for path,d in index.items():
 b=z.read(path);need(len(b)==d["bytes"] and sha(b)==d["sha256"],"full source member hash")
need(not any(n.endswith(("-wal","-shm")) for n in names),"closed database no WAL/SHM omitted")
def doc(n):return json.loads(z.read(n))
def descriptor(n):return {"path":n,"bytes":len(z.read(n)),"sha256":sha(z.read(n))}
def local_ref(d,member):
 need(d["bytes"]==len(z.read(member)) and d["sha256"]==sha(z.read(member)),"bound local output bytes")
 need(d["path"].endswith("/"+member.split("/")[-1]),"bound output name")
freeze=doc("source/SOURCE_FREEZE.json")
need(sha(z.read("source/SOURCE_FREEZE.json"))=="7cf73cc8d8d87f19222a272024931cbdfb908605576168c0296acbc718d33856","r3 unchanged freeze")
need(len(freeze["files"])==63,"all r3 bindings")
for d in freeze["files"]:
 b=z.read("source/"+d["path"]);need(len(b)==d["bytes"] and sha(b)==d["sha256"],"source freeze closure")
provider=doc("custody/PROVIDER_AND_SERVICE_OBSERVATIONS.private.json");p=provider["provider_terminal"]
need(p["job_id"]=="1a2d1236ce3-5600-80c" and p["state"]=="failed" and p["exit_code"]==1 and p["timed_out"] is False,"original failed terminal")
need(p["output_complete"] and p["output_durable"] and p["terminal_publication_confirmed"],"original durable terminal")
need(provider["root_reported_original_request_digest"]=="6f0bab291645805440b88300088da96acc60280f822987f1642143587e8c2d88","Root reported original request")
role_pins={
 "metadata/phase/RESULT.private.json":(35827,"2b05100c780e9f8fbb7a060a89810dbaa7e11d0df4925a508b500660c77bd87e"),
 "metadata/external/EXTERNAL_TERMINAL.private.json":(1826,"da0236447f020bf9940647edcf65ea6af8b5f0eb45bc4495778c962c7e4e9143"),
 "qualification/phase/FAILURE.private.json":(4499,"7c844ef7e038861cbc0f35068c42d7fd3d43557ee9afd9611a8c818ea50fae92"),
 "qualification/external/EXTERNAL_TERMINAL.private.json":(1466,"0a9deeee307d8c4653c97a974840eb3ee071a7fa5360d3e2cc688b4b02eb759f"),
 "qualification/phase/SDK_CALLS.private.jsonl":(473699,"bee54f36d62e83ca03b6e0e8660680241c4ea350e3b49c82a8dd2f8907ce281f")}
for path,(n,h) in role_pins.items():need(len(z.read(path))==n and sha(z.read(path))==h,"previously observed fixed role")
failure=doc("qualification/phase/FAILURE.private.json");outer=doc("qualification/external/EXTERNAL_TERMINAL.private.json")
need(failure["status"]=="failed_or_unknown_not_retried" and not failure["counts_finalized"],"original failed report preserved")
need(not failure["unreturned_entry_records"] and failure["local_unknown_marker"] is False,"no unreturned recorded target frame")
need(outer["worker_exit_code"]==1 and outer["worker_reaped"] is True and outer["all_target_children_known_terminal"] is None,"original owner failure and null retained")
j=[json.loads(l) for l in z.read("qualification/phase/SDK_CALLS.private.jsonl").splitlines()]
need(len(j)==63,"exact journal rows")
pairs=[];pending=None
for e in j:
 if e["event"]=="TOOL_INTENT":
  need(pending is None,"no overlapping recorded tool");pending=e
 elif e["event"]=="TOOL_RETURN":
  need(pending is not None and e["tool"]==pending["tool"],"matching tool return")
  pairs.append((pending,e));pending=None
need(pending is None and len(pairs)==23,"all 23 tool calls returned")
last,answer=pairs[-1][0],pairs[-1][1]["answer"];error=answer["error"]
need(last["tool"]=="hia_artifact" and answer["status"]=="rejected" and error["code"]=="E_HIA_SCHEMA" and error["phase"]=="admission" and error["message"]=="arguments.source.text: string length is outside limits","exact merge admission failure")
text=last["arguments"]["source"]["text"]
need(last["arguments"]["source"]["kind"]=="utf8" and len(text)==97914 and len(text.encode())==97914,"actual rejected serialized size")
need(json.loads(text)==doc("qualification/phase/merge.WORKLOAD.json"),"rejected text was merge workload rather than ASM")
need("qualification/phase/merge.SUBJECT.private.json" not in names and "qualification/phase/RESULT.private.json" not in names,"no fabricated merge/full qualification receipt")
dbraw=z.read("qualification/phase/sdk_store/state.sqlite3")
need(DATABASE.read_bytes()==dbraw,"local immutable original database copy");dbbefore=sha(DATABASE.read_bytes())
c=sqlite3.connect("file:"+str(DATABASE)+"?mode=ro&immutable=1",uri=True);c.execute("PRAGMA query_only=ON")
need(c.execute("PRAGMA quick_check").fetchall()==[("ok",)],"SQLite integrity")
sql=c.execute("SELECT key,tool,state,response FROM requests ORDER BY CAST(started_ns AS INTEGER)").fetchall()
expected=[x for x in pairs if x[0]["tool"] not in {"hia_describe","hia_read"}]
need(len(sql)==len(expected)==15,"15 persisted tool requests")
safe_requests=[]
for (key,tool,state,response),(intent,returned) in zip(sql,expected):
 expected_key=sha(json.dumps({"tool":tool,"key":intent["arguments"]["request_key"]},ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode())
 need(key==expected_key and tool==intent["tool"] and state=="completed" and response is not None and json.loads(response)==returned["answer"],"SQL exact returned object and identity")
 safe_requests.append({"tool":tool,"state":state,"response_status":returned["answer"]["status"]})
artifacts={}
for ident,h,uri,kind,metadata,key in c.execute("SELECT id,sha256,uri,kind,metadata,content_key FROM artifacts"):
 need(re.fullmatch(r"[0-9a-f]{64}",key) is not None,"content-addressed artifact member")
 need(key==sha(json.dumps({"sha256":h,"kind":kind,"metadata":json.loads(metadata)},ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode()),"SDK metadata content key")
 b=z.read("qualification/phase/sdk_store/artifacts/"+h);need(sha(b)==h,"all SDK artifact bytes")
 artifacts[ident]={"sha256":h,"uri":uri,"kind":kind,"raw":b}
need(len(artifacts)==62,"full original artifact count")
def artifact(ref):
 a=artifacts[ref["id"]];need(a["sha256"]==ref["sha256"] and a["uri"]==ref["uri"],"original artifact reference binding")
 return a["raw"]
subject=doc("qualification/phase/page.SUBJECT.private.json")
checks=doc("qualification/phase/page.CODE_CHECKS.private.json")
measure=doc("qualification/phase/page.MEASUREMENTS.private.json")
case_receipt=doc("qualification/phase/page.CASE_QUALIFICATION.json")
for k in ("build","candidate","context","core_admission","encoding","evaluation","workload","measurements","case_qualification"):need(subject[k]==checks[k],"pre-adoption and subject binding")
for k,fn in (("workload","page.WORKLOAD.json"),("measurements","page.MEASUREMENTS.private.json"),("case_qualification","page.CASE_QUALIFICATION.json"),("pre_adoption_checks","page.CODE_CHECKS.private.json")):local_ref(subject[k],"qualification/phase/"+fn)
need(subject["label"]=="page" and subject["saved_fixtures"]==33 and subject["actual_VM_cases"]==66 and subject["actual_native_entries"]==66 and subject["fixed_mathematical_pass_is_model_admission"] is False,"page scope only")
need(json.loads(artifact(subject["evaluation"]["measurements"]))==measure,"original SDK measurement artifact matches saved report")
need(json.loads(artifact(measure["workload"]))==doc("qualification/phase/page.WORKLOAD.json"),"original SDK workload matches fixed saved workload")
need(subject["build"]["native_artifact"]==subject["evaluation"]["baseline_artifact"]==subject["evaluation"]["candidate_artifact"]==measure["baseline_artifact"]==measure["candidate_artifact"],"same original program evaluated twice")
native_bytes=artifact(subject["build"]["native_artifact"])
for key,claim in (("core_admission","core_admission"),("encoding","encoding_check")):
 check=subject[key];need(len(check["checks"])==1 and check["checks"][0]["claim"]==claim and check["checks"][0]["status"]=="proved","saved qualification proof receipt")
 receipt=json.loads(artifact(check["verification_receipt"]));need(isinstance(receipt,dict),"full verification artifact retained")
need(subject["evaluation"]["outcome"]=="unchanged" and subject["evaluation"]["report_complete"] is True and subject["evaluation"]["planned_workload_complete"] is True and subject["evaluation"]["termination_confirmed"] is True,"original successful page evaluation")
fixture_bytes=z.read("source/upstream_exact_norm/stdlib_actual_once_v1/FIXED_NATIVE_CASES.json")
need(len(fixture_bytes)==176479 and sha(fixture_bytes)=="11d2668ac0aa1a3094ef1ecc61656bdd855ad66eecee69c758255ba34bbb247b","original fixed90 oracle bytes")
fixtures=json.loads(fixture_bytes)
need(len(fixtures["cases"])==90,"original90 records")
rows=[(i,r) for i,r in enumerate(fixtures["cases"]) if r["module"]=="dyadic_norm_page"]
need(len(rows)==33 and len(case_receipt["cases"])==33,"33 fixed page fixtures")
need(case_receipt["actual_VM_cases"]==66 and case_receipt["actual_native_entries"]==66 and case_receipt["fixture_source_sha256"]==sha(fixture_bytes),"case receipt count and oracle identity")
need(measure["outcome"]=="unchanged" and measure["planned_workload_complete"] is True and measure["planned_cases"]==33 and len(measure["observations"])==33,"complete saved measurements")
for role in ("baseline","candidate"):
 vr=measure["reference_runs"][role];nr=measure["native_runs"][role];native=nr["normal"]
 need(vr["status"]=="returned" and vr["termination_confirmed"] is True and vr["returncode"]==0 and vr["report"]["complete"] is True and vr["report"]["completed_cases"]==33 and len(vr["report"]["observations"])==33,"complete 33 VM report")
 need(native["status"]=="returned" and native["termination_confirmed"] is True and native["returncode"]==0 and native["report"]["complete"] is True and native["report"]["warmup"]==0 and native["report"]["repetitions"]==1 and native["report"]["measured_calls"]==33 and native["report"]["completed_cases"]==33 and len(native["report"]["observations"])==33 and nr["traps"]==[],"complete 33 native report")
verified=[];exact=unchanged=discard_only=0
w=doc("qualification/phase/page.WORKLOAD.json")
need(len(w["cases"])==33 and w["warmup_iterations"]==0 and w["repetitions"]==1,"fixed page workload")
for ii,(gi,f) in enumerate(rows):
 initial=bytes.fromhex(f["initial_output_hex"]);inp=bytes.fromhex(f["input_hex"])
 expected=None
 if f["expected_output_hex"] is not None:expected=bytes.fromhex(f["expected_output_hex"]);exact+=1
 elif f["output_must_be_unchanged"]:expected=initial;unchanged+=1
 else:discard_only+=1
 if f["expected_status"]!=0:need(f["failure_output_must_be_discarded"],"rejected output cannot be adopted")
 need(expected is not None,"this page scope has complete integer or unchanged output oracle")
 exp_in={"argument":0,"kind":"readbuf","byte_length":len(inp),"sha256":sha(inp)}
 exp_out={"argument":1,"kind":"mutbuf","byte_length":len(initial),"sha256":sha(expected)}
 ob=measure["observations"][ii];saved=case_receipt["cases"][ii]
 arguments=[{"bytes_hex":f["input_hex"]},{"bytes_hex":f["initial_output_hex"]}]
 need(ob["index"]==ii and ob["function"]=="dyadic_norm_page_v1" and ob["arguments"]==arguments,"observation order and original bytes")
 need(w["cases"][ii]["function"]=="dyadic_norm_page_v1" and w["cases"][ii]["arguments"]==arguments and w["cases"][ii]["expected"]=={"status":"returned","values":[f["expected_status"]],"buffers":[exp_in,exp_out]},"workload uses independent fixed oracle")
 all_hash={}
 for role in ("baseline","candidate"):
  for mode in ("VM","native"):
   a=measure["reference_runs"][role]["report"]["observations"][ii] if mode=="VM" else measure["native_runs"][role]["normal"]["report"]["observations"][ii]
   need(a==ob[role+("_vm" if mode=="VM" else "_native")],"retained and summary observations identical")
   need(a["status"]=="returned" and a["values"]==[f["expected_status"]] and a["buffers"]==[exp_in,exp_out],"every saved status/input/output hash matches frozen oracle")
   if mode=="native":need(a["mismatch"] is False,"recorded native VM match")
   all_hash[role+"_"+mode]=a["buffers"][1]["sha256"]
 need(saved["global_case_index"]==gi and saved["module_case_index"]==ii and saved["name"]==f["name"] and saved["expected_status"]==f["expected_status"],"saved case identity")
 need(saved["output_hashes"]==all_hash and saved["qualified"] is True and saved["full_expected_output_qualified"] is True and saved["original_output_unchanged_contract"]==f["output_must_be_unchanged"] and saved["scratch_must_be_discarded"]==f["failure_output_must_be_discarded"] and saved["scratch_numeric_value_has_no_mathematical_expectation"] is False and saved["read_only_input_preserved_all_four"] is True,"saved qualification exact semantics")
 verified.append({"global_case_index":gi,"name":f["name"],"status":f["expected_status"],"oracle_kind":"complete_integer_output" if f["expected_output_hex"] is not None else "unchanged_sentinel_and_discard","output_sha256":sha(expected),"all_four_saved_observations_match":True})
need((exact,unchanged,discard_only)==(20,13,0),"page evidence coverage distinct from full90")
counts=failure["counts_snapshot_lower_bounds"]
expected_counts={"compile_entries":2,"compile_returned_tuples":2,"reference_runner_entries":2,"reference_runner_terminal_returns":2,"native_runner_entries":2,"native_runner_terminal_returns":2,"VM_planned_cases_at_entry":66,"native_planned_cases_at_entry":66,"VM_cases_reported":66,"native_calls_reported":66,"VM_full_success_cases":66,"native_full_success_cases":66,"modules_completed":1,"sdk_acquire_attempts":1,"sdk_acquire_completed":1,"sdk_release_attempts":1,"sdk_release_completed":1,"fixture_records_loaded":90,"workload_serializations":2}
need(all(counts[k]==v for k,v in expected_counts.items()),"failure snapshot agrees with completed recorded work")
need(sum(x["event"]=="COMPILE_ENTRY" for x in j)==sum(x["event"]=="COMPILE_RETURN" for x in j)==2,"two complete original compiles")
need(all(x["returned_tuple"] is True for x in j if x["event"]=="COMPILE_RETURN"),"real compile returns")
runner_entries=[x for x in j if x["event"]=="RUNNER_ENTRY"];runner_returns=[x for x in j if x["event"]=="RUNNER_RETURN"]
need(len(runner_entries)==len(runner_returns)==4,"four original batch runners")
for kind in ("reference","native"):
 en=[x for x in runner_entries if x["kind"]==kind];retn=[x for x in runner_returns if x["kind"]==kind]
 need(len(en)==len(retn)==2,"two per-kind runners")
 need(all(x["subject"]=="page" and x["planned_cases"]==33 for x in en),"page-only entries")
 need(all(x["subject"]=="page" and x["planned_cases"]==33 and x["reported_completed_calls_or_cases"]==33 and x["termination_confirmed"] is True and x["full_returned_report"] is True and x["unobserved_work_not_assigned_zero"] is False for x in retn),"matching complete 33-case returns")
sc=[x for x in j if x["event"]=="SUBJECT_COMPLETE"]
need(len(sc)==1 and sc[0]["label"]=="page" and sc[0]["new_VM_cases"]==sc[0]["new_native_entries"]==66,"only page subject completed")
lease=subject["qualification_lease"]
acq=[x for x in j if x["event"]=="ACQUIRE_RETURN"];rel=[x for x in j if x["event"]=="RELEASE_RETURN"]
need(len(acq)==len(rel)==1 and acq[0]["lease"]==lease and rel[0]["lease"]==lease and rel[0]["result"]==subject["lease_release"],"original lease journal and subject agree")
need(subject["lease_release"]["released"] is True and subject["lease_release"]["artifact_retained"] is True and subject["lease_release"]["generation"]=="1","released original page lease")
sqllease=c.execute("SELECT id,slot,generation,artifact,active FROM leases").fetchall()
need(len(sqllease)==1,"one original lease")
lid,slot,generation,art,active=sqllease[0]
need(lid==lease["id"] and slot==lease["slot"] and generation==lease["generation"]=="1" and json.loads(art)==lease["artifact"]==subject["build"]["native_artifact"] and active==0,"original lease inactive and correctly bound")
slotrows=c.execute("SELECT name,context_id,generation,epoch FROM slots").fetchall()
need(slotrows==[(slot,subject["context"]["id"],"1","1")],"one fixed adopted slot")
versions=c.execute("SELECT generation,artifact FROM versions WHERE slot=? ORDER BY CAST(generation AS INTEGER)",(slot,)).fetchall()
need(len(versions)==2 and [r[0] for r in versions]==["0","1"] and json.loads(versions[1][1])==lease["artifact"],"retained generation lineage")
budgets=c.execute("SELECT context_id,used_native_ns,owner FROM execution_budgets").fetchall()
need(len(budgets)==1 and budgets[0][0]==subject["context"]["id"] and budgets[0][2] is None and 0<int(budgets[0][1])<=10000000000,"original execution budget released after page")
table_counts={t:c.execute("SELECT COUNT(*) FROM "+t).fetchone()[0] for t in ("artifacts","contexts","requests","costs","slots","versions","leases")}
need(table_counts=={"artifacts":62,"contexts":1,"requests":15,"costs":23,"slots":1,"versions":2,"leases":1},"complete original ledger scope")
artifact_kinds=dict(c.execute("SELECT kind,COUNT(*) FROM artifacts GROUP BY kind").fetchall())
need(artifact_kinds["native"]==artifact_kinds["measurements"]==artifact_kinds["evaluation-receipt"]==1,"page artifacts only")
c.close();need(sha(DATABASE.read_bytes())==dbbefore,"immutable local DB remained exact")
need(sha(ARCHIVE.read_bytes())==sha(raw),"private archive unchanged")
report={"schema":"hepta.norm90.r3-saved-partial-run-independent-review.v1","status":"completed_saved_page_qualification_and_merge_admission_rejection_review","review_pass":True,
 "original_qualification_status":"failed","full_90_case_qualification_pass":False,"new_scientific_execution_admitted":False,
 "archive":{"bytes":len(raw),"sha256":sha(raw),"members":207,"original_files":204,"original_bytes":5475578,"all_member_hashes_and_CRC_verified":True},
 "bindings":{"source_freeze":descriptor("source/SOURCE_FREEZE.json"),"fixture_file":descriptor("source/upstream_exact_norm/stdlib_actual_once_v1/FIXED_NATIVE_CASES.json"),"failure":descriptor("qualification/phase/FAILURE.private.json"),"outer":descriptor("qualification/external/EXTERNAL_TERMINAL.private.json"),"journal":descriptor("qualification/phase/SDK_CALLS.private.jsonl"),"page_subject":descriptor("qualification/phase/page.SUBJECT.private.json"),"page_measurements":descriptor("qualification/phase/page.MEASUREMENTS.private.json"),"page_case_qualification":descriptor("qualification/phase/page.CASE_QUALIFICATION.json"),"original_SQL":descriptor("qualification/phase/sdk_store/state.sqlite3")},
 "original_provider":{"host":"rog","job_id":p["job_id"],"state":p["state"],"exit_code":p["exit_code"],"timed_out":p["timed_out"],"output_complete":p["output_complete"],"output_durable":p["output_durable"],"terminal_publication_confirmed":p["terminal_publication_confirmed"],"request_digest_root_reported":provider["root_reported_original_request_digest"],"original_full_process_start_request_independently_read":False},
 "journal":{"entries":63,"tool_intent_return_pairs":23,"unreturned_tool_pairs":0,"compile_entry_returns":2,"reference_batches":2,"native_batches":2,"completed_recorded_VM_cases":66,"completed_recorded_native_entries":66,"merge_target_entries_recorded":0,"subject_completions":["page"]},
 "SQL":{"access":"local original closed DB copy, mode=ro immutable=1; no WAL/SHM in full archive","quick_check":"ok","all_15_responses_equal_original_journal":True,"requests":safe_requests,"table_counts":table_counts,"all_62_artifact_bytes_SHA_verified":True,"artifact_kinds":artifact_kinds,"active_leases":0,"slot_generation":"1","slot_epoch":"1","version_generations":["0","1"],"execution_budget_owner_is_null":True,"used_native_ns_original_SDK_ledger":str(budgets[0][1]),"original_database_modified":False},
 "page":{"unique_fixtures":33,"independent_complete_integer_output_oracles":20,"null_numeric_oracle_rejections_with_unchanged_sentinel_and_discard":13,"discard_only_without_output_oracle":0,"saved_observations_compared":132,"VM_cases":66,"native_entries":66,"same_fixed_program_baseline_candidate":True,"all_original_input_hashes_return_codes_and_qualified_output_hashes_match":True,"oracle_generated_again":False,"output_buffers_reexecuted_or_physically_reread":False,"evidence_is_retained_original_runner_reports":True,"cases":verified},
 "merge_failure":{"tool":"hia_artifact","code":error["code"],"phase":error["phase"],"message":error["message"],"rejected_source_kind":"utf8","rejected_text_bytes":97914,"rejected_text_sha256":sha(text.encode()),"payload":"saved merge workload JSON, not 15868-byte ASM","merge_workload":descriptor("qualification/phase/merge.WORKLOAD.json"),"merge_candidate_Core_admission_not_reached":True,"failed_request_has_completed_SQL_response":True},
 "failure_history":{"failure_counts_finalized":False,"failure_local_unknown_marker":False,"failure_unreturned_entry_records":[],"original_outer_status":outer["status"],"original_outer_all_target_children_known_terminal":None,"original_owner_receipt_unchanged":True,"global_historical_process_absence_claimed":False,"original_run_replayed_retired_or_changed":False},
 "completed_count_evidence_scope":"exact counts for recorded completed page frames and retained reports; do not rewrite original failed terminal or outer null",
 "reviewer_work":{"all_90_fixture_records_parsed":90,"page_fixture_bytes_decoded":33,"saved_output_hash_comparisons":132,"new_H_calls_by_this_local_audit":0,"new_SDK_or_compiler_or_VM_or_native":0,"new_models_forward_training_norm":0,"new_statistical_samples_or_rng":0},
 "nonclaims":["not a full 90-case success","not universal native arithmetic refinement","not a 582-entry original-parent full-image norm proof","not a Pocket model weight edit or quality result","not evidence of Brier ACT NDU profit or generalization improvement"],
 "audit_reader_history":{"initial_reader_failed_before_SQL_due_to_wrong_kind_literal":"text","actual_original_source_kind":"utf8","initial_source_sha256":"ceb01a236af5fef1cce30b8d2c5a0416e6f8ed8e730018f2c24f1825fc609617","third_reader_failed_due_to_wrong_content_key_as_path_assumption":True,"actual_artifact_filename_is_SQL_sha256":True,"third_source_sha256":"85c60a731eca68ffdaf88068d03bef82b02a796a0adb518386fa2ec62b19238d","second_reader_failed_due_to_wrong_raw_SQL_key_assumption":True,"SQL_key_actual_definition":"sha256(canonical_compact_sorted_JSON({tool,key:caller_request_key}))","second_source_sha256":"dceb8dbb4a6dc0a6c64670bd1ca8d0a29356785c28aecb880c52afc906d95c23","functional_identity_sources":[{"repository":"TrillionniumFoundation/Hepta","commit":"329f2fa161091262ae6f24bff91256a66047e4f5","path":"hepta/hia_agent_service.py","blob":"b08b506ba8ddb2cdadba24597d446c55dcb52e9f","sha256":"14f626182dc44715b00cb706a48e9ece25ab54d93c146916ebbaf6988928c621"},{"path":"hepta/hia_agent_store.py","blob":"95a31480933b4c6de151b88cf7e4cc5a35e407d0","sha256":"d51503beefbf043075deb7e626f1810b42d8842a51da21f4f71abddf1a3f0f9e"},{"path":"hepta/hia_program_tools.py","blob":"c623d7f21f10c2f29e5f7baa376c0e6d79bb05cd","sha256":"ab6b1916832b3a2e5b3e32f39cb2255a9e9d7616b9ef7880e767975aad0377fd"}],"original_science_reexecuted":False},"elapsed_before_report_fsync_seconds":time.monotonic()-START}
b=wire(report);fd=os.open(OUT,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
need(time.monotonic()-START<25,"full audit deadline")
print(json.dumps({"status":report["status"],"review_pass":True,"review_bytes":len(b),"review_sha256":sha(b),"page_integer_oracles":20,"page_unchanged_rejections":13,"retained_VM_cases":66,"retained_native_entries":66,"full90_pass":False,"elapsed_seconds":time.monotonic()-START},sort_keys=True),flush=True)
