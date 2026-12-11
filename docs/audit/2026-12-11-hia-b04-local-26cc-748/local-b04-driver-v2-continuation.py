#!/usr/bin/env python3
"""Development/local B04 MCP qualification over an already authorized localhost SSH endpoint.
This does not invoke or relax the GitHub-only joint harness main and does not qualify CI.
"""
from pathlib import Path
import copy, hashlib, importlib.util, json, os, subprocess, sys, time, traceback

ROOT=Path("/home/qian-qi/hia-audit-38b4-20261211")
RUNTIME=ROOT/"runtime-b04-joint-candidate"
HEPTA=ROOT/"selfhost-execution-b04-38b4"
ORIGINAL=ROOT/"evidence/runtime/b04-local-26cc-748-v2"
OUTPUT=ROOT/"evidence/runtime/b04-local-26cc-748-v2-continuation"
PRIVATE=ROOT/"evidence/runtime/b04-local-26cc-748-v2.private"
BINARY=ROOT/"runtime-b04-selector-tests/target/debug/hepta-runtime"
HARNESS=RUNTIME/"tests/hia_native_helper_mcp_integration.py"
NATIVE=ROOT/"evidence/native-backend/b04-final-7486880f"
os.umask(0o077)
assert sys.flags.isolated == 1 and sys.dont_write_bytecode is True
assert hashlib.sha256(HARNESS.read_bytes()).hexdigest()=="7226dcc6c31db713955a9c38b0334a94f1a26986dc53ca58d4ec92c3a05069bd"
spec=importlib.util.spec_from_file_location("b04_bound_integration_helpers", HARNESS)
h=importlib.util.module_from_spec(spec);sys.modules[spec.name]=h;spec.loader.exec_module(h)
OUTPUT.mkdir(mode=0o700);h.require(PRIVATE.is_dir(),"original private state unavailable")
inputs=ORIGINAL/"inputs";h.require(inputs.is_dir(),"original inputs unavailable")
journal=(OUTPUT/"calls.jsonl").open("xb")
report={"schema":"hepta.runtime.b04-development-local.v1","status":"STARTED","checks":{},
 "scope":{"development_local":True,"official_github_joint_qualification":False,
 "existing_ssh_target":"localhost","ssh_configuration_modified":False,
 "production_configuration_modified":False,"whole_worker_native":False,
 "fresh_model_learning_test":False,"net_optimization_benefit_proved":False},
 "runtime_public_commit":"26cc5c6bd983fe8ddcf3f8711393aa16fe6a0e98",
 "runtime_local_commit":"43edb0d97556eef5c0596a4d5a7269101ad6f85c",
 "runtime_tree":"4737c98962f9c438a36a392256dca39df3825a44",
 "hepta_commit":"7486880f39d0b422bf724475ac9d61ed9ebdc82b",
 "hepta_tree":"6f45fc642d03dc3500229b86b32540424cc42929",
 "transport_sessions":[],"phases":[]}
start=time.monotonic_ns()
transport=client=consumer=None
env=h.clean_environment();env["PYTHONDONTWRITEBYTECODE"]="1"
query_data={}
def save():
 report["elapsed_ns"]=str(time.monotonic_ns()-start)
 if client is not None:report["calls"]=client.records
 h.write_json(OUTPUT/"report.json",report)
def phase(name):
 report["phases"].append({"name":name,"elapsed_ns":str(time.monotonic_ns()-start)})
 save();print(json.dumps({"phase":name,"elapsed_ns":report["elapsed_ns"]}),flush=True)
def git(*args):
 return subprocess.run(["git",*args],cwd=RUNTIME,capture_output=True,check=True,timeout=30).stdout
def source_check():
 h.require([h.source_import_inventory(p) for p in (HEPTA,RUNTIME)]==report["python_source_imports"],
           "source imports changed in local observation")
def close_transport():
 global transport
 if transport is not None:
  report["transport_sessions"].append({"initialize":transport.initialized,
    "protocol":transport.protocol_records,"stderr":transport.stderr()})
  transport.close();transport=None;save()
def open_transport(path):
 from tools.hia_agent_native_transport import MCPStdio
 source_check()
 return MCPStdio([str(BINARY),"mcp","--path",str(ORIGINAL),"--runtime-config",str(path)],
                 cwd=RUNTIME,env=env,timeout=180)
def checked_call(tool,args):
 source_check()
 result=transport.call(tool,args)
 source_check()
 return result
def call_owner(tool,args):
 return h.generic_call(transport,tool,args,journal)
def ids():
 return h.job_ids(transport,journal)
def check_pair(session, required_net_benefit):
 from tools.hia_agent_native_qualification import add_program,exhaustive_u8_workload
 workload=exhaustive_u8_workload()
 session.freeze(workload,budget={"max_total_wall_ms":120000})
 before,after=add_program(),add_program(optimized=True)
 before["schema"]=after["schema"]="hepta.hia.program.v8"
 baseline=session.import_program(before)
 cost=session.artifact({"schema":"hepta.hia.agent.cost-policy.v1",
   "external_costs":{"model_tokens":None,"model_wall_ns":None,"discovery_wall_ns":None},
   "external_costs_complete":False,"expected_invocations":"3"})
 session.freeze(workload,baseline=baseline,objective={"schema":"hepta.hia.agent.objective.v1",
   "metric":"artifact_bytes","required_claims":["core_admission","behavior_equivalence","lowering_refinement"],
   "allow_unchanged":True,"min_improvement_ratio":0.0,"require_net_benefit":required_net_benefit},
   budget={"max_total_wall_ms":120000,"cost_policy":cost})
 candidate=session.import_program(after)
 base_check=session.verify(baseline)
 checked=session.verify(candidate,base=baseline,claims=["core_admission","behavior_equivalence"])
 h.require(all(row["status"]=="proved" for row in base_check["checks"]+checked["checks"]),
           "local pair did not prove original Core/behavior claims")
 base=session.emit(baseline,receipts=[base_check["verification_receipt"]])
 built=session.emit(candidate,receipts=[checked["verification_receipt"]])
 refined=session.verify(candidate,subject={"kind":"native_artifact","backend_profile":session.backend,
  "native_artifact":built["native_artifact"],"build_receipt":built["build_receipt"]},claims=["lowering_refinement"])
 h.require(len(refined["checks"])==1 and refined["checks"][0]["status"]=="proved"
  and refined["checks"][0]["checker"]["method"]==h.SELFHOST_SCALAR_SHARED_METHOD,
  "candidate lacks exact independent final image proof")
 receipts=[checked["verification_receipt"],refined["verification_receipt"]]
 evaluation=session.evaluate(base,built,receipts=receipts)
 measured=session.read_json(evaluation["measurements"])
 costs=session.read_json(evaluation["full_cost_ledger"])
 subjects={}
 for label,build in (("baseline",base),("candidate",built)):
  run=measured["native_runs"][label]["normal"]
  subject=session.read_json(run["execution_subject"])
  h.require(subject.get("execution_profile")==h.SELFHOST_SCALAR_SHARED_EXECUTION
   and subject.get("final_image_sha256")==build["native_artifact"]["sha256"],
   "immutable execution subject changed")
  subjects[label]={"reference":run["execution_subject"],"subject":subject}
  for query in run["execution_queries"]:query_data[query["sha256"]]=session.read(query["artifact"])
 pids=h.validate_selfhost_scalar_execution_capture(evaluation,measured,costs,
   baseline=base,candidate=built,cases=workload["cases"],query_data=query_data)
 h.retain_execution_query_bytes(OUTPUT/"original-smt",query_data)
 return {"baseline_program":baseline,"candidate_program":candidate,"baseline_build":base,
  "candidate_build":built,"base_check":base_check,"candidate_check":checked,"refinement":refined,
  "receipts":receipts,"workload":workload,"evaluation":evaluation,"measurements":measured,
  "full_cost_ledger":costs,"execution_subjects":subjects,"require_net_benefit":required_net_benefit},pids
try:
 phase("continuation_start")
 original_report_path=ORIGINAL/"report.json"
 original_report_bytes=original_report_path.read_bytes()
 previous=json.loads(original_report_bytes)
 h.require(previous["status"]=="HOLD"
  and previous["error"]["type"]=="QualificationFailure"
  and "HIA_OWNER_UNAVAILABLE" in previous["error"]["message"],
  "predecessor did not stop on the expected original owner-refusal observation")
 for field in ("runtime_public_commit","runtime_local_commit","runtime_tree","hepta_commit","hepta_tree"):
  h.require(previous[field]==report[field],"predecessor source identity differs: "+field)
 report["predecessor"]={"path":str(original_report_path),"sha256":hashlib.sha256(original_report_bytes).hexdigest(),
  "status":previous["status"],"error":previous["error"],"checks":previous["checks"],
  "already_completed_pair_and_adoption_reexecuted":False}
 report["sources"]={"runtime":h.source_identity(RUNTIME,report["runtime_local_commit"]),
                   "hepta":h.source_identity(HEPTA,report["hepta_commit"])}
 h.require(report["sources"]==previous["sources"] and h.digest(BINARY)==previous["runtime_binary_sha256"],
           "continuation changed original source or binary")
 report["runtime_binary_sha256"]=h.digest(BINARY);report["driver_sha256"]=h.digest(__file__)
 report["selector_test_source_equality"]=previous["selector_test_source_equality"]
 report["python_source_imports"]=h.prepare_source_imports([HEPTA,RUNTIME],PRIVATE/"continuation-driver-import-cache")
 h.require(report["python_source_imports"]==previous["python_source_imports"],"continuation import sources differ")
 sys.path.insert(0,str(HEPTA));sys.path.insert(0,str(RUNTIME/"deploy"))
 from tools.hia_agent_native_qualification import ToolClient,Session
 from hia_mcp_catalog import verify_native
 binding=previous["compiler_binding"];manifest=Path(binding["compiler_manifest"])
 manifest_sha=binding["compiler_manifest_sha256"];pins=previous["installation"]
 h.require(h.digest(manifest)==manifest_sha and h.digest(binding["compiler_executable"])
  ==binding["compiler_executable_sha256"],"retained compiler manifest or executable differs")
 report["compiler_binding"]=binding;report["installation"]=pins
 report["installation_pin_classification"]=previous["installation_pin_classification"]
 config_path=ORIGINAL/"runtime-config.json";config=json.loads(config_path.read_bytes())
 h.require(h.digest(config_path)==previous["configuration_sha256"]
  and config["hia_worker"]["selfhost_execution_profile"]==h.SELFHOST_SCALAR_SHARED_EXECUTION
  and config["hia_worker"]["selfhost_delivery_profile"]==h.SELFHOST_SCALAR_SHARED_DELIVERY
  and config["hia_worker"]["backend_sha256"]==pins["backend_sha256"],"original profile/config changed")
 report["configuration_sha256"]=h.digest(config_path);state=Path(config["hia_worker"]["state_root"])
 owner=previous["original_adopt_owner"];adoption=previous["adoption"];pair=previous["positive_pair"]
 original_adopt=[row for row in previous["calls"] if row["tool"]=="hia_adopt"
  and row.get("response",{}).get("status")=="completed"]
 h.require(len(original_adopt)>=3,"original successful adoption/restart replay evidence missing")
 adopt_args=original_adopt[0]["arguments"]
 h.require(all(row["arguments"]==adopt_args and row["response"]["result"]==adoption for row in original_adopt),
           "original adoption identities differed")
 slot=adopt_args["target_slot"]
 collision_records=[row for session_record in previous["transport_sessions"] for row in session_record["protocol"]
  if row.get("response",{}).get("error",{}).get("data",{}).get("code")=="HIA_OWNER_UNAVAILABLE"
  and row.get("request",{}).get("params",{}).get("name")=="hia_adopt"]
 h.require(len(collision_records)==1,"original owner-refusal protocol evidence missing or ambiguous")
 collision=collision_records[0]
 wanted=copy.deepcopy(adopt_args);wanted["target_slot"]=slot+"-changed"
 h.require(collision["request"]["params"]["arguments"]==wanted
  and collision["response"]["error"]["code"]==-32603
  and collision["response"]["error"]["data"]["request_key"]==adopt_args["request_key"]
  and collision["response"]["error"]["data"]["retry_action"]=="observe_original",
  "original refusal was not the declared changed-body owner collision")
 report["original_changed_body_same_owner_refusal"]=collision
 transport=open_transport(config_path)
 verify_native(transport.list_tools())
 h.require(ids()==previous["final_own_job_ids"],"original controller job inventory changed before continuation")
 owner_status=call_owner("process_status",{"host":"loopback","job_id":owner["id"]})
 h.require(owner_status.get("state")=="succeeded" and owner_status.get("exit_code")==0
  and owner_status.get("terminal_publication_confirmed") is True,
  "original completed adoption owner unavailable")
 report["original_owner_observation"]=owner_status;report["original_adopt_owner"]=owner
 client=ToolClient(checked_call,catalog_path=HEPTA/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                  journal=lambda event:h.record(journal,event))
 request_prefix=adopt_args["request_key"].rsplit("/",2)[0]
 session=Session(client,prefix=request_prefix)
 session.context=adopt_args["context"]
 old_keys=[row["arguments"]["request_key"] for row in previous["calls"]
  if isinstance(row.get("arguments",{}).get("request_key"),str)
  and row["arguments"]["request_key"].startswith(request_prefix+"/")]
 session.sequence=max(int(key.rsplit("/",2)[1]) for key in old_keys)
 h.require(session.manifest["installation"]==pins and session.context is not None,
           "continued discovery/context differs from original selection")
 report["restored_session"]={"prefix":session.prefix,"sequence":session.sequence,"context":session.context}
 pids={pair["measurements"]["native_runs"][side]["normal"]["report"]["worker_pid"]
       for side in ("baseline","candidate")}
 for path in (ORIGINAL/"original-smt").glob("*.smt2"):
  data=path.read_bytes();h.require(hashlib.sha256(data).hexdigest()==path.stem,"original query evidence changed")
  query_data[path.stem]=data
 h.retain_execution_query_bytes(OUTPUT/"original-smt",query_data)
 report["checks"]["original_completed_pair_adoption_and_owner_resumed_without_reexecution"]=True
 report["checks"]["changed_body_original_JSON_RPC_refusal_preserved"]=True
 phase("original_owner_resumed")

 consumer_output=OUTPUT/"consumer";consumer_output.mkdir()
 consumer=h.Consumer([sys.executable,"-I","-B",str(HARNESS),"--consumer","--hepta",str(HEPTA),
  "--selfhost-compiler-manifest",str(manifest),"--selfhost-compiler-sha256",manifest_sha,
  "--selfhost-scalar-shared-execution","--state-root",str(state),"--artifact-root",str(inputs),
  "--import-cache",str(PRIVATE/"continuation-consumer-import-cache")],cwd=HEPTA,env=env,output=consumer_output,journal=journal)
 h.require(consumer.result("installation")==pins,"consumer installation differs")
 held=consumer.result("acquire",slot=slot)
 h.require(held["generation"]=="1" and held["artifact"]==pair["candidate_build"]["native_artifact"],
           "held lease not bound to adopted image")
 observations=[]
 def invoke(lease,argument):
  observed=consumer.result("invoke",lease=lease,arguments=[argument])
  h.require(observed.get("status")=="returned" and observed.get("values")==[(argument+7)&255]
   and observed.get("generation")==lease["generation"] and observed.get("artifact")==lease["artifact"]
   and observed.get("termination_confirmed") is True
   and observed.get("selfhost_execution_profile")==h.SELFHOST_SCALAR_SHARED_EXECUTION,
   "lease outcome lost exact retained image/profile")
  receipt=session.read_json(observed["execution_receipt"])
  h.require(receipt["schema"]=="hepta.hia.agent.lease-execution.v1"
   and receipt["lease"]==lease and receipt["function"]=="transform"
   and receipt["arguments"]==[argument],"lease receipt differs from invocation")
  outcome=receipt["outcome"]
  side="candidate" if lease["artifact"]==pair["candidate_build"]["native_artifact"] else "baseline"
  h.require(outcome["execution_subject"]==pair["execution_subjects"][side]["reference"],
            "lease changed immutable evaluated execution subject")
  for query in outcome["execution_queries"]:query_data[query["sha256"]]=session.read(query["artifact"])
  pid=h.validate_selfhost_scalar_execution_run(outcome,artifact=lease["artifact"],
   cases=[{"function":"transform","arguments":[argument],
           "expected":{"status":"returned","values":[(argument+7)&255]}}],query_data=query_data)
  h.require(pid not in pids,"new invocation reused prior native execution child");pids.add(pid)
  h.retain_execution_query_bytes(OUTPUT/"original-smt",query_data)
  observations.append({"lease":lease,"argument":argument,"observation":observed,"receipt":receipt})
 invoke(held,255)
 rollback=client.result("hia_rollback",session.arguments(target_slot=slot,
  expected_current=adoption["current"],retained_generation="0",reason="local development retain exact baseline"))
 h.require(rollback["current"]=={"generation":"0","epoch":"2"}
  and rollback["active_artifact"]==pair["baseline_build"]["native_artifact"],"rollback changed baseline")
 invoke(held,128)
 following=consumer.result("acquire",slot=slot)
 h.require(following["generation"]=="0" and following["artifact"]==pair["baseline_build"]["native_artifact"],
           "new lease did not observe rollback")
 invoke(following,0)
 releases=[consumer.result("release",lease=value) for value in (held,following)]
 h.require(all(row["released"] is True for row in releases),"lease release not confirmed")
 refused=consumer.call("invoke",lease=held,arguments=[255])
 h.require(refused.get("ok") is False and refused.get("error",{}).get("code")=="E_HIA_LEASE",
           "released lease remained usable")
 report["lifecycle"]={"rollback":rollback,"observations":observations,"releases":releases,
                     "released_refusal":refused,"child_pids":sorted(pids)}
 report["checks"]["held_and_future_leases_rollback_fresh_proof_RX_RAX"]=True
 report["checks"]["released_lease_refused"]=True;phase("lifecycle")
 strict_session=Session(client,prefix="b04-local-26cc-748-v2-cost")
 strict_pair,strict_pids=check_pair(strict_session,True);report["strict_cost_pair"]=strict_pair
 strict_args=strict_session.arguments(target_slot=slot+"-net-benefit",
  expected_current={"generation":"0","epoch":"0"},
  candidate_artifact=strict_pair["candidate_build"]["native_artifact"],
  evaluation_receipt=strict_pair["evaluation"]["evaluation_receipt"],
  verification_receipts=strict_pair["receipts"])
 rejected=client.call("hia_adopt",strict_args,expected_status="rejected")
 h.require(rejected["error"]["code"]=="E_HIA_COST_INCOMPLETE","unknown external cost was accepted")
 strict_ids=ids()
 h.require(client.call("hia_adopt",strict_args,expected_status="rejected")==rejected and ids()==strict_ids,
           "cost rejection replay changed its original operation")
 report["strict_cost_refusal"]=rejected
 report["checks"]["real_evaluation_does_not_bypass_required_net_benefit"]=True
 phase("strict_cost_refused")
 close_transport()
 wrong=copy.deepcopy(config);wrong["hia_worker"]["selfhost_compiler_sha256"]="0"*64
 wrong_path=OUTPUT/"wrong-compiler-pin-config.json";h.write_json(wrong_path,wrong)
 transport=open_transport(wrong_path)
 bad_args={"section":"manifest"}
 unknown=client.call("hia_describe",bad_args,expected_status="unknown")
 h.require(unknown["error"]["retry_action"]=="observe_original"
  and isinstance(unknown["operation"].get("job_id"),str),"wrong pin did not retain original UNKNOWN")
 unknown_ids=ids()
 repeated=client.call("hia_describe",bad_args,expected_status="unknown")
 h.require(repeated["operation"]==unknown["operation"] and ids()==unknown_ids,"UNKNOWN replay changed owner")
 close_transport();transport=open_transport(wrong_path)
 restarted=client.call("hia_describe",bad_args,expected_status="unknown")
 h.require(restarted["operation"]==unknown["operation"] and ids()==unknown_ids,
           "UNKNOWN original owner was replaced after restart")
 bad_id=unknown["operation"]["job_id"]
 terminal=call_owner("process_status",{"host":"loopback","job_id":bad_id})
 h.require(terminal.get("job_id")==bad_id and terminal.get("terminal_publication_confirmed") is True
  and terminal.get("state")=="failed" and type(terminal.get("exit_code")) is int
  and terminal["exit_code"]!=0,"wrong compiler pin lacks original terminal failed observation")
 captured=h.retain_failed_worker_output(transport,bad_id,OUTPUT,journal)
 report["wrong_pin_original_unknown"]={"response":unknown,"repeated":repeated,"after_restart":restarted,
   "terminal":terminal,"retained_output":captured}
 report["checks"]["wrong_compiler_pin_keeps_original_UNKNOWN_across_restart"]=True
 phase("wrong_pin_original_preserved")
 report["sources_after"]={"runtime":h.source_identity(RUNTIME,report["runtime_local_commit"]),
                         "hepta":h.source_identity(HEPTA,report["hepta_commit"])}
 source_check()
 h.require(report["sources_after"]==report["sources"],"source identity changed")
 report["checks"]["fixed_sources_preserved"]=True
 report["query_sha256"]=sorted(query_data);report["status"]="PASS"
except BaseException as exc:
 report["status"]="HOLD";report["error"]={"type":type(exc).__name__,"message":str(exc),
                                       "traceback":traceback.format_exc()}
 print(json.dumps({"status":"HOLD","error":report["error"]}),flush=True)
finally:
 cleanup=[]
 if transport is not None:
  try:
   observed_ids=ids();report["final_own_job_ids"]=observed_ids
   report["final_own_job_status"]=[call_owner("process_status",{"host":"loopback","job_id":j})
                                  for j in observed_ids]
  except Exception as exc:cleanup.append({"stage":"own_inventory_observation","error":str(exc)})
 if consumer is not None:
  try:consumer.close()
  except Exception as exc:cleanup.append({"stage":"consumer_close","error":str(exc)})
 try:close_transport()
 except Exception as exc:cleanup.append({"stage":"transport_close","error":str(exc)})
 report["cleanup_errors"]=cleanup
 if cleanup and report["status"]=="PASS":report["status"]="HOLD"
 save();journal.close()
print(json.dumps({"status":report["status"],"path":str(OUTPUT/"report.json"),
                  "checks":report["checks"],"elapsed_ns":report["elapsed_ns"]}),flush=True)
raise SystemExit(0 if report["status"]=="PASS" else 1)
