"""Freeze one remainder-only continuation; source/byte preparation, no execution."""
from pathlib import Path
import ast,base64,hashlib,json,zipfile
B=Path("/workspace/scratch/601614ff46a5/research_resume21")
R=B/"belief49_failure_rollback_preparation_v1"
F=R/"actual_failure_v1"
H=B/"belief49_failure_rollback_continuation_preparation_v2"
KEY="wsp601614-belief49-quality-rollback-schema-continuation-20261220-v2"
PARENT="wsp601614-belief49-quality-failure-rollback-20261220-v1"
REMOTE="/home/qian-qi/.local/state/hepta-research/wsp601614-belief49-failure-rollback-20261220-v1/schema-continuation-v2"
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def pin(b):return {"bytes":len(b),"sha256":sha(b)}
def need(v,m):
 if not v:raise ValueError(m)
def write(p,b):
 with p.open("xb") as f:f.write(b)
prefix_raw=(F/"COMPLETE_ORIGINAL_ROOT_PREFIX.json").read_bytes();prefix=json.loads(prefix_raw)
need(len(prefix)==65 and len({x["path"] for x in prefix})==65,"complete first-failure root")
byname={x["path"]:x for x in prefix}
review=json.loads((F/"SAVED_FAILURE_EVIDENCE_REVIEW.json").read_bytes())
need(review["actual_tools_and_native_batches"]==1 and review["restores"]==0 and review["MCP_normal_EOF"],"known effects")
assets={}
for name in ("continue_failed_owner.py","validate_saved_quality_v2.py","bootstrap_continuation.py",
 "METHOD_FOR_REVIEW_ZH.md","VALIDATOR_V1_TO_V2_SCHEMA_FIX.patch","BOOTSTRAP_FROM_FAILED_STAGE_DIFF.patch"):
 raw=(H/name).read_bytes()
 if name.endswith(".py"):ast.parse(raw)
 assets[name]=raw
p={
 "schema":"hepta.b49-quality-owner-continuation.v2","key":KEY,"parent_key":PARENT,"remote_root":REMOTE,
 "original_protocol":{k:byname["assets/PROTOCOL_FROZEN.json"][k] for k in ("bytes","sha256")},
 "original_failed_result":{k:byname["output/RESULT.json"][k] for k in ("bytes","sha256")},
 "original_failed_completion":{k:byname["COMPLETION_RECEIPT.json"][k] for k in ("bytes","sha256")},
 "original_patch_call":{k:byname["output/CALL_01.returned.private.json"][k] for k in ("bytes","sha256")},
 "original_patch_request":{k:byname["output/PATCH_REQUEST_FROZEN.private.json"][k] for k in ("bytes","sha256")},
 "original_root_prefix":prefix,"original_root_prefix_source":pin(prefix_raw),
 "original_candidate_artifact_id":review["candidate_artifact_id"],
 "original_source_and_failure_library":{"library_file_id":"libfile_fde3_f-7ea201453d048191b2dd7fde02171072_8da960a3c0b48191a74898256d846263",
 "bytes":585722,"sha256":"e8cde2bcbe20eee8a8b0ef791a5e0392708431422c19512eed5640e64a0e3598"},
 "base_helper_source_loading":{"original_path":"assets/run_b49_quality_rollback.py","sha256":"dd71e750ad0b809b4be40bfa27e35487112a5bea677e87e0ddb94d8c8cd8d6ca",
 "__name__":"_retained_owner_helpers_only","main_reference_removed":True,"original_main_called":False},
 "maximum_new_native_batches":1,"maximum_new_tools":1,"maximum_saved_quality_validations":1,"maximum_new_patch_calls":0,
 "maximum_new_MCP_processes":1,"maximum_new_RPC_requests":3,"initialized_notifications":1,
 "new_integer_saved_rows":2288,"new_action_label_equalities":4576,"saved_summary_aggregation_calls":4,
 "maximum_new_model_body_head_sigmoid_argmax_DP_training_optimizer_builds":0,
 "original_native49_batches_already_completed":1,"cumulative_native49_batches_if_completed":2,
 "original_partial_saved_quality_attempts":1,"cumulative_saved_quality_attempts_if_completed":2,
 "cumulative_complete_saved_quality_validations_if_completed":1,
 "original_prior_stage_json_RPC_requests":3,"cumulative_RPC_requests_if_completed":6,
 "assets":[{"path":n,**pin(b)} for n,b in sorted(assets.items())],
 "limits":{"CPU_per_process_seconds":[45,46],"AS_bytes":1073741824,"MemoryMax_bytes":1073741824,"CPUQuota_percent":100,
 "affinity_count":1,"nice":15,"outer_seconds":120,"request_seconds":30,"global_request_deadline_seconds":85,"normal_EOF_seconds":10,
 "complete_small_file_archive_bytes":16777216,"single_archive_input_file_bytes":8388608},
 "resource_scope":"per-process CPU, aggregate one-core bandwidth; cgroup snapshot before final ZIP is not final total",
 "only_original_artifact_restored":True,"same_original_restore_request_id":True,"unconditional_restore":False,
 "original_failed_prefix_immutable":True,"source_and_preparation_only":True,"new_native_MCP_quality_validator_executions_so_far":0,
 "production_crash_recovery_NDU_admission":False,"unknown_reconcile_only_no_restart":True,
}
protocol=enc(p);need(len(protocol)<=65536,"driver protocol bound")
assets["PROTOCOL_FROZEN.json"]=protocol
f=H/"frozen_v2";f.mkdir();a=f/"assets";a.mkdir()
for n,b in sorted(assets.items()):write(a/n,b);need((a/n).read_bytes()==b,"asset exact copy")
package=f/"CONTINUATION_INPUTS.private.zip"
with zipfile.ZipFile(package,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for n,b in sorted(assets.items()):z.writestr(n,b)
with zipfile.ZipFile(package) as z:
 need(len(z.namelist())==len(assets),"unique complete package")
 for n,b in assets.items():need(z.read(n)==b,"complete original member bytes")
pack=package.read_bytes()
tr={"key":KEY,"root":REMOTE,"package_sha256":sha(pack),"protocol_sha256":sha(protocol),
 "members":{n:pin(b) for n,b in sorted(assets.items())},"archive_b64":base64.b64encode(pack).decode()}
stdin=enc(tr);need(len(stdin)<=1048576 and len(assets)<=32 and sum(map(len,assets.values()))<=2097152,"unchanged bootstrap caps")
write(f/"REMOTE_STDIN.private.json",stdin)
oldreq=json.loads((R/"frozen_v1/REQUEST_FROZEN.private.json").read_bytes())
args=dict(oldreq["arguments"]);args.update(idempotency_key=KEY,args=["-I","-S","-c",assets["bootstrap_continuation.py"].decode(),sha(protocol),sha(pack)],stdin=stdin.decode())
request={"schema":"hepta.b49-owner-continuation-exact-request.v2","tool":oldreq["tool"],"arguments":args,
 "parent_failed_key":PARENT,"source_only":True,"new_remote_executions":0}
rq=enc(request);write(f/"REQUEST_FROZEN.private.json",rq)
summary={k:v for k,v in args.items() if k not in ("args","stdin")}
summary.update(bootstrap=pin(assets["bootstrap_continuation.py"]),protocol=pin(protocol),package=pin(pack),stdin=pin(stdin),request=pin(rq),
 source_only=True,original_request_will_not_be_resent=True)
write(f/"REQUEST_SUMMARY.json",enc(summary))
ready={"schema":"hepta.b49-owner-continuation-ready.v2","key":KEY,"parent_failed_key":PARENT,"protocol":pin(protocol),"request":pin(rq),
 "driver":pin(assets["continue_failed_owner.py"]),"validator":pin(assets["validate_saved_quality_v2.py"]),"bootstrap":pin(assets["bootstrap_continuation.py"]),
 "method":pin(assets["METHOD_FOR_REVIEW_ZH.md"]),"package":pin(pack),"stdin":pin(stdin),"assets":len(assets),"original_prefix_files":65,
 "new_MCP_native_saved_quality_validator_calls":0,"original_patch_calls_will_be_reused_not_repeated":1,
 "new_native_inverse_budget":1,"requires_root_review_before_new_stage_execution":True}
write(f/"READY_FOR_REVIEW.json",enc(ready))
files={"frozen_v2/"+str(x.relative_to(f)):x.read_bytes() for x in sorted(f.rglob("*")) if x.is_file()}
for n in ("continue_failed_owner.py","validate_saved_quality_v2.py","bootstrap_continuation.py","METHOD_FOR_REVIEW_ZH.md",
 "VALIDATOR_V1_TO_V2_SCHEMA_FIX.patch","BOOTSTRAP_FROM_FAILED_STAGE_DIFF.patch","freeze_continuation.py"):files["source/"+n]=(H/n).read_bytes()
files["original_failure/COMPLETE_ORIGINAL_ROOT_PREFIX.json"]=prefix_raw
files["original_failure/SAVED_FAILURE_EVIDENCE_REVIEW.json"]=(F/"SAVED_FAILURE_EVIDENCE_REVIEW.json").read_bytes()
files["original_failure/LIBRARY_RETENTION.json"]=(F/"LIBRARY_RETENTION.json").read_bytes()
zpath=R/"Hepta_Belief49_Conditional_Rollback_First_Failure_20261220.private.zip";zb=zpath.read_bytes()
need(pin(zb)=={"bytes":585722,"sha256":"e8cde2bcbe20eee8a8b0ef791a5e0392708431422c19512eed5640e64a0e3598"},"whole original failed evidence")
files["original_failure/"+zpath.name]=zb
manifest=enc({"schema":"hepta.owner-remaining-inverse-preparation.v2","files":[{"path":n,**pin(b)} for n,b in sorted(files.items())],
 "source_only":True,"new_native_MCP_saved_validator_calls":0,"first_failed_attempt_preserved":True})
archive=H/"Hepta_Belief49_Quality_Rollback_Continuation_Preparation_20261220_v2.private.zip"
with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for n,b in sorted(files.items()):z.writestr(n,b)
 z.writestr("MANIFEST.json",manifest)
with zipfile.ZipFile(archive) as z:
 need(len(z.namelist())==len(files)+1,"full preparation manifest")
 for n,b in files.items():need(z.read(n)==b,"all complete preparation bytes")
receipt={"path":str(archive),**pin(archive.read_bytes()),"members":len(files)+1,
 "all_member_bytes_verified":True,"ready":ready}
write(f/"COMPLETE_PREPARATION_ARCHIVE_RECEIPT.json",enc(receipt))
print(json.dumps(receipt,indent=2))

