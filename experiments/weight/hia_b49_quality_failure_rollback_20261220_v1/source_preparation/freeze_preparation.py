"""Source-only freeze; no driver, validator, model, or MCP execution."""
from pathlib import Path
import ast,base64,hashlib,json,zipfile
BASE=Path("/workspace/scratch/601614ff46a5/research_resume21")
HERE=BASE/"belief49_failure_rollback_preparation_v1"
OLD=BASE/"belief49_owner_preparation_v1"
OA=OLD/"frozen_v1/assets"
PI=BASE/"paired2288_preparation_v1/local_inputs16"
PO=BASE/"paired2288_execution_local_v1/wsp601614-belief49-paired2288-20261220-v1/scientific"
KEY="wsp601614-belief49-quality-failure-rollback-20261220-v1"
REMOTE="/home/qian-qi/.local/state/hepta-research/wsp601614-belief49-failure-rollback-20261220-v1"
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def need(ok,m):
 if not ok:raise ValueError(m)
def pin(b):return {"bytes":len(b),"sha256":sha(b)}
def get(path,spec):
 b=path.read_bytes();need(pin(b)=={"bytes":spec["bytes"],"sha256":spec["sha256"]},"original "+str(path));return b
def write(path,b):
 with path.open("xb") as f:f.write(b)
op=get(OA/"PROTOCOL_FROZEN.json",{"bytes":6842,"sha256":"53b04b1cff5c21cbc0a8a0044a1b2a375dc7692cdec606649299e760d0c1c7ee"})
pp=get(PI/"PROTOCOL_FROZEN.json",{"bytes":5378,"sha256":"af2a6664f6fa44b76be78dc282544cb8074c35d09e59e18f73c1ee3444c22a87"})
pr=get(PO/"RESULT.json",{"bytes":13587,"sha256":"e8f808cfe34af37bc36e46e8b8d866babca27aa0cb25f80efbcdeaab7396b062"})
oldp,paired,res=map(json.loads,(op,pp,pr))
oldpins={x["path"]:x for x in oldp["assets"]}
assets={};origins={}
def add(name,path,spec):
 assets[name]=get(path,spec);origins[name]=str(path)
for n in ("BP4.safetensors","CANDIDATE_B49.safetensors","ELEMENT_EDITS.private.json","EXACT_BINDING_RESULT.json",
 "QUALIFIED_BUILD_RESULT.json","QUALIFIED_SOURCE_MANIFEST.json","f32_patch_batch.profile.json","f32_patch_batch.so",
 "mcp_fixture_client.py","TENSOR_MAP.json"):add(n,OA/n,oldpins[n])
for n,path,b in (("ORIGINAL_OWNER_PROTOCOL_FROZEN.json",OA/"PROTOCOL_FROZEN.json",op),
 ("PAIRED2288_PROTOCOL_FROZEN.json",PI/"PROTOCOL_FROZEN.json",pp),("PAIRED2288_RESULT.json",PO/"RESULT.json",pr)):
 assets[n]=b;origins[n]=str(path)
add("PAIRED2288_ROOT_SAVED_OUTPUT_REVIEW.json",BASE/"paired2288_root_review_v1/ROOT_SAVED_OUTPUT_REVIEW.json",
 {"bytes":1675,"sha256":"b324a5bc36f44b26385ab2e67a47d2ea6ee73240366df78ffcfd16b0084cbf7f"})
outpins={x["path"]:x for x in res["outputs"]}
for n in ("BASELINE_ACTIONS.uint8","CANDIDATE_ACTIONS.uint8","BASELINE_MATCHES.uint8","CANDIDATE_MATCHES.uint8",
 "PROFILE_BEFORE.json","PROFILE_AFTER.json"):add(n,PO/n,outpins[n])
for role,n in (("LABELS","LABELS.uint8"),("MASKS","MASKS.uint8"),("IDENTITIES","ROW_IDENTITIES.json")):
 add(n,PI/n,paired["files"][role])
add("PAIRED2288_SOURCE.py",PI/paired["worker"]["name"],paired["worker"])
for n in ("validate_saved_quality.py","run_b49_quality_rollback.py","bootstrap_quality_rollback.py","METHOD_FOR_REVIEW_ZH.md"):
 b=(HERE/n).read_bytes()
 if n.endswith(".py"):ast.parse(b)
 assets[n]=b;origins[n]=str(HERE/n)
policy={"name":"preserve_baseline_correct_and_original_same50.v1","maximum_regressions":0,
 "require_non_decreasing_total_matches":True,"require_all_original_same50":True,"require_original_R4":True}
assets["DEPENDENCY_MANIFEST.json"]=enc({"schema":"hepta.belief49-quality-rollback-dependencies.v1",
 "original_actor_code_sha256":paired["files"]["ACTOR_SOURCE"]["sha256"],
 "original_paired_worker":pin(assets["PAIRED2288_SOURCE.py"]),
 "historical_profile_before":pin(assets["PROFILE_BEFORE.json"]),"historical_profile_after":pin(assets["PROFILE_AFTER.json"]),
 "existing_owner_binary":oldp["binary"],"existing_native_identity":oldp["kernel_identity"],
 "source_original_owner_dependency_manifest":oldpins["DEPENDENCY_MANIFEST.json"],"new_numeric_inference_executed":False})
assets["DATA_MANIFEST.json"]=enc({"schema":"hepta.belief49-quality-rollback-saved-data.v1",
 "scientific_key":paired["scientific_key"],"rows":2288,"candidate_sha256":oldp["candidate_sha256"],"parent_sha256":oldp["parent_sha256"],
 "complete_original_paired_protocol":pin(pp),"complete_original_paired_result":pin(pr),
 "source_raw_input_pins_not_reexecuted":paired["files"],
 "retained_quality_evidence":{n:pin(b) for n,b in sorted(assets.items()) if n.startswith(("PAIRED","BASELINE","CANDIDATE","PROFILE"))
 or n in ("LABELS.uint8","MASKS.uint8","ROW_IDENTITIES.json","BP4.safetensors")},
 "historical_data_not_new_OOS":True,"new_model_argmax_DP_calls":0})
assets["OBJECTIVE.json"]=enc({"schema":"hepta.belief49-quality-failure-owner-objective.v1",
 "policy":policy,"validator":pin(assets["validate_saved_quality.py"]),"actual_quality_source":pin(pr),
 "expected_historical_summary_for_evidence_identity_only":res["summary"],"decision_is_computed_after_actual_patch":True,
 "unconditional_restore":False,"only_verified_failed_gate_authorizes_inverse":True,
 "new_model_quality_gain_claimed":False,"NDU_or_production_admission":False})
need(len(assets)==31 and max(map(len,assets.values()))<=1<<20 and sum(map(len,assets.values()))<=2<<20,
 "unchanged bootstrap cap for32 totalassets")
p=dict(oldp)
p.update(schema="hepta.belief49-quality-rollback-owner.v1",key=KEY,remote_root=REMOTE,
 patch_request_id=sha((KEY+":apply:"+oldp["candidate_sha256"]).encode()),
 restore_request_id=sha((KEY+":conditional-inverse:"+oldp["parent_sha256"]).encode()),
 assets=[{"path":n,**pin(b)} for n,b in sorted(assets.items())],quality_policy=policy,
 maximum_saved_quality_validations=1,maximum_saved_quality_original_rows=2288,
 maximum_saved_action_label_equalities=4576,saved_summary_aggregation_calls=4,
 qualified_result_scope="isolated original owner: actual patch, complete saved-quality decision, failure-conditioned inverse with full BP4 bytes",
 quality_receipt_source={"protocol":pin(pp),"result":pin(pr),"independent_root_review":pin(assets["PAIRED2288_ROOT_SAVED_OUTPUT_REVIEW.json"])},
 original_two_call_qualification_protocol=pin(op),malformed_or_unknown_quality_receipt_authorizes_inverse=False,
 fixed_candidate_accepted_branch_is_not_qualified_by_this_failure_case=True)
p["identity"]={"code_sha256":paired["files"]["ACTOR_SOURCE"]["sha256"],"data_manifest_sha256":sha(assets["DATA_MANIFEST.json"]),
 "dependency_manifest_sha256":sha(assets["DEPENDENCY_MANIFEST.json"]),"objective_sha256":sha(assets["OBJECTIVE.json"]),
 "tensor_map_sha256":sha(assets["TENSOR_MAP.json"])}
protocol=enc(p);need(len(protocol)<=65536,"bounded protocol")
assets["PROTOCOL_FROZEN.json"]=protocol
frozen=HERE/"frozen_v1";frozen.mkdir(exist_ok=False);ad=frozen/"assets";ad.mkdir()
for n,b in sorted(assets.items()):write(ad/n,b);need((ad/n).read_bytes()==b,"complete asset copy")
write(frozen/"SOURCE_ORIGIN_BINDINGS.json",enc({n:{"origin":origins.get(n,"generated_metadata_only"),**pin(b)} for n,b in sorted(assets.items())}))
package=frozen/"OWNER_INPUTS.private.zip"
with zipfile.ZipFile(package,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for n,b in sorted(assets.items()):z.writestr(n,b)
with zipfile.ZipFile(package) as z:
 need(len(z.namelist())==len(set(z.namelist()))==32,"exact32 distinct members")
 for n,b in assets.items():need(z.read(n)==b,"original package bytes")
pack=package.read_bytes()
transport={"key":KEY,"root":REMOTE,"package_sha256":sha(pack),"protocol_sha256":sha(protocol),
 "members":{n:pin(b) for n,b in sorted(assets.items())},"archive_b64":base64.b64encode(pack).decode()}
stdin=enc(transport);need(len(stdin)<=1048576,"normal process_start stdin extent")
write(frozen/"REMOTE_STDIN.private.json",stdin)
original_request=json.loads((OLD/"frozen_v1/REQUEST_FROZEN.private.json").read_bytes())
args=dict(original_request["arguments"])
args.update(idempotency_key=KEY,args=["-I","-S","-c",assets["bootstrap_quality_rollback.py"].decode(),sha(protocol),sha(pack)],stdin=stdin.decode())
request={"schema":"hepta.belief49-quality-rollback-exact-process-request.v1","tool":original_request["tool"],"arguments":args,
 "bootstrap_sha256":sha(assets["bootstrap_quality_rollback.py"]),"source_and_preparation_only":True,"remote_executions_so_far":0}
rb=enc(request);write(frozen/"REQUEST_FROZEN.private.json",rb)
summary={k:v for k,v in args.items() if k not in ("stdin","args")}
summary.update(tool=request["tool"],argv_prefix=args["args"][:3],inline_bootstrap=pin(assets["bootstrap_quality_rollback.py"]),
 protocol=pin(protocol),package=pin(pack),stdin=pin(stdin),request=pin(rb),total_assets=32,
 total_uncompressed_asset_bytes=sum(map(len,assets.values())),no_new_native_or_model_calls_during_preparation=True)
write(frozen/"REQUEST_SUMMARY.json",enc(summary))
ready={"schema":"hepta.belief49-quality-rollback-ready.v1","key":KEY,"scientific_native_MCP_calls":0,
 "saved_quality_validator_calls":0,"protocol":pin(protocol),"request":pin(rb),"package":pin(pack),"stdin":pin(stdin),
 "driver":pin(assets["run_b49_quality_rollback.py"]),"validator":pin(assets["validate_saved_quality.py"]),
 "bootstrap":pin(assets["bootstrap_quality_rollback.py"]),"method":pin(assets["METHOD_FOR_REVIEW_ZH.md"]),
 "assets":32,"all_assets_and_zip_members_complete_bytes_verified":True,"remote_root":REMOTE,
 "remote_readiness_not_newly_probed":True,"intended_unique_maximum_tools":2,"intended_unique_maximum_native_batches":2,
 "intended_unique_saved_quality_validations":1,"requires_root_full_source_protocol_request_review_before_dispatch":True}
write(frozen/"READY_FOR_REVIEW.json",enc(ready))
files={"frozen_v1/"+str(f.relative_to(frozen)):f.read_bytes() for f in sorted(frozen.rglob("*")) if f.is_file()}
for n in ("prepare_owner_source.py","freeze_preparation.py","OWNER_DRIVER_FROM_QUALIFIED_DIFF.patch",
 "BOOTSTRAP_FROM_QUALIFIED_DIFF.patch","SOURCE_PREPARATION_RECEIPT.json"):files["preparation/"+n]=(HERE/n).read_bytes()
for n in ("run_b49_owner.py","bootstrap_owner.py"):files["original_sources/"+n]=(OLD/n).read_bytes()
manifest={"schema":"hepta.belief49-quality-rollback-complete-preparation.v1",
 "files":[{"path":n,**pin(b)} for n,b in sorted(files.items())],"source_and_bytes_only":True,"scientific_MCP_native_calls":0}
archive=HERE/"Hepta_Belief49_Quality_Failure_Rollback_Preparation_20261220.private.zip"
with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for n,b in sorted(files.items()):z.writestr(n,b)
 z.writestr("MANIFEST.json",enc(manifest))
with zipfile.ZipFile(archive) as z:
 need(len(z.namelist())==len(files)+1,"all preparation members")
 for n,b in files.items():need(z.read(n)==b,"all preparation bytes")
receipt={"archive":str(archive),**pin(archive.read_bytes()),"members":len(files)+1,
 "uncompressed_bytes":sum(map(len,files.values()))+len(enc(manifest)),
 "all_members_full_bytes_verified":True,"native_MCP_science_calls":0,"source_only_ready":ready}
write(frozen/"COMPLETE_PREPARATION_ARCHIVE_RECEIPT.json",enc(receipt))
print(json.dumps(receipt,indent=2))

