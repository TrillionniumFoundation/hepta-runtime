"""Finalize a prepared-only Phase B contract and create-only I/O stage descriptors."""
from pathlib import Path
import ast,hashlib,json,zipfile
R=Path("/home/agent/pocket_price_phase_b_preparation_20261220_v1")
T="/home/alex/wsp_price_phaseB_fixed14_4e1f_20261220_v1"
EVENT="wsp4e1f-price-readout-phaseB-fixed14-20261220-v1"
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def put(rel,x):
 p=R/rel;p.parent.mkdir(parents=True,exist_ok=True);b=x if isinstance(x,bytes) else enc(x)
 with p.open("xb") as f:f.write(b)
 return pin(p)
def pin(p):return {"path":T+"/"+str(p.relative_to(R)),"bytes":p.stat().st_size,"sha256":sha(p.read_bytes())}
def localpin(p):return {"path":str(p.relative_to(R)),"bytes":p.stat().st_size,"sha256":sha(p.read_bytes())}
assert not (R/"run-v1").exists() and not (R/"ROOT_RELEASE.json").exists()
sources=sorted((R/"source").glob("*.py"));assert len(sources)==10
for p in sources:ast.parse(p.read_bytes(),filename=str(p))
sm=put("preparation/SOURCE_MANIFEST.json",{"files":[pin(p) for p in sources],"count":len(sources)})
extras=[R/"preparation"/n for n in ["RUNTIME_SPEC.private.json","NUMERIC_PROFILE.original.json","CANDIDATES_FIXED_24_TO_14_R2.private.json","METRICS_ORIGINAL_AST_PIN.json"]]
inputs=sorted(p for p in (R/"inputs").rglob("*") if p.is_file())+extras
im=put("preparation/INPUT_MANIFEST.private.json",{"files":[pin(p) for p in inputs],"count":len(inputs),"bytes":sum(p.stat().st_size for p in inputs),
 "scope":"Frozen old authority, all 14 original adapters and minimal fixed480 subset; no live inputs"})
roster=json.loads((R/"preparation/CANDIDATES_FIXED_24_TO_14_R2.private.json").read_bytes())
profile=json.loads((R/"preparation/NUMERIC_PROFILE.original.json").read_bytes())
assert len(profile["numeric_images"])==123 and sum(x["bytes"] for x in profile["numeric_images"])==3144849132
rp=R/"inputs/PHASE_A_RESULT.original.private.json"
mh=R/"inputs/other480_head_snapshot/MANIFEST.json";oh=R/"inputs/old_authority/original_full_three_layer_snapshot/MANIFEST.json"
assert mh.read_bytes()==oh.read_bytes()
contract={
 "schema":"wsp.price.readout.fixed14-phase-b.contract.v1","phase":"phase_B_fixed14",
 "status":"PREPARED_ONLY_AWAITING_ROOT_SINGLE_EVENT_RELEASE","event_key":EVENT,
 "encoder_calls":0,"native_owner_calls":0,"no_new_optimizer_or_candidate":True,
 "owner_directory":T+"/run-v1","output_directory":T+"/run-v1/worker",
 "source_manifest_pin":sm,"input_manifest_pin":im,
 "worker_pin":pin(R/"source/phase_b_worker.py"),"owner_pin":pin(R/"source/phase_b_owner.py"),
 "runtime_spec_pin":pin(R/"preparation/RUNTIME_SPEC.private.json"),
 "numeric_profile_pin":pin(R/"preparation/NUMERIC_PROFILE.original.json"),
 "python_executable":profile["python_executable"],"python_invocation":profile["python_invocation_spelling"],
 "roster_pin":pin(R/"preparation/CANDIDATES_FIXED_24_TO_14_R2.private.json"),
 "phase_A_result_pin":pin(rp),"candidate_roster":[x["arm"] for x in roster["slots"]],
 "unique_artifact_sha256":[x["sha256"] for x in roster["unique"]],
 "noop_adapter_sha256":"94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0",
 "capture480_directory":T+"/inputs/other480",
 "capture480_manifest_sha256":"137ffc6f3bc65253f8e7bcec0f9206c2f1f94f555fc771336d4989cceee23cb5",
 "capture480_binding_pin":pin(R/"inputs/CAPTURE_BINDING.original.json"),
 "head480_manifest_pin":pin(mh),"old_head_manifest_pin":pin(oh),
 "method_pin":pin(R/"METHOD_ZH.md"),
 "resources":{"CPU_seconds":180,"CPU_hard_seconds":181,"wall_seconds":240,"AS_bytes":4294967296,"RSS_bytes":1073741824,"output_bytes":134217728},
 "minimum_free_bytes":1073741824,
 "outer_process_proposal":{"host":"pocket4","cpu_quota_percent":100,"memory_max_bytes":1073741824,"nice":15,"timeout_seconds":300,
 "independent_whole_process_group_fence_required":True,"not_dispatched":True},
 "planned_counts":{"unique_artifacts":14,"retained_source_slots":24,"PRICE_paired_row_replays":6720,
  "PRICE_unmerged_outputs":6720,"PRICE_merged_outputs":6720,"ACT_tail_with_v2_calls":6720,
  "additional_saved_ACT_v2_calls":480,"original_norm_and_adapter_load_calls":14,"context_constructions":1,
  "numeric_full_validation_passes":4,"numeric_123_image_body_bytes_for_4_passes":12579396528,
  "additional_Python_ELF_hashes_in_verify_runtime":4,"new_encoder":0,"new_W1_forward":0,"new_fit":0,
  "gradient":0,"candidate_file_creation":0,"calibrator_fit_or_apply":0,"native_owner":0},
 "gates":{"NOOP_first":True,"NOOP_capture_eps32_scale":32,"NOOP_PRICE_argmax_equal":True,
  "NOOP_original_v2_recommendation_equal":True,"stop_before_other13_on_NOOP_fail":True,
  "original_eps8_point_guard_on_other480":"descriptive_only_not_candidate_selection",
  "old40_protection":"referenced_from_original_PhaseA_result_not_rerun_or_overridden",
  "all_14_retained_even_if_old_protection_failed":True,"production_admission":False},
 "statistics":{"primary_outputs":["raw_logit_CE","Brier","accuracy","confusion","paired_noop_gains_losses_and_row_deltas"],
  "arithmetic":"Exact original PhaseA price_metrics AST; F64 statistics on unmerged F32 logits",
  "parent480":None,"new_holdout_claimed":False,"random_CI_or_p_values":False,
  "independent_numeric_model_points":14,"source_slots_not_independent":24},
 "failure_policy":"Retain first failure/UNKNOWN and completed prefixes; no automatic retry or cap/threshold/roster change"}
cp=put("CONTRACT_DRAFT.json",contract)
dp=put("PROTOCOL_DRAFT.json",{"schema":"wsp.price.readout.release-envelope.v1","status":"PREPARED_ONLY_NOT_EXECUTABLE",
 "phase":"phase_B_fixed14","event_key":EVENT,"contract_pin":cp,"release_pin":None,"execution_authorized":False})
review=put("preparation/STATIC_PREPARATION_REVIEW.json",{
 "reviewer":"pocket_checkpoint_self_review_not_parent_approval","AST_sources":10,
 "all_source_files":[localpin(p) for p in sources],
 "counts_checked":{"14*480":6720,"source_slots":24,"unique_adapters":14,"profile_validation_passes":4},
 "important_boundaries":["No candidate_plan/readout_math training module is imported.",
  "Original storage_and_replay/runtime_bridge/protection_guards/experiment_support are byte-preserved.",
  "Original price_metrics function AST is unchanged.",
  "NOOP compatibility completes before other13 evaluation.",
  "All old partial/failure/protection facts are retained, not filtered.",
  "All loaders use original fixed masks/labels/order; no parent480 authority invented.",
  "Full original ACT tail and complete ACT0 storage used; no GELU inversion.",
  "Owner monitors full lifetime wall, combined CPU, worker RSS, output and unexpected children.",
  "All source/input identities checked both before and after; actual model/fit launch absent."],
 "NumPy_imports":0,"Torch_imports":0,"new_model_calls":0,"new_fit_calls":0,
 "metadata_qualification_pin":localpin(R/"preparation/PURE_IO_METADATA_QUALIFICATION.json")})
initial=json.loads((R/"preparation/INITIAL_STAGE_LOCATORS.private.json").read_bytes())
borrow={x["path"]:x["remote_borrow"] for x in initial["files"]}
stage_paths=inputs+sources+[R/"preparation/SOURCE_MANIFEST.json",R/"preparation/INPUT_MANIFEST.private.json",
 R/"preparation/STATIC_PREPARATION_REVIEW.json",R/"preparation/PURE_IO_METADATA_QUALIFICATION.json",
 R/"preparation/install_prepared_phase_b.py",R/"CONTRACT_DRAFT.json",R/"PROTOCOL_DRAFT.json",R/"METHOD_ZH.md"]
stage_paths=sorted(set(stage_paths))
entries=[{**localpin(p),"remote_borrow":borrow.get(str(p.relative_to(R)))} for p in stage_paths]
assert len(entries)<=5000 and sum(x["bytes"] for x in entries)<=32*1024**2 and max(x["bytes"] for x in entries)<=4*1024**2
zp=R/"preparation/STAGING_PAYLOAD_PREPARED.private.zip"
with zipfile.ZipFile(zp,"x",zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for x in entries:
  if x["remote_borrow"] is None:z.write(R/x["path"],x["path"])
with zipfile.ZipFile(zp) as z:assert z.testzip() is None
plan=put("preparation/STAGING_PLAN_PREPARED.private.json",{"schema":"wsp.price.phase-b.create-only-stage-plan.v1",
 "remote_root":T,"status":"PREPARED_ONLY_NO_EXECUTION_RELEASE","files":entries,
 "count":len(entries),"bytes":sum(x["bytes"] for x in entries),
 "payload_sha256":sha(zp.read_bytes()),"payload_bytes":zp.stat().st_size,
 "caps":{"files":5000,"single_file_bytes":4*1024**2,"total_file_body_bytes":32*1024**2,"total_output_with_receipt_bytes":40*1024**2},
 "proposed_IO_process_resources":{"CPU_seconds":30,"wall_seconds":120,"memory_bytes":268435456,"cpu_quota_percent":50},
 "scientific_imports_or_execution":False,"root_release_files_not_present":True})
# Keep the preparation program as provenance; it is never imported by either scientific process.
old=Path("/home/agent/pocket_checkpoint_post_reset_20261221_r1/prepare_phase_b_inputs.py")
put("preparation/prepare_phase_b_inputs.original.py",old.read_bytes())
files=[localpin(p) for p in sorted(R.rglob("*")) if p.is_file()]
fr=put("FREEZE_PREPARED.json",{"schema":"wsp.price.fixed14-phase-b.prepared-freeze.v1","files":files,"count":len(files),
 "bytes":sum(x["bytes"] for x in files),"self_excluded":True,"status":"PREPARED_ZERO_SCIENTIFIC_CALLS"})
print(json.dumps({"root":str(R),"contract":cp,"draft":dp,"source_manifest":sm,"input_manifest":im,
 "input_files":len(inputs),"input_bytes":sum(p.stat().st_size for p in inputs),"stage_files":len(entries),
 "stage_body_bytes":sum(x["bytes"] for x in entries),"stage_plan":plan,"payload_bytes":zp.stat().st_size,"payload_sha256":sha(zp.read_bytes()),
 "freeze":fr,"prepared_files":len(files),"zero_scientific_calls":True},sort_keys=True))
