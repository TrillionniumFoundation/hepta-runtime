"""Pure-I/O preparation of fixed14 Phase B; no scientific package import."""
from pathlib import Path
import ast,hashlib,json,shutil
R=Path("/home/agent/pocket_price_phase_b_preparation_20261220_v1")
REMOTE="/home/alex/wsp_price_phaseB_fixed14_4e1f_20261220_v1"
A=Path("/home/agent/pocket_phase_b_inputs_recovery_20261221/original_phasea_r7")
I=A/"frozen_prelaunch/prior_R7_complete/original_inputs/inputs"
S=A/"frozen_prelaunch/prior_R7_complete/R7_current/source"
B=Path("/home/agent/pocket_price480_capture_preparation_20261220_v2/collected/extracted_completed_v2")
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def write(p,b):
 p.parent.mkdir(parents=True,exist_ok=True)
 with p.open("xb") as f:f.write(b)
 return {"path":str(p.relative_to(R)),"bytes":len(b),"sha256":sha(b)}
def copy(p,q):return write(q,p.read_bytes())
def recursive_replace(x,old,new):
 if isinstance(x,str):return x.replace(old,new)
 if isinstance(x,list):return [recursive_replace(y,old,new) for y in x]
 if isinstance(x,dict):return {k:recursive_replace(v,old,new) for k,v in x.items()}
 return x
R.mkdir(mode=0o700);(R/"source").mkdir();(R/"preparation").mkdir()
stage=[]
def stage_copy(src,dst,remote_src=None):
 x=copy(src,dst);stage.append({**x,"source_local":str(src),"remote_borrow":remote_src});return x
for p in sorted(I.rglob("*")):
 if p.is_file():
  assert not p.is_symlink() and "__pycache__" not in p.parts
  rel=str(p.relative_to(I))
  stage_copy(p,R/"inputs/old_authority"/rel,"/home/alex/wsp_price_readout_4e1f_v1/inputs/"+rel)
for name in ("capture_contract.py","experiment_support.py","pinned_parent_death_guard.py","runtime_bridge.py","storage_and_replay.py","protection_guards.py"):
 stage_copy(S/name,R/"source"/name,"/home/alex/wsp_price_readout_4e1f_r7_v1/source/"+name)
raw=(S/"phase_a_worker.py").read_text();t=ast.parse(raw)
metrics=next(x for x in t.body if isinstance(x,ast.FunctionDef) and x.name=="price_metrics")
metric_source='"""Exact original Phase A PRICE metric function, AST identity bound."""\n'+ast.get_source_segment(raw,metrics)+"\n"
write(R/"source/phase_b_metrics.py",metric_source.encode())
write(R/"preparation/METRICS_ORIGINAL_AST_PIN.json",enc({"source_sha256":sha(raw.encode()),"function":"price_metrics",
 "AST_sha256":sha(ast.dump(metrics,include_attributes=False).encode()),"original_function_unchanged":True}))
spec=json.loads((A/"frozen_prelaunch/prior_R7_complete/original_inputs/preparation/RUNTIME_SPEC.private.json").read_bytes())
spec=recursive_replace(spec,"/home/alex/wsp_price_readout_4e1f_v1/inputs",REMOTE+"/inputs/old_authority")
write(R/"preparation/RUNTIME_SPEC.private.json",enc(spec))
prof=A/"frozen_prelaunch/prior_R7_complete/R7_completed_actual_event/original_output/worker/NUMERIC_PROFILE.json"
stage_copy(prof,R/"preparation/NUMERIC_PROFILE.original.json","/home/alex/wsp_price_readout_4e1f_r7_v1/runtime-qualification-v3/worker/NUMERIC_PROFILE.json")
rp=A/"completed_event/actual_output/worker/RESULT.json";rd=json.loads(rp.read_bytes())
assert rd["status"]=="CANDIDATES_COMPLETE_NO_480_READ" and rd["new480_output_reads"]==0 and len(rd["arms"])==24
stage_copy(rp,R/"inputs/PHASE_A_RESULT.original.private.json","/home/alex/wsp_price_readout_4e1f_r7_v1/phaseA-v1/worker/RESULT.json")
groups=[];seen={}
slots=[]
for slot in rd["arms"]:
 name=slot["arm"];item=slot["artifact"];src=A/"completed_event/actual_output/worker"/item["path"];raw=src.read_bytes()
 assert len(raw)==item["bytes"]==9988 and sha(raw)==item["sha256"]
 h=item["sha256"]
 if h not in seen:
  seen[h]=len(groups);dest=R/"inputs/adapters"/(h+".safetensors")
  x=stage_copy(src,dest,"/home/alex/wsp_price_readout_4e1f_r7_v1/phaseA-v1/worker/"+item["path"])
  groups.append({"index":len(groups),"representative_arm":name,"sha256":h,"bytes":9988,"path":REMOTE+"/"+x["path"],"slots":[]})
 groups[seen[h]]["slots"].append(name)
 slots.append({"arm":name,"artifact_sha256":h,"unique_index":seen[h],"phase_A_status":slot["status"],
  "old32_metrics":slot.get("PRICE32_training_diagnostic",slot.get("PRICE32_metrics",slot.get("training32_metrics"))),
  "old40_protection_pass":slot.get("protection_pass"),"old_budget_pass":slot.get("within_original_three_layer_budget")})
assert len(groups)==14 and groups[0]["sha256"]=="94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
write(R/"preparation/CANDIDATES_FIXED_24_TO_14.private.json",enc({"slots":slots,"unique":groups,"phase_A_result_sha256":sha(rp.read_bytes()),
 "unique_order":"first occurrence in the original 24-slot frozen order","new_selection_or_refit":False}))
mraw=(B/"output/worker/capture/MANIFEST.json").read_bytes();m=json.loads(mraw)
assert sha(mraw)=="137ffc6f3bc65253f8e7bcec0f9206c2f1f94f555fc771336d4989cceee23cb5"
records={x["name"]:x for x in m["records"]};assert len(records)==6241
remote_capture="/home/alex/wsp_laya_price480_4e1f_20261220_v2/worker/capture"
names={"MANIFEST.json","STARTED.json"}
for i in range(480):
 name=f"{i:03d}_receipt.json";raw=(B/"output/worker/capture"/name).read_bytes();row=json.loads(raw)
 assert sha(raw)==records[name]["sha256"] and row["index"]==i and row["kind"]=="PRICE"
 names.add(name)
 for key in ("scorer3_input","act_input","price_logits","action_logits","input_marker_mask","input_qtype"):
  rec=row["tensors"][key];assert rec["sha256"]==records[rec["name"]]["sha256"];names.add(rec["name"])
for name in sorted(names):
 src=B/"output/worker/capture"/name;raw=src.read_bytes()
 if name in records:assert len(raw)==records[name]["bytes"] and sha(raw)==records[name]["sha256"]
 stage_copy(src,R/"inputs/other480"/name,remote_capture+"/"+name)
stage_copy(B/"stage/CAPTURE_BINDING.json",R/"inputs/CAPTURE_BINDING.original.json","/home/alex/wsp_laya_price480_stage_4e1f_20261220_v2/CAPTURE_BINDING.json")
# Manifest and head words prove the saved H uses the same frozen head snapshot.
for p in sorted((B/"output/worker/head_snapshot").rglob("*")):
 if p.is_file():stage_copy(p,R/"inputs/other480_head_snapshot"/str(p.relative_to(B/"output/worker/head_snapshot")),"/home/alex/wsp_laya_price480_4e1f_20261220_v2/worker/head_snapshot/"+str(p.relative_to(B/"output/worker/head_snapshot")))
write(R/"preparation/INITIAL_STAGE_LOCATORS.private.json",enc({"remote_root":REMOTE,"files":stage,
 "status":"PREPARED_LOCATORS_ONLY_NO_REMOTE_STAGE","scientific_calls":0,"new_forward_calls":0}))
print(json.dumps({"root":str(R),"remote_root":REMOTE,"files":len(stage),"borrowed_bytes":sum(x["bytes"] for x in stage),"capture_subset_files":len(names),"unique_adapters":len(groups),"slots":len(slots),"zero_scientific_calls":True},sort_keys=True))
