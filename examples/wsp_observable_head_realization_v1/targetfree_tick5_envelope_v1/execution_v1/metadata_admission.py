"""Metadata/byte admission only; no scientific imports or array decode."""
from pathlib import Path
import hashlib,json,sys,os,ast,difflib,time
R=Path(__file__).resolve().parent
def pin(p):
 b=p.read_bytes();return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def same(p,r):
 if pin(p)!=r:raise ValueError("byte admission mismatch: "+str(p))
req=json.loads((R/"ACTUAL_REQUEST.json").read_bytes())
cfg=json.loads((R/"OWNER_CONFIG.json").read_bytes())
b=json.loads((R/"ACTUAL_BINDING.json").read_bytes())
src=Path(cfg["script"]["path"]).parent
seal=json.loads((src/"SOURCE_SEAL.json").read_bytes())
same(src/"SOURCE_SEAL.json",req["source_seal"])
assert set(p.name for p in src.iterdir())==set(seal["files"])|{"SOURCE_SEAL.json"}
for n,r in seal["files"].items():same(src/n,r)
for n,key in [("ACTUAL_BINDING.json","binding"),("OWNER_CONFIG.json","owner_config"),
 ("owner60.py","adapted_owner"),("launch_once.py","launcher")]:same(R/n,req[key])
same(R/"OWNER_ORIGINAL_cloud120.py",{k:req["original_owner"][k] for k in ("bytes","sha256")})
go=json.loads((R/"ROOT_REVIEW_AND_GO.json").read_bytes())
assert go["source_seal_sha256"]==req["source_seal"]["sha256"]
assert go["execution_authorized_once_after_frozen_binding"] is True
pins=json.loads((src/"INPUT_PINS.json").read_bytes())
same(Path(b["original_manifest"]),pins["original_manifest"])
same(Path(b["private_zip"]),pins["private_zip"])
for n,r in pins["files"].items():
 if n.startswith("worlds/"):same(Path(b["public_root"])/n,r)
mapping={"RESULTS.json":"producer_results","OUTPUT_MANIFEST.json":"producer_output_manifest",
 "SAFETY_INPUT_AUDIT.json":"producer_safety_audit","SAFE_ACTIONS.json.gz":"safe_actions"}
for n,f in mapping.items():same(Path(b[f]),pins["producer"]["files"][n])
same(Path(b["witness"]),pins["witness"])
same(Path(b["python_executable"]),{k:cfg["python"][k] for k in ("bytes","sha256")})
assert Path(sys.executable).resolve()==Path(b["python_executable"])
assert sys.version_info[:2] in ((3,12),(3,13))
assert cfg["cpu_id"]==b["cpu_id"] and cfg["cpu_id"] in os.sched_getaffinity(0)
assert cfg["cwd"]==str(src)
assert not Path(b["out_dir"]).exists() and not Path(cfg["owner_dir"]).exists()
free=os.statvfs(R).f_bavail*os.statvfs(R).f_frsize
assert free>=268435456
for n in ("owner60.py","launch_once.py"):ast.parse((R/n).read_bytes(),filename=n)
diff="".join(difflib.unified_diff((R/"OWNER_ORIGINAL_cloud120.py").read_text().splitlines(True),
 (R/"owner60.py").read_text().splitlines(True),fromfile="prior_cloud120",tofile="bound_T5_owner60"))
with (R/"OWNER_ADAPTATION.diff").open("xb") as f:f.write(diff.encode());f.flush();os.fsync(f.fileno())
report={"schema":"targetfree-T5-metadata-admission-v1","status":"PASS",
 "source_files_exactly":len(seal["files"])+1,"source13_changed":False,
 "source_seal":req["source_seal"],"binding":req["binding"],
 "request":pin(R/"ACTUAL_REQUEST.json"),"owner":req["adapted_owner"],
 "owner_diff":pin(R/"OWNER_ADAPTATION.diff"),"whole_private_zip":pins["private_zip"],
 "public_world_files_checked":32,"producer_files_checked":4,"witness_files_checked":1,
 "original_manifest_checked":True,"actual_python":sys.version,"actual_executable":cfg["python"],
 "chosen_CPU":cfg["cpu_id"],"free_output_bytes":free,"scientific_attempt_exists":False,
 "owner_claim_exists":False,"owner_and_launcher_AST_parses":2,"cohort_JSON_decodes":0,
 "SAFE_JSON_decodes":0,"qualifications_executed":0,"model_solver_DP_native":0,
 "H_cloud_requests":0,"time_ns":str(time.time_ns())}
with (R/"ADMISSION.json").open("xb") as f:
 f.write((json.dumps(report,sort_keys=True,indent=2)+"\n").encode());f.flush();os.fsync(f.fileno())
print(json.dumps(report,sort_keys=True))
