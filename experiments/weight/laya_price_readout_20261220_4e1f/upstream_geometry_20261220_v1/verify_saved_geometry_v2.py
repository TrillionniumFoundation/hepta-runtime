"""Read-only verification of one completed geometry event; stdlib only."""
from pathlib import Path
import argparse,ast,hashlib,json,struct,zipfile
def sha(b):return hashlib.sha256(b).hexdigest()
def main(root):
 r=Path(root);run=r/"run"
 manifest=json.loads((run/"MANIFEST.json").read_bytes())
 for x in manifest["files"]:
  b=(run/x["path"]).read_bytes()
  assert len(b)==x["bytes"] and sha(b)==x["sha256"]
 assert {str(p.relative_to(run)) for p in run.rglob("*") if p.is_file()}=={x["path"] for x in manifest["files"]}|{"MANIFEST.json"}
 freeze=json.loads((r/"FREEZE_FINAL_PRELAUNCH.json").read_bytes())
 for x in freeze["files"]:
  b=(r/x["path"]).read_bytes()
  assert len(b)==x["bytes"] and sha(b)==x["sha256"]
 result=json.loads((run/"RESULT.json").read_bytes());owner=json.loads((run/"OWNER_RESULT.json").read_bytes())
 assert result["status"]=="COMPLETE_GEOMETRY_AUDIT_ONLY" and owner["status"]=="COMPLETE"
 assert owner["exit_code"]==0 and owner["identity_recheck_error"] is None
 assert owner["stop_reason"] is None and owner["terminal_parse_error"] is None
 c=result["counts"]
 for k,v in {"actual_SVD_started":4,"actual_SVD_completed":4,"synthetic_SVD_started":16,
   "synthetic_SVD_completed":16,"synthetic_cases_completed":4,"geometry_families_completed":2,
   "runtime_full_hash_passes_completed":2,"runtime_file_body_bytes_hashed":131348158,
   "input_body_bytes_hashed":13412446,"GELU_calls":0,"candidate_weight_artifact_writes":0,
   "encoder_calls":0,"explicit_algorithmic_RNG_calls":0,"gradient_updates":0,
   "label_optimization_calls":0,"model_forward_calls":0,"other480_reads":0}.items():
  assert c[k]==v,(k,c[k],v)
 assert owner["counts"]==c
 assert len(result["synthetic_cases"])==4 and all(x["passed"] for x in result["synthetic_cases"])
 expected={"C":(768,7),"R":(768,7),"WC":(768,7),"K":(768,2),"U_R":(768,6),
   "full_W1_direction_left":(768,6),"restricted_direction_left":(768,6),
   "fixed_B_LoRA_A_direction":(2,768),"residual_A":(768,7),"residual_B":(768,7),
   "mu":(768,7),"mu_bar":(768,)}
 arrays=[]
 with zipfile.ZipFile(run/"GEOMETRY_DIRECTIONS.private.npz") as z:
  assert z.testzip() is None
  assert set(z.namelist())=={k+".npy" for k in expected}
  for name in sorted(z.namelist()):
   raw=z.read(name);assert raw[:6]==b"\x93NUMPY"
   major=raw[6];assert major in (1,2)
   n=struct.unpack("<H" if major==1 else "<I",raw[8:10 if major==1 else 12])[0]
   start=10 if major==1 else 12
   h=ast.literal_eval(raw[start:start+n].decode("latin1"))
   assert h["shape"]==expected[name[:-4]] and h["descr"]=="<f8" and type(h["fortran_order"]) is bool
   count=1
   for v in h["shape"]:count*=v
   assert len(raw)==start+n+count*8
   arrays.append({"name":name,"npy_bytes":len(raw),"sha256":sha(raw),"header":h})
 output={"schema":"wsp.price.geometry.completed-readonly-audit.v1","root":str(r),
   "status":"ALL_SAVED_BYTES_AND_COUNTS_VERIFIED","new_NumPy_import":0,
   "new_SVD":0,"new_forward":0,"new_fit":0,"new_RNG":0,
   "verified_output_manifest_members":len(manifest["files"]),
   "output_bytes_including_manifest":sum(p.stat().st_size for p in run.rglob("*") if p.is_file()),
   "verified_final_prelaunch_files":len(freeze["files"]),
   "result":{"bytes":(run/"RESULT.json").stat().st_size,"sha256":sha((run/"RESULT.json").read_bytes())},
   "owner":{"bytes":(run/"OWNER_RESULT.json").stat().st_size,"sha256":sha((run/"OWNER_RESULT.json").read_bytes())},
   "npz_arrays":arrays,"aggregate_findings":result["findings"],"counts":c,
   "cost":{"combined_CPU_to_owner_sample":owner["CPU_seconds_combined"],
           "wall_to_owner_sample":owner["wall_seconds"],
           "worker_peak_RSS_reaped_bytes":owner["worker_peak_rss_wait_bytes"],
           "worker_peak_RSS_periodic_field":owner["worker_peak_rss_observed_bytes"],
           "zero_periodic_field_means_not_observed_not_zero_memory":True,
           "worker_CPU_to_result_sample":result["worker_CPU_to_result_sample"],
           "worker_wall_to_result_sample":result["worker_wall_to_result_sample"],
           "worker_CPU_is_nested_not_additional":True,
           "owner_CPU_excludes_final_identity_recheck_manifest_and_receipt_cleanup":True}}
 return output
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--root",required=True);p.add_argument("--output",required=True);a=p.parse_args()
 x=main(a.root)
 with Path(a.output).open("x") as f:json.dump(x,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
 print(json.dumps({"status":x["status"],"result":x["result"],"cost":x["cost"],"output":a.output},sort_keys=True))

