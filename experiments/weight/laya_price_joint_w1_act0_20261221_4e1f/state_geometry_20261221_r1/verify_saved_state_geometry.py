"""Audit saved bytes and counts only; never imports numerical libraries."""
import argparse,hashlib,json,os,zipfile
from pathlib import Path
def digest(b):return hashlib.sha256(b).hexdigest()
def require(v,s):
 if not v:raise ValueError(s)
def pin(p,h,n=None):
 require(p.is_file() and not p.is_symlink(),"REGULAR")
 b=p.read_bytes();require(digest(b)==h,"SHA:"+str(p));require(n is None or len(b)==n,"SIZE");return b
def main():
 p=argparse.ArgumentParser();p.add_argument("--root",required=True);p.add_argument("--output",required=True);a=p.parse_args();r=Path(a.root)
 c=json.loads(pin(r/"CONTRACT.json","a14f513827b65508638df2b6dcfaeb39d9c22c22222f36f9b8c5e820daf6c644"));checked={}
 for key in ("source_manifest","input_manifest"):
  d=c[key];m=json.loads(pin(r/d["path"],d["sha256"],d["bytes"]))
  for x in m["files"]:pin(r/x["path"],x["sha256"],x["bytes"])
  checked[key]={"files":len(m["files"]),"bytes":sum(x["bytes"] for x in m["files"])}
 d=c["runtime"]["profile"];pin(r/d["path"],d["sha256"],d["bytes"])
 run=r/"run";mb=(run/"MANIFEST.json").read_bytes();m=json.loads(mb)
 actual={str(x.relative_to(run)) for x in run.rglob("*") if x.is_file()}
 require(actual=={x["path"] for x in m["files"]}|{"MANIFEST.json"},"OUTPUT_SET")
 for x in m["files"]:pin(run/x["path"],x["sha256"],x["bytes"])
 total=sum(x["bytes"] for x in m["files"]);require(total==m["file_bytes_before_manifest"],"OUTPUT_BYTES")
 rb=pin(run/"RESULT.json","cd7033deeb95f869bda97ff67d90a53c0d265fb6c9b37b642200bfa142bc0958");result=json.loads(rb)
 ob=pin(run/"OWNER_RESULT.json","b9d4b974f41a8e8b7d753480c65be8f3b7ddd79500b30ad90c601e75d7b93e08");owner=json.loads(ob)
 complete=json.loads((run/"COMPLETE.json").read_bytes());require(complete["status"]=="COMPLETE" and complete["result"]["sha256"]==digest(rb),"COMPLETE_PIN")
 require(owner["status"]=="COMPLETE" and owner["exit_code"]==0 and owner["stop_reason"] is None and owner["identity_recheck_error"] is None and owner["terminal_parse_error"] is None,"OWNER")
 require(result["status"]=="COMPLETE_STATE_PRESERVATION_GEOMETRY_ONLY" and owner["counts"]==result["counts"],"COUNTS")
 counts=result["counts"]
 for k,n in {"actual_SVD_started":2,"actual_SVD_completed":2,"synthetic_SVD_started":8,"synthetic_SVD_completed":8,"actual_A_SVD_completed":1,"actual_R_SVD_completed":1,"synthetic_A_SVD_completed":4,"synthetic_R_SVD_completed":4,"actual_matrix_products_completed":16,"synthetic_matrix_products_completed":56,"synthetic_cases_completed":4,"stored_old32_X_loaded":32,"model_graph_calls":0,"encoder_calls":0,"GELU_calls":0,"ACT0_compensation_calls":0,"other480_reads":0,"gradient_updates":0,"candidate_checkpoint_writes":0,"HIA_kernel_calls":0,"label_optimization_calls":0,"explicit_algorithmic_RNG_calls":0}.items():require(counts[k]==n,"COUNT:"+k)
 lim=c["resources"];require(owner["CPU_seconds_combined"]<=lim["CPU_soft_seconds"] and owner["wall_seconds"]<=lim["wall_seconds"] and owner["worker_peak_rss_wait_bytes"]<=lim["RSS_bytes"] and total+len(mb)<=lim["output_bytes"],"BOUNDS")
 snapshots=[digest((run/x).read_bytes()) for x in ("RUNTIME_BEFORE.json","RUNTIME_BEFORE_ACTUAL.json","RUNTIME_AFTER.json")];require(len(set(snapshots))==1,"RUNTIME_SNAPSHOTS")
 names={}
 for filename in ("STATE_GEOMETRY_FACTORS.private.npz","STATE_GEOMETRY_STATE.private.npz"):
  with zipfile.ZipFile(run/filename) as z:
   require(z.testzip() is None,"NPZ_CRC");names[filename]=sorted(z.namelist())
 out={"schema":"wsp.saved-state-preserving-geometry.byte-review.v1","status":"ALL_SAVED_PINS_AND_BOUNDED_RECORDS_MATCH","source_and_input_pins":checked,"output_file_count_including_manifest":len(actual),"output_bytes_including_manifest":total+len(mb),"NPZ_CRC":True,"NPZ_members":names,"runtime_profile_json_pin_verified":True,"runtime_images_rehashed_by_verifier":False,"three_runtime_snapshots_identical":True,"result_sha256":digest(rb),"owner_sha256":digest(ob),"saved_counts":counts,"new_SVD_model_FFI_RNG_calls":0,"exact_geometry_or_quality_proof_claimed":False}
 b=(json.dumps(out,sort_keys=True,indent=2)+"\n").encode()
 with Path(a.output).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 print(json.dumps({"path":a.output,"bytes":len(b),"sha256":digest(b),"output_bytes":total+len(mb)}))
if __name__=="__main__":main()

