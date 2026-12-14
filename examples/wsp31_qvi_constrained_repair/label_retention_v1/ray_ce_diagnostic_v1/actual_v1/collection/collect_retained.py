from pathlib import Path
import hashlib,json,os,stat,sys,time,zipfile
os.umask(0o077)
p=json.load(sys.stdin)
base=Path(p["base"]); attempt=base/"attempt_v1"
out=base/"collection_v1"; out.mkdir(mode=0o700,exist_ok=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def save(name,obj):
 b=(json.dumps(obj,indent=2,sort_keys=True)+"\n").encode()
 with (out/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 return {"name":name,"bytes":len(b),"sha256":sha(b)}
save("COLLECTION_INPUTS.json",p)
groups={}; checks=[]
for group in ("public","private"):
 expected=p[group]; directory=attempt/group
 assert directory.resolve(strict=True)==directory
 names=sorted(x.name for x in directory.iterdir())
 assert names==sorted(x["name"] for x in expected)
 checks.append({"name":group+"_member_names_exact","passed":True,"count":len(names)})
 bound=[]
 for item in expected:
  path=directory/item["name"]; st=path.lstat()
  assert stat.S_ISREG(st.st_mode) and st.st_nlink==1
  b=path.read_bytes();st2=path.stat()
  assert st.st_size==st2.st_size==len(b)==item["bytes"]
  assert st.st_mtime_ns==st2.st_mtime_ns and sha(b)==item["sha256"]
  bound.append((item,b))
 checks.append({"name":group+"_all_member_bytes_and_sha256_match","passed":True,"count":len(bound)})
 zpath=out/(group.upper()+"_EVIDENCE.zip")
 with zipfile.ZipFile(zpath,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for item,b in bound:
   info=zipfile.ZipInfo(item["name"],date_time=(1980,1,1,0,0,0))
   info.compress_type=zipfile.ZIP_DEFLATED;info.create_system=3;info.external_attr=(0o100600<<16)
   z.writestr(info,b,compress_type=zipfile.ZIP_DEFLATED,compresslevel=6)
 with zipfile.ZipFile(zpath) as z:
  assert sorted(z.namelist())==sorted(x["name"] for x in expected)
  for item,_ in bound:
   b=z.read(item["name"]);assert len(b)==item["bytes"] and sha(b)==item["sha256"]
 checks.append({"name":group+"_zip_reopen_all_member_bytes_and_sha256_match","passed":True,"count":len(bound)})
 zb=zpath.read_bytes()
 groups[group]={"path":str(zpath),"bytes":len(zb),"sha256":sha(zb),"members":expected}
public=dict((x["name"],(attempt/"public"/x["name"]).read_bytes()) for x in p["public"])
manifest=json.loads(public["MANIFEST.json"]);complete=json.loads(public["COMPLETE.json"]);result=json.loads(public["RESULTS.json"])
assert manifest["private_files"]==p["private"]
assert sorted(manifest["public_files"],key=lambda x:x["name"])==sorted([x for x in p["public"] if x["name"] not in ("MANIFEST.json","COMPLETE.json")],key=lambda x:x["name"])
checks.append({"name":"producer_manifest_binding","passed":True})
for key,name in (("manifest","MANIFEST.json"),("result","RESULTS.json")):
 assert complete[key]=={"name":name,"bytes":len(public[name]),"sha256":sha(public[name])}
checks.append({"name":"completion_binding","passed":True})
assert result["status"]==complete["status"]=="FIXED_POOL_DIAGNOSTIC_COMPLETE"
assert result["accepted_candidate"] is False and result["model_calls"]==result["lp_calls"]==result["qp_calls"]==0
assert result["candidate_serializations"]==0 and result["original_oracle_batches"]==0
assert result["counts"]["derivative_rows_completed"]==32 and result["counts"]["exp_enclosure_calls_completed"]==320
assert all(x["positive_witnesses"]==15 and x["nonpositive_derivatives"]==1 and x["unresolved_rows"]==0 for x in result["families"].values())
checks.append({"name":"diagnostic_status_and_budget_receipts_agree","passed":True})
report={"schema":"wsp31-ray-ce-metadata-collection-v1","source_sha256":p["collector_source_sha256"],
 "original_science_job":p["original_science_job"],"original_request_sha256":p["original_request_sha256"],
 "status":"COMPLETE_HASH_VERIFIED_METADATA_ONLY","checks":checks,"all_checks_passed":all(x["passed"] for x in checks),
 "archives":groups,"public_metadata_json_objects_read":3,"scientific_arrays_decoded":0,
 "model_calls":0,"solver_calls":0,"candidate_encodings":0,"loss_recomputations":0,
 "scope":"Hash and archive retained outputs only. No claim of a new independent numerical verification."}
rid=save("COLLECTION_REPORT.json",report)
print(json.dumps({"report":rid,"archives":groups,"checks_passed":len(checks),"scientific_arrays_decoded":0,"model_calls":0,"solver_calls":0},sort_keys=True),flush=True)
