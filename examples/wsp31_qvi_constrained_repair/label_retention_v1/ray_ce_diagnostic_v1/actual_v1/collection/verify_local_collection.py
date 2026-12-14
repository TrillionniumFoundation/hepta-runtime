from pathlib import Path
import hashlib,json,sys,zipfile
root=Path(sys.argv[1]); inp=json.loads((root/"public/collection/LOCAL_COLLECTION_BINDINGS.json").read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
checks=[];parts=[];offset=0
for k,c in enumerate(inp["private_chunks"]):
 b=(root/"chunks"/("%03d.part"%k)).read_bytes()
 assert c["offset"]==offset and len(b)==c["next_offset"]-c["offset"]
 assert sha(b)==c["chunk_sha256"] and c["version"]==inp["private_chunks"][0]["version"]
 offset=c["next_offset"];parts.append(b)
assert inp["private_chunks"][-1]["eof"] and offset==inp["archives"]["private"]["bytes"]
checks.append({"name":"all_4_chunk_hashes_contiguous_offsets_and_one_version","passed":True})
joined=b"".join(parts);private_zip=root/"PRIVATE_EVIDENCE.zip"
if private_zip.exists():assert private_zip.read_bytes()==joined
else:private_zip.write_bytes(joined)
checks.append({"name":"private_zip_bytes_and_sha256","passed":len(joined)==inp["archives"]["private"]["bytes"] and sha(joined)==inp["archives"]["private"]["sha256"]})
assert checks[-1]["passed"]
members={}
for group in ("public","private"):
 desc=inp["archives"][group];zip_path=root/(group.upper()+"_EVIDENCE.zip");b=zip_path.read_bytes()
 assert len(b)==desc["bytes"] and sha(b)==desc["sha256"]
 rows=[]
 with zipfile.ZipFile(zip_path) as z:
  assert sorted(z.namelist())==sorted(x["name"] for x in desc["members"])
  for item in desc["members"]:
   assert "/" not in item["name"] and "\\" not in item["name"] and item["name"] not in (".","..")
   b=z.read(item["name"]);assert len(b)==item["bytes"] and sha(b)==item["sha256"]
   target=root/group/item["name"];target.parent.mkdir(parents=True,exist_ok=True)
   if target.exists():assert target.read_bytes()==b
   else:target.write_bytes(b)
   rows.append(item)
 checks.append({"name":group+"_zip_all_members_sha_and_exact_local_copy","passed":True,"members":len(rows)})
 members[group]=rows
result=json.loads((root/"public/RESULTS.json").read_text());complete=json.loads((root/"public/COMPLETE.json").read_text())
assert result["status"]==complete["status"]=="FIXED_POOL_DIAGNOSTIC_COMPLETE" and result["accepted_candidate"] is False
assert result["original_oracle_batches"]==result["model_calls"]==0
checks.append({"name":"metadata_status_and_no_conditional_forward","passed":True})
out={"schema":"wsp31-ray-ce-local-collection-audit-v1","status":"PASS_METADATA_COLLECTION_ONLY",
 "checks":checks,"all_checks_passed":all(x["passed"] for x in checks),"archives":inp["archives"],
 "private_local_root":str(root/"private"),"array_decodes":0,"numeric_constraint_recomputations":0,
 "model_calls":0,"solver_calls":0,"candidate_encodings":0,"loss_recomputations":0,
 "scope":"Independent transport hash/ZIP verification only; original science was not rerun."}
p=root/"public/collection/LOCAL_COLLECTION_AUDIT.json";b=(json.dumps(out,indent=2,sort_keys=True)+"\n").encode()
if p.exists():assert p.read_bytes()==b
else:p.write_bytes(b)
print(json.dumps({"path":str(p),"bytes":len(b),"sha256":sha(b),"checks_passed":len(checks),"private_members":len(members["private"]),"public_members":len(members["public"]),"model_calls":0,"solver_calls":0},sort_keys=True))
