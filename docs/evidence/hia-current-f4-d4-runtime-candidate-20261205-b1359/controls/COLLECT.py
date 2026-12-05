import hashlib,json,os,stat
from pathlib import Path
ROOT=Path(__file__).resolve().parent
OUT=ROOT/"evidence/scope-adapter-v1"
NAMES=["RESULT.json","CHILD-RESULT.json","OWNER.json","OWNER.json.request.json","OWNER.json.stdout.log","OWNER.json.stderr.log","stdout","stderr","SOURCE-BEFORE.json","SOURCE-AFTER.json","current-workspace-f4-scope-adapter-controls.stdout","current-workspace-f4-scope-adapter-controls.stderr"]
def stamp(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(p):
 a=p.lstat();assert stat.S_ISREG(a.st_mode) and a.st_nlink==1
 raw=p.read_bytes();b=p.lstat();assert stamp(a)==stamp(b) and len(raw)==a.st_size
 return raw,stamp(b)
observed={name:read(OUT/name) for name in NAMES}
result=json.loads(observed["RESULT.json"][0]);child=json.loads(observed["CHILD-RESULT.json"][0]);owner=json.loads(observed["OWNER.json"][0]);request=json.loads(observed["OWNER.json.request.json"][0])
assert result["status"]=="SOURCE_CONTROLS_PASS" and result["owner_closed"] is True and result["all_fixed_sources_unchanged"] is True
assert child["status"]=="PASS" and child["methods"]==31 and len(child["cases"])==1 and child["cases"][0]["actual_counts"]==[31]
assert owner["status"]=="OWNED_PROCESS_COMPLETED" and owner["returncode"]==0 and owner["timed_out"] is False
assert owner["cleanup"]["observed_echild"] is True and owner["cleanup"]["leader_reaped"] is True and owner["cleanup"]["complete"] is True
assert owner["cleanup"]["remaining_direct_children"]==[] and owner["cleanup"]["errors"]==[] and owner["cleanup"]["deadline_exceeded"] is False
assert request["qualification_seconds"]==120 and request["cleanup_seconds"]==3
assert owner["request_sha256"]==hashlib.sha256(observed["OWNER.json.request.json"][0]).hexdigest()
assert result["owner"]["receipt_sha256"]==hashlib.sha256(observed["OWNER.json"][0]).hexdigest()
assert observed["SOURCE-BEFORE.json"][0]==observed["SOURCE-AFTER.json"][0]
for name,row in result["originals"].items():
 assert observed[name][1]==row["physical"] and pin(observed[name][0])==row["pin"]
for name,v in observed.items():assert read(OUT/name)==v
rows=[{"path":"original/"+n,"raw":raw.decode(),**pin(raw)} for n,(raw,_) in observed.items()]
manifest={"schema":"hepta.runtime.f4-workspace-scope-control-readback.v1","result":"ALL_31_FINITE_SOURCE_CONTROLS_PASS","source":{"commit":result["hepta_source_commit"],"tree":result["hepta_source_tree"]},"runtime_source_parent":"2094476ad5602b9e66b7238168db53120c7676fa","qualification_seconds":120,"cleanup_seconds":3,"whole_elapsed_ns":str(result["elapsed_ns"]),"child_elapsed_ns":str(child["elapsed_ns"]),"cleanup_elapsed_ns":str(owner["cleanup"]["elapsed_ns"]),"observed_echild":True,"leader_reaped":True,"fixed_file_count":len(json.loads(observed["SOURCE-BEFORE.json"][0])),"all_fixed_source_fullbytes_physical_equal":True,"all_originals_fullbytes_physical_rechecked":True,"native_product_execution":False,"mcp_execution":False,"model_execution":False,"business45_execution":False,"artifact26_execution":False,"parent_qualified":False,"files":[{k:v for k,v in row.items() if k!="raw"} for row in rows]}
raw=(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode()
p=ROOT/"CONTROLS-READBACK.json"
with p.open("xb") as f:f.write(raw)
rows.append({"path":"CONTROLS-READBACK.json","raw":raw.decode(),**pin(raw)})
print(json.dumps({"manifest":manifest,"rows":rows}))
