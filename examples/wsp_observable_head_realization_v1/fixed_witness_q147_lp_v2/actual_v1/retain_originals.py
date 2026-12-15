"""Retain all original one-LP output bytes, without replaying scientific work."""
from pathlib import Path
import base64,hashlib,io,json,os,time,zipfile
ROOT=Path("/dev/shm/wsp_5177_q147_fixed_witness_v2")
OUT=Path("/dev/shm/wsp_5177_q147_fixed_witness_retention_v1")
OUT.mkdir(mode=0o700)
start=time.perf_counter()
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
originals={}
for p in sorted(ROOT.rglob("*")):
 if p.is_file():
  raw=p.read_bytes();rel=str(p.relative_to(ROOT));originals[rel]=raw
manifest=json.loads(originals["run_v1/OUTPUT_MANIFEST.json"])
for name,expected in manifest["files"].items():
 assert pin(originals["run_v1/"+name])==expected
assert json.loads(originals["OWNER_RESULT.json"])["child_reaped"] is True
assert json.loads(originals["OWNER_RESULT.json"])["returncode"]==0
result=json.loads(originals["run_v1/RESULTS.json"])
assert result["status"]=="EXACT_REAL_CLOSED_LABEL_BOX_EXCLUDED"
assert result["counts"]["actual_HiGHS_h_run_attempts"]==1
assert result["counts"]["candidate_encodings_started"]==0
groups={"PUBLIC_ORIGINALS.zip":{k:v for k,v in originals.items() if not k.startswith("run_v1/private/")},"PRIVATE_ORIGINALS.zip":{k:v for k,v in originals.items() if k.startswith("run_v1/private/")}}
archives={}
for name,members in groups.items():
 memory=io.BytesIO()
 with zipfile.ZipFile(memory,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
  for k,b in members.items():
   info=zipfile.ZipInfo(k,(2026,12,15,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o600<<16;z.writestr(info,b)
 raw=memory.getvalue()
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  assert z.testzip() is None
  assert z.namelist()==list(members)
  for k,b in members.items():assert z.read(k)==b
 (OUT/name).write_bytes(raw)
 archives[name]={**pin(raw),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\x00"+raw).hexdigest(),"members":len(members),"uncompressed_bytes":sum(map(len,members.values())),"base64":base64.b64encode(raw).decode()}
receipt={"schema":"one-Q147-original-byte-retention-v1","status":"PASS_ALL_ORIGINAL_OUTPUT_BYTES","original_files":{k:pin(v) for k,v in originals.items()},"original_count":len(originals),"original_bytes":sum(map(len,originals.values())),"archives":{k:{a:b for a,b in v.items() if a!="base64"} for k,v in archives.items()},"scientific_reexecution":0,"solver_model_DP_native":0,"wall_seconds":time.perf_counter()-start}
receipt_text=json.dumps(receipt,sort_keys=True,indent=2)+"\n"
(OUT/"RETENTION.json").write_text(receipt_text)
print(json.dumps({"receipt_text":receipt_text,"public_files":{k:v.decode() for k,v in groups["PUBLIC_ORIGINALS.zip"].items()},"archives":archives}))
