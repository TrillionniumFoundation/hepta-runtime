"""Byte-only retention of one completed original Bellman64 attempt."""
from pathlib import Path
import base64,hashlib,io,json,os,time,zipfile
ROOT=Path("/dev/shm/wsp_5177_headfree_oracle64_v1")
ATT=ROOT/"headfree_oracle64_attempt_v1";E=ATT/"evidence";C=ROOT/"control"
def rec(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def read(p):return p.read_bytes()
t=time.monotonic()
manifest=json.loads(read(E/"MANIFEST.json"));complete=json.loads(read(E/"COMPLETE.json"))
assert rec(read(E/"RESULTS.json"))==complete["RESULTS"]
assert rec(read(E/"MANIFEST.json"))==complete["MANIFEST"]
assert rec(read(ATT/"ATTEMPT.json"))==complete["ATTEMPT"]==manifest["ATTEMPT"]
expected=set(manifest["files"])|{"MANIFEST.json","COMPLETE.json"}
actual={str(p.relative_to(E)) for p in E.rglob("*") if p.is_file()}
assert actual==expected
public={};private={}
for name in sorted(actual):
 raw=read(E/name)
 if name in manifest["files"]:assert rec(raw)==manifest["files"][name],name
 target=private if name.startswith("private/") else public
 target["evidence/"+name]=raw
public["ATTEMPT.json"]=read(ATT/"ATTEMPT.json")
for p in sorted(C.iterdir()):
 assert p.is_file()
 public["control/"+p.name]=read(p)
public["owner.py"]=read(ROOT/"owner.py")
owner=json.loads(public["control/OWNER_RESULT.json"])
assert owner["returncode"]==0 and owner["child_reaped"] and owner["completed_within_outer_deadline"]
for name,identity in owner["raw_output_files"].items():assert rec(public["control/"+name])==identity
assert len(private)==65
out=ROOT/"retention_v1";out.mkdir(exist_ok=False)
def archive(name,data):
 b=io.BytesIO()
 with zipfile.ZipFile(b,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for n,raw in sorted(data.items()):
   i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.compress_type=zipfile.ZIP_DEFLATED;i.external_attr=0o100600<<16
   z.writestr(i,raw,compress_type=zipfile.ZIP_DEFLATED,compresslevel=6)
 raw=b.getvalue()
 with (out/name).open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  assert set(z.namelist())==set(data)
  for n,original in data.items():assert z.read(n)==original
 return {"name":name,**rec(raw),"members":len(data),"uncompressed_bytes":sum(map(len,data.values())),
         "base64":base64.b64encode(raw).decode()}
archives={"public":archive("PUBLIC_ORIGINALS.zip",public),"private":archive("PRIVATE_ORIGINALS.zip",private)}
receipt={"schema":"root-headfree64-byte-retention-v1","status":"COMPLETE_ORIGINAL_BYTES_PRESERVED",
 "source_attempt_files":len(actual)+1,"source_attempt_bytes":sum((E/n).stat().st_size for n in actual)+(ATT/"ATTEMPT.json").stat().st_size,
 "archives":{k:{q:v for q,v in a.items() if q!="base64"} for k,a in archives.items()},
 "members":{**{n:rec(b) for n,b in public.items()},**{n:rec(b) for n,b in private.items()}},
 "RESULTS":complete["RESULTS"],"original_exit":owner["returncode"],
 "elapsed_seconds":time.monotonic()-t,"scientific_reexecution":0,"new_DP":0,"new_model_forward":0,"new_solver":0}
receipt_text=json.dumps(receipt,sort_keys=True,indent=2)+"\n"
(out/"RETENTION_RECEIPT.json").write_text(receipt_text)
packet={"receipt_text":receipt_text,"archives":archives,
 "public_selected_texts":{n:public[n].decode() for n in ["evidence/RESULTS.json","evidence/MANIFEST.json","evidence/COMPLETE.json","ATTEMPT.json","control/OWNER_RESULT.json","control/stdout.bin","control/stderr.bin"]}}
(out/"RETENTION_PACKET.json").write_text(json.dumps(packet,sort_keys=True,separators=(",",":"))+"\n")
print(json.dumps({"receipt":rec(receipt_text.encode()),"archives":receipt["archives"],"source_attempt_files":receipt["source_attempt_files"],"elapsed_seconds":receipt["elapsed_seconds"],"new_DP":0,"packet_path":str(out/"RETENTION_PACKET.json")},sort_keys=True))
