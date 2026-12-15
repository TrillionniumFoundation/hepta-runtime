"""Preserve original bytes of the unique T5 run; no numerical replay."""
from pathlib import Path
import json,hashlib,zipfile,gzip,io,os,time,resource
R=Path(__file__).resolve().parent;B=R/"targetfree_T5_attempt_v1";O=R/"retention_v1"
P="examples/wsp_observable_head_realization_v1/targetfree_tick5_envelope_v1/actual_v1"
resource.setrlimit(resource.RLIMIT_AS,(134217728,134217728))
resource.setrlimit(resource.RLIMIT_CPU,(10,10));os.sched_setaffinity(0,{0});start=time.monotonic()
def rr(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def read(p):
 s=p.lstat();assert p.is_file() and not p.is_symlink() and s.st_size<=16777216
 b=p.read_bytes();t=p.lstat()
 assert (s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns)
 return b
def enc(x):return (json.dumps(x,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
def save(p,b):
 with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
owner=json.loads(read(R/"owner_v1/OWNER_RECEIPT.json"))
result=json.loads(read(B/"evidence/RESULTS.json"));complete=json.loads(read(B/"COMPLETE.json"))
m=json.loads(read(B/"evidence/OUTPUT_MANIFEST.json"))
assert owner["accepted"] and owner["child_reaped"] and owner["child_exit_code"]==0
assert not owner["kill_requested"] and owner["child_interval_seconds"]<=60
assert result["status"]==complete["status"]=="COMPLETE_EXACT_ABSTRACT_ACTION_ENVELOPES"
assert complete["RESULTS"]==m["files"]["RESULTS.json"]
names={"STARTED.json","QUALIFICATION.json","INPUT_AUDIT.json","RESULTS.json","OUTPUT_MANIFEST.json",
 "private/CLASS_MAXIMA.jsonl.gz","private/ROOT_DECOMPOSITION.json"}
names|={"progress/"+f"{i:02d}"+".json" for i in range(32)}
assert {p.relative_to(B/"evidence").as_posix() for p in (B/"evidence").rglob("*") if p.is_file()}==names
assert set(m["files"])==names-{"OUTPUT_MANIFEST.json"}
data={}
for n in sorted(names):
 b=read(B/"evidence"/n)
 if n in m["files"]:assert rr(b)==m["files"][n],n
 data["evidence/"+n]=b
for n in ("ATTEMPT.json","COMPLETE.json"):data[n]=read(B/n)
for n in ("CLAIM.json","LAUNCH_INTENT.json","OWNER_RECEIPT.json","child.stdout","child.stderr"):
 data["owner/"+n]=read(R/"owner_v1"/n)
assert len(data)==46
for r in owner["original_logs"]:assert rr(data["owner/"+r["path"]])=={k:r[k] for k in ("bytes","sha256")}
c=json.loads(data["evidence/private/ROOT_DECOMPOSITION.json"])["class_records"]
packed=data["evidence/private/CLASS_MAXIMA.jsonl.gz"];assert rr(packed)==c["compressed"]
h=hashlib.sha256();logical=0
with gzip.GzipFile(fileobj=io.BytesIO(packed)) as f:
 while True:
  x=f.read(1048576)
  if not x:break
  logical+=len(x);assert logical<=67108864;h.update(x)
assert logical==c["logical_bytes"] and h.hexdigest()==c["logical_sha256"]
O.mkdir(mode=0o700,exist_ok=False)
private={n:b for n,b in data.items() if n.startswith("evidence/private/")};assert len(private)==2
with zipfile.ZipFile(O/"PRIVATE_ORIGINALS.zip","x",compression=zipfile.ZIP_STORED) as z:
 for n,b in sorted(private.items()):
  q=zipfile.ZipInfo(n,(1980,1,1,0,0,0));q.compress_type=zipfile.ZIP_STORED
  q.create_system=3;q.external_attr=0o100600<<16;z.writestr(q,b)
zb=read(O/"PRIVATE_ORIGINALS.zip");zr=rr(zb)
zr["expected_git_blob"]=hashlib.sha1(("blob "+str(len(zb))+"\0").encode()+zb).hexdigest()
with zipfile.ZipFile(O/"PRIVATE_ORIGINALS.zip") as z:
 assert set(z.namelist())==set(private)
 for n,b in private.items():assert z.read(n)==b
for n in ("TOOL_OBSERVATIONS.json","COMPACT_READBACK.json"):data[n]=read(R/n)
receipt={"schema":"targetfree-T5-original-output-retention-v1","status":"PASS",
 "scientific_attempts":1,"owner_launches":1,"owner_exit":0,"child_reaped":True,
 "original_files":46,"public_original_files":44,"private_original_files":2,
 "all_original_output_manifest_and_owner_log_hashes_match":True,
 "class_gzip_expanded_bytes":logical,"class_gzip_logical_hash_match":True,
 "class_JSON_rows_reparsed":0,"new_maximization_DP_model_solver":0,
 "private_archive":zr,"members":{n:rr(b) for n,b in sorted(data.items())},
 "byte_retention_elapsed_seconds":time.monotonic()-start}
rb=enc(receipt);save(O/"RETENTION_RECEIPT.json",rb)
public={n:b for n,b in data.items() if n not in private}
public["RETENTION_RECEIPT.json"]=rb;public["preserve_outputs.py"]=read(Path(__file__))
files=[{"path":P+"/"+n,**rr(b),"content":b.decode()} for n,b in sorted(public.items())]
part=enc({"schema":"immutable-source-part-v1","proposed_prefix":P,"files":files,
 "private_values_omitted":True,"scientific_attempts":1})
save(O/"PUBLIC_SOURCE_PART.json",part)
print(json.dumps({"public_part":rr(part),"files":len(files),"private_archive":zr,
 "class_logical_bytes":logical,"originals":46,"new_science":False},sort_keys=True))
